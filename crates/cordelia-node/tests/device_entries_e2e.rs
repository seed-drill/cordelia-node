//! End to end: a device's side of its relays, for the channels of its own
//! (decision 2026-10-04 §2.4, §4.6, §7.3).
//!
//! The device is in this process: the node's own engine, over real
//! connections, with a database of its own. What a device holds of its
//! person is set up through the functions that the commands will call.
//! The relays are processes of their own, started through the harness on
//! this machine, and what one holds is read from its database. Where a
//! test says what a relay answers, a stand-in answers in this process.
//!
//! Each device reads the time from a clock of its own, which a test runs
//! ahead where a wait is tested.

mod common;

use std::collections::{BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use cordelia_api::adding::{Accepted, accept, add_device};
use cordelia_api::at_relays::known::{self, RelayId};
use cordelia_api::at_relays::{self, Stands};
use cordelia_api::change::make_change;
use cordelia_api::marks;
use cordelia_api::own_read::{OwnAt, ReadAt, ReadId};
use cordelia_api::person::{Shown, first_statement, held, hold_name, shown};
use cordelia_api::publish::{PlannedAgainst, Published, Write, publish, read};
use cordelia_api::sender::{self, At, NotSent, Request, Sent};
use cordelia_api::state::{
    AppState, AtRelay, AtRelays, CannotGoOn, Class, DoorAsk, Holds, LeftAt, LeftPlace, LeftRead,
    OwnAsk, ProofMade, ProvedBy, RefusedOf,
};
use cordelia_api::take::take;
use cordelia_core::protocol::{
    CHANNEL_PROOF_AGAIN_SECS, ENTRY_PAGE_MAX_ENTRIES, HAND_OVER_KEPT_SECS,
    KEYED_TOMBSTONE_RETENTION_DAYS, MAX_CHANNELS_PROVED_ON_A_CONNECTION,
    OUTBOX_FLUSH_INTERVAL_SECS, OUTBOX_REFUSED_RETRY_MAX_SECS, OWN_ENTRY_REQUESTS_PER_MINUTE,
    PUSH_BYTES_PER_PEER_PER_MINUTE, SHOW_ANSWER_ROOM_BYTES, SHOW_LEAVE_SECS, SMALL_MESSAGE_BYTES,
    SMALL_PAGE_BYTES, STATUS_AMBER_WAIT_SECS, WAKE_WAIT_SECS, entry_cost,
};
use cordelia_crypto::addition::Addition;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::message;
use cordelia_crypto::phrase::Phrase;
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::statement::Device as Listed;
use cordelia_network::messages::{
    ChannelProve, ChannelProved, EntryPull, EntryPulled, EntryPush, EntryPushed, EntryRefused,
    EntryShown, Protocol, PushAnswer, ShowAnswer, WireMessage,
};
use cordelia_network::{codec, connection, transport};
use cordelia_node::device_entries::{
    Asked, Clock, Counts, DeviceEntries, LeftRefused, Link, NoLeave, PairRead, Pass, Refused, Relay,
};
use cordelia_storage::acts::{self, TypedKey};
use cordelia_storage::person::State;
use cordelia_storage::{
    at_relays as kept_rows, entries, messages as held_messages, meta, person as held_rows,
};

use common::*;

const WORDS: &str = "legal winner thank year wave sausage worth useful legal winner thank yellow";
const OTHER_WORDS: &str =
    "letter advice cage absurd amount doctor acoustic avoid letter advice cage above";

fn phrase() -> Phrase {
    Phrase::parse(WORDS).unwrap()
}

// ── A device, in this process ────────────────────────────────────────

/// A device: its database, its key, a clock of its own, the node's engine
/// for its side of its relays, and its connections.
struct Device {
    label: &'static str,
    state: Arc<AppState>,
    clock: Clock,
    engine: Arc<DeviceEntries>,
    manager: connection::ConnectionManager,
    /// The relays it is set up with, each with its connection where it
    /// has one.
    relays: Vec<Relay>,
    _dir: tempfile::TempDir,
}

impl Device {
    /// A new install, which follows no phrase and is set up with no relay.
    fn new(label: &'static str) -> Self {
        Self::proving_at_most(label, MAX_CHANNELS_PROVED_ON_A_CONNECTION)
    }

    /// [`Self::new`], for a device whose relays remember the proofs of
    /// `most_proved` channels for one connection.
    fn proving_at_most(label: &'static str, most_proved: usize) -> Self {
        Self::built(label, most_proved, false)
    }

    /// [`Self::new`], for a device whose node has a network: a route that
    /// asks the node to read the relays does not refuse at once, as it does
    /// on a node with none.
    fn with_a_network(label: &'static str) -> Self {
        Self::built(label, MAX_CHANNELS_PROVED_ON_A_CONNECTION, true)
    }

    fn built(label: &'static str, most_proved: usize, network: bool) -> Self {
        let dir = tempfile::tempdir().unwrap();
        let identity = NodeIdentity::generate().unwrap();
        let for_transport = Arc::new(NodeIdentity::from_seed(*identity.seed()).unwrap());
        let endpoint =
            transport::create_endpoint(&for_transport, "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        let manager = connection::ConnectionManager::new(
            for_transport,
            endpoint,
            vec!["personal".into()],
            port,
        );
        let state = Arc::new(AppState {
            load: Default::default(),
            db: cordelia_core::lock::TimedLock::new(
                cordelia_storage::db::open_in_memory().unwrap(),
            ),
            identity,
            home_dir: dir.path().to_path_buf(),
            started_at: std::time::Instant::now(),
            sync_errors: AtomicU64::new(0),
            peers_hot: AtomicU64::new(0),
            peers_warm: AtomicU64::new(0),
            networked: network,
            peers: Default::default(),
            relays: Default::default(),
            sync_control: Default::default(),
            own_channels: Default::default(),
            secrets: Default::default(),
            held: Default::default(),
            history: Default::default(),
        });
        // As the node's loop says once a relay has connected: what goes by
        // age goes by this time, run ahead with the clock (decision
        // 2026-12-23 (forgetting), rule 1).
        state.sync_control.agreed();
        let clock = Clock::system();
        let engine = DeviceEntries::proving_at_most(state.clone(), clock.clone(), most_proved);
        Self {
            label,
            state,
            clock,
            engine,
            manager,
            relays: Vec::new(),
            _dir: dir,
        }
    }

    fn db(&self) -> cordelia_core::lock::TimedGuard<'_, rusqlite::Connection> {
        self.state.db.lock().unwrap()
    }

    /// It writes its ML-KEM key as `kem/<key>` in the personal channel,
    /// as at its first whole pass (decision 2026-12-16 (post-quantum
    /// seals), rule 7): what a test counts of the personal channel then
    /// counts it.
    fn writes_its_kem_key(&self) {
        cordelia_api::kem::at_a_whole_pass(&self.db(), &self.state.identity, self.now()).unwrap();
    }

    fn key(&self) -> [u8; 32] {
        self.state.identity.public_key()
    }

    fn now(&self) -> i64 {
        self.clock.unix()
    }

    // ── Its relays ───────────────────────────────────────────────────

    /// The device is set up with a relay that it calls `name`, and has
    /// not reached it.
    fn set_up_with(&mut self, name: &str) {
        if !self.relays.iter().any(|relay| relay.name == name) {
            self.relays.push(Relay {
                name: name.to_string(),
                key: None,
                link: None,
            });
        }
        self.state.own_channels.set_up_with(self.relays.len());
    }

    /// The device connects to `relay`, which it calls `name`: on a new
    /// connection, whatever it had.
    async fn connects(&mut self, name: &str, relay: &Node) {
        self.connects_to(name, relay.p2p, key_of(relay)).await;
    }

    /// [`Self::connects`], to whoever listens at `port` on this machine
    /// with the key `key`.
    async fn connects_to(&mut self, name: &str, port: u16, key: [u8; 32]) {
        self.disconnects(name);
        let relay = self
            .manager
            .connect_to(format!("127.0.0.1:{port}").parse().unwrap())
            .await
            .unwrap_or_else(|e| panic!("{} does not reach {name}: {e}", self.label));
        assert_eq!(relay.0, key, "another key answered at the port of {name}");
        let conn = self.manager.get_connection(&relay).unwrap().clone();
        self.set_up_with(name);
        // Whether the relay keeps every head is what it said in its
        // handshake, as the node reads it (decision 2026-10-24 (removal),
        // rule 18).
        let roles = self
            .manager
            .get_peer(&relay)
            .unwrap()
            .handshake
            .peer_roles
            .clone();
        let link = Link::new(name, relay, conn).naming(&roles);
        self.relay_mut(name).link = Some(link);
    }

    /// The device is set up no longer with the relay it calls `name`.
    fn sets_up_no_longer(&mut self, name: &str) {
        self.disconnects(name);
        self.relays.retain(|relay| relay.name != name);
        self.state.own_channels.set_up_with(self.relays.len());
    }

    /// The device's connection to the relay it calls `name` is closed. It
    /// is still set up with it.
    fn disconnects(&mut self, name: &str) {
        let link = self
            .relays
            .iter_mut()
            .find(|relay| relay.name == name)
            .and_then(|relay| relay.link.take());
        if let Some(link) = link {
            self.manager.disconnect(link.relay());
        }
    }

    fn relay_mut(&mut self, name: &str) -> &mut Relay {
        self.relays
            .iter_mut()
            .find(|relay| relay.name == name)
            .unwrap()
    }

    /// Its connection to the relay it calls `name`.
    fn link(&self, name: &str) -> Link {
        let relay = self.relays.iter().find(|relay| relay.name == name);
        relay.and_then(|relay| relay.link.clone()).unwrap()
    }

    /// The connection itself to the relay it calls `name`, for a test
    /// that opens streams of its own on it.
    fn connection(&self, name: &str) -> quinn::Connection {
        let link = self.link(name);
        self.manager.get_connection(link.relay()).unwrap().clone()
    }

    /// The whole pass, as the node makes it each time it fetches.
    async fn passes(&self) {
        self.engine.pass(&self.relays, Pass::Whole).await;
    }

    /// The pass that sends, as the node makes it on the timer of what
    /// waits to be sent: the one that asks first whether anything can
    /// wait. So each test of what a pass sends is a test that the question
    /// hides none of it.
    async fn sends(&self) {
        self.engine.pass(&self.relays, Pass::Timer).await;
    }

    /// The pass that sends, as the node makes it when something is
    /// published. It asks nothing first.
    async fn sends_as_asked(&self) {
        self.engine.pass(&self.relays, Pass::Send).await;
    }

    /// How many takes of the database's lock `pass` makes.
    async fn takes(&self, pass: impl Future<Output = ()>) -> u64 {
        let takes = || {
            self.state
                .db
                .times()
                .hold(cordelia_core::load::Kind::Pass)
                .count
        };
        let before = takes();
        pass.await;
        takes() - before
    }

    fn counts(&self, name: &str) -> Counts {
        self.engine.counts(name)
    }

    /// What a status reads.
    fn status(&self) -> AtRelays {
        self.state.own_channels.read()
    }

    /// What a status reads of the relay it calls `name`.
    fn at(&self, name: &str) -> AtRelay {
        let status = self.status();
        let at = status.relays.iter().find(|at| at.relay == name);
        at.unwrap_or_else(|| panic!("the status says nothing of {name}"))
            .clone()
    }

    /// Whether there is leave to use its connection to `name`.
    fn has_leave(&self, name: &str) -> Result<(), NoLeave> {
        self.engine.leave().has(&self.db(), &self.link(name))
    }

    /// Open a stream for a channel of the device's own on `link`, through
    /// the one way in: `request` is built under the change entry that the
    /// device keeps now, and nothing is kept of its being opened.
    async fn opens<R, T>(
        &self,
        link: &Link,
        request: &WireMessage,
        read: impl FnOnce(WireMessage) -> R,
        take: impl FnOnce(&rusqlite::Connection, R) -> T,
    ) -> Result<T, Refused> {
        let under = self.latest().id();
        let asked = Asked {
            under: &under,
            request,
            gated: false,
        };
        self.engine
            .leave()
            .open(&self.state.db, link, asked, |_| (), read, take)
            .await
    }

    // ── What it holds of its person ──────────────────────────────────

    /// The phrase is made on this device, which follows it.
    fn makes_the_phrase(&self, phrase: &Phrase) {
        first_statement(
            &self.db(),
            &self.state.identity,
            phrase,
            self.label,
            self.now(),
        )
        .unwrap();
    }

    /// This device adds `new`, which accepts. The hand-over is given
    /// across by the test, as the pair channel would carry it.
    fn adds(&self, new: &Device) {
        let now = self.now();
        // It has read the new device's ML-KEM key at the relays (decision
        // 2026-12-16 (post-quantum seals), rule 7).
        self.reads_the_kem_key_of(new);
        let added = add_device(&self.db(), &self.state.identity, &new.key(), new.label, now);
        let handed = added.unwrap().handed();
        let accepted = accept(
            &new.db(),
            &new.state.identity,
            &self.key(),
            now,
            false,
            &handed,
            now,
        );
        let accepted = accepted.unwrap();
        assert!(matches!(accepted, Accepted::Joined(_)), "{accepted:?}");
    }

    /// This device holds the ML-KEM key of `other`, as it would have read
    /// it in `other`'s key channel at a relay (decision 2026-12-16
    /// (post-quantum seals), rule 7).
    fn reads_the_kem_key_of(&self, other: &Device) {
        let signed = other.state.identity.signed_kem_key().unwrap();
        assert!(cordelia_api::kem::found(&self.db(), &other.key(), &signed).unwrap());
    }

    /// The ML-KEM key of this device, from its seed (rule 5).
    fn kem(&self) -> cordelia_crypto::hybrid::KemPublicKey {
        self.state.identity.kem_public_key().unwrap()
    }

    fn holds(&self, name: &str) {
        hold_name(&self.db(), name, self.now()).unwrap();
    }

    /// The device writes the text `said` under `file` in `name`, over
    /// what it reads there.
    fn writes(&self, name: &str, file: &str, said: &str) -> CheckedEntry {
        self.puts(name, file, Value::Text(said.to_string()))
    }

    /// The device deletes `file` in `name`, over what it reads there.
    fn deletes(&self, name: &str, file: &str) -> CheckedEntry {
        self.puts(name, file, Value::Delete)
    }

    /// The device writes `value` under `file` in `name`, over what it
    /// reads there.
    fn puts(&self, name: &str, file: &str, value: Value) -> CheckedEntry {
        let db = self.db();
        let slot = read(&db, name, file).unwrap().slot;
        let write = Write {
            name,
            file,
            value,
            planned: PlannedAgainst::what_is_in(&slot),
            merge: None,
        };
        match publish(&db, &self.state.identity, &write, self.now()).unwrap() {
            Published::Made(entry) => *entry,
            other => panic!("{other:?}"),
        }
    }

    /// The text that is the current version of `file` in `name`.
    fn text(&self, name: &str, file: &str) -> Option<String> {
        match read(&self.db(), name, file).ok()?.slot.current?.value {
            Value::Text(text) => Some(text),
            other => Some(format!("{other:?}")),
        }
    }

    /// The latest change entry it keeps.
    fn latest(&self) -> CheckedEntry {
        at_relays::to_show(&self.db()).unwrap().unwrap().entry
    }

    fn stands(&self) -> Stands {
        at_relays::stands(&self.db()).unwrap()
    }

    /// A change is made on this device, with the phrase: `stay` stay, and
    /// `removed` are removed. It applies it. Returns the change entry.
    fn changes(&self, phrase: &Phrase, stay: &[&Device], removed: &[&Device]) -> CheckedEntry {
        let entry = self.makes_change(phrase, stay, removed);
        let outcome = shown(&self.db(), &self.state.identity, &entry, self.now()).unwrap();
        assert!(matches!(outcome, Shown::Applied(_)), "{outcome:?}");
        entry
    }

    /// [`Self::changes`], but the change is not applied: the change entry
    /// is returned, for whatever shows it to the device later.
    fn makes_change(&self, phrase: &Phrase, stay: &[&Device], removed: &[&Device]) -> CheckedEntry {
        let db = self.db();
        let applied = held(&db).unwrap().unwrap().statement;
        let latest = at_relays::to_show(&db).unwrap().unwrap().entry;
        let kem: cordelia_crypto::hybrid::KemKeys = stay
            .iter()
            .map(|device| (device.key(), device.kem()))
            .collect();
        let stay: Vec<Listed> = stay
            .iter()
            .map(|device| Listed::new(device.key(), device.label).unwrap())
            .collect();
        let removed: Vec<[u8; 32]> = removed.iter().map(|device| device.key()).collect();
        make_change(phrase, &applied, &latest, &self.key(), stay, &removed, &kem).unwrap()
    }

    /// The person secret of the statement it has applied.
    fn secret(&self) -> [u8; 32] {
        held_rows::applied_secret(&self.db())
            .unwrap()
            .unwrap()
            .secret
    }

    /// The secret of the personal channel in the generation applied.
    fn personal_secret(&self) -> [u8; 32] {
        derive::personal_secret(&self.secret()).unwrap()
    }

    /// The ID of the personal channel in the generation applied.
    fn personal(&self) -> [u8; 32] {
        derive::channel_id(&self.personal_secret()).unwrap()
    }

    /// The secret of the channel of `name` in the generation applied.
    fn name_secret(&self, name: &str) -> [u8; 32] {
        derive::own_secret(&self.secret(), name).unwrap()
    }

    /// The ID of the channel of `name` in the generation applied.
    fn channel(&self, name: &str) -> [u8; 32] {
        derive::channel_id(&self.name_secret(name)).unwrap()
    }

    /// Sync is on here, or off: the node's settings hold a Claude Code
    /// directory, or none. Where it is on, the device has the messages
    /// channel (decision 2026-10-09 §2.1).
    fn syncs(&self, on: bool) {
        let db = self.db();
        match on {
            true => meta::set(&db, meta::SYNC_CLAUDE_DIR, "/home/sam/.claude").unwrap(),
            false => meta::remove(&db, meta::SYNC_CLAUDE_DIR).unwrap(),
        }
    }

    /// The secret of the messages channel in the generation applied.
    fn messages_secret(&self) -> [u8; 32] {
        derive::messages_secret(&self.secret()).unwrap()
    }

    /// The ID of the messages channel in the generation applied.
    fn messages(&self) -> [u8; 32] {
        derive::channel_id(&self.messages_secret()).unwrap()
    }

    /// The device writes its message numbered `number`, to `to`, in the
    /// slot of its own that the number names, at the number's revision:
    /// an entry of the messages channel, through its store, as a sender
    /// will write it (decision 2026-10-09 §2.2, §2.3).
    fn writes_message(&self, number: u64, to: &str, body: &str) -> CheckedEntry {
        let said = message::Message {
            asks: false,
            sent: self.now() as u64,
            nonce: [number as u8; 16],
            thread: [0; 16],
            answers: [0; 16],
            from: "github.com/owner/repo".into(),
            to: message::To::Name(to.into()),
            link: None,
            body: body.into(),
        };
        let value = said.to_value(|_| true).unwrap();
        let name = message::message_name(&self.key(), number).unwrap();
        let rev = message::message_rev(number).unwrap();
        let inside = message::inside(name, value);
        let entry = Entry::seal(&self.messages_secret(), &self.state.identity, rev, &inside);
        let entry = entry.unwrap().check().unwrap();
        entries::store(&self.db(), &entry, self.now()).unwrap();
        entry
    }

    /// The device says, in its personal channel, that it syncs `name`.
    fn says_it_syncs(&self, name: &str) {
        cordelia_api::names::say(&self.db(), &self.state.identity, name, self.now()).unwrap();
    }

    /// The agent of `from` on this device sends `body` to `to`, through
    /// the sender of messages, at the device's clock: as a route will
    /// (decision 2026-10-09 §2.3, §4.3).
    fn sends_message(&self, from: &str, to: message::To, body: &str) -> Result<Sent, NotSent> {
        let db = self.db();
        let own_channels = &self.state.own_channels;
        let at = At {
            now: self.engine.unix(),
            fetched: sender::fetched(&db, own_channels, self.clock.now()).unwrap(),
            no_place: own_channels.no_place(),
            mapped: true,
            per_folder_per_hour: 20,
            shared_fetched: false,
            shared_reached: false,
            held_back: self.state.own_channels.held_back(),
        };
        let request = Request {
            from: from.into(),
            address: sender::Address::Own(to),
            asks: false,
            link: None,
            body: body.into(),
            thread: [0; 16],
            answers: [0; 16],
        };
        sender::send(&db, &self.state.identity, &at, &request, sender::no_reply)
    }

    /// The bodies of the messages it shows now, oldest first, once it has
    /// given places as a show does.
    fn shows_messages(&self) -> Vec<String> {
        let db = self.db();
        let now = self.engine.unix();
        held_messages::give_places(&db, &self.key(), now).unwrap();
        held_messages::shown(&db, now)
            .unwrap()
            .into_iter()
            .map(|shown| shown.body)
            .collect()
    }

    /// The agent of `name` on this device reads message `id`, as a read
    /// will: once places are given, at the node's clock, its list written
    /// where it may be (decision 2026-10-09 §7.2).
    fn reads_message(&self, name: &str, id: &[u8; 16]) -> marks::Marked {
        let db = self.db();
        let now = self.engine.unix();
        held_messages::give_places(&db, &self.key(), now).unwrap();
        let fetched = sender::fetched(&db, &self.state.own_channels, self.clock.now()).unwrap();
        marks::read_here(&db, &self.state.identity, name, id, now, fetched).unwrap()
    }

    /// The bodies of the messages that the agent of `name` has not read,
    /// here or by another device's list, once places are given.
    fn unread_by(&self, name: &str) -> Vec<String> {
        let db = self.db();
        let now = self.engine.unix();
        held_messages::give_places(&db, &self.key(), now).unwrap();
        let counting = cordelia_api::person::who_counts(&db).unwrap();
        marks::unread(&db, &self.state.identity, name, now, &counting)
            .unwrap()
            .into_iter()
            .map(|shown| shown.body)
            .collect()
    }

    /// The slot of its list of what its agents read, in the messages
    /// channel of the generation applied.
    fn list_slot(&self) -> [u8; 32] {
        let key = derive::slot_key(&self.messages_secret()).unwrap();
        slot_id(&key, &message::read_name(&self.key()).unwrap())
    }

    /// Its list among `held`, as its revision and its marks.
    fn list_in(&self, held: &[Entry]) -> Option<(u64, Vec<[u8; 16]>)> {
        let slot = self.list_slot();
        let entry = held
            .iter()
            .find(|entry| entry.author == self.key() && entry.slot == slot)?;
        let entry = entry.clone().check().unwrap();
        let inside = entry.open(&self.messages_secret()).unwrap();
        let list = message::ReadMarks::from_value(&inside.value).unwrap();
        Some((entry.rev, list.marks))
    }

    /// The numbers it keeps its own message `id` sent under, where it
    /// keeps it: until every relay it is set up with has taken it.
    fn keeps_message(&self, id: &[u8; 16]) -> Option<Vec<u64>> {
        let kept = held_messages::kept(&self.db()).unwrap();
        kept.into_iter()
            .find(|kept| kept.id == *id)
            .map(|kept| kept.numbers)
    }

    /// What its store holds of `channel`, each by what it is named by.
    fn holds_of(&self, channel: &[u8; 32]) -> BTreeSet<[u8; 32]> {
        entries::channel_entries_after(&self.db(), channel, 0, 100_000)
            .unwrap()
            .iter()
            .map(|held| held.entry.id())
            .collect()
    }

    /// Its place at the relay it calls `name` in `channel`.
    fn place(&self, name: &str, channel: &[u8; 32]) -> ([u8; 8], u64) {
        at_relays::place(&self.db(), &self.link(name).relay().0, channel).unwrap()
    }
}

/// Each of `devices` makes a whole pass, `rounds` times over: what one
/// sent in a round, the others take in that round or the next.
async fn all_pass(devices: &[&Device], rounds: usize) {
    for _ in 0..rounds {
        for device in devices {
            device.passes().await;
        }
    }
}

// ── The relays ───────────────────────────────────────────────────────

/// A relay of the test's own, started, that may hold `max_bytes` where
/// that is given.
fn relay_started(name: &'static str, max_bytes: Option<u64>) -> Node {
    let mut relay = node(name, "relay", None);
    if let Some(max_bytes) = max_bytes {
        relay.max_storage_bytes(max_bytes);
    }
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// The node key of `node`, as the node itself says it.
fn key_of(node: &Node) -> [u8; 32] {
    cordelia_crypto::bech32::decode_public_key(node.cli(&["id"]).trim())
        .expect("a node prints its key")
}

/// A node's database, opened for reading while the node runs.
fn store_of(node: &Node) -> rusqlite::Connection {
    let db = rusqlite::Connection::open_with_flags(
        node.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    db
}

/// What `relay` holds of `channel`, in the order in which it stored it,
/// read from its database.
fn held_at(relay: &Node, channel: &[u8; 32]) -> Vec<Entry> {
    entries::channel_entries_after(&store_of(relay), channel, 0, 100_000)
        .unwrap()
        .into_iter()
        .map(|held| held.entry)
        .collect()
}

/// Whether `relay` holds the entry named by `id` in `channel`.
fn holds_at(relay: &Node, channel: &[u8; 32], id: &[u8; 32]) -> bool {
    held_at(relay, channel)
        .iter()
        .any(|entry| entry.id() == *id)
}

/// How many channels from their secrets `relay` holds.
fn channels_at(relay: &Node) -> i64 {
    store_of(relay)
        .query_row("SELECT COUNT(*) FROM relay_channels", [], |row| row.get(0))
        .unwrap()
}

// ── A stand-in for a relay, which answers as the test says ───────────

/// What a stand-in does with a show, or with a pull a test hooks.
#[derive(Debug, Clone)]
enum Say {
    /// It answers with this.
    Answer(ShowAnswer),
    /// It resets the stream.
    Reset,
    /// It resets the stream with ERR_RATE_LIMIT, as a relay refuses a
    /// pull for more than it may hand the connection for now.
    NotNow,
    /// It answers nothing, and keeps the stream open.
    Nothing,
    /// It answers a proof as it would, once the test says so.
    AnswerWhen(Arc<tokio::sync::Notify>),
    /// It answers a show with what is no answer to one.
    NotAShow,
}

/// What a test has a stand-in do as each request arrives, before it is
/// answered: for a show, `Some` is what this one is answered with, in the
/// place of what the script says. For a push, `Some` that is no answer
/// has the stand-in take the push and answer nothing: it resets the
/// stream, or keeps it open. For a proof, `Some(Say::Nothing)` has it
/// answer nothing, and keep the stream open, and `Some(Say::Answer(_))`
/// has it answer with that answer of a show, which is no answer to a
/// proof, `Some(Say::NotNow)` has it refuse the proof for now, and
/// `Some(Say::AnswerWhen(_))` has it answer only once told to. For a
/// pull, `Some(Say::NotNow)` has it refuse the pull for now, and
/// `Some(Say::Reset)` has it reset the stream.
type Hook = Box<dyn FnMut(&WireMessage) -> Option<Say> + Send>;

struct Script {
    /// What a show in short is answered with.
    short: Say,
    /// What a show of the whole entry is answered with.
    whole: Say,
    /// Every request that arrived, with the stream it came on.
    seen: Vec<(Protocol, WireMessage)>,
    /// What the test does as each request arrives.
    hook: Option<Hook>,
    /// Whether it answers nothing at all, to any request, and keeps each
    /// stream open.
    silent: bool,
    /// What a pull is answered with, where a test says: a page of
    /// nothing otherwise.
    pulled: Option<Pulled>,
    /// What each entry of a push is answered with, where a test says:
    /// "stored" otherwise.
    pushed: Option<Pushed>,
    /// Whether a proof is answered as one that holds, for a channel
    /// that is held: it is answered with no otherwise.
    proves: bool,
}

/// What a test has a stand-in answer a pull with.
type Pulled = Box<dyn FnMut(&EntryPull) -> EntryPulled + Send>;

/// What a test has a stand-in answer one entry of a push with.
type Pushed = Box<dyn FnMut(&Entry) -> PushAnswer + Send>;

impl Default for Script {
    fn default() -> Self {
        Self {
            short: Say::Answer(ShowAnswer::Held),
            whole: Say::Answer(ShowAnswer::Held),
            seen: Vec::new(),
            hook: None,
            silent: false,
            pulled: None,
            pushed: None,
            proves: false,
        }
    }
}

/// A stand-in for a relay: it takes connections as a relay does, and
/// answers a show as its script says: "held", until a test says
/// otherwise. A proof it answers with no, a pull with a page of nothing,
/// and a push with "stored" for each entry.
struct StandIn {
    port: u16,
    key: [u8; 32],
    script: Arc<Mutex<Script>>,
}

impl StandIn {
    /// A stand-in for a relay of the version before: it says "relay" alone
    /// among its roles, and names no role `heads` (decision 2026-10-24
    /// (removal), rule 18).
    async fn started() -> Self {
        Self::naming(&["relay"]).await
    }

    /// A stand-in that says `roles` in its handshake: with "heads", a relay
    /// of this version, which a device shows every head it keeps.
    async fn naming(roles: &[&str]) -> Self {
        Self::with_the_key_of(NodeIdentity::generate().unwrap(), roles).await
    }

    /// [`Self::naming`], with the key of `identity`: with a relay's own,
    /// what whoever took that relay over answers in its place.
    async fn with_the_key_of(identity: NodeIdentity, roles: &[&str]) -> Self {
        let identity = Arc::new(identity);
        let key = identity.public_key();
        let endpoint =
            transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap()).unwrap();
        let port = endpoint.local_addr().unwrap().port();
        let manager = connection::ConnectionManager::new(
            identity,
            endpoint.clone(),
            roles.iter().map(|role| role.to_string()).collect(),
            port,
        );
        let ctx = manager.connect_context();
        let script = Arc::new(Mutex::new(Script::default()));
        let shared = script.clone();
        tokio::spawn(async move {
            let _manager = manager; // keeps the endpoint's context alive
            while let Some(incoming) = endpoint.accept().await {
                let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                    continue;
                };
                let (conn, script) = (outcome.conn, shared.clone());
                tokio::spawn(async move {
                    while let Ok((send, recv)) = conn.accept_bi().await {
                        tokio::spawn(Self::answers(script.clone(), send, recv));
                    }
                });
            }
        });
        Self { port, key, script }
    }

    /// Answer one stream.
    async fn answers(
        script: Arc<Mutex<Script>>,
        mut send: quinn::SendStream,
        mut recv: quinn::RecvStream,
    ) {
        let Ok(protocol) = codec::read_protocol_byte(&mut recv).await else {
            return;
        };
        let Ok(request) = codec::read_frame(&mut recv, protocol).await else {
            return;
        };
        // What it does with the request: `Ok` with the answer, or with
        // none where the stream is reset, and `Err` where nothing is
        // answered and the stream is kept open. A reset for now is with
        // the code a relay resets with for its allowance.
        let mut not_now = false;
        let mut when: Option<Arc<tokio::sync::Notify>> = None;
        let does = {
            let mut script = script.lock().unwrap();
            let hooked = script.hook.as_mut().and_then(|hook| hook(&request));
            let does = match &request {
                WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_) => {
                    let whole = matches!(request, WireMessage::EntryShow(_));
                    let say = if whole { &script.whole } else { &script.short };
                    match hooked.unwrap_or_else(|| say.clone()) {
                        Say::Answer(answer) => {
                            Ok(Some(WireMessage::EntryShown(EntryShown { answer })))
                        }
                        Say::NotAShow => Ok(Some(WireMessage::ChannelProved(ChannelProved {
                            proved: false,
                        }))),
                        Say::Reset => Ok(None),
                        Say::NotNow => {
                            not_now = true;
                            Ok(None)
                        }
                        Say::Nothing | Say::AnswerWhen(_) => Err(()),
                    }
                }
                WireMessage::ChannelProve(_) if matches!(hooked, Some(Say::Nothing)) => Err(()),
                WireMessage::ChannelProve(_) if matches!(hooked, Some(Say::NotNow)) => {
                    not_now = true;
                    Ok(None)
                }
                // An answer of a show, which is no answer to a proof.
                WireMessage::ChannelProve(_) if matches!(hooked, Some(Say::Answer(_))) => {
                    let Some(Say::Answer(answer)) = hooked else {
                        unreachable!()
                    };
                    Ok(Some(WireMessage::EntryShown(EntryShown { answer })))
                }
                WireMessage::ChannelProve(_) => {
                    if let Some(Say::AnswerWhen(told)) = hooked {
                        when = Some(told);
                    }
                    Ok(Some(WireMessage::ChannelProved(ChannelProved {
                        proved: script.proves,
                    })))
                }
                WireMessage::EntryPull(_) if matches!(hooked, Some(Say::NotNow)) => {
                    not_now = true;
                    Ok(None)
                }
                WireMessage::EntryPull(_) if matches!(hooked, Some(Say::Reset)) => Ok(None),
                WireMessage::EntryPull(pull) => {
                    let page = match script.pulled.as_mut() {
                        Some(pulled) => pulled(pull),
                        None => EntryPulled {
                            entries: Vec::new(),
                            next: pull.after,
                            mark: pull.mark,
                        },
                    };
                    Ok(Some(WireMessage::EntryPulled(page)))
                }
                WireMessage::EntryPush(_) if matches!(hooked, Some(Say::Reset)) => Ok(None),
                WireMessage::EntryPush(_) if matches!(hooked, Some(Say::NotNow)) => {
                    not_now = true;
                    Ok(None)
                }
                WireMessage::EntryPush(_) if matches!(hooked, Some(Say::Nothing)) => Err(()),
                WireMessage::EntryPush(push) => {
                    let answers = match script.pushed.as_mut() {
                        Some(pushed) => push
                            .entries
                            .iter()
                            .map(|entry| pushed(&Entry::from_wire(entry).unwrap()))
                            .collect(),
                        None => vec![PushAnswer::Stored; push.entries.len()],
                    };
                    Ok(Some(WireMessage::EntryPushed(EntryPushed { answers })))
                }
                _ => Ok(None),
            };
            script.seen.push((protocol, request));
            match script.silent {
                true => Err(()),
                false => does,
            }
        };
        // Waited for with the script let go: other streams are answered
        // meanwhile.
        if let Some(when) = when {
            when.notified().await;
        }
        match does {
            Ok(Some(answer)) => {
                let _ = codec::write_frame(&mut send, &answer).await;
                let _ = send.finish();
            }
            Ok(None) => {
                let code = match not_now {
                    true => cordelia_core::protocol::ERR_RATE_LIMIT,
                    false => 0,
                };
                let _ = send.reset(code.into());
            }
            Err(()) => tokio::time::sleep(Duration::from_secs(120)).await,
        }
    }

    /// From now on it answers a show in short with `short`, and a show
    /// of the whole entry with `whole`.
    fn says(&self, short: Say, whole: Say) {
        let mut script = self.script.lock().unwrap();
        (script.short, script.whole) = (short, whole);
    }

    /// From now on it answers nothing, to any request, and keeps each
    /// stream open: as a relay that has stopped, whose connection has
    /// not yet been found dead.
    fn goes_silent(&self) {
        self.script.lock().unwrap().silent = true;
    }

    /// From now on a proof is answered as one that holds, for a channel
    /// that is held, or as one for a channel that is not, as `holds`
    /// says.
    fn holds_what_is_proved(&self, holds: bool) {
        self.script.lock().unwrap().proves = holds;
    }

    /// From now on a pull is answered with what `pulled` gives.
    fn pulls(&self, pulled: impl FnMut(&EntryPull) -> EntryPulled + Send + 'static) {
        self.script.lock().unwrap().pulled = Some(Box::new(pulled));
    }

    /// From now on each entry of a push is answered with what `pushed`
    /// gives.
    fn pushes(&self, pushed: impl FnMut(&Entry) -> PushAnswer + Send + 'static) {
        self.script.lock().unwrap().pushed = Some(Box::new(pushed));
    }

    /// From now on `hook` is called as each request arrives, before it is
    /// answered.
    fn hook(&self, hook: impl FnMut(&WireMessage) -> Option<Say> + Send + 'static) {
        self.script.lock().unwrap().hook = Some(Box::new(hook));
    }

    /// Every request that arrived since this, or [`Self::seen`], was last
    /// asked, as it arrived, but the push of a device's own ML-KEM key in
    /// its key channel ([`Seen::Kem`]).
    fn requests(&self) -> Vec<WireMessage> {
        let mut requests = self.requests_with_kem();
        requests.retain(|request| seen_as(request) != Seen::Kem);
        requests
    }

    /// [`Self::requests`], with each push of a device's ML-KEM key.
    fn requests_with_kem(&self) -> Vec<WireMessage> {
        let seen = std::mem::take(&mut self.script.lock().unwrap().seen);
        seen.into_iter().map(|(_, request)| request).collect()
    }

    /// Every request that arrived since this was last asked: each as the
    /// stream it came on, and for a show whether it was whole. The push of
    /// a device's own ML-KEM key in its key channel, which a device makes
    /// at a whole pass until the relay holds it (decision 2026-12-16
    /// (post-quantum seals), rule 7), is left out: [`Self::seen_with_kem`]
    /// has it.
    fn seen(&self) -> Vec<Seen> {
        let mut seen = self.seen_with_kem();
        seen.retain(|one| *one != Seen::Kem);
        seen
    }

    /// [`Self::seen`], with each push of a device's ML-KEM key.
    fn seen_with_kem(&self) -> Vec<Seen> {
        let seen = std::mem::take(&mut self.script.lock().unwrap().seen);
        seen.iter().map(|(_, request)| seen_as(request)).collect()
    }
}

/// What a stand-in saw `request` as.
fn seen_as(request: &WireMessage) -> Seen {
    match request {
        WireMessage::EntryShow(_) => Seen::Whole,
        WireMessage::EntryShowShort(_) => Seen::Short,
        WireMessage::ChannelProve(_) => Seen::Prove,
        WireMessage::EntryPull(_) => Seen::Pull,
        WireMessage::EntryPush(push)
            if push.entries.iter().all(|entry| in_its_key_channel(entry)) =>
        {
            Seen::Kem
        }
        WireMessage::EntryPush(_) => Seen::Push,
        _ => Seen::Other,
    }
}

/// What a relay counts of a device's ML-KEM key in its key channel
/// (decision 2026-12-16 (post-quantum seals), rule 7), which the device
/// pushes at its first whole pass.
fn kem_cost() -> u64 {
    entry_cost(cordelia_core::protocol::KEM_ENTRY_CONTENT_BYTES)
}

/// Whether `entry` is in the key channel of its author (decision
/// 2026-12-16 (post-quantum seals), rule 7).
fn in_its_key_channel(entry: &[u8]) -> bool {
    Entry::from_wire(entry).is_ok_and(|entry| {
        cordelia_crypto::key_channel::id(&entry.author).is_ok_and(|id| id == entry.channel)
    })
}

/// A request that a stand-in saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Seen {
    Whole,
    Short,
    Prove,
    Pull,
    Push,
    /// A push of a device's own ML-KEM key in its key channel.
    Kem,
    Other,
}

/// Whether any of `seen` is on a stream for a channel of a device's own.
fn any_of_a_channel(seen: &[Seen]) -> bool {
    seen.iter()
        .any(|one| matches!(one, Seen::Prove | Seen::Pull | Seen::Push | Seen::Other))
}

// ── The show, whole once and short after ─────────────────────────────

/// A device shows its change entry on every pass. On one connection it
/// shows it whole once, and in short from then on: counted by its bytes.
/// On a new connection it is whole once more, and so is an entry that the
/// device comes to keep, which it has not shown there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_shows_its_entry_whole_once_on_a_connection_and_in_short_after() {
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects("relay", &relay).await;
    let entry = device.latest();
    let whole = entry.to_wire().len() as u64;
    assert!(whole > 32 * 1024, "{whole}");

    device.passes().await;
    let first = device.counts("relay");
    assert_eq!((first.whole_shows, first.short_shows), (1, 0));
    assert!(first.shown_bytes >= whole && first.shown_bytes < whole + 256);
    // The relay took it, and holds it.
    assert!(holds_at(&relay, &entry.channel, &entry.id()));
    assert_eq!(device.at("relay").holds_latest, Some(true));

    // Nine passes more: nine shows in short, of some two hundred bytes
    // each, where the whole entry is 32 KB.
    for _ in 0..9 {
        device.passes().await;
    }
    let after = device.counts("relay");
    assert_eq!((after.whole_shows, after.short_shows), (1, 9));
    let in_short = after.shown_bytes - first.shown_bytes;
    assert!(in_short < 9 * 256, "{in_short}");
    assert!(in_short > 9 * 128, "{in_short}");

    // A new connection: the relay remembers nothing of the one before,
    // and the entry is shown whole once. The leave that the old
    // connection had is not the new one's.
    assert_eq!(device.has_leave("relay"), Ok(()));
    device.connects("relay", &relay).await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    device.passes().await;
    device.passes().await;
    let again = device.counts("relay");
    assert_eq!((again.whole_shows, again.short_shows), (2, 10));

    // A change is made on the device: the entry it keeps is another,
    // which it has not shown on this connection. Whole once, and then in
    // short.
    let change = device.changes(&phrase(), &[&device], &[]);
    for _ in 0..3 {
        device.passes().await;
    }
    let changed = device.counts("relay");
    assert_eq!((changed.whole_shows, changed.short_shows), (3, 12));
    assert!(holds_at(&relay, &change.channel, &change.id()));
}

// ── Leave ────────────────────────────────────────────────────────────

/// A proof of the channel of `name`, as `device` makes it for its
/// connection to the relay it calls `relay`.
fn proof_on(device: &Device, relay: &str, name: &str) -> WireMessage {
    let link = device.link(relay);
    let channel = device.channel(name);
    let made = cordelia_crypto::proof::make(
        &device.name_secret(name),
        &link.session().unwrap(),
        &device.key(),
    );
    WireMessage::ChannelProve(ChannelProve {
        channel,
        proof: made.unwrap(),
    })
}

/// Leave is 10 seconds from an answer which says that the relay holds no
/// later change. A stream for a channel of the device's own is refused
/// once it has run out, and opened again after a fresh show. Leave is
/// asked again before what came back on a stream is taken: what arrives
/// after it ran out is dropped, and asked for again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_lasts_ten_seconds_from_an_answer_and_is_asked_again_before_anything_is_taken() {
    assert_eq!(SHOW_LEAVE_SECS, 10);
    let relay = relay_started("relay", None);
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    for device in [&writer, &reader] {
        device.holds("notes");
    }
    writer.connects("relay", &relay).await;
    reader.connects("relay", &relay).await;
    all_pass(&[&writer, &reader], 2).await;

    // The device has leave, and a stream is opened: here, a proof.
    let link = writer.link("relay");
    let proof = proof_on(&writer, "relay", "notes");
    async fn proves(device: &Device, link: &Link, proof: &WireMessage) -> Result<bool, Refused> {
        let read = |answer| matches!(answer, WireMessage::ChannelProved(_));
        device.opens(link, proof, read, |_, proved| proved).await
    }
    assert_eq!(writer.has_leave("relay"), Ok(()));
    assert_eq!(proves(&writer, &link, &proof).await, Ok(true));
    // Some seconds short of ten, it still has. (The test's own steps take
    // time too, so it does not ask at nine.)
    writer.clock.run_ahead(Duration::from_secs(6));
    assert_eq!(writer.has_leave("relay"), Ok(()));
    assert_eq!(proves(&writer, &link, &proof).await, Ok(true));
    // At ten seconds it has none, and the stream is refused.
    writer.clock.run_ahead(Duration::from_secs(4));
    assert_eq!(writer.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(
        proves(&writer, &link, &proof).await,
        Err(Refused::NoLeave(NoLeave::NotGiven))
    );
    // A fresh show gives it again.
    writer.passes().await;
    assert_eq!(writer.has_leave("relay"), Ok(()));
    assert_eq!(proves(&writer, &link, &proof).await, Ok(true));
    // Only a proof, a pull or a push is asked on a stream of a channel.
    let stray = WireMessage::ChannelProved(ChannelProved { proved: true });
    let asked = writer.opens(&link, &stray, |_| (), |_, _| ()).await;
    assert_eq!(asked, Err(Refused::NotARequest));

    // The writer writes a file, and the relay holds it.
    let file = writer.writes("notes", "a.md", "what the file holds");
    writer.passes().await;
    let notes = writer.channel("notes");
    assert!(holds_at(&relay, &notes, &file.id()));

    // The reader pulls the page, and its leave runs out while the page is
    // on its way: nothing of it is taken, and its place is where it was.
    reader.passes().await;
    assert!(reader.holds_of(&notes).contains(&file.id()));
    let second = writer.writes("notes", "b.md", "what the second holds");
    writer.passes().await;
    reader.clock.run_ahead(Duration::from_secs(10));
    assert_eq!(reader.has_leave("relay"), Err(NoLeave::NotGiven));
    // (A fresh show, by a pass that pulls nothing new: the personal
    // channel and the name are read to their ends first.)
    let (mark, after) = reader.place("relay", &notes);
    assert_eq!(after, 1);
    let pull = WireMessage::EntryPull(EntryPull {
        channel: notes,
        mark,
        after,
        limit: ENTRY_PAGE_MAX_ENTRIES,
    });
    // It shows, and has leave.
    let link = reader.link("relay");
    let shown = reader.latest();
    reader
        .engine
        .leave()
        .show(&link, &shown, false, true)
        .await
        .unwrap();
    assert_eq!(reader.has_leave("relay"), Ok(()));
    let taken = AtomicBool::new(false);
    let late = reader
        .opens(
            &link,
            &pull,
            |answer| {
                // The page has come, and holds the entry. Ten seconds go
                // by before it is taken.
                let WireMessage::EntryPulled(page) = answer else {
                    panic!("not a page");
                };
                assert_eq!(page.entries.len(), 1);
                reader.clock.run_ahead(Duration::from_secs(10));
                page
            },
            |_, _| taken.store(true, Ordering::SeqCst),
        )
        .await;
    assert_eq!(late, Err(Refused::NoLeave(NoLeave::NotGiven)));
    assert!(
        !taken.load(Ordering::SeqCst),
        "a page was taken without leave"
    );
    assert!(!reader.holds_of(&notes).contains(&second.id()));
    assert_eq!(reader.place("relay", &notes), (mark, 1));
    // It is asked for again, by the next pass, and taken.
    reader.passes().await;
    assert!(reader.holds_of(&notes).contains(&second.id()));
    assert_eq!(reader.place("relay", &notes), (mark, 2));
}

/// The timer that sends, and a publish, go through the same leave as the
/// pass: what finds no leave shows again by itself, in short, and then
/// sends. With leave it sends, and shows nothing. With nothing waiting it
/// opens no stream at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_timer_that_sends_and_a_publish_show_again_where_they_find_no_leave() {
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("relay", &relay).await;
    device.passes().await;
    // Its word that it has sent what it carried is written by that pass
    // (decision 2026-10-04 §8), and goes now: what is counted below is
    // of the notes alone.
    device.sends().await;
    let notes = device.channel("notes");
    let before = device.counts("relay");
    assert_eq!((before.whole_shows, before.short_shows), (1, 0));

    // With leave: what is written is sent, and nothing is shown.
    let first = device.writes("notes", "a.md", "the first");
    device.sends().await;
    assert!(holds_at(&relay, &notes, &first.id()));
    let sent = device.counts("relay");
    assert_eq!((sent.whole_shows, sent.short_shows), (1, 0));
    assert_eq!(sent.pushes, before.pushes + 1);
    // It sends, and neither proves nor pulls.
    assert_eq!((sent.proofs, sent.pages), (before.proofs, before.pages));

    // The leave runs out. With nothing waiting, the pass that sends
    // opens no stream: it does not show either.
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    device.sends().await;
    assert_eq!(device.counts("relay"), sent);
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));

    // Something is written: the pass that sends finds no leave, shows
    // again by itself, in short, and sends.
    let second = device.writes("notes", "b.md", "the second");
    device.sends().await;
    assert!(holds_at(&relay, &notes, &second.id()));
    let again = device.counts("relay");
    assert_eq!((again.whole_shows, again.short_shows), (1, 1));
    assert_eq!(again.pushes, sent.pushes + 1);
    assert_eq!(again.pushed, sent.pushed + 1);
    assert_eq!(device.has_leave("relay"), Ok(()));
}

/// A device of this version puts no more than a small message in one push
/// (decision 2026-10-22 (memory), rule 5): with megabytes of entries
/// waiting, every push frame it sends is within SMALL_MESSAGE_BYTES, so it
/// never needs a large permit at a relay. The stand-in records each push,
/// and the frame it would be on the wire is measured from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_of_this_version_pushes_no_message_over_a_small_message() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;

    // About 2 MiB waiting, as entries near the largest a device writes:
    // many of them, so a single push of the old bound would hold a dozen
    // at once and go well over a small message.
    let body = "m".repeat(59_000);
    for n in 0..40 {
        device.writes("notes", &format!("f{n}.md"), &body);
    }
    assert!(
        40 * body.len() >= 2 * 1024 * 1024,
        "the entries were meant to be about 2 MiB"
    );
    let _ = relay.requests();

    // It sends, within its pace, and every push frame is a small message.
    device.sends().await;
    let pushes: Vec<EntryPush> = relay
        .requests()
        .into_iter()
        .filter_map(|request| match request {
            WireMessage::EntryPush(push) => Some(push),
            _ => None,
        })
        .collect();
    assert!(
        pushes.len() >= 2,
        "a backlog of 2 MiB made {} push(es)",
        pushes.len()
    );
    for push in &pushes {
        let frame = codec::encode_message(&WireMessage::EntryPush(push.clone())).unwrap();
        assert!(
            frame.len() + 4 <= SMALL_MESSAGE_BYTES as usize,
            "a push frame of {} bytes is over a small message ({} entries)",
            frame.len() + 4,
            push.entries.len(),
        );
    }
}

/// Leave ends at once, at every relay, when the entry that the device
/// keeps changes: it was given for the entry that was shown.
///
/// **A leave lasts SHOW_LEAVE_SECS by the clock, and this looks at one
/// after a pass at two relays.** On a machine that is busy a pass can
/// take longer than a leave lasts: the leave that it was given has then
/// run out when it is looked at, and that says nothing of the pass. So
/// each pass after which a leave is looked at says when it began. Where
/// there is leave at each relay, the test goes on. Where there is not,
/// **and the pass took less long than a leave lasts, the test fails:**
/// the pass gave none. Where it took longer, the step is made again:
/// the whole pass again, and the change again, with a file more. The
/// first try is the test as it stands on a machine that is not busy, and
/// each later one asserts the same, counted from what stood before it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_ends_at_once_at_every_relay_when_the_entry_kept_changes() {
    /// How long a leave lasts.
    const LEAVE: Duration = Duration::from_secs(SHOW_LEAVE_SECS);
    /// How often a step is made again where the machine took longer
    /// than a leave lasts over a pass.
    const TRIES: usize = 12;
    let (first, second) = (relay_started("first", None), relay_started("second", None));
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("first", &first).await;
    device.connects("second", &second).await;
    let names = ["first", "second"];
    let leave_at_each = |device: &Device| names.map(|relay| device.has_leave(relay));
    let whole_shows = |device: &Device| names.map(|relay| device.counts(relay).whole_shows);
    let given = [Ok(()), Ok(())];
    // What is said where a pass that took less long than a leave lasts
    // left no leave at a relay, and where every try took longer.
    let no_leave = |after: &str, took: Duration, leave: &[Result<(), NoLeave>; 2]| {
        assert!(
            took >= LEAVE,
            "{after} took {took:?}, which is less than a leave lasts, and there is no leave at \
             each relay: {leave:?}"
        );
    };
    // How many changes were made, and how many passes were made again.
    let (mut changes, mut again) = (0, 0);
    loop {
        assert!(
            again < TRIES,
            "the machine took longer than a leave lasts over a pass, {TRIES} times"
        );
        // The whole pass gives leave at each relay.
        let began = std::time::Instant::now();
        device.passes().await;
        let leave = leave_at_each(&device);
        if leave != given {
            no_leave("the whole pass", began.elapsed(), &leave);
            // Past the leave, and past the longest wait after a show
            // that got none.
            again += 1;
            device
                .clock
                .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
            continue;
        }
        // The first show on a connection is whole, and no other show of
        // an entry that was shown there is.
        if again == 0 {
            assert_eq!(whole_shows(&device), [1, 1]);
        }
        let shown_before = whole_shows(&device);

        // A change is made on it. No time goes by.
        changes += 1;
        let file = format!("{changes}.md");
        let waiting = device.writes("notes", &file, "written before the change");
        let old_notes = device.channel("notes");
        let change = device.changes(&phrase(), &[&device], &[]);
        for relay in names {
            assert_eq!(device.has_leave(relay), Err(NoLeave::NotGiven));
        }
        // The pass that sends shows the new entry at each, whole, and
        // only then sends: there is leave again at each.
        let began = std::time::Instant::now();
        device.sends().await;
        let leave = leave_at_each(&device);
        let took = began.elapsed();
        if leave != given {
            no_leave("the pass that sends", took, &leave);
            again += 1;
            device
                .clock
                .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
            continue;
        }
        // Each relay holds the change, and what was carried is not sent
        // by the pass that sends.
        let new_notes = device.channel("notes");
        for relay in [&first, &second] {
            assert!(holds_at(relay, &change.channel, &change.id()));
            assert!(!holds_at(relay, &old_notes, &waiting.id()));
            assert!(held_at(relay, &new_notes).is_empty());
        }
        // One whole show more at each relay, of the new entry.
        assert_eq!(whole_shows(&device), shown_before.map(|shown| shown + 1));
        // The whole pass fetches the name's new channel from each relay,
        // and then sends what it carried: each file that was written
        // before a change.
        device.passes().await;
        for relay in [&first, &second] {
            assert_eq!(held_at(relay, &new_notes).len(), changes);
            assert!(!holds_at(relay, &old_notes, &waiting.id()));
        }
        break;
    }
}

/// Leave is given by an answer which says that the relay holds no later
/// change than the one the device keeps: held, taken, or refused for room
/// or for the allowance, with the refusal kept for the status. Nothing
/// else gives it: not "show it whole", not word of another, not what is
/// no entry, and not a stream that is reset. A short show that is not
/// answered is followed by a whole one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn only_an_answer_that_says_no_later_change_is_held_gives_leave() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    // Past the leave, and past the longest wait after a show that got
    // none.
    let later = || {
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS))
    };
    let refused = |why: EntryRefused| Say::Answer(ShowAnswer::Refused(why));
    let held = Say::Answer(ShowAnswer::Held);
    let whole = Say::Answer(ShowAnswer::Whole);
    let other = Say::Answer(ShowAnswer::Other {
        rev: 9,
        id: [7; 32],
    });

    // Held: leave, and the pass goes on to the device's channels.
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    let seen = relay.seen();
    assert_eq!(seen[0], Seen::Whole);
    assert!(any_of_a_channel(&seen));
    assert_eq!(device.at("relay").holds_latest, Some(true));
    assert_eq!(device.at("relay").no_room, None);

    // "Show it whole", to the short show and then to the whole one,
    // which it is no answer to: no leave, and no stream of a channel.
    relay.says(whole.clone(), whole.clone());
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(relay.seen(), [Seen::Short, Seen::Whole]);
    // With no leave, no stream for a channel is opened at all: the relay
    // sees none, whoever asks for one.
    let proof = proof_on(&device, "relay", "notes");
    let opened = device
        .opens(&device.link("relay"), &proof, |_| (), |_, _| ())
        .await;
    assert_eq!(opened, Err(Refused::NoLeave(NoLeave::NotGiven)));
    assert_eq!(relay.seen(), []);

    // Word of another, which the device does not keep: it shows its own
    // whole, and is answered with what is no entry. No leave, and nothing
    // is done with it.
    let kept = device.latest().id();
    relay.says(
        other.clone(),
        Say::Answer(ShowAnswer::Another(vec![1, 2, 3])),
    );
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(relay.seen(), [Seen::Short, Seen::Whole]);
    assert_eq!(device.latest().id(), kept);
    assert_eq!(device.at("relay").holds_latest, Some(false));
    // Word of another, to the whole show, which it is no answer to.
    relay.says(whole.clone(), other.clone());
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(relay.seen(), [Seen::Short, Seen::Whole]);

    // A stream that is reset: the short show is not answered, and a
    // whole one follows. That is reset too: no leave.
    let before = device.counts("relay");
    relay.says(Say::Reset, Say::Reset);
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(relay.seen(), [Seen::Short, Seen::Whole]);
    assert_eq!(device.counts("relay"), before);
    // The short show is not answered, and the whole one that follows is:
    // held. It is made at once: a show that was not answered at all
    // starts no wait.
    relay.says(Say::Reset, held.clone());
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    let seen = relay.seen();
    assert_eq!(seen[..2], [Seen::Short, Seen::Whole]);
    assert!(any_of_a_channel(&seen));
    let counts = device.counts("relay");
    assert_eq!(
        (counts.whole_shows, counts.short_shows),
        (before.whole_shows + 1, before.short_shows)
    );

    // Refused for room: the relay holds no later change, and would have
    // taken this one. Leave, and the refusal is in what a status reads.
    later();
    relay.says(whole.clone(), refused(EntryRefused::NoRoom));
    let at = device.now();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    assert!(any_of_a_channel(&relay.seen()));
    let status = device.at("relay");
    assert_eq!(status.holds_latest, Some(false));
    let no_room = status.no_room.expect("the refusal is kept");
    assert!(no_room.of.is_the_change() && !no_room.over_allowance);
    assert!((at..at + 5).contains(&no_room.at));
    // Refused for the address's allowance: the same.
    later();
    relay.says(whole.clone(), refused(EntryRefused::OverLimit));
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    let no_room = device.at("relay").no_room.unwrap();
    assert!(no_room.of.is_the_change() && no_room.over_allowance);
    // Refused as not signed as it must be: that says nothing of what the
    // relay holds. No leave.
    later();
    relay.seen();
    relay.says(whole.clone(), refused(EntryRefused::NotSigned));
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(relay.seen(), [Seen::Short, Seen::Whole]);

    // Taken: leave.
    relay.says(whole, Say::Answer(ShowAnswer::Taken));
    later();
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    assert_eq!(device.at("relay").holds_latest, Some(true));
    // And in short, held: leave again, by a show of some two hundred
    // bytes.
    later();
    relay.seen();
    relay.says(held.clone(), held);
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    assert_eq!(relay.seen()[0], Seen::Short);
}

/// **A pass by the node's timer ends before its turns where nothing was
/// written since a pass that found nothing to send:** it asks the store a
/// few things, and no channel's. Something written with no word to the
/// passes, as the sync cycle writes it, leaves at the next such pass; and a
/// new connection to a relay has it run its turns. A pass that a writer
/// asks for always runs them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_by_the_timer_ends_before_its_turns_where_nothing_was_written() {
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    for name in ["notes", "lab", "work"] {
        device.holds(name);
    }
    device.connects("relay", &relay).await;
    device.passes().await;
    device.passes().await;
    let notes = device.channel("notes");

    // The first may still find the last pass's own writes.
    device.sends().await;
    let full = device.takes(device.sends_as_asked()).await;
    for _ in 0..3 {
        let idle = device.takes(device.sends()).await;
        assert!(idle * 3 < full, "{idle} takes, and {full} with its turns");
    }

    // Written, and nobody told: the next pass by the timer sends it.
    for n in 0..3 {
        let file = device.writes("notes", &format!("{n}.md"), "what the file holds");
        device.sends().await;
        assert!(holds_at(&relay, &notes, &file.id()), "{n}");
        device.sends().await;
        let idle = device.takes(device.sends()).await;
        assert!(idle * 3 < full, "{n}: {idle} takes");
    }

    // On a new connection it runs its turns, once.
    device.connects("relay", &relay).await;
    let takes = device.takes(device.sends()).await;
    assert!(takes * 2 > full, "{takes} takes, and {full} with its turns");
    device.sends().await;
    let idle = device.takes(device.sends()).await;
    assert!(idle * 3 < full, "{idle} takes, and {full} with its turns");
}

/// **What a relay refused for room is offered again by the clock alone,**
/// at a pass by the timer, with nothing written since: a pass that left
/// something waiting is not one that found nothing to send. So the timer's
/// passes run their turns until it is taken, and end before them after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_by_the_timer_offers_again_what_a_relay_refused_for_room() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    relay.holds_what_is_proved(true);
    let full = Arc::new(AtomicBool::new(true));
    let is_full = full.clone();
    relay.pushes(
        move |entry| match entry.channel == notes && is_full.load(Ordering::SeqCst) {
            true => PushAnswer::Refused(EntryRefused::NoRoom),
            false => PushAnswer::Stored,
        },
    );
    let offered = || {
        let pushed = |request: &WireMessage| match request {
            WireMessage::EntryPush(push) => push.entries.clone(),
            _ => Vec::new(),
        };
        let entries = relay.requests().iter().flat_map(pushed).collect::<Vec<_>>();
        let of_notes = |entry: &serde_bytes::ByteBuf| {
            Entry::from_wire(entry).is_ok_and(|entry| entry.channel == notes)
        };
        entries.iter().filter(|entry| of_notes(entry)).count()
    };
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.writes("notes", "a.md", "what the file holds");
    device.sends().await;
    assert_eq!(offered(), 1);
    // While the wait lasts it is not offered; once it has gone by it is,
    // each time, with nothing written in between.
    for n in 0..3 {
        device.sends().await;
        assert_eq!(offered(), 0, "{n}");
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
        device.sends().await;
        assert_eq!(offered(), 1, "{n}");
    }
    full.store(false, Ordering::SeqCst);
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.sends().await;
    assert_eq!(offered(), 1);
    device.sends().await;
    let asked = device.takes(device.sends_as_asked()).await;
    let idle = device.takes(device.sends()).await;
    assert!(idle * 2 < asked, "{idle} takes, and {asked} with its turns");
    assert_eq!(offered(), 0);
}

/// **A channel that a whole pass could not prove is not one with nothing to
/// send.** The pass pushes nothing of it, and so does each whole pass after
/// it; but a pass by the timer needs no proof, and sends what waits there.
/// Were such a pass taken to have found nothing to send, the timer's passes
/// would end before their turns, and nothing would ever send it.
///
/// So it is of a name for whose proof the connection has no place left,
/// where the pass goes on to its end, and of one whose proof gets no answer
/// to a proof, where the turn stops.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_by_the_timer_sends_what_a_whole_pass_could_not_prove() {
    for (places, answered) in [(2, true), (MAX_CHANNELS_PROVED_ON_A_CONNECTION, false)] {
        let of = format!("{places} places, answered: {answered}");
        let relay = StandIn::started().await;
        relay.holds_what_is_proved(true);
        let mut device = Device::proving_at_most("laptop", places);
        device.makes_the_phrase(&phrase());
        device.holds("lab");
        device.holds("notes");
        let notes = device.channel("notes");
        let file = device.writes("notes", "a.md", "what the file holds");
        let proofs = Arc::new(AtomicU64::new(0));
        let asked = proofs.clone();
        relay.hook(move |request| match request {
            WireMessage::ChannelProve(prove) if prove.channel == notes => {
                asked.fetch_add(1, Ordering::SeqCst);
                (!answered).then_some(Say::Answer(ShowAnswer::Held))
            }
            _ => None,
        });
        let pushed = || {
            let of = |request: &WireMessage| match request {
                WireMessage::EntryPush(push) => push.entries.clone(),
                _ => Vec::new(),
            };
            let entries = relay.requests().iter().flat_map(of).collect::<Vec<_>>();
            let ids = entries
                .iter()
                .map(|entry| Entry::from_wire(entry).unwrap().id());
            ids.collect::<Vec<_>>()
        };
        device.connects_to("relay", relay.port, relay.key).await;
        // Whole passes alone, until one writes nothing more: none sends the
        // file.
        for n in 0..4 {
            device.passes().await;
            assert!(!pushed().contains(&file.id()), "{of}: {n}");
        }
        let rows = device.db().total_changes();
        device.passes().await;
        assert_eq!(
            device.db().total_changes(),
            rows,
            "{of}: it wrote something"
        );
        assert!(!pushed().contains(&file.id()), "{of}");
        let proofs = proofs.load(Ordering::SeqCst);
        assert_eq!(proofs > 0, !answered, "{of}: {proofs} proofs");
        // The timer's pass sends it.
        device.sends().await;
        assert_eq!(pushed(), [file.id()], "{of}");
    }
}

/// A show that gets no leave is made again after a wait that doubles, as
/// what a relay refuses for room is sent again: four seconds, eight,
/// sixteen, up to ten minutes. Nothing is shown while a wait lasts, by
/// either pass. The wait is for that relay and that entry: another relay
/// is shown as before, an answer that gives leave ends it, and so does
/// another entry to show.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_show_that_gets_no_leave_is_made_again_after_a_wait_that_doubles() {
    let (stuck, good) = (StandIn::started().await, StandIn::started().await);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "a.md", "waiting to be sent");
    device.connects_to("stuck", stuck.port, stuck.key).await;
    device.connects_to("good", good.port, good.key).await;
    device.passes().await;
    stuck.seen();
    good.seen();
    let shows = |relay: &StandIn| -> Vec<Seen> {
        let shown = |one: &Seen| matches!(one, Seen::Whole | Seen::Short);
        relay.seen().into_iter().filter(shown).collect()
    };
    let secs = |secs: u64| device.clock.run_ahead(Duration::from_secs(secs));

    // The one relay asks for the whole entry, each time it is shown it.
    let whole = Say::Answer(ShowAnswer::Whole);
    stuck.says(whole.clone(), whole.clone());
    secs(SHOW_LEAVE_SECS);
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Short, Seen::Whole]);
    assert_eq!(shows(&good), [Seen::Short]);
    // At once, and three seconds on: nothing is shown there, by either
    // pass, though something waits to be sent. The other relay is shown
    // as on any pass.
    for _ in 0..2 {
        device.passes().await;
        device.sends().await;
        assert_eq!(shows(&stuck), []);
        assert_eq!(shows(&good), [Seen::Short]);
        secs(3);
    }
    // Past four seconds it is shown again, and gets no leave again.
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Short, Seen::Whole]);
    // Then after eight, and not after four more.
    secs(4);
    device.passes().await;
    assert_eq!(shows(&stuck), []);
    secs(4);
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Short, Seen::Whole]);
    // And so on: over an hour of passes every ten seconds, it is shown
    // the whole entry a handful of times, where it would have been shown
    // it 360 times.
    let before = device.counts("stuck").whole_shows;
    for _ in 0..360 {
        secs(10);
        device.passes().await;
    }
    let in_an_hour = device.counts("stuck").whole_shows - before;
    assert!((5..=12).contains(&in_an_hour), "{in_an_hour}");
    assert_eq!(device.has_leave("stuck"), Err(NoLeave::NotGiven));

    // An answer that gives leave ends the wait: the next show that gets
    // none starts again at four seconds.
    let held = Say::Answer(ShowAnswer::Held);
    stuck.says(held.clone(), held);
    secs(OUTBOX_REFUSED_RETRY_MAX_SECS);
    device.passes().await;
    assert_eq!(device.has_leave("stuck"), Ok(()));
    stuck.says(whole.clone(), whole.clone());
    secs(SHOW_LEAVE_SECS);
    shows(&stuck);
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Short, Seen::Whole]);
    secs(4);
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Short, Seen::Whole]);

    // Another entry to show is shown at once, whatever the wait: a
    // change is made on the device.
    device.passes().await;
    assert_eq!(shows(&stuck), []);
    device.changes(&phrase(), &[&device], &[]);
    device.passes().await;
    assert_eq!(shows(&stuck), [Seen::Whole]);
}

/// An answer to a show that gives no leave ends, at once, what leave
/// there was: the leave that an earlier answer gave does not last out
/// its ten seconds beside it. A show that is not answered at all changes
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_gives_no_leave_ends_the_leave_there_was() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    let (link, shown) = (device.link("relay"), device.latest());
    let leave = device.engine.leave();

    // Within the ten seconds, the relay answers the next show with one
    // that gives none.
    let whole = Say::Answer(ShowAnswer::Whole);
    relay.says(whole.clone(), whole);
    let answered = leave.show(&link, &shown, false, true).await.unwrap();
    assert_eq!(answered.answer, ShowAnswer::Whole);
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));

    // The control: an answer that gives leave gives it again, and a
    // show that the relay resets, which is no answer, leaves it.
    let held = Say::Answer(ShowAnswer::Held);
    relay.says(held.clone(), held);
    leave.show(&link, &shown, false, true).await.unwrap();
    assert_eq!(device.has_leave("relay"), Ok(()));
    relay.says(Say::Reset, Say::Reset);
    assert!(leave.show(&link, &shown, false, true).await.is_err());
    assert_eq!(device.has_leave("relay"), Ok(()));
}

/// A relay that answers the proof of a channel with no does not hold it.
/// Whatever the device kept of having sent the channel there is
/// forgotten, and the relay is sent everything of it again, from the
/// start. A relay that answers yes is sent nothing a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_answers_a_proof_with_no_is_sent_the_channel_again() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let written = device.writes("notes", "a.md", "what the file holds");
    let pushed_of_notes = |relay: &StandIn| -> Vec<[u8; 32]> {
        relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|entry| Entry::from_wire(&entry).unwrap())
            .filter(|entry| entry.channel == notes)
            .map(|entry| entry.id())
            .collect()
    };
    // The relay holds what a proof is of, and is sent the file.
    relay.holds_what_is_proved(true);
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(pushed_of_notes(&relay), [written.id()]);
    // On a new connection the channel is proved again. The relay still
    // holds it: nothing is sent a second time.
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.sends().await;
    assert!(pushed_of_notes(&relay).is_empty());

    // The relay holds it no more, and says so to the next proof: it is
    // sent the file again.
    relay.holds_what_is_proved(false);
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(pushed_of_notes(&relay), [written.id()]);
}

/// While a device wakes, every relay is shown the change entry, also one
/// whose last show got no leave and is waiting out its wait (decision
/// 2026-10-04 §16). Otherwise that relay would not be heard from, and
/// the device would wait its whole half minute at every wake. It is
/// shown once, is heard, and the device is awake at the other relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_wakes_shows_also_a_relay_whose_show_is_waiting() {
    let (stuck, good) = (StandIn::started().await, StandIn::started().await);
    let slow = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("stuck", stuck.port, stuck.key).await;
    device.connects_to("good", good.port, good.key).await;
    device.connects_to("slow", slow.port, slow.key).await;
    device.passes().await;
    let shows = |relay: &StandIn| -> Vec<Seen> {
        let shown = |one: &Seen| matches!(one, Seen::Whole | Seen::Short);
        relay.seen().into_iter().filter(shown).collect()
    };
    let secs = |secs: u64| device.clock.run_ahead(Duration::from_secs(secs));

    // The one relay gives no leave, time after time: its wait grows to
    // minutes.
    let whole = Say::Answer(ShowAnswer::Whole);
    stuck.says(whole.clone(), whole);
    for _ in 0..8 {
        secs(OUTBOX_REFUSED_RETRY_MAX_SECS);
        device.passes().await;
    }
    shows(&stuck);
    device.passes().await;
    assert_eq!(shows(&stuck), [], "its show waits");
    assert_eq!(device.has_leave("good"), Ok(()));

    // The machine sleeps, and wakes: it reaches no relay, and then all
    // three again. The third does not answer yet.
    for name in ["stuck", "good", "slow"] {
        device.disconnects(name);
    }
    device.passes().await;
    slow.says(Say::Reset, Say::Reset);
    device.connects_to("stuck", stuck.port, stuck.key).await;
    device.connects_to("good", good.port, good.key).await;
    device.connects_to("slow", slow.port, slow.key).await;
    assert_eq!(device.has_leave("good"), Err(NoLeave::Waking));
    shows(&stuck);
    device.passes().await;
    // Each was shown, the one whose show was waiting among them, and it
    // was heard. The device still wakes: the third has not answered.
    assert_eq!(shows(&stuck), [Seen::Whole]);
    assert!(device.at("stuck").heard_since_woke);
    assert!(!device.at("slow").heard_since_woke);
    assert_eq!(device.has_leave("good"), Err(NoLeave::Waking));
    // Once heard, it is shown no more while its wait lasts, though the
    // device still wakes.
    device.passes().await;
    assert_eq!(shows(&stuck), []);
    assert_eq!(device.has_leave("good"), Err(NoLeave::Waking));

    // The third answers: every relay has, and the device is awake. The
    // one that gives no leave did not hold it up.
    let held = Say::Answer(ShowAnswer::Held);
    slow.says(held.clone(), held);
    device.passes().await;
    assert_eq!(device.has_leave("good"), Ok(()));
    assert_eq!(device.has_leave("stuck"), Err(NoLeave::NotGiven));
    assert_eq!(shows(&stuck), []);
}

/// A request is written only under the change entry that it was built
/// under (decision 2026-10-04 §16). The one way in asks which entry the
/// device keeps before it opens a stream, and a relay can hold the
/// opening back: here, by having every stream that a connection may have
/// open at once in use. The device applies a change while it waits. Once
/// the stream opens, nothing is written on it: the request was for a
/// channel of the generation that the device has left.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_is_not_written_once_the_entry_it_was_built_under_is_kept_no_more() {
    use cordelia_core::protocol::QUIC_MAX_BIDI_STREAMS;
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    relay.seen();
    assert_eq!(device.has_leave("relay"), Ok(()));
    let link = device.link("relay");
    let proof = proof_on(&device, "relay", "notes");
    async fn proves(device: &Device, link: &Link, proof: &WireMessage) -> Result<bool, Refused> {
        let read = |answer| matches!(answer, WireMessage::ChannelProved(_));
        device.opens(link, proof, read, |_, proved| proved).await
    }
    // The control: with a stream to be had at once, the proof is asked.
    assert_eq!(proves(&device, &link, &proof).await, Ok(true));
    assert_eq!(relay.seen(), [Seen::Prove]);

    // Every stream that the connection may have open is held by the
    // test: the next is held back until one is let go.
    let conn = device.connection("relay");
    let mut held = Vec::new();
    loop {
        let opened = tokio::time::timeout(Duration::from_millis(300), conn.open_bi()).await;
        match opened {
            Ok(stream) => held.push(stream.expect("a stream is opened")),
            // The relay holds the next one back.
            Err(_) => break,
        }
        assert!(held.len() <= 4 * QUIC_MAX_BIDI_STREAMS as usize);
    }
    assert!(!held.is_empty());
    let asks = proves(&device, &link, &proof);
    let meanwhile = async {
        // The request has leave, and waits for its stream. Nothing has
        // reached the relay.
        tokio::time::sleep(Duration::from_millis(700)).await;
        assert!(relay.seen().is_empty());
        // The device applies a change: it keeps another entry now.
        device.changes(&phrase(), &[&device], &[]);
        // Two streams are let go, and the relay lets another be opened:
        // quinn gives a peer streams back once more than an eighth of its
        // limit is free, so at QUIC_MAX_BIDI_STREAMS (8) two at a time.
        for _ in 0..2 {
            let (mut send, mut recv) = held.pop().unwrap();
            let _ = send.reset(0u32.into());
            let _ = recv.stop(0u32.into());
        }
    };
    let (asked, ()) = tokio::join!(asks, meanwhile);
    assert_eq!(asked, Err(Refused::KeptAnother));
    // The stream was opened, and nothing was written on it: the relay
    // was asked for no proof.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = relay.seen();
    assert!(!seen.contains(&Seen::Prove), "{seen:?}");
    drop(held);
}

/// Only an answer starts the wait that doubles (decision 2026-10-04
/// §16). A whole show whose stream is reset was not answered: that is how
/// a relay says "not now" to an asker that is over its bytes for the
/// minute. It is made again at the next pass, and at the one after. An
/// answer to the whole entry that gives no leave starts the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_whole_show_that_is_reset_is_made_again_at_the_next_pass() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    relay.seen();
    let shows = |relay: &StandIn| -> Vec<Seen> {
        let shown = |one: &Seen| matches!(one, Seen::Whole | Seen::Short);
        relay.seen().into_iter().filter(shown).collect()
    };
    let secs = |secs: u64| device.clock.run_ahead(Duration::from_secs(secs));

    // The relay asks for the whole entry, and resets the stream that
    // brings it.
    relay.says(Say::Answer(ShowAnswer::Whole), Say::Reset);
    secs(SHOW_LEAVE_SECS);
    for pass in 0..3 {
        device.passes().await;
        assert_eq!(shows(&relay), [Seen::Short, Seen::Whole], "pass {pass}");
        assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    }
    // The control: the whole entry is answered, with no leave. The show
    // is made once, and then waits.
    let whole = Say::Answer(ShowAnswer::Whole);
    relay.says(whole.clone(), whole);
    device.passes().await;
    assert_eq!(shows(&relay), [Seen::Short, Seen::Whole]);
    device.passes().await;
    assert_eq!(shows(&relay), []);
    secs(4);
    device.passes().await;
    assert_eq!(shows(&relay), [Seen::Short, Seen::Whole]);
}

/// A relay that holds, in the place of the device's change entry, one
/// that the phrase signed and that the device does not take: here, a
/// statement that undoes a removal. The device is answered with it,
/// refuses it, and has no leave at that relay for as long as the relay
/// holds it. What a status reads says so, for that relay, and no more
/// once the relay gives leave.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_holds_a_change_the_device_refuses_is_said_to() {
    use cordelia_crypto::change_entry::{self, ForPhrase};
    use cordelia_crypto::statement::{self, Statement};
    let relay = StandIn::started().await;
    let (mut device, gone) = (Device::new("laptop"), Device::new("tablet"));
    device.makes_the_phrase(&phrase());
    device.adds(&gone);
    // The device removes the other: the statement it has applied lists
    // that key as removed.
    device.changes(&phrase(), &[&device], &[&gone]);
    let applied = held(&device.db()).unwrap().unwrap().statement.statement;
    assert_eq!(applied.removed, [gone.key()]);
    // A statement that the phrase signed, made after that one, which
    // lists nobody as removed.
    let secret = statement::new_secret().unwrap();
    let mut chain = applied.chain.clone();
    chain.push(applied.link().unwrap());
    let undoes = Statement {
        number: applied.number + 1,
        maker: device.key(),
        chain,
        commitment: statement::commitment(&secret),
        devices: applied.devices.clone(),
        removed: Vec::new(),
        phrase_key: applied.phrase_key,
    };
    assert_eq!(undoes.devices.len(), 1);
    let signed = undoes.sign(&phrase().signing_key().unwrap()).unwrap();
    let kem: cordelia_crypto::hybrid::KemKeys = [(device.key(), device.kem())].into();
    let entry = change_entry::entry_of(
        &phrase(),
        &signed,
        &ForPhrase::first(secret),
        &kem,
        1_790_000_000,
    )
    .unwrap();

    device.connects_to("relay", relay.port, relay.key).await;
    let other = Say::Answer(ShowAnswer::Other {
        rev: entry.rev,
        id: entry.id(),
    });
    relay.says(other, Say::Answer(ShowAnswer::Another(entry.to_wire())));
    let kept = device.latest().id();
    device.passes().await;
    assert_eq!(device.latest().id(), kept);
    assert_eq!(device.stands(), Stands::Applied);
    assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven));
    let said = device.at("relay").refuses.expect("the status says so");
    // The same is why the relay lacks the change (decision 2026-10-19 §5,
    // S8).
    assert_eq!(
        device.at("relay").reach.lacks_for,
        Some(cordelia_api::state::LacksFor::Another {
            why: Some(said.clone())
        })
    );
    assert!(
        said.contains("lacks a key that the applied one removed"),
        "{said}"
    );
    assert_eq!(device.status().cannot_go_on, None);

    // The relay holds the device's own entry again: leave, and nothing
    // more is said of it.
    let held_it = Say::Answer(ShowAnswer::Held);
    relay.says(held_it.clone(), held_it);
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    assert_eq!(device.at("relay").refuses, None);
}

/// Whether the device has said, in its personal channel, that it has sent
/// what it carried under the statement it applied (decision 2026-10-04
/// §8).
fn says_sent(device: &Device) -> bool {
    let secret = device.personal_secret();
    let name = cordelia_api::person::applied_name(&device.key()).unwrap();
    let slot = slot_id(&derive::slot_key(&secret).unwrap(), &name);
    let (personal, key) = (device.personal(), device.key());
    let held = entries::author_entry(&device.db(), &personal, &slot, &key);
    held.unwrap().is_some_and(|held| {
        let opened = held.entry.check().unwrap().open(&secret).unwrap();
        let sent = cordelia_core::protocol::PERSONAL_APPLIED_SENT;
        matches!(opened.value, Value::Text(word) if word.ends_with(sent))
    })
}

/// A relay that another key answers for at its address is given to a
/// pass with no connection, and counted, as one out of reach is (decision
/// 2026-10-17 §1): the device is not set up by key while it fails. Two
/// relays: the device has sent to the second, which then fails. While it
/// does, the device forgets nothing of it, and does not say that it has
/// sent what it carried. Reached again, it says so, and forgets nothing
/// of either.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_given_with_no_connection_keeps_what_the_device_says_and_forgets() {
    let (reached, fails) = (StandIn::started().await, StandIn::started().await);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "a.md", "one");
    let personal = device.personal();
    let keeps = |device: &Device, relay: &[u8; 32]| {
        kept_rows::keeps_any(&device.db(), relay, &personal).unwrap()
    };
    device.set_up_with("reached");
    device.connects_to("fails", fails.port, fails.key).await;
    // It wakes, and waits for the relay it does not reach.
    device.passes().await;
    device.clock.run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    device.passes().await;
    assert!(keeps(&device, &fails.key));
    assert!(!says_sent(&device), "one relay is out of reach");

    // The second fails, as one that another key answers for: it is given
    // with no connection, and the device is still set up with two.
    device.disconnects("fails");
    device
        .connects_to("reached", reached.port, reached.key)
        .await;
    assert_eq!(device.state.own_channels.relays_set_up(), Some(2));
    for _ in 0..2 {
        device.passes().await;
    }
    assert!(
        keeps(&device, &fails.key),
        "what was kept of it is forgotten"
    );
    assert!(!says_sent(&device), "it says it has sent to every relay");

    // Reached again: it says so.
    device.connects_to("fails", fails.port, fails.key).await;
    device.passes().await;
    assert!(says_sent(&device));
    assert!(keeps(&device, &fails.key) && keeps(&device, &reached.key));
}

/// A pass held by the device's pace stops, and moves no place (decision
/// 2026-10-17 §3). The relay moves the device's place in each channel at
/// every pull. Once the device has asked what it asks of a relay in a
/// minute, a whole pass asks nothing on a stream of a channel: no place
/// moves, what waits to be sent is not sent, and the pass says it is
/// short. In the next minute a pass goes on from the places it kept, and
/// sends what waited: nothing was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_held_by_its_pace_stops_and_moves_no_place() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    let notes = device.channel("notes");
    let personal = device.personal();
    // Each pull moves the place by one, and hands nothing: the place is
    // where the pass leaves the channel.
    relay.pulls(|pull| EntryPulled {
        entries: Vec::new(),
        next: pull.after + 1,
        mark: [5; 8],
    });
    let of_a_channel = |seen: &[Seen]| {
        let asked = |one: &&Seen| matches!(one, Seen::Prove | Seen::Pull | Seen::Push);
        seen.iter().filter(asked).count()
    };
    let places = |device: &Device| {
        (
            device.place("relay", &notes),
            device.place("relay", &personal),
        )
    };
    device.passes().await;
    let kept = places(&device);
    assert_ne!(kept.0, ([0; 8], 0), "the pull moved the place");

    // The device asks what it asks of a relay in a minute.
    let link = device.link("relay");
    let proof = proof_on(&device, "relay", "notes");
    let entry = device.latest();
    let under = entry.id();
    let mut refused = None;
    for n in 0..OWN_ENTRY_REQUESTS_PER_MINUTE {
        if n % 200 == 0 {
            device
                .engine
                .leave()
                .show(&link, &entry, true, true)
                .await
                .unwrap();
        }
        let asked = Asked {
            under: &under,
            request: &proof,
            gated: false,
        };
        let opened =
            device
                .engine
                .leave()
                .open(&device.state.db, &link, asked, |_| (), |_| (), |_, _| ());
        if let Err(why) = opened.await {
            refused = Some(why);
            break;
        }
    }
    assert_eq!(refused, Some(Refused::AskedEnough));
    let _ = relay.seen();

    // Held: the pass asks nothing of a channel, moves no place, sends
    // nothing, and is short.
    device.writes("notes", "a.md", "waiting to be sent");
    let pushes = device.counts("relay").pushes;
    device.passes().await;
    let own = &device.state.own_channels;
    let held = own.whole_passes().1;
    assert_eq!(own.last_short_pass(), held, "the held pass is short");
    assert_eq!(of_a_channel(&relay.seen()), 0);
    assert_eq!(places(&device), kept);
    assert_eq!(device.counts("relay").pushes, pushes);

    // A minute on, it goes on from where it was, and sends what waited.
    tokio::time::sleep(Duration::from_secs(61)).await;
    device.passes().await;
    let moved = places(&device);
    assert_eq!(moved.0.0, kept.0.0);
    assert!(moved.0.1 > kept.0.1, "{moved:?} after {kept:?}");
    assert!(
        device.counts("relay").pushes > pushes,
        "what waited was sent"
    );
}

/// With leave, a device still asks only so much of a relay in a minute on
/// the streams of a channel. At that it opens no more, and its passes
/// stop there: what they did not ask, they ask later. Its shows go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_asks_only_so_much_of_a_relay_in_a_minute() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    let of_a_channel = |seen: &[Seen]| {
        let asked = |one: &&Seen| matches!(one, Seen::Prove | Seen::Pull | Seen::Push);
        seen.iter().filter(asked).count()
    };
    device.passes().await;
    let mut seen_there = of_a_channel(&relay.seen());
    assert!(seen_there > 0);

    // It asks, and asks, with a fresh show now and then: the leave lasts
    // ten seconds. The relay answers every one.
    let most = OWN_ENTRY_REQUESTS_PER_MINUTE as usize;
    let link = device.link("relay");
    let proof = proof_on(&device, "relay", "notes");
    let entry = device.latest();
    let under = entry.id();
    let mut refused = None;
    for n in 0..most {
        if n % 200 == 0 {
            let shown = device.engine.leave().show(&link, &entry, true, true).await;
            shown.unwrap();
        }
        let asked = Asked {
            under: &under,
            request: &proof,
            gated: false,
        };
        let asked = device
            .engine
            .leave()
            .open(&device.state.db, &link, asked, |_| (), |_| (), |_, _| ())
            .await;
        if let Err(why) = asked {
            refused = Some(why);
            break;
        }
    }
    // It stopped itself, at what a device asks of a relay in a minute:
    // the relay saw that many requests, and no more. That is fewer than
    // a relay lets a connection make, so the device is never the one
    // that is refused for going over.
    assert_eq!(refused, Some(Refused::AskedEnough));
    seen_there += of_a_channel(&relay.seen());
    assert_eq!(seen_there, most);
    assert!(most < cordelia_core::protocol::ENTRY_REQUESTS_PER_PEER_PER_MINUTE as usize);

    // Its passes open no stream of a channel now. They still show.
    device.writes("notes", "a.md", "waiting to be sent");
    let before = device.counts("relay");
    device.passes().await;
    device.sends().await;
    let seen = relay.seen();
    assert_eq!(of_a_channel(&seen), 0, "{seen:?}");
    assert!(seen.contains(&Seen::Short));
    let after = device.counts("relay");
    assert_eq!(after.short_shows, before.short_shows + 1);
    assert_eq!(after.pushes, before.pushes);
    assert_eq!(device.has_leave("relay"), Ok(()));

    // The count is the relay's, and not the connection's: on a new
    // connection to it, within the minute, the device still asks nothing
    // on a stream of a channel. (A relay counts by the device's key.)
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.sends().await;
    let seen = relay.seen();
    assert_eq!(of_a_channel(&seen), 0, "{seen:?}");
    assert!(seen.contains(&Seen::Whole));
    assert_eq!(device.has_leave("relay"), Ok(()));
}

/// A show that is not answered in time gives no leave, and the device
/// opens no stream for a channel of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_show_that_times_out_gives_no_leave() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "a.md", "waiting to be sent");
    device.connects_to("relay", relay.port, relay.key).await;
    relay.says(Say::Nothing, Say::Nothing);
    let began = std::time::Instant::now();
    device.passes().await;
    // It waited the one timeout that a stream has.
    assert!(
        began.elapsed() >= Duration::from_secs(9),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(device.has_leave("relay"), Err(NoLeave::Waking));
    assert_eq!(relay.seen(), [Seen::Whole]);
    assert_eq!(device.counts("relay"), Counts::default());
    assert!(!device.at("relay").heard_since_woke);
    assert_eq!(device.at("relay").holds_latest, None);
}

// ── The show comes first ─────────────────────────────────────────────

/// Three devices of one person, each holding the name `notes`, connected
/// to `relay` and in step: the first made the phrase and added the other
/// two.
async fn three_in_step(relay: &Node) -> [Device; 3] {
    let mut devices = [
        Device::new("desktop"),
        Device::new("laptop"),
        Device::new("tablet"),
    ];
    devices[0].makes_the_phrase(&phrase());
    devices[0].adds(&devices[1]);
    devices[0].adds(&devices[2]);
    for device in &mut devices {
        device.holds("notes");
        device.connects("relay", relay).await;
    }
    let [a, b, c] = &devices;
    all_pass(&[a, b, c], 3).await;
    devices
}

/// The show comes before everything. A device with an entry waiting,
/// whose relay holds a later change that lists it, applies the change
/// before anything is sent: what was waiting for the old channel is not
/// sent there, and goes into the new one. A device that the later change
/// removed sends nothing and takes nothing, and says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_applies_the_change_that_its_relay_holds_before_it_sends_anything() {
    let relay = relay_started("relay", None);
    let [maker, mut stays, mut removed] = three_in_step(&relay).await;
    let old_notes = maker.channel("notes");
    // They are in step: what one writes, the others read.
    let shared = maker.writes("notes", "shared.md", "read by all three");
    all_pass(&[&maker, &stays, &removed], 2).await;
    for device in [&stays, &removed] {
        assert_eq!(
            device.text("notes", "shared.md").as_deref(),
            Some("read by all three")
        );
    }
    assert!(holds_at(&relay, &old_notes, &shared.id()));

    // Two of them are closed, each with an edit that it has not sent.
    stays.disconnects("relay");
    removed.disconnects("relay");
    let waiting = stays.writes("notes", "mine.md", "written while it was closed");
    let never_sent = removed.writes("notes", "late.md", "written by a device that is removed");
    // A change is made meanwhile: one of the two stays, and the other is
    // removed. The relay holds it.
    let change = maker.changes(&phrase(), &[&maker, &stays], &[&removed]);
    maker.passes().await;
    assert!(holds_at(&relay, &change.channel, &change.id()));
    let new_notes = maker.channel("notes");
    assert_ne!(new_notes, old_notes);

    // The one that stays is opened. It shows its entry, is answered with
    // the change, and applies it before anything else.
    stays.connects("relay", &relay).await;
    stays.passes().await;
    assert_eq!(stays.latest().id(), change.id());
    assert_eq!(stays.stands(), Stands::Applied);
    assert_eq!(stays.status().cannot_go_on, None);
    // What was waiting was not sent to the old channel.
    assert!(!holds_at(&relay, &old_notes, &waiting.id()));
    assert_eq!(held_at(&relay, &old_notes).len(), 1);
    // It was carried, and is in the new channel as that device's own.
    assert_eq!(stays.channel("notes"), new_notes);
    assert_eq!(
        stays.text("notes", "mine.md").as_deref(),
        Some("written while it was closed")
    );
    let by_it = |entry: &Entry| entry.author == stays.key();
    assert_eq!(
        held_at(&relay, &new_notes)
            .iter()
            .filter(|e| by_it(e))
            .count(),
        1
    );
    // The maker reads it there.
    maker.passes().await;
    assert_eq!(
        maker.text("notes", "mine.md").as_deref(),
        Some("written while it was closed")
    );

    // The one that was removed is opened. It shows its entry, is answered
    // with the change, and stops: it sends nothing and takes nothing.
    removed.connects("relay", &relay).await;
    let before = removed.counts("relay");
    let held_before = removed.holds_of(&old_notes);
    removed.passes().await;
    removed.passes().await;
    removed.sends().await;
    assert_eq!(removed.stands(), Stands::Stopped(State::Removed));
    assert_eq!(removed.status().cannot_go_on, Some(CannotGoOn::Removed));
    assert_eq!(
        removed.has_leave("relay"),
        Err(NoLeave::Stopped(State::Removed))
    );
    let after = removed.counts("relay");
    assert_eq!(
        (after.proofs, after.pages, after.pushes),
        (before.proofs, before.pages, before.pushes)
    );
    // It showed once, whole on its new connection, and shows no more.
    assert_eq!(after.whole_shows, before.whole_shows + 1);
    assert_eq!(after.short_shows, before.short_shows);
    assert!(!holds_at(&relay, &old_notes, &never_sent.id()));
    assert!(!holds_at(&relay, &new_notes, &never_sent.id()));
    assert_eq!(removed.holds_of(&old_notes), held_before);
    assert!(removed.holds_of(&new_notes).is_empty());
}

/// A device that shows its entry in short, on a connection where it has
/// shown it whole, and is told of another that it does not keep: it
/// shows its own whole, is answered with the entry, applies the change,
/// and shows what it keeps then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_told_of_a_later_change_shows_its_own_whole_and_is_answered_with_it() {
    let relay = relay_started("relay", None);
    let (mut maker, mut other) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&other);
    for device in [&mut maker, &mut other] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    all_pass(&[&maker, &other], 2).await;
    let before = other.counts("relay");
    assert_eq!(before.whole_shows, 1);

    let change = maker.changes(&phrase(), &[&maker, &other], &[]);
    maker.passes().await;
    other.passes().await;
    assert_eq!(other.latest().id(), change.id());
    let after = other.counts("relay");
    // One show in short, which was told of another. Then its own entry
    // whole, which was answered with the change. Then the change, in
    // short: the relay handed it whole on this connection (decision
    // 2026-10-24 (removal), rule 16).
    assert_eq!(after.short_shows, before.short_shows + 2);
    assert_eq!(after.whole_shows, before.whole_shows + 1);
    assert_eq!(other.has_leave("relay"), Ok(()));
    assert_eq!(other.at("relay").holds_latest, Some(true));
    // From then on, in short again.
    other.passes().await;
    let later = other.counts("relay");
    assert_eq!(
        (later.whole_shows, later.short_shows),
        (after.whole_shows, after.short_shows + 1)
    );
}

/// A device that was answered with a change and could not apply it has no
/// leave anywhere until it has: it sends nothing to the relay that lacks
/// the change either, and says why it cannot go on. Once it has applied
/// what it was answered with, it goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_could_not_apply_a_change_has_no_leave_anywhere_until_it_has() {
    let (lacks, has) = (relay_started("lacks", None), relay_started("has", None));
    let (mut maker, mut behind) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&behind);
    for device in [&mut maker, &mut behind] {
        device.holds("notes");
        device.connects("lacks", &lacks).await;
        device.connects("has", &has).await;
    }
    all_pass(&[&maker, &behind], 3).await;
    let old_notes = maker.channel("notes");
    // A change reaches one relay, and not the other.
    maker.disconnects("lacks");
    let change = maker.changes(&phrase(), &[&maker, &behind], &[]);
    maker.passes().await;
    let waiting = behind.writes("notes", "a.md", "written before it heard of the change");

    // The device cannot write what applying the change writes: its store
    // fails where it applies.
    behind
        .db()
        .execute_batch("ALTER TABLE person_carried RENAME TO elsewhere")
        .unwrap();
    let before = (behind.counts("lacks"), behind.counts("has"));
    let counted = behind.state.sync_control.generation();
    behind.passes().await;
    behind.sends().await;
    // It applied nothing, and has no leave: not at the relay that
    // answered with the change, and not at the one that answered "held".
    assert_ne!(behind.latest().id(), change.id());
    // Nor was anything counted as a change of settings: not the answer,
    // and not the pass that tried the change again.
    behind.passes().await;
    assert_eq!(behind.state.sync_control.generation(), counted);
    assert_eq!(behind.has_leave("has"), Err(NoLeave::NotApplied));
    assert_eq!(behind.has_leave("lacks"), Err(NoLeave::NotApplied));
    for (relay, before) in [("lacks", before.0), ("has", before.1)] {
        let after = behind.counts(relay);
        assert_eq!(
            (after.proofs, after.pages, after.pushes),
            (before.proofs, before.pages, before.pushes),
            "{relay}"
        );
    }
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));
    assert!(!holds_at(&has, &old_notes, &waiting.id()));
    assert!(matches!(
        behind.status().cannot_go_on,
        Some(CannotGoOn::NotApplied { relay, .. }) if relay == "has"
    ));

    // Its store is whole again: it is answered with the change again,
    // applies it, and goes on.
    behind
        .db()
        .execute_batch("ALTER TABLE elsewhere RENAME TO person_carried")
        .unwrap();
    behind.passes().await;
    assert_eq!(behind.latest().id(), change.id());
    assert_eq!(behind.status().cannot_go_on, None);
    // The statement was applied: that is a change of settings, counted
    // before the work and again once it is done.
    assert_eq!(behind.state.sync_control.generation(), counted + 2);
    behind.passes().await;
    for relay in ["lacks", "has"] {
        assert_eq!(behind.has_leave(relay), Ok(()), "{relay}");
    }
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));
    assert!(holds_at(&lacks, &change.channel, &change.id()));
}

/// A change that could not be applied is kept, whatever becomes of the
/// connection it came on. With that connection closed, the device still
/// sends nothing and takes nothing at its other relay, which lacks the
/// change, and still says why. At each pass it tries the change again:
/// once its store is whole it applies it, with no relay to answer it
/// again, and shows it to the relay that lacked it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_could_not_be_applied_is_kept_when_its_connection_closes() {
    let (lacks, has) = (relay_started("lacks", None), relay_started("has", None));
    let (mut maker, mut behind) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&behind);
    for device in [&mut maker, &mut behind] {
        device.holds("notes");
        device.connects("lacks", &lacks).await;
        device.connects("has", &has).await;
    }
    all_pass(&[&maker, &behind], 3).await;
    let old_notes = maker.channel("notes");
    maker.disconnects("lacks");
    let change = maker.changes(&phrase(), &[&maker, &behind], &[]);
    maker.passes().await;
    let waiting = behind.writes("notes", "a.md", "written before it heard of the change");

    // Its store fails where it applies: it is answered with the change,
    // by the relay that has it, and cannot apply it.
    behind
        .db()
        .execute_batch("ALTER TABLE person_carried RENAME TO elsewhere")
        .unwrap();
    behind.passes().await;
    assert_ne!(behind.latest().id(), change.id());
    assert_eq!(behind.has_leave("lacks"), Err(NoLeave::NotApplied));

    // The connection that the change came on closes. Nothing is taken
    // back by that: there is still no leave at the relay that lacks the
    // change, pass after pass, and nothing goes to it.
    behind.disconnects("has");
    let before = behind.counts("lacks");
    for _ in 0..2 {
        behind.passes().await;
        behind.sends().await;
    }
    assert_eq!(behind.has_leave("lacks"), Err(NoLeave::NotApplied));
    let after = behind.counts("lacks");
    assert_eq!(
        (after.proofs, after.pages, after.pushes),
        (before.proofs, before.pages, before.pushes)
    );
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));
    assert!(matches!(
        behind.status().cannot_go_on,
        Some(CannotGoOn::NotApplied { relay, .. }) if relay == "has"
    ));

    // Its store is whole again. The next pass tries the change that it
    // kept, and applies it: no relay it reaches holds that change. Then
    // it shows it to the relay that lacked it, and goes on.
    behind
        .db()
        .execute_batch("ALTER TABLE elsewhere RENAME TO person_carried")
        .unwrap();
    behind.passes().await;
    assert_eq!(behind.latest().id(), change.id());
    assert_eq!(behind.status().cannot_go_on, None);
    assert!(holds_at(&lacks, &change.channel, &change.id()));
    behind.passes().await;
    assert_eq!(behind.has_leave("lacks"), Ok(()));
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));
}

/// A device that follows no phrase opens no stream, and says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_follows_no_phrase_opens_no_stream() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.sends().await;
    device.clock.run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    device.passes().await;
    // Nothing but its ML-KEM key, in its key channel, once: a device
    // that follows no phrase is added by its key (decision 2026-12-16
    // (post-quantum seals), rule 7).
    assert_eq!(relay.seen_with_kem(), [Seen::Kem]);
    assert_eq!(device.counts("relay"), Counts::default());
    let status = device.status();
    assert_eq!(status.cannot_go_on, Some(CannotGoOn::NoPhrase));
    assert_eq!(device.has_leave("relay"), Err(NoLeave::Waking));
    assert!(!status.relays[0].heard_since_woke);
}

/// A relay that answers a show with an entry that does not check, with
/// one that is behind the one shown, or with one of another phrase:
/// nothing is applied, and no leave is given. **Nor is any of them a
/// change of settings** (decision 2026-10-04 §4.2): a relay answers so as
/// often as it is shown an entry, and no sync cycle is stopped for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_does_not_check_is_behind_or_is_anothers_changes_nothing() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let first = device.latest();
    let second = device.changes(&phrase(), &[&device], &[]);
    device.writes("notes", "a.md", "waiting to be sent");
    // The entry of another person's phrase.
    let stranger = Device::new("stranger");
    stranger.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
    let anothers = stranger.latest();
    // The device's own entry, changed after it was signed.
    let mut changed = second.clone().into_entry();
    changed.rev += 1;
    assert!(changed.clone().check().is_err());
    // And a later change, whole but for one byte of a signature.
    let mut forged = second.clone().into_entry();
    forged.channel_signature[0] ^= 1;

    device.connects_to("relay", relay.port, relay.key).await;
    let other = Say::Answer(ShowAnswer::Other {
        rev: 9,
        id: [7; 32],
    });
    let answers = [
        first.to_wire(),
        anothers.to_wire(),
        changed.to_wire(),
        forged.to_wire(),
        Vec::new(),
    ];
    let counted = device.state.sync_control.generation();
    for (n, answer) in answers.into_iter().enumerate() {
        // A show in short is told of another, and the whole entry is
        // answered with this one. (The wait after a show that got no
        // leave has gone by.)
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
        relay.says(other.clone(), Say::Answer(ShowAnswer::Another(answer)));
        device.passes().await;
        let seen = relay.seen();
        assert!(!any_of_a_channel(&seen), "{n}: {seen:?}");
        assert_eq!(seen.last(), Some(&Seen::Whole), "{n}");
        // The pass that sends has something to send, and finds no leave.
        // The show that would give it was made a moment ago, and got
        // none: it is not made again yet, and nothing is sent.
        device.sends().await;
        assert_eq!(relay.seen(), [], "{n}");
        assert_eq!(device.has_leave("relay"), Err(NoLeave::NotGiven), "{n}");
        assert_eq!(device.latest().id(), second.id(), "{n}");
        assert_eq!(device.stands(), Stands::Applied, "{n}");
        assert_eq!(device.status().cannot_go_on, None, "{n}");
        assert_eq!(device.at("relay").holds_latest, Some(false), "{n}");
        assert_eq!(
            device.state.sync_control.generation(),
            counted,
            "{n}: counted as a change of settings"
        );
    }
    // The control: a relay that holds the entry is shown it, once the
    // wait has gone by, and the device goes on.
    let held = Say::Answer(ShowAnswer::Held);
    relay.says(held.clone(), held);
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    assert!(any_of_a_channel(&relay.seen()));
}

/// Two changes made apart, each clear. The device that is answered with
/// the other sets it aside and goes on under its own (decision 2026-10-24
/// (removal), rules 8 and 11). The relay keeps both heads (rule 14), and
/// hands the other whole once on the connection before it says that it
/// holds the one shown (rule 16). The hand of a head the device keeps
/// gives no leave and does not end the round (rule 18): the device shows
/// the one it follows again, in short, is told that the relay holds it,
/// and has leave in that round; then it shows the head it set aside, in
/// short, since the relay handed it whole there. It does not show whole
/// again, and the other is not handed to it again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_sets_a_head_aside_keeps_both_entries_and_asks_the_relay_no_more() {
    let relay = relay_started("relay", None);
    let (mut one, mut other) = (Device::new("desktop"), Device::new("laptop"));
    one.makes_the_phrase(&phrase());
    one.adds(&other);
    for device in [&mut one, &mut other] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    all_pass(&[&one, &other], 2).await;

    // Each makes a change, apart from the other's. The relay holds the
    // first that it is shown.
    let by_one = one.changes(&phrase(), &[&one, &other], &[]);
    let by_other = other.changes(&phrase(), &[&one, &other], &[]);
    assert_eq!(by_one.rev, by_other.rev);
    let waiting = other.writes("notes", "a.md", "written under its own change");
    one.passes().await;
    assert!(holds_at(&relay, &by_one.channel, &by_one.id()));

    // The other shows its own, whole, and is handed that one. It sets it
    // aside, and the round goes on: its own again, in short, which the
    // relay holds, and the head, in short. It has leave in that round.
    let before = other.counts("relay");
    other.passes().await;
    assert_eq!(other.stands(), Stands::Applied);
    let shows = at_relays::to_show(&other.db()).unwrap().unwrap();
    assert_eq!(
        (shows.entry.id(), shows.set_aside),
        (by_other.id(), vec![by_one.id()])
    );
    assert_eq!(other.status().cannot_go_on, None);
    assert_eq!(other.has_leave("relay"), Ok(()));
    let forked = other.counts("relay");
    assert_eq!(forked.whole_shows, before.whole_shows + 1);
    assert_eq!(forked.short_shows, before.short_shows + 2);

    // From then on, pass after pass, in short: the relay keeps both, has
    // handed the other whole once, and says that it holds each shown.
    // Nothing more whole, either way, and the device has leave.
    for _ in 0..4 {
        other.passes().await;
        other.sends().await;
    }
    let after = other.counts("relay");
    assert_eq!(after.whole_shows, forked.whole_shows);
    assert!(after.short_shows > forked.short_shows);
    assert_eq!(other.has_leave("relay"), Ok(()));
    assert_eq!(other.at("relay").holds_latest, Some(true));
    // The relay keeps both heads, and what the other wrote under its own
    // change, which is clear, reaches it.
    let mut held: Vec<[u8; 32]> = held_at(&relay, &by_one.channel)
        .iter()
        .map(|entry| entry.id())
        .collect();
    held.sort();
    let mut both = vec![by_one.id(), by_other.id()];
    both.sort();
    assert_eq!(held, both);
    assert!(holds_at(&relay, &other.channel("notes"), &waiting.id()));
    assert_eq!(other.stands(), Stands::Applied);
}

/// **A statement that no relay held, shown later** (decision 2026-10-04
/// §7.6). The desktop makes a change with no relay in reach, and is
/// lost. The laptop, which has seen no statement, makes the change
/// again: it has the number that the lost one had, and its relay holds
/// it. The other relay holds the entry from before.
///
/// The lost device comes to light at that other relay: **the relay,
/// which holds an earlier change entry, takes the one it is shown.** The
/// tablet, **which is behind, is answered with it there and applies
/// it:** it is with the lost device. The laptop, **which has applied the
/// other statement at that number, is shown it there and sets it aside:**
/// it lists the lost device, which the laptop's removes, and the laptop's
/// is clear (decision 2026-10-24 (removal), rule 8). The tablet, once it is
/// shown the laptop's, knows the lost device to be removed: the change it
/// follows is not clear, and it moves, with no phrase, to the laptop's,
/// which is clear and lists it, and sets the lost one's aside (rule 9;
/// section 4, case 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_statement_that_no_relay_held_comes_to_light_at_a_relay_that_holds_an_earlier_one() {
    let (near, far) = (relay_started("near", None), relay_started("far", None));
    let (mut lost, mut remains, mut behind) = (
        Device::new("desktop"),
        Device::new("laptop"),
        Device::new("tablet"),
    );
    lost.makes_the_phrase(&phrase());
    lost.adds(&remains);
    lost.adds(&behind);
    // The laptop is at one relay and the tablet at the other. The
    // desktop is at both: each relay holds the first change entry.
    lost.connects("near", &near).await;
    lost.connects("far", &far).await;
    remains.connects("near", &near).await;
    behind.connects("far", &far).await;
    all_pass(&[&lost, &remains, &behind], 3).await;
    let first = lost.latest();
    for relay in [&near, &far] {
        assert!(holds_at(relay, &first.channel, &first.id()));
    }

    // The desktop makes a change with no relay in reach, and is lost:
    // no relay held it. The tablet is off.
    lost.disconnects("near");
    lost.disconnects("far");
    behind.disconnects("far");
    let unheard = lost.changes(&phrase(), &[&lost, &remains, &behind], &[]);
    // The laptop has seen no statement. The change that it makes, which
    // removes the desktop, has the number that the lost one had. Its
    // relay holds it, and the other holds the entry from before.
    let again = remains.changes(&phrase(), &[&remains, &behind], &[&lost]);
    assert_eq!(again.rev, unheard.rev);
    assert_ne!(again.id(), unheard.id());
    remains.passes().await;
    assert!(holds_at(&near, &again.channel, &again.id()));
    assert!(holds_at(&far, &first.channel, &first.id()));

    // The lost device comes to light at the relay that holds the
    // earlier entry: the relay takes the one it is shown.
    lost.connects("far", &far).await;
    lost.passes().await;
    let at_far = held_at(&far, &unheard.channel);
    assert_eq!(at_far.len(), 1);
    assert_eq!(at_far[0].id(), unheard.id());

    // The tablet, which is behind, is answered with it there, and
    // applies it: it is with the lost device.
    assert_eq!(behind.latest().id(), first.id());
    behind.connects("far", &far).await;
    behind.passes().await;
    assert_eq!(behind.latest().id(), unheard.id());
    assert_eq!(behind.stands(), Stands::Applied);

    // The laptop has applied the other statement at that number. Shown
    // the lost one's at that relay, it sets it aside, keeps both, and goes
    // on.
    remains.connects("far", &far).await;
    remains.passes().await;
    assert_eq!(remains.stands(), Stands::Applied);
    let shows = at_relays::to_show(&remains.db()).unwrap().unwrap();
    assert_eq!(
        (shows.entry.id(), shows.set_aside),
        (again.id(), vec![unheard.id()])
    );
    // And the tablet, which applied the lost one's, moves to the
    // laptop's once it is shown it, at the relay that holds that one.
    behind.connects("near", &near).await;
    behind.passes().await;
    assert_eq!(behind.stands(), Stands::Applied);
    let shows = at_relays::to_show(&behind.db()).unwrap().unwrap();
    assert_eq!(
        (shows.entry.id(), shows.set_aside),
        (again.id(), vec![unheard.id()])
    );
}

/// The channels that `request` names: the one that is proved or pulled,
/// and the channel of each entry that is pushed. None for a show.
fn channels_named(request: &WireMessage) -> Vec<[u8; 32]> {
    match request {
        WireMessage::ChannelProve(prove) => vec![prove.channel],
        WireMessage::EntryPull(pull) => vec![pull.channel],
        WireMessage::EntryPush(push) => push
            .entries
            .iter()
            .map(|entry| Entry::from_wire(entry).unwrap().channel)
            .collect(),
        _ => Vec::new(),
    }
}

/// A request that was built before a show applied a change is not sent
/// after it. A pass has a push in hand when its leave runs out: it shows
/// again, is answered with a later change, applies it, and has leave
/// again under the entry it then keeps. The push in hand is of a channel
/// that the device has left: it is not sent again, the pass ends there,
/// and the next reads the device's channels afresh. Nothing that names a
/// channel of the generation left is sent after the apply, on that
/// connection or on any other, and nothing is kept of one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_applied_at_a_show_inside_a_pass_ends_the_pass_and_nothing_goes_to_a_channel_left()
{
    let (relay, other) = (StandIn::started().await, StandIn::started().await);
    let (maker, mut device) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&device);
    device.holds("notes");
    device.writes("notes", "a.md", "written before the change");
    let first = device.latest();
    let old = [device.personal(), device.channel("notes")];
    // A change that the device has not heard of.
    let change = maker.changes(&phrase(), &[&maker, &device], &[]);
    device.connects_to("relay", relay.port, relay.key).await;
    device.connects_to("other", other.port, other.key).await;

    // The relay answers as one that holds nothing later, until the first
    // push of a channel of the device's arrives (not the push of its
    // ML-KEM key in its key channel). As that push is in hand, ten seconds go by: the
    // device's leave runs out. From then on the relay holds the change:
    // shown the first entry in short it tells of the change, shown it
    // whole it answers with the change, and shown the change it holds
    // it.
    let clock = device.clock.clone();
    let (first_id, change_id, change_rev) = (first.id(), change.id(), change.rev);
    let change_wire = change.to_wire();
    let mut pushed = false;
    relay.hook(move |request| match request {
        WireMessage::EntryPush(_) if !pushed && seen_as(request) != Seen::Kem => {
            pushed = true;
            clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
            None
        }
        WireMessage::EntryShowShort(show) if pushed && show.id == first_id => {
            Some(Say::Answer(ShowAnswer::Other {
                rev: change_rev,
                id: change_id,
            }))
        }
        WireMessage::EntryShow(show) if pushed => {
            let shown = Entry::from_wire(&show.entry).unwrap();
            Some(Say::Answer(match shown.id() == first_id {
                true => ShowAnswer::Another(change_wire.clone()),
                false => ShowAnswer::Held,
            }))
        }
        _ => None,
    });

    device.passes().await;
    // It applied the change, at the show inside the pass.
    assert_eq!(device.latest().id(), change.id());
    assert_eq!(device.has_leave("relay"), Ok(()));
    let seen = relay.requests();
    let applied_at = seen
        .iter()
        .position(|request| {
            matches!(request, WireMessage::EntryShow(show)
                if Entry::from_wire(&show.entry).unwrap().id() == first_id)
                && seen
                    .iter()
                    .any(|one| matches!(one, WireMessage::EntryPush(_)))
        })
        .and_then(|_| {
            seen.iter().rposition(|request| {
                matches!(request, WireMessage::EntryShow(show)
                    if Entry::from_wire(&show.entry).unwrap().id() == first_id)
            })
        })
        .expect("the first entry was shown whole again, inside the pass");
    // The push that was in hand went out once, before the change was
    // applied: it named a channel that the device was in then.
    let before: Vec<&WireMessage> = seen[..applied_at]
        .iter()
        .filter(|request| matches!(request, WireMessage::EntryPush(_)))
        .collect();
    assert_eq!(before.len(), 1, "{seen:?}");
    // After it, nothing names a channel of the generation left: the push
    // is not sent again, and the pass does not walk on.
    let after = &seen[applied_at + 1..];
    for request in after {
        for channel in channels_named(request) {
            assert!(!old.contains(&channel), "sent in a channel that was left");
        }
    }
    assert!(
        after
            .iter()
            .all(|request| channels_named(request).is_empty()),
        "the pass went on after the change: {after:?}"
    );
    // And nothing is kept of a channel that was left, at any relay.
    let kept: i64 = device
        .db()
        .query_row(
            "SELECT COUNT(*) FROM at_relays WHERE channel IN (?1, ?2)",
            rusqlite::params![old[0].as_slice(), old[1].as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(kept, 0);

    // On the other connection: a request that was built under the entry
    // before is refused, though there is leave there for the entry that
    // the device keeps now. The relay sees nothing of it.
    let link = device.link("other");
    device
        .engine
        .leave()
        .show(&link, &device.latest(), false, true)
        .await
        .unwrap();
    assert_eq!(device.has_leave("other"), Ok(()));
    other.requests();
    let stale = WireMessage::EntryPull(EntryPull {
        channel: old[0],
        mark: [0; 8],
        after: 0,
        limit: ENTRY_PAGE_MAX_ENTRIES,
    });
    let marked = AtomicBool::new(false);
    let refused = device
        .engine
        .leave()
        .open(
            &device.state.db,
            &link,
            Asked {
                under: &first_id,
                request: &stale,
                gated: false,
            },
            |_| marked.store(true, Ordering::SeqCst),
            |_| (),
            |_, _| (),
        )
        .await;
    assert_eq!(refused, Err(Refused::KeptAnother));
    assert!(!marked.load(Ordering::SeqCst));
    assert_eq!(other.requests().len(), 0);
    // Built under the entry it keeps, the same stream is opened.
    assert_eq!(device.opens(&link, &stale, |_| (), |_, _| ()).await, Ok(()));

    // The next pass reads the device's channels afresh: what it sends
    // names the channels of the generation it has come to, and no other.
    relay.requests();
    device.passes().await;
    let fresh = [
        device.personal(),
        device.channel("notes"),
        device.channel(SECRETS_CHANNEL_NAME),
    ];
    let named: Vec<[u8; 32]> = relay.requests().iter().flat_map(channels_named).collect();
    assert!(!named.is_empty());
    for channel in named {
        assert!(fresh.contains(&channel), "another channel than its own now");
    }
}

/// A relay that was never sent a hand-over is never sent the delete over
/// it. A push that finds no leave is not sent, and nothing is kept of it:
/// so when the hand-over goes from the store, two hours on, there is no
/// relay to write over it at, and the pair channel reaches no relay as a
/// channel of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_was_never_sent_a_hand_over_is_not_sent_a_delete_over_it() {
    let relay = StandIn::started().await;
    let (mut adder, new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.connects_to("relay", relay.port, relay.key).await;
    // The relay gives no leave: it asks for the whole entry, each time.
    let whole = Say::Answer(ShowAnswer::Whole);
    relay.says(whole.clone(), whole);
    let now = adder.now();
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        now,
    );
    let pair = added.unwrap().hand_over.channel;
    adder.passes().await;
    adder.sends().await;
    // The hand-over waits, and nothing was sent: nothing is kept of the
    // push that found no leave.
    assert!(
        relay
            .requests()
            .iter()
            .all(|one| channels_named(one).is_empty())
    );
    let sent_anywhere = |device: &Device| {
        cordelia_storage::at_relays::keeps_any_anywhere(&device.db(), &pair).unwrap()
    };
    assert!(!sent_anywhere(&adder));

    // Two hours on, the hand-over goes from the store, and the relay
    // gives leave. No delete is written over what no relay was sent, and
    // nothing of the pair channel goes to the relay.
    adder
        .clock
        .run_ahead(Duration::from_secs(HAND_OVER_KEPT_SECS as u64));
    let held = Say::Answer(ShowAnswer::Held);
    relay.says(held.clone(), held);
    adder.passes().await;
    adder.passes().await;
    adder.sends().await;
    let named: Vec<[u8; 32]> = relay.requests().iter().flat_map(channels_named).collect();
    assert!(
        named.contains(&adder.personal()),
        "it went on in its own channels"
    );
    assert!(!named.contains(&pair));
    assert!(adder.holds_of(&pair).is_empty());
    assert!(!sent_anywhere(&adder));
}

/// A hand-over that was sent to a relay whose answer was lost is still
/// written over there (decision 2026-10-04 §6): that a relay is sent
/// something of a pair channel is kept from before it is sent, whatever
/// comes back. Here the relay takes each push of the pair channel and
/// answers none. Two hours on, when the hand-over goes from the store,
/// the delete over it is pushed to that relay all the same: no relay
/// goes on holding that generation's secret sealed to a key because an
/// answer was lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_over_whose_push_was_not_answered_is_still_written_over_at_that_relay() {
    let relay = StandIn::started().await;
    let (mut adder, new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.connects_to("relay", relay.port, relay.key).await;
    let now = adder.now();
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        now,
    );
    let hand_over = added.unwrap().hand_over;
    let pair = hand_over.channel;
    let of_the_pair = move |request: &WireMessage| {
        matches!(request, WireMessage::EntryPush(_)) && channels_named(request).contains(&pair)
    };
    // What the relay was pushed of the pair channel, since it was last
    // asked: each entry by what it is named by, and whether it is a
    // delete.
    let pushed = |relay: &StandIn| -> Vec<([u8; 32], bool)> {
        relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|entry| Entry::from_wire(&entry).unwrap())
            .filter(|entry| entry.channel == pair)
            .map(|entry| (entry.id(), entry.delete))
            .collect()
    };
    let sent_anywhere = |device: &Device| {
        cordelia_storage::at_relays::keeps_any_anywhere(&device.db(), &pair).unwrap()
    };

    // The relay is sent the hand-over, and its answer is lost: the
    // stream is reset.
    relay.hook(move |request| of_the_pair(request).then_some(Say::Reset));
    adder.passes().await;
    adder.sends().await;
    let sent = pushed(&relay);
    assert!(sent.contains(&(hand_over.id(), false)), "{sent:?}");
    assert!(
        sent_anywhere(&adder),
        "nothing is kept of a push that was sent and not answered"
    );

    // Two hours on, the hand-over goes from the store. The relay answers
    // again, and is sent the delete over it.
    relay.hook(|_| None);
    adder
        .clock
        .run_ahead(Duration::from_secs(HAND_OVER_KEPT_SECS as u64));
    for _ in 0..3 {
        adder.passes().await;
        adder.sends().await;
    }
    assert!(!adder.holds_of(&pair).contains(&hand_over.id()));
    let sent = pushed(&relay);
    assert!(
        sent.iter().any(|(_, delete)| *delete),
        "the relay was sent no delete over the hand-over: {sent:?}"
    );
}

/// What came back on a stream is not taken where the device applied a
/// change while it was on its way: the request was built under the entry
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_comes_back_after_a_change_was_applied_is_not_taken() {
    let relay = StandIn::started().await;
    let (maker, mut device) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&device);
    device.holds("notes");
    let change = maker.changes(&phrase(), &[&maker, &device], &[]);
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(device.has_leave("relay"), Ok(()));
    let link = device.link("relay");
    let pull = WireMessage::EntryPull(EntryPull {
        channel: device.channel("notes"),
        mark: [0; 8],
        after: 0,
        limit: ENTRY_PAGE_MAX_ENTRIES,
    });
    let taken = AtomicBool::new(false);
    let late = device
        .opens(
            &link,
            &pull,
            |_| {
                // The page is on its way back, and a change is applied
                // meanwhile: shown on another connection, say.
                let applied = shown(&device.db(), &device.state.identity, &change, device.now());
                assert!(matches!(applied.unwrap(), Shown::Applied(_)));
            },
            |_, _| taken.store(true, Ordering::SeqCst),
        )
        .await;
    assert!(late.is_err(), "{late:?}");
    assert!(
        !taken.load(Ordering::SeqCst),
        "a page was taken under an entry left"
    );
    assert_eq!(device.latest().id(), change.id());
}

/// What a whole pass asks beside its turns is asked once at a time as well
/// (decision 2026-10-22 (memory), rule 17). A relay that answers nothing
/// keeps the push of the device's ML-KEM key waiting. The whole passes that
/// begin meanwhile make no other: nothing piles up beside the wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_answers_nothing_is_asked_one_thing_of_each_kind_at_a_time() {
    let silent = StandIn::started().await;
    silent.goes_silent();
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("silent", silent.port, silent.key).await;
    for _ in 0..5 {
        let (engine, relays) = (device.engine.clone(), device.relays.clone());
        tokio::spawn(async move { engine.pass(&relays, Pass::Whole).await });
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
    let seen = silent.seen_with_kem();
    let kem = seen.iter().filter(|seen| **seen == Seen::Kem).count();
    assert_eq!(kem, 1, "{seen:?}");
}

// ── A device that wakes ──────────────────────────────────────────────

/// One relay never holds up another, once the device is awake. A relay
/// that answered one show and then answers nothing keeps its own turn
/// waiting, for as long as a stream waits. The device goes on pulling
/// from its other relay and pushing to it at its usual pace, pass after
/// pass, while the turn at the silent one is still waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_stops_answering_holds_up_no_other_relay() {
    let real = relay_started("real", None);
    let silent = StandIn::started().await;
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    // The reader is set up with the silent relay first: it is the first
    // that each of its passes comes to.
    reader.connects_to("silent", silent.port, silent.key).await;
    for device in [&mut writer, &mut reader] {
        device.holds("notes");
        device.connects("real", &real).await;
    }
    all_pass(&[&writer, &reader], 3).await;
    let notes = writer.channel("notes");
    assert_eq!(reader.has_leave("real"), Ok(()));
    assert_eq!(reader.has_leave("silent"), Ok(()));

    // The one relay answers nothing from now on.
    silent.goes_silent();
    // The reader's passes, as the node makes them: each is started, and
    // none is waited for. (The turn at the silent relay waits for as
    // long as a stream does, which is longer than the leave lasts.)
    let pass = |kind: Pass| {
        let (engine, relays) = (reader.engine.clone(), reader.relays.clone());
        tokio::spawn(async move { engine.pass(&relays, kind).await })
    };
    let within = |what: &str, check: &dyn Fn() -> bool| {
        let began = std::time::Instant::now();
        while !check() {
            assert!(
                began.elapsed() < Duration::from_secs(4),
                "{what}: not within four seconds"
            );
            std::thread::sleep(Duration::from_millis(50));
        }
    };
    let began = std::time::Instant::now();
    for round in 0..4 {
        // What the writer writes, the reader pulls from the real relay.
        let file = writer.writes("notes", &format!("w{round}.md"), "by the writer");
        writer.passes().await;
        let whole = pass(Pass::Whole);
        within("the reader pulls from the relay that answers", &|| {
            reader.holds_of(&notes).contains(&file.id())
        });
        // And what the reader writes, it pushes there.
        let own = reader.writes("notes", &format!("r{round}.md"), "by the reader");
        let sends = pass(Pass::Send);
        within("the reader pushes to the relay that answers", &|| {
            holds_at(&real, &notes, &own.id())
        });
        // The first round's turn at the silent relay is still waiting.
        if round == 0 {
            assert!(!whole.is_finished());
        }
        drop((whole, sends));
        tokio::time::sleep(Duration::from_secs(2)).await;
    }
    // All four rounds went by while one stream's wait had not, twice
    // over: nothing here waited for the silent relay.
    let took = began.elapsed();
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert!(took > Duration::from_secs(8), "{took:?}");
    // The silent relay was asked, and answered nothing since.
    assert!(!silent.seen().is_empty());

    // One turn runs at a time at a relay. Once every turn above has
    // ended, a pass is started: its turn at the silent relay waits. A
    // second pass then finds that turn running, leaves the silent relay
    // out, and comes back at once.
    tokio::time::sleep(Duration::from_secs(12)).await;
    silent.seen();
    let waiting = pass(Pass::Whole);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let began = std::time::Instant::now();
    reader.passes().await;
    let took = began.elapsed();
    assert!(took < Duration::from_secs(4), "{took:?}");
    assert!(!waiting.is_finished());
    assert_eq!(silent.seen(), [Seen::Short]);
}

/// While a device wakes, one pass at a time asks its relays. A second
/// pass that finds the first still asking does nothing, and asks no relay
/// again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn while_a_device_wakes_one_pass_at_a_time_asks_its_relays() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    relay.says(Say::Nothing, Say::Nothing);
    let (engine, relays) = (device.engine.clone(), device.relays.clone());
    let first = tokio::spawn(async move { engine.pass(&relays, Pass::Whole).await });
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(relay.seen(), [Seen::Whole]);
    // The second comes back at once, and has asked nothing.
    let began = std::time::Instant::now();
    device.passes().await;
    device.sends().await;
    let took = began.elapsed();
    assert!(took < Duration::from_secs(2), "{took:?}");
    assert_eq!(relay.seen(), []);
    assert!(!first.is_finished());
    assert_eq!(device.has_leave("relay"), Err(NoLeave::Waking));
}

/// A device that wakes asks every relay first. With two relays, of which
/// the first lacks a change and the second holds it: nothing is taken
/// from the first, or sent to it, until the second has answered. So what
/// waited for the old channel is not sent there.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_wakes_takes_and_sends_nothing_until_every_relay_has_answered() {
    let (lacks, has) = (relay_started("lacks", None), relay_started("has", None));
    let (mut maker, mut wakes) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&wakes);
    for device in [&mut maker, &mut wakes] {
        device.holds("notes");
        device.connects("lacks", &lacks).await;
        device.connects("has", &has).await;
    }
    all_pass(&[&maker, &wakes], 3).await;
    let old_notes = maker.channel("notes");

    // The laptop is closed, with an edit that it has not sent.
    wakes.disconnects("lacks");
    wakes.disconnects("has");
    wakes.passes().await;
    let waiting = wakes.writes("notes", "mine.md", "written while it was closed");
    // A change is made, and reaches only the second relay. The first
    // also holds something that the laptop has not read.
    let unread = maker.writes("notes", "unread.md", "written before the change");
    maker.passes().await;
    maker.disconnects("lacks");
    let change = maker.changes(&phrase(), &[&maker, &wakes], &[]);
    maker.passes().await;
    assert!(holds_at(&has, &change.channel, &change.id()));
    assert!(!holds_at(&lacks, &change.channel, &change.id()));
    assert!(holds_at(&lacks, &old_notes, &unread.id()));

    // The laptop is opened, and its connections come up one at a time:
    // the relay that lacks the change first.
    wakes.connects("lacks", &lacks).await;
    let before = wakes.counts("lacks");
    wakes.passes().await;
    wakes.sends().await;
    wakes.passes().await;
    // It showed there, and was answered "held". It has not heard from the
    // other, and neither takes nor sends.
    assert_eq!(wakes.has_leave("lacks"), Err(NoLeave::Waking));
    let asked = wakes.counts("lacks");
    assert!(asked.whole_shows + asked.short_shows > before.whole_shows + before.short_shows);
    assert_eq!(
        (asked.proofs, asked.pages, asked.pushes),
        (before.proofs, before.pages, before.pushes)
    );
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));
    assert!(!wakes.holds_of(&old_notes).contains(&unread.id()));
    assert!(wakes.at("lacks").heard_since_woke);
    assert!(!wakes.at("has").heard_since_woke);

    // The second connection comes up. It is answered with the change,
    // and applies it: and only then does anything go anywhere.
    wakes.connects("has", &has).await;
    wakes.passes().await;
    assert_eq!(wakes.latest().id(), change.id());
    assert!(wakes.at("has").heard_since_woke);
    wakes.passes().await;
    let new_notes = wakes.channel("notes");
    for relay in [&lacks, &has] {
        // What waited is in no relay's copy of the old channel, and the
        // first relay was shown the change by the device that woke.
        assert!(!holds_at(relay, &old_notes, &waiting.id()));
        assert!(holds_at(relay, &change.channel, &change.id()));
        let by_it = held_at(relay, &new_notes)
            .iter()
            .filter(|entry| entry.author == wakes.key())
            .count();
        assert_eq!(by_it, 1, "{}", relay.name);
    }
    // It did not take from the old channel what it had not read.
    assert!(!wakes.holds_of(&old_notes).contains(&unread.id()));
}

/// With a relay out of reach, a device that wakes does nothing for 30
/// seconds, and then makes its pass with the relays it reaches. The relay
/// that it has not heard from is named in what a status reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_a_relay_out_of_reach_a_device_waits_half_a_minute_and_then_goes_on() {
    assert_eq!(WAKE_WAIT_SECS, 30);
    let relay = relay_started("reached", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let waiting = device.writes("notes", "a.md", "waiting to be sent");
    let notes = device.channel("notes");
    device.set_up_with("out of reach");
    // It reaches none yet: there is nothing to have leave on.
    device.passes().await;
    assert!(device.status().relays.iter().all(|at| !at.heard_since_woke));

    // It reaches one. Whichever pass comes first asks it: here, the pass
    // that sends. And it is asked once: it has answered.
    device.connects("reached", &relay).await;
    device.sends().await;
    assert!(device.at("reached").heard_since_woke);
    let asked = device.counts("reached");
    assert_eq!((asked.whole_shows, asked.short_shows), (1, 0));
    device.sends().await;
    assert_eq!(device.counts("reached"), asked);
    device.passes().await;
    device.sends().await;
    // The one it reaches has answered. The other has not, and the device
    // waits.
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    assert!(device.at("reached").heard_since_woke);
    assert!(!device.at("out of reach").heard_since_woke);
    assert_eq!(device.at("reached").holds_latest, Some(true));
    assert_eq!(device.counts("reached").pushes, 0);
    assert!(!holds_at(&relay, &notes, &waiting.id()));
    // Some seconds short of the wait: still nothing.
    device
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS - 10));
    device.passes().await;
    device.sends().await;
    assert_eq!(device.counts("reached").pushes, 0);
    assert!(!holds_at(&relay, &notes, &waiting.id()));
    // At the wait it goes on, with the relay that it reaches.
    device.clock.run_ahead(Duration::from_secs(10));
    device.passes().await;
    assert!(holds_at(&relay, &notes, &waiting.id()));
    assert_eq!(device.has_leave("reached"), Ok(()));
    // The other is still named as not heard from.
    assert!(!device.at("out of reach").heard_since_woke);
    assert_eq!(device.at("out of reach").holds_latest, None);
    assert_eq!(device.status().cannot_go_on, None);
    // It woke once: later passes do not wait again.
    let next = device.writes("notes", "b.md", "written once it was awake");
    device.sends().await;
    assert!(holds_at(&relay, &notes, &next.id()));
}

/// **A device that wakes waits no more for a relay whose dial has failed
/// since the wake began,** once another relay has answered (decision
/// 2026-10-04 §4.6; decision 2026-10-24 (removal), section 8). The relay
/// is down from before the wake: its dial is in flight when the device
/// reaches the other, and the device waits. That dial times out, and the
/// device still waits: it began before the wake. The wake's own dial,
/// owed to the relay, begins and times out, and the device goes on at
/// once, well within the wait, with no time run ahead.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_wakes_goes_on_once_the_dial_to_a_relay_that_is_down_has_failed() {
    let relay = relay_started("reached", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let waiting = device.writes("notes", "a.md", "waiting to be sent");
    let notes = device.channel("notes");
    device.set_up_with("down");
    device.passes().await;
    let reach = device.engine.reach().clone();
    assert!(!reach.dials_at_wake());
    let down = relay_id("down");
    reach.dial_begins(&down);

    // It reaches one, which answers: the dial of the other is in flight,
    // and it may still answer. The device waits.
    device.connects("reached", &relay).await;
    device.sends().await;
    assert!(reach.dials_at_wake(), "the wake has every relay dialled");
    assert!(device.at("reached").heard_since_woke);
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    assert_eq!(device.counts("reached").pushes, 0);

    // The dial from before the wake times out: it says nothing of the
    // wake, and the device waits.
    reach.dial_timed_out(&down);
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    assert_eq!(device.counts("reached").pushes, 0);

    // The wake's dial times out: the wake is over, and the device goes on.
    reach.dial_begins(&down);
    reach.dial_timed_out(&down);
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Ok(()));
    assert!(holds_at(&relay, &notes, &waiting.id()));
    // The other is still named as not heard from.
    assert!(!device.at("down").heard_since_woke);
}

/// **A relay that is slow but may still answer is waited for, up to the
/// wait** (decision 2026-10-24 (removal), section 8): its dial is in
/// flight throughout, or it connected and has not answered a show. A dial
/// that timed out before the wake began says nothing of now, and a dial
/// refused within it, as anyone on the path can have it refused, says
/// nothing either. At the wait the device goes on, as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_wakes_waits_for_a_relay_that_may_still_answer_up_to_the_wait() {
    let relay = relay_started("reached", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let waiting = device.writes("notes", "a.md", "waiting to be sent");
    let notes = device.channel("notes");
    device.set_up_with("slow");
    device.passes().await;
    let reach = device.engine.reach().clone();
    let slow = relay_id("slow");
    // A dial that timed out before the wake.
    reach.dial_begins(&slow);
    reach.dial_timed_out(&slow);
    device.clock.run_ahead(Duration::from_millis(10));

    device.connects("reached", &relay).await;
    device.sends().await;
    assert!(device.at("reached").heard_since_woke);
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    // A dial begun within the wake and refused: still waited for.
    reach.dial_begins(&slow);
    reach.dial_ends(&slow, false);
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    // A dial begun within the wake, in flight short of the wait.
    reach.dial_begins(&slow);
    device
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS - 10));
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    // It connects, and has not answered a show yet: still waited for.
    reach.dial_ends(&slow, true);
    device.clock.run_ahead(Duration::from_secs(9));
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    assert_eq!(device.counts("reached").pushes, 0);
    assert!(!holds_at(&relay, &notes, &waiting.id()));
    // At the wait the device goes on.
    device.clock.run_ahead(Duration::from_secs(1));
    device.passes().await;
    assert_eq!(device.has_leave("reached"), Ok(()));
    assert!(holds_at(&relay, &notes, &waiting.id()));
}

/// **A removal held only by a relay that comes back within the wake is
/// heard before the device acts,** where its dial has not failed since
/// the wake began (decision 2026-10-24 (removal), section 8): its last
/// dial failed before the wake, and the dial that the wake began is in
/// flight as it comes back. The device waits for it, is answered with the
/// change, and applies it before anything goes anywhere.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_held_by_a_relay_that_comes_back_within_the_wake_is_heard_first() {
    let (lacks, has) = (relay_started("lacks", None), relay_started("has", None));
    let (mut maker, mut wakes) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&wakes);
    for device in [&mut maker, &mut wakes] {
        device.holds("notes");
        device.connects("lacks", &lacks).await;
        device.connects("has", &has).await;
    }
    all_pass(&[&maker, &wakes], 3).await;
    let old_notes = maker.channel("notes");

    // The laptop is closed, with an edit that it has not sent; the change
    // is made, and reaches only the second relay.
    wakes.disconnects("lacks");
    wakes.disconnects("has");
    wakes.passes().await;
    let waiting = wakes.writes("notes", "mine.md", "written while it was closed");
    maker.disconnects("lacks");
    let change = maker.changes(&phrase(), &[&maker, &wakes], &[]);
    maker.passes().await;
    assert!(holds_at(&has, &change.channel, &change.id()));
    assert!(!holds_at(&lacks, &change.channel, &change.id()));

    // The second relay's last dial timed out before the laptop wakes.
    let reach = wakes.engine.reach().clone();
    let second = relay_id("has");
    reach.dial_begins(&second);
    reach.dial_timed_out(&second);
    wakes.clock.run_ahead(Duration::from_millis(10));

    // The laptop reaches the first, and the wake dials the second.
    wakes.connects("lacks", &lacks).await;
    wakes.passes().await;
    assert!(reach.dials_at_wake());
    reach.dial_begins(&second);
    wakes.sends().await;
    wakes.passes().await;
    assert!(wakes.at("lacks").heard_since_woke);
    assert_eq!(wakes.has_leave("lacks"), Err(NoLeave::Waking));
    assert!(!holds_at(&lacks, &old_notes, &waiting.id()));

    // The second comes back on that dial, and answers with the change.
    wakes.connects("has", &has).await;
    reach.dial_ends(&second, true);
    wakes.passes().await;
    assert_eq!(wakes.latest().id(), change.id());
    wakes.passes().await;
    for relay in [&lacks, &has] {
        assert!(
            !holds_at(relay, &old_notes, &waiting.id()),
            "{}",
            relay.name
        );
    }
}

/// A machine that slept wakes. Its connections still look open, and its
/// leave is measured by a clock that stood still while it slept. Where
/// the time of day has run ahead of that clock by more than a leave
/// lasts since the pass before, every leave is dropped, and the device
/// asks every relay first, as when it starts: it neither takes nor sends
/// until each has answered, or half a minute has gone by. A clock that
/// simply ran on, however far, wakes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_machine_that_slept_asks_every_relay_first_when_it_wakes() {
    let relay = relay_started("reached", None);
    let unreached = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("reached", &relay).await;
    device
        .connects_to("unreached", unreached.port, unreached.key)
        .await;
    device.passes().await;
    let notes = device.channel("notes");
    for name in ["reached", "unreached"] {
        assert_eq!(device.has_leave(name), Ok(()));
    }

    // Time goes by with the machine awake: both clocks run on together.
    // The leave runs out, and the next pass that sends shows and sends.
    device.clock.run_ahead(Duration::from_secs(3600));
    let first = device.writes("notes", "a.md", "written while it was awake");
    device.sends().await;
    assert!(holds_at(&relay, &notes, &first.id()));
    assert!(device.at("unreached").heard_since_woke);

    // The lid is closed for an hour. One relay answers nothing when it
    // opens: its connection still looks open.
    unreached.says(Say::Reset, Say::Reset);
    device.clock.slept(Duration::from_secs(3600));
    let waiting = device.writes("notes", "b.md", "written before the lid was closed");
    let before = device.counts("reached");
    device.sends().await;
    device.passes().await;
    device.sends().await;
    // It woke: the relay that answers was asked, and nothing was sent to
    // it, since the other has not answered.
    assert_eq!(device.has_leave("reached"), Err(NoLeave::Waking));
    assert!(device.at("reached").heard_since_woke);
    assert!(!device.at("unreached").heard_since_woke);
    let asked = device.counts("reached");
    assert!(asked.whole_shows + asked.short_shows > before.whole_shows + before.short_shows);
    assert_eq!(asked.pushes, before.pushes);
    assert!(!holds_at(&relay, &notes, &waiting.id()));
    // Half a minute on, it goes on with the relay that answers.
    device.clock.run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    device.sends().await;
    assert!(holds_at(&relay, &notes, &waiting.id()));
    assert_eq!(device.has_leave("reached"), Ok(()));
}

// ── Pulling ──────────────────────────────────────────────────────────

/// A second pull starts where the first ended: the device keeps its place
/// at a relay, with the mark of the relay's holding. A relay that dropped
/// the channel and took it again holds it under another mark, and is read
/// from the start.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_second_pull_starts_where_the_first_ended_and_a_new_holding_is_read_from_the_start() {
    let mut relay = relay_started("relay", None);
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    for device in [&mut writer, &mut reader] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    all_pass(&[&writer, &reader], 3).await;
    let notes = writer.channel("notes");

    let first: Vec<CheckedEntry> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| writer.writes("notes", file, "a text"))
        .collect();
    writer.passes().await;
    let before = reader.counts("relay");
    reader.passes().await;
    let (mark, place) = reader.place("relay", &notes);
    assert_eq!(place, 3);
    assert_ne!(mark, [0; 8]);
    assert_eq!(reader.counts("relay").pulled, before.pulled + 3);
    // Nothing new: nothing is handed again.
    reader.passes().await;
    assert_eq!(reader.counts("relay").pulled, before.pulled + 3);

    // Two more are written. The second pull hands those two, and no
    // other.
    for file in ["d.md", "e.md"] {
        writer.writes("notes", file, "a text");
    }
    writer.passes().await;
    reader.passes().await;
    assert_eq!(reader.place("relay", &notes), (mark, 5));
    assert_eq!(reader.counts("relay").pulled, before.pulled + 5);
    let held = reader.holds_of(&notes);
    assert_eq!(held.len(), 5);
    assert!(first.iter().all(|entry| held.contains(&entry.id())));

    // The relay drops the channel: nobody used it for 90 days. (While it
    // is stopped, time goes by for what it holds.)
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        let changed = db
            .execute(
                "UPDATE relay_channels SET used_at = used_at - ?1 WHERE channel_id = ?2",
                rusqlite::params![91 * 24 * 60 * 60, notes.as_slice()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let _stranger = a_stranger_connects(&relay).await;
    wait_for("the unused channel goes", &[&relay], 30, || {
        held_at(&relay, &notes).is_empty().then_some(())
    });

    // The writer proves the channel on its new connection, is answered
    // no, and sends it all again: the relay holds it anew.
    writer.connects("relay", &relay).await;
    writer.passes().await;
    writer.passes().await;
    assert_eq!(held_at(&relay, &notes).len(), 5);
    // The reader's place was in the other holding: it is handed the
    // channel from the start, and keeps its place in the new one.
    reader.connects("relay", &relay).await;
    let before = reader.counts("relay");
    reader.passes().await;
    let (new_mark, place) = reader.place("relay", &notes);
    assert_eq!(place, 5);
    assert_ne!(new_mark, mark);
    assert_eq!(reader.counts("relay").pulled, before.pulled + 5);
    assert_eq!(reader.holds_of(&notes), held);
}

/// Every device of a person's is off for more than 90 days, and the relay
/// drops every channel of theirs, as nobody used them (decision
/// 2026-12-22 (what a relay keeps), rule 1). The first device back sends
/// them again from its own store: the change entry in the phrase's
/// channel, the personal channel, and each name it holds. The other
/// device, back later, reads them from the relay's new holdings, and
/// lacks nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_back_after_the_relay_dropped_all_its_channels_sends_them_again() {
    let mut relay = relay_started("relay", None);
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    for device in [&mut writer, &mut reader] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    for file in ["a.md", "b.md", "c.md"] {
        writer.writes("notes", file, &format!("the text of {file}"));
    }
    all_pass(&[&writer, &reader], 3).await;
    let (notes, personal, change) = (writer.channel("notes"), writer.personal(), writer.latest());
    let ids = |held: Vec<Entry>| -> BTreeSet<[u8; 32]> { held.iter().map(Entry::id).collect() };
    let notes_before = ids(held_at(&relay, &notes));
    assert_eq!(notes_before.len(), 3);
    assert!(!held_at(&relay, &personal).is_empty());
    assert!(holds_at(&relay, &change.channel, &change.id()));
    assert_eq!(reader.holds_of(&notes), notes_before);

    // Both are off for 91 days. (While the relay is stopped, time goes by
    // for every channel it holds.) It drops them all.
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        db.execute(
            "UPDATE relay_channels SET used_at = used_at - ?1",
            [91 * 24 * 60 * 60],
        )
        .unwrap();
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let _stranger = a_stranger_connects(&relay).await;
    wait_for("every channel goes", &[&relay], 30, || {
        (channels_at(&relay) == 0).then_some(())
    });

    // The writer comes back. It proves each channel, is answered no, and
    // sends each again; it shows its change entry, which the relay takes.
    writer.connects("relay", &relay).await;
    all_pass(&[&writer], 3).await;
    assert_eq!(ids(held_at(&relay, &notes)), notes_before);
    assert!(!held_at(&relay, &personal).is_empty());
    assert!(holds_at(&relay, &change.channel, &change.id()));

    // The reader comes back, and reads from the new holdings: it holds
    // what it held, and each text is as it was.
    reader.connects("relay", &relay).await;
    all_pass(&[&reader], 3).await;
    assert_eq!(reader.holds_of(&notes), notes_before);
    for file in ["a.md", "b.md", "c.md"] {
        assert_eq!(
            reader.text("notes", file),
            Some(format!("the text of {file}"))
        );
    }
}

/// What a delete is held for, and a minute.
const PAST_A_DELETES_90_DAYS: u64 = KEYED_TOMBSTONE_RETENTION_DAYS as u64 * 24 * 60 * 60 + 60;

/// Time goes by for the deletes that `relay` holds, while it is stopped,
/// past their 90 days. It sweeps them when it starts.
fn relay_ages_its_deletes(relay: &mut Node) {
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        db.execute(
            "UPDATE entries SET stored_at = stored_at - ?1 WHERE is_delete = 1",
            [PAST_A_DELETES_90_DAYS as i64],
        )
        .unwrap();
    }
    relay.start();
    wait_for("relay healthy again", &[&*relay], 30, || healthy(relay));
}

/// A node that is none of the person's devices connects to `relay`: another
/// node has then agreed what time it is there, and what goes by its age
/// goes (decision 2026-12-23 (forgetting), rule 1).
async fn a_stranger_connects(relay: &Node) -> Device {
    let mut stranger = Device::new("tablet");
    stranger.connects("relay", relay).await;
    stranger
}

/// A channel in use that holds only a delete goes from the relay at the
/// delete's 90 days (decision 2026-12-22 (what a relay keeps), rule 3).
/// The devices proved it there, and are answered that the relay holds
/// nothing of it. Each sends the relay all it holds of it, but first its
/// own sweep takes the deletes it has held for 90 days: a device sweeps
/// once a day, and they would otherwise be sent back, for 90 days more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_does_not_send_back_the_old_deletes_of_a_channel_that_went_from_a_relay() {
    let mut relay = relay_started("relay", None);
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    for device in [&mut writer, &mut reader] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    writer.writes("notes", "gone.md", "a text");
    all_pass(&[&writer, &reader], 3).await;
    writer.deletes("notes", "gone.md");
    all_pass(&[&writer, &reader], 3).await;
    let notes = writer.channel("notes");
    let held = held_at(&relay, &notes);
    assert!(held.len() == 1 && held[0].delete);
    for device in [&writer, &reader] {
        assert_eq!(device.holds_of(&notes).len(), 1);
    }

    relay_ages_its_deletes(&mut relay);
    let _stranger = a_stranger_connects(&relay).await;
    wait_for("the channel goes", &[&relay], 30, || {
        held_at(&relay, &notes).is_empty().then_some(())
    });
    // The devices' 90 days are over too, and neither has swept since.
    for device in [&mut writer, &mut reader] {
        device
            .clock
            .run_ahead(Duration::from_secs(PAST_A_DELETES_90_DAYS + 3600));
        device.connects("relay", &relay).await;
    }
    all_pass(&[&writer, &reader], 3).await;
    assert!(held_at(&relay, &notes).is_empty());
    for device in [&writer, &reader] {
        assert!(device.holds_of(&notes).is_empty());
    }
}

/// A relay that drops a channel while a device's connection lasts answers
/// the device's next pull with the mark of no holding: the device proved
/// the channel there, and the relay holds it no more. The device then
/// knows that nothing it sent is there, and sends it all again, on the
/// same connection and with no proof more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_dropped_a_channel_says_so_and_is_sent_it_again() {
    let relay = relay_started("relay", None);
    let mut writer = Device::new("desktop");
    writer.makes_the_phrase(&phrase());
    writer.holds("notes");
    writer.connects("relay", &relay).await;
    let written: Vec<CheckedEntry> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| writer.writes("notes", file, "a text"))
        .collect();
    writer.passes().await;
    writer.passes().await;
    let notes = writer.channel("notes");
    assert_eq!(held_at(&relay, &notes).len(), 3);
    let (mark, _) = writer.place("relay", &notes);
    assert_ne!(mark, [0; 8]);
    let proofs = writer.counts("relay").proofs;

    // The relay drops the channel, as it does for room or where nobody
    // has used it: here its rows are taken out while it runs.
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        db.busy_timeout(Duration::from_secs(10)).unwrap();
        let entries = db
            .execute(
                "DELETE FROM entries WHERE channel_id = ?1",
                rusqlite::params![notes.as_slice()],
            )
            .unwrap();
        let channels = db
            .execute(
                "DELETE FROM relay_channels WHERE channel_id = ?1",
                rusqlite::params![notes.as_slice()],
            )
            .unwrap();
        assert_eq!((entries, channels), (3, 1));
    }
    assert!(held_at(&relay, &notes).is_empty());

    // The next pass pulls from the place it keeps, is told that there is
    // no holding, and sends the channel again.
    writer.passes().await;
    writer.passes().await;
    let held: BTreeSet<[u8; 32]> = held_at(&relay, &notes).iter().map(Entry::id).collect();
    let all: BTreeSet<[u8; 32]> = written.iter().map(|entry| entry.id()).collect();
    assert_eq!(held, all);
    // It made no proof more: the connection is the one it proved on.
    assert_eq!(writer.counts("relay").proofs, proofs);
    // Its place is in the new holding, under another mark.
    writer.passes().await;
    let (new_mark, place) = writer.place("relay", &notes);
    assert_ne!(new_mark, mark);
    assert_ne!(new_mark, [0; 8]);
    assert_eq!(place, 3);
}

/// A pull goes on only while it gets somewhere. A relay that answers
/// every pull of a channel with a full page of entries that the device
/// holds, under no mark, or under a mark with a place that does not
/// move, is asked for that channel once in a pass, and not ten times.
///
/// Such a pass has not read the channel to its end, and says so: a
/// command that waited for it is not told that everything was fetched
/// (decision 2026-10-04 §7.1, step 1). A pass that read every channel to
/// its end does not say so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_that_gets_nowhere_ends_for_the_pass() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let held: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    let pulls_of_notes = |relay: &StandIn| {
        let of_notes = |one: &WireMessage| matches!(one, WireMessage::EntryPull(pull) if pull.channel == notes);
        relay.requests().iter().filter(|one| of_notes(one)).count()
    };

    // Under no mark: the same page, of what the device holds, whatever
    // place is asked after.
    let page = held.clone();
    relay.pulls(move |pull| EntryPulled {
        entries: if pull.channel == notes {
            page.iter().map(|entry| entry.clone().into()).collect()
        } else {
            Vec::new()
        },
        next: 0,
        mark: [0; 8],
    });
    // The whole passes that the device has ended, and the last of them
    // that ended before it had read every channel to its end.
    let passes = |device: &Device| {
        let own = &device.state.own_channels;
        (own.whole_passes().1, own.last_short_pass())
    };
    assert_eq!(passes(&device), (0, 0));
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 1);
    assert_eq!(passes(&device), (1, 1));
    let pulled = device.counts("relay").pulled;
    assert_eq!(pulled, 3);
    // And once in the next pass.
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 1);

    // Under a mark, with a place that does not move on from the one
    // asked after: once to find the holding, once more from its place,
    // and then no more in that pass.
    let page = held.clone();
    relay.pulls(move |pull| EntryPulled {
        entries: if pull.channel == notes {
            page.iter().map(|entry| entry.clone().into()).collect()
        } else {
            Vec::new()
        },
        next: pull.after,
        mark: [7; 8],
    });
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 2);
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 1);

    // The control: a place that moves on is followed, page after page,
    // to the end of what the relay holds.
    let page = held.clone();
    relay.pulls(move |pull| {
        let after = if pull.mark == [9; 8] {
            pull.after as usize
        } else {
            0
        };
        let entries: Vec<_> = if pull.channel == notes {
            page.iter()
                .skip(after)
                .take(1)
                .map(|entry| entry.clone().into())
                .collect()
        } else {
            Vec::new()
        };
        EntryPulled {
            next: (after + entries.len()) as u64,
            entries,
            mark: [9; 8],
        }
    });
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    let (before, short) = passes(&device);
    assert_eq!(short, before);
    device.passes().await;
    // Three pages of one entry each, and the page of nothing at the end.
    assert_eq!(pulls_of_notes(&relay), 4);
    // That pass read the channel to its end: it is not one that ended
    // early.
    assert_eq!(passes(&device), (before + 1, before));
}

/// A device's pass reads a channel on from the place each page reaches
/// (decision 2026-10-22 (memory), rule 3): from a relay of this version,
/// which hands a device small pages of one entry of the largest size each,
/// a channel of 13 such entries is read in 10 pages in one pass, and to
/// its end in the next. Each page was a small one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_reads_a_channel_of_the_largest_entries_in_small_pages_to_its_end() {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, RELAY_ENTRY_PULL_PAGES};
    let relay = relay_started("relay", None);
    let (mut writer, mut reader) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&reader);
    for device in [&mut writer, &mut reader] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    all_pass(&[&writer, &reader], 3).await;
    let notes = writer.channel("notes");
    let written: BTreeSet<[u8; 32]> = (0..13)
        .map(|n| {
            let file = format!("{n:02}.md");
            let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - file.len());
            writer.writes("notes", &file, &text).id()
        })
        .collect();
    for _ in 0..10 {
        if held_at(&relay, &notes).len() == 13 {
            break;
        }
        writer.passes().await;
    }
    assert_eq!(held_at(&relay, &notes).len(), 13);

    // One pass reads as many pages as a pass reads, one entry each.
    let before = reader.counts("relay");
    reader.passes().await;
    let read = reader.counts("relay");
    assert_eq!(RELAY_ENTRY_PULL_PAGES, 10);
    assert_eq!(read.pulled - before.pulled, 10, "the pages were not small");
    assert_eq!(read.pages - before.pages, 10);
    // The next reads on from where it stopped, to the end.
    reader.passes().await;
    let read = reader.counts("relay");
    assert_eq!(read.pulled - before.pulled, 13);
    assert_eq!(read.pages - before.pages, 13);
    assert_eq!(reader.place("relay", &notes).1, 13);
    assert!(written.is_subset(&reader.holds_of(&notes)));
}

/// What a device takes from one relay in a minute is bounded at what a
/// relay may hand a connection, and is counted for the relay, not for the
/// connection: a relay that hands page after page of the largest entries
/// is pulled from until that much was handed, and then not again in that
/// minute, on that connection or on a new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_takes_from_one_relay_only_so_much_in_a_minute() {
    use cordelia_core::protocol::{
        MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES, PUSH_BYTES_PER_PEER_PER_MINUTE,
    };
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    // Entries of the largest size, by a key that counts: each page holds
    // new ones, and the place moves on, without end.
    let secret = device.name_secret("notes");
    let author = NodeIdentity::from_seed(*device.state.identity.seed()).unwrap();
    let largest = move |n: u64| -> Vec<u8> {
        let name = format!("{n}.md");
        let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
        let entry = sealed(&author, &secret, 1, &name, Value::Text(text));
        assert_eq!(entry.content.len(), MAX_ITEM_BYTES);
        entry.to_wire()
    };
    const A_PAGE: u64 = 13;
    relay.pulls(move |pull| {
        if pull.channel != notes {
            return EntryPulled {
                entries: Vec::new(),
                next: pull.after,
                mark: pull.mark,
            };
        }
        let after = if pull.mark == [5; 8] { pull.after } else { 0 };
        EntryPulled {
            entries: (after..after + A_PAGE).map(|n| largest(n).into()).collect(),
            next: after + A_PAGE,
            mark: [5; 8],
        }
    });
    device.connects_to("relay", relay.port, relay.key).await;
    let pulls_of_notes = |relay: &StandIn| {
        let of_notes = |one: &WireMessage| matches!(one, WireMessage::EntryPull(pull) if pull.channel == notes);
        relay.requests().iter().filter(|one| of_notes(one)).count() as u64
    };

    device.passes().await;
    // It pulled until the relay had handed it what a relay may hand a
    // connection in a minute, and one page that took it over.
    let a_page = A_PAGE * entry_cost(MAX_ITEM_BYTES);
    let most = PUSH_BYTES_PER_PEER_PER_MINUTE / a_page + 1;
    let first = pulls_of_notes(&relay);
    assert_eq!(first, most);
    assert!(most < 10, "fewer than a pass would otherwise ask");
    assert_eq!(device.counts("relay").pulled, most * A_PAGE);
    // Not again in that minute: on this connection, or on a new one.
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 0);
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.passes().await;
    assert_eq!(pulls_of_notes(&relay), 0);
    assert_eq!(device.has_leave("relay"), Ok(()));
}

/// **A device takes from one relay in a minute no more than the relay
/// hands: what a relay may hand a connection, less the room it keeps for
/// the answer to a show** (decision 2026-10-17 §3.1, §3.2). A relay that
/// hands one entry of the largest size in a page is pulled from until
/// what is left of the minute, beside that room, holds no other: so many
/// pages as the relay would hand, and not one that it would refuse. A
/// read of a channel of a generation that was left waits there, and goes
/// on in the next minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_takes_from_a_relay_no_page_from_the_room_kept_for_a_show() {
    use cordelia_core::protocol::{
        MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES, PUSH_BYTES_PER_PEER_PER_MINUTE,
        SHOW_ANSWER_ROOM_BYTES,
    };
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let secret = device.name_secret("notes");
    let author = NodeIdentity::from_seed(*device.state.identity.seed()).unwrap();
    let largest = move |n: u64| -> Vec<u8> {
        let name = format!("{n}.md");
        let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
        let entry = sealed(&author, &secret, 1, &name, Value::Text(text));
        assert_eq!(entry.content.len(), MAX_ITEM_BYTES);
        entry.to_wire()
    };
    relay.pulls(move |pull| {
        if pull.channel != notes {
            return EntryPulled {
                entries: Vec::new(),
                next: pull.after,
                mark: pull.mark,
            };
        }
        let after = if pull.mark == [5; 8] { pull.after } else { 0 };
        EntryPulled {
            entries: vec![largest(after).into()],
            next: after + 1,
            mark: [5; 8],
        }
    });
    device.connects_to("relay", relay.port, relay.key).await;
    let pulls_of_notes = |relay: &StandIn| {
        let of_notes = |one: &WireMessage| matches!(one, WireMessage::EntryPull(pull) if pull.channel == notes);
        relay.requests().iter().filter(|one| of_notes(one)).count() as u64
    };
    // As many as a relay hands in a minute: 30 of the largest.
    let hands =
        (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES) / entry_cost(MAX_ITEM_BYTES);
    assert_eq!(hands, 30);
    // A pass pulls so many pages of a channel: pass after pass, until a
    // pass pulls nothing.
    let mut pulled = 0;
    loop {
        device.passes().await;
        match pulls_of_notes(&relay) {
            0 => break,
            more => pulled += more,
        }
    }
    assert_eq!(pulled, hands);
    assert_eq!(device.counts("relay").pulled, hands);
}

/// A key channel is read as one entry from its start, and no more
/// (decision 2026-12-16 (post-quantum seals), rules 7 and 8): a key that
/// fills its own channel at a relay with entries of the largest size, and
/// writes no `kem` there, costs a device that wants its ML-KEM key one pull
/// of one entry, not page after page, so that what the shared pass takes
/// of a relay leaves the device's own channels their room (decision
/// 2026-10-10 §8.4). Read and found with nothing, it is not read again at
/// the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_channel_full_of_junk_costs_one_small_read() {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES};
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    // A key of a member who fills its key channel with what is no key.
    let filler = NodeIdentity::from_seed([0x6a; 32]).unwrap();
    let key = filler.public_key();
    let secret = cordelia_crypto::key_channel::secret(&key).unwrap();
    let channel = cordelia_crypto::key_channel::id(&key).unwrap();
    let junk: Vec<Vec<u8>> = (0..40)
        .map(|n| {
            let name = format!("junk/{n:02}");
            let value = Value::Other(vec![0x6a; MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len() - 8]);
            sealed(&filler, &secret, 1, &name, value).to_wire()
        })
        .collect();
    // The relay hands that channel as a relay of this version would: from
    // the place asked, at most the entries asked for.
    relay.pulls(move |pull| {
        if pull.channel != channel {
            return EntryPulled {
                entries: Vec::new(),
                next: pull.after,
                mark: pull.mark,
            };
        }
        let from = match pull.mark == [7; 8] {
            true => pull.after as usize,
            false => 0,
        };
        let page: Vec<Vec<u8>> = junk
            .iter()
            .skip(from)
            .take(pull.limit as usize)
            .cloned()
            .collect();
        EntryPulled {
            next: (from + page.len()) as u64,
            entries: page.into_iter().map(Into::into).collect(),
            mark: [7; 8],
        }
    });
    cordelia_storage::kem_keys::ask(&device.db(), &key, false, device.now()).unwrap();
    // Asked for at each relay, as a key typed at `add-device`.
    let each = cordelia_api::kem::AskAt::EachRelay;
    let typed = &device.state.own_channels;
    typed.kem_typed(key, each, device.now());
    device.connects_to("relay", relay.port, relay.key).await;
    let pulls_of_it = |requests: Vec<WireMessage>| -> Vec<EntryPull> {
        requests
            .into_iter()
            .filter_map(|request| match request {
                WireMessage::EntryPull(pull) if pull.channel == channel => Some(pull),
                _ => None,
            })
            .collect()
    };

    device.passes().await;
    let pulls = pulls_of_it(relay.requests());
    assert_eq!(pulls.len(), 1, "{pulls:?}");
    assert_eq!((pulls[0].after, pulls[0].limit), (0, 1));
    // What the relay handed in the minute: that one entry, and no more.
    let (taken, _) = device.engine.in_the_last_minute("relay");
    assert!(taken > 0 && taken <= entry_cost(MAX_ITEM_BYTES), "{taken}");
    assert_eq!(cordelia_api::kem::held(&device.db(), &key).unwrap(), None);
    // Found with nothing, it waits its turn to be read again.
    device.passes().await;
    assert!(pulls_of_it(relay.requests()).is_empty());
}

/// The key channel of `key` (decision 2026-12-16 (post-quantum seals), rule
/// 7), whose ID anyone who knows the key can work out.
fn key_channel_of(key: &[u8; 32]) -> [u8; 32] {
    cordelia_crypto::key_channel::id(key).unwrap()
}

/// Every channel that the requests which reached `relay` name, since this,
/// or what it saw, was last asked.
fn named_at(relay: &StandIn) -> BTreeSet<[u8; 32]> {
    relay.requests().iter().flat_map(channels_named).collect()
}

/// A device set up with two relays, each by its key: `team`, and `other`.
/// It follows a phrase of its own.
async fn at_two_relays(team: &StandIn, other: &StandIn) -> Device {
    let mut device = Device::with_a_network("laptop");
    device.makes_the_phrase(&phrase());
    // Sync is on: a device whose sync is off uses no shared channel.
    meta::set(&device.db(), meta::SYNC_CLAUDE_DIR, "/nowhere").unwrap();
    for (name, relay) in [("team", team), ("other", other)] {
        device.connects_to(name, relay.port, relay.key).await;
        device.relay_mut(name).key = Some(relay.key);
    }
    let known = device.relays.iter().map(Relay::id).collect();
    device.state.own_channels.set_up_as(known);
    device
}

/// A relay that a channel does not name learns nothing of who is in it
/// (decision 2026-10-10 §8.4 and §10; decision 2026-12-16 (post-quantum
/// seals), rule 7). The device uses two relays. A shared channel lives at
/// the team's alone, where Bob wrote; a repository's list, whose channel
/// line names the team's relay alone, lists Carol. The device wants the
/// ML-KEM key of each, and asks for a share from Carol: every such question
/// goes to the team's relay, and the other is asked nothing that names Bob,
/// Carol or either channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_outside_a_channel_is_asked_nothing_of_who_is_in_it() {
    use cordelia_api::members::ChannelLine;
    use cordelia_api::sharing::{New, OwnRelay, filed, make_new};
    use cordelia_crypto::bech32::encode_public_key;
    use cordelia_crypto::shared::{Anew, anew_name};
    use cordelia_storage::{follows, kem_keys};

    let (team, other) = (StandIn::started().await, StandIn::started().await);
    let device = at_two_relays(&team, &other).await;
    let now = device.now();
    let bob = NodeIdentity::from_seed([0x0b; 32]).unwrap();
    let carol = NodeIdentity::from_seed([0x0c; 32]).unwrap().public_key();

    // The shared channel, at the team's relay, with what Bob wrote there.
    let new = New {
        name: "review".into(),
        relays: vec![OwnRelay {
            name: "team".into(),
            key: team.key,
        }],
    };
    make_new(&device.db(), &device.state.identity, &new, now).unwrap();
    let filing = filed(&device.db()).unwrap().remove(0);
    let bobs = sealed(
        &bob,
        &filing.card.secret().unwrap(),
        1,
        &anew_name(&bob.public_key()).unwrap(),
        Value::Other(Anew::Empty.to_value().unwrap()),
    );
    let bobs = bobs.check().unwrap();
    take(&device.db(), &device.state.identity, &bobs, now).unwrap();

    // The list: this device, and Carol, whose share the device looks for
    // and whose key it wants, as after a read of it.
    let listed = [0x77; 32];
    let line = ChannelLine {
        channel: listed,
        relays: vec![team.key],
        without: Vec::new(),
    };
    let list = format!(
        "{}\n{} laptop\n{} carol\n",
        line.to_line().unwrap(),
        encode_public_key(&device.key()).unwrap(),
        encode_public_key(&carol).unwrap(),
    );
    let repository = "example.org/team/project";
    follows::follow(&device.db(), repository, "origin", "/nowhere", now).unwrap();
    let read = follows::LastRead {
        commit: "c".repeat(40),
        at: now,
        from_clone: true,
    };
    follows::read_done(&device.db(), repository, &read, list.as_bytes(), None).unwrap();
    follows::type_key(&device.db(), repository, &carol, now).unwrap();
    kem_keys::ask_at_a_list_read(&device.db(), &carol, now).unwrap();

    // The first pass finds that it wants Bob's key; those after ask for it.
    let (mut at_team, mut at_other) = (BTreeSet::new(), BTreeSet::new());
    for _ in 0..3 {
        device.passes().await;
        at_team.extend(named_at(&team));
        at_other.extend(named_at(&other));
    }
    let (pair, _) = cordelia_api::shared_pass::share_pair(&device.state.identity, &carol).unwrap();
    for (what, channel) in [
        ("the shared channel", filing.channel),
        ("Bob's key channel", key_channel_of(&bob.public_key())),
        ("Carol's key channel", key_channel_of(&carol)),
        ("the share pair channel with Carol", pair),
    ] {
        assert!(at_team.contains(&channel), "the team's relay: {what}");
        assert!(!at_other.contains(&channel), "the other relay: {what}");
    }
    assert!(!at_other.contains(&listed));
    // Its control: the other relay was asked for the device's own channels.
    assert!(at_other.contains(&device.personal()));
}

/// A list whose channel lives at a relay that is out of reach takes no place
/// among the keys that a pass asks for, so it holds up no other list's
/// (decision 2026-11-06 (joining), rule 4.4): the first list names 40 keys,
/// more than a pass asks for, at a relay the device is not connected to;
/// Carol, whom the second names, is asked for at the team's relay all the
/// same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_whose_relay_is_out_of_reach_holds_up_no_other() {
    use cordelia_api::members::ChannelLine;
    use cordelia_core::protocol::MEMBERS_ASKED_PER_PASS;
    use cordelia_crypto::bech32::encode_public_key;
    use cordelia_storage::follows;

    let (team, other) = (StandIn::started().await, StandIn::started().await);
    let mut device = at_two_relays(&team, &other).await;
    device.disconnects("other");
    let now = device.now();
    let many: Vec<[u8; 32]> = (1..=40u8)
        .map(|n| NodeIdentity::from_seed([n; 32]).unwrap().public_key())
        .collect();
    assert!(many.len() > MEMBERS_ASKED_PER_PASS);
    let carol = NodeIdentity::from_seed([0xcc; 32]).unwrap().public_key();
    for (repository, relay, channel, keys) in [
        ("example.org/a/first", other.key, [0x71; 32], many),
        ("example.org/b/second", team.key, [0x72; 32], vec![carol]),
    ] {
        let line = ChannelLine {
            channel,
            relays: vec![relay],
            without: Vec::new(),
        };
        let own = encode_public_key(&device.key()).unwrap();
        let mut list = format!("{}\n{own} laptop\n", line.to_line().unwrap());
        for (k, key) in keys.iter().enumerate() {
            list.push_str(&format!("{} m{k}\n", encode_public_key(key).unwrap()));
        }
        follows::follow(&device.db(), repository, "origin", "/nowhere", now).unwrap();
        let read = follows::LastRead {
            commit: "c".repeat(40),
            at: now,
            from_clone: true,
        };
        follows::read_done(&device.db(), repository, &read, list.as_bytes(), None).unwrap();
        for key in &keys {
            follows::type_key(&device.db(), repository, key, now).unwrap();
        }
    }
    // The first pass learns which relays it knows by their keys.
    for _ in 0..2 {
        device.passes().await;
    }
    let (pair, _) = cordelia_api::shared_pass::share_pair(&device.state.identity, &carol).unwrap();
    assert!(named_at(&team).contains(&pair));
}

/// A key typed at `share` is another person's, and is asked for at the
/// relays of the channel that is handed over, and at no other; one typed at
/// `add-device` comes to be the person's own, and is asked for at each relay
/// (decision 2026-12-16 (post-quantum seals), rule 7).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_typed_to_share_is_asked_for_where_its_channel_lives() {
    use cordelia_api::kem::{AskAt, ask};

    let (team, other) = (StandIn::started().await, StandIn::started().await);
    let device = at_two_relays(&team, &other).await;
    let now = device.now();
    let [bob, phone] =
        [0x0b, 0x0f].map(|seed| NodeIdentity::from_seed([seed; 32]).unwrap().public_key());
    for (key, at) in [
        (bob, AskAt::These(vec![team.key])),
        (phone, AskAt::EachRelay),
    ] {
        device.state.own_channels.kem_typed(key, at, now);
        ask(&device.db(), &key, now).unwrap();
    }
    for _ in 0..2 {
        device.passes().await;
    }
    let (at_team, at_other) = (named_at(&team), named_at(&other));
    assert!(at_team.contains(&key_channel_of(&bob)));
    assert!(!at_other.contains(&key_channel_of(&bob)));
    for named in [&at_team, &at_other] {
        assert!(named.contains(&key_channel_of(&phone)));
    }
}

/// Of a key typed at `accept --channel`, no relay is asked anything that
/// names it (decision 2026-12-16 (post-quantum seals), rule 9): whoever
/// takes a share seals nothing, so it wants no ML-KEM key. Which relays the
/// channel lives at is not known yet, so each of the device's own is asked
/// for the share, in a channel whose ID only the two devices can work out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_key_typed_to_accept_a_channel_is_named_to_no_relay() {
    use actix_web::{HttpResponse, body, test::TestRequest, web};
    use cordelia_api::sharing_routes::{AcceptRequest, accept};

    let (one, two) = (StandIn::started().await, StandIn::started().await);
    let device = at_two_relays(&one, &two).await;
    // From the first pass on, the device knows its relays by their keys.
    device.passes().await;
    let key = NodeIdentity::from_seed([0x0d; 32]).unwrap().public_key();
    let state = web::Data::from(device.state.clone());
    let asks = |said_yes_to: Option<String>| {
        let request = TestRequest::post().to_http_request();
        let body = AcceptRequest {
            key: cordelia_crypto::bech32::encode_public_key(&key).unwrap(),
            name: "review".into(),
            look: said_yes_to.is_none(),
            said_yes_to,
        };
        accept(request, state.clone(), web::Json(body))
    };
    let read = |answer: HttpResponse| async {
        let read = body::to_bytes(answer.into_body()).await.unwrap();
        serde_json::from_slice::<serde_json::Value>(&read).unwrap()
    };
    // The command, as it asks for its yes and then with it, while the node
    // makes its passes.
    let (looked, ()) = tokio::join!(asks(None), async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        device.passes().await;
    });
    let yes = read(looked.unwrap()).await["asks"]
        .as_str()
        .map(String::from);
    if yes.is_some() {
        read(asks(yes).await.unwrap()).await;
        device.passes().await;
    }
    let (pair, _) = cordelia_api::shared_pass::share_pair(&device.state.identity, &key).unwrap();
    for relay in [&one, &two] {
        let named = named_at(relay);
        assert!(!named.contains(&key_channel_of(&key)));
        assert!(named.contains(&pair));
    }
}

/// One of two relays that answers slowly holds back no share that the
/// other has (decision 2026-10-10 §3.3). Bob typed five keys whose devices
/// shared nothing, and then Alice's. The relay he lists first answers no
/// question about any of them, each of which waits as long as a stream
/// does. In one asking it has SHARES_ASK_MAX_SECS in all, over every key,
/// and is then passed over: Alice's channel is taken from the other relay
/// well before the slow one would have been asked for every key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_answers_slowly_holds_back_no_share_that_another_has() {
    use cordelia_api::sharing::{ShareTo, TypeFor, filed, make_share, type_for_a_channel};

    let honest = relay_started("relay", None);
    let slow = StandIn::started().await;
    let (mut alice, mut bob) = (Device::new("alice"), Device::new("bob"));
    alice.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
    alice.reads_the_kem_key_of(&bob);
    alice.syncs(true);
    alice.connects("honest", &honest).await;
    alice.knows_key_of("honest");
    bob.makes_the_phrase(&phrase());
    bob.syncs(true);
    bob.connects_to("slow", slow.port, slow.key).await;
    bob.knows_key_of("slow");
    bob.connects("honest", &honest).await;
    bob.knows_key_of("honest");
    // The first passes learn which relays each knows by their keys.
    all_pass(&[&alice, &bob], 2).await;

    let (channel, _) = alice.files_shared("review", &[key_of(&honest)]);
    let to = ShareTo {
        filing: filed(&alice.db()).unwrap().remove(0),
        key: bob.key(),
    };
    let now = alice.now();
    make_share(&alice.db(), &alice.state.identity, &[], &to, false, now).unwrap();
    all_pass(&[&alice], 2).await;

    let strangers = (1..=5u8).map(|n| NodeIdentity::from_seed([n; 32]).unwrap().public_key());
    let mut asked: BTreeSet<[u8; 32]> = BTreeSet::new();
    for (n, key) in strangers.chain([alice.key()]).enumerate() {
        let typed = TypeFor {
            key,
            name: format!("channel-{n}"),
        };
        type_for_a_channel(&bob.db(), &typed, bob.now() + n as i64 - 5).unwrap();
        let pair = cordelia_api::shared_pass::share_pair(&bob.state.identity, &key);
        asked.insert(pair.unwrap().0);
    }
    slow.requests();
    slow.hook({
        let asked = asked.clone();
        move |request| match request {
            WireMessage::ChannelProve(prove) if asked.contains(&prove.channel) => {
                Some(Say::Nothing)
            }
            _ => None,
        }
    });
    let began = std::time::Instant::now();
    bob.passes().await;
    let took = began.elapsed();
    let filed: Vec<[u8; 32]> = bob.filed_as("channel-5");
    assert_eq!(filed, [channel], "the share was not taken");
    assert!(took < Duration::from_secs(45), "taken after {took:?}");
    let named: Vec<[u8; 32]> = slow.requests().iter().flat_map(channels_named).collect();
    let of_them = named.iter().filter(|channel| asked.contains(*channel));
    assert_eq!(of_them.count(), 3, "the slow relay was not passed over");
}

/// An entry that is sealed by `author` in the channel whose secret is
/// `secret`: for what a test writes with a key that is no device's here.
fn sealed(author: &NodeIdentity, secret: &[u8; 32], rev: u64, name: &str, value: Value) -> Entry {
    let inside = Inside {
        name: name.to_string(),
        value,
        chain: Some(Vec::new()),
    };
    Entry::seal(secret, author, rev, &inside).unwrap()
}

/// The entry in which the key `adder` adds the key of `new`, in the
/// personal channel of `under`, under the statement it has applied.
fn record_by(under: &Device, adder: &NodeIdentity, new: &NodeIdentity, label: &str) -> Entry {
    let statement = held(&under.db()).unwrap().unwrap().statement.statement;
    let device = Listed::new(new.public_key(), label).unwrap();
    let record = Addition::under(&statement, device, adder.public_key(), 1)
        .unwrap()
        .sign(adder)
        .unwrap();
    let name = cordelia_api::person::added_name(&new.public_key()).unwrap();
    let value = Value::Other(record.to_bytes().unwrap());
    sealed(adder, &under.personal_secret(), 1, &name, value)
}

/// Push `pushed` to the relay that `through` calls `relay`, on its
/// connection, as whoever holds an entry may.
async fn pushed_by_hand(through: &Device, relay: &str, pushed: &[&Entry]) -> Vec<PushAnswer> {
    let link = through.link(relay);
    let shown = through.latest();
    through
        .engine
        .leave()
        .show(&link, &shown, false, true)
        .await
        .unwrap();
    let request = WireMessage::EntryPush(EntryPush {
        entries: pushed.iter().map(|entry| entry.to_wire().into()).collect(),
    });
    let answered = through
        .opens(
            &link,
            &request,
            |answer| match answer {
                WireMessage::EntryPushed(pushed) => pushed.answers,
                other => panic!("not an answer to a push: {other:?}"),
            },
            |_, answers| answers,
        )
        .await;
    answered.unwrap()
}

/// A record of an addition that arrives after entries of the new device:
/// every channel is read again from the start, and the entries are held.
/// A device that was handed the record first holds the same. And the same
/// where a key comes to may add: what the key that it had added wrote is
/// read again, and held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_record_that_arrives_after_a_devices_entries_has_them_read_again_and_held() {
    let relay = relay_started("relay", None);
    let [adder, early, mut late] = three_in_step(&relay).await;
    let (personal, notes) = (adder.personal(), adder.channel("notes"));
    let stored = [PushAnswer::Stored];

    // The adder adds a fourth device, which holds the name and writes.
    // What it wrote reaches the relay before the record of its addition
    // does: the adder is closed.
    let mut fourth = Device::new("phone");
    adder.adds(&fourth);
    fourth.holds("notes");
    let by_fourth = fourth.writes("notes", "a.md", "by the device that was added");
    fourth.connects("relay", &relay).await;
    fourth.passes().await;
    fourth.passes().await;
    assert!(holds_at(&relay, &notes, &by_fourth.id()));

    // One device reads now: what the fourth wrote is refused, since its
    // key does not count yet, and the device's place moves past it.
    late.disconnects("relay");
    early.passes().await;
    assert!(!early.holds_of(&notes).contains(&by_fourth.id()));
    let (mark, place) = early.place("relay", &notes);
    assert_eq!(place, held_at(&relay, &notes).len() as u64);

    // The record arrives. That device reads it, the key comes to count,
    // and every channel is read again from the start: it holds what the
    // fourth wrote, in that same pass.
    adder.passes().await;
    early.passes().await;
    assert!(early.holds_of(&notes).contains(&by_fourth.id()));
    assert_eq!(early.place("relay", &notes), (mark, place));
    assert_eq!(
        early.text("notes", "a.md").as_deref(),
        Some("by the device that was added")
    );

    // A key that the fourth device adds counts, and may not add: the
    // fourth was added since the statement. It adds another all the same,
    // which writes a file. Each is written by hand here, with keys that
    // are no device's.
    let (eighth, ninth) = (
        NodeIdentity::generate().unwrap(),
        NodeIdentity::generate().unwrap(),
    );
    let fourth_adds = record_by(&adder, &fourth.state.identity, &eighth, "eighth");
    let eighth_adds = record_by(&adder, &eighth, &ninth, "ninth");
    let by_ninth = sealed(
        &ninth,
        &adder.name_secret("notes"),
        1,
        "b.md",
        Value::Text("by a key that a key added which might not".into()),
    );
    assert_eq!(
        pushed_by_hand(&fourth, "relay", &[&fourth_adds, &eighth_adds, &by_ninth]).await,
        [PushAnswer::Stored; 3]
    );
    early.passes().await;
    assert!(early.holds_of(&personal).contains(&eighth_adds.id()));
    assert!(!early.holds_of(&notes).contains(&by_ninth.id()));
    // A device of the statement adds the eighth too: it may add from now
    // on. The record that it had signed comes to count, and everything is
    // read again: what the ninth wrote is held.
    let lets_add = record_by(&adder, &adder.state.identity, &eighth, "eighth");
    assert_eq!(pushed_by_hand(&adder, "relay", &[&lets_add]).await, stored);
    early.passes().await;
    assert!(early.holds_of(&notes).contains(&by_ninth.id()));
    assert_eq!(
        early.text("notes", "b.md").as_deref(),
        Some("by a key that a key added which might not")
    );

    // The device that was closed is opened now, with everything at the
    // relay: it reads the records before the name, and holds the same.
    late.connects("relay", &relay).await;
    late.passes().await;
    late.passes().await;
    early.passes().await;
    assert_eq!(late.holds_of(&notes), early.holds_of(&notes));
    let at_the_relay: BTreeSet<[u8; 32]> = held_at(&relay, &personal)
        .iter()
        .map(|entry| entry.id())
        .collect();
    for device in [&early, &late] {
        assert!(device.holds_of(&personal).is_superset(&at_the_relay));
    }
    assert_eq!(late.holds_of(&notes).len(), held_at(&relay, &notes).len());
}

// ── Sending ──────────────────────────────────────────────────────────

/// An entry that is pushed to one relay reaches a second relay, which is
/// not listed with the first, through a device that is connected to
/// both. It is not sent back to the relay it came from, and not sent
/// twice to a relay that answered that it holds it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_reaches_a_second_relay_through_a_device_that_is_connected_to_both() {
    let (first, second) = (relay_started("first", None), relay_started("second", None));
    let (mut writer, mut between) = (Device::new("desktop"), Device::new("laptop"));
    writer.makes_the_phrase(&phrase());
    writer.adds(&between);
    for device in [&writer, &between] {
        device.holds("notes");
    }
    writer.connects("first", &first).await;
    between.connects("first", &first).await;
    between.connects("second", &second).await;
    all_pass(&[&writer, &between], 3).await;
    let notes = writer.channel("notes");
    assert!(held_at(&second, &notes).is_empty());

    let entry = writer.writes("notes", "a.md", "written at the first relay");
    writer.passes().await;
    assert!(holds_at(&first, &notes, &entry.id()));
    assert!(!holds_at(&second, &notes, &entry.id()));

    // The device between them takes it from the first, and sends it to
    // the second: with the pass that takes it, or with the next, since a
    // pass goes to its relays side by side.
    let before = (between.counts("first"), between.counts("second"));
    between.passes().await;
    between.sends().await;
    assert!(holds_at(&second, &notes, &entry.id()));
    let after = (between.counts("first"), between.counts("second"));
    assert_eq!(after.0.pulled, before.0.pulled + 1);
    assert_eq!(after.1.pushed, before.1.pushed + 1);
    // Not back to the relay it came from.
    assert_eq!(after.0.pushed, before.0.pushed);

    // Pass after pass, it is sent to neither again.
    for _ in 0..3 {
        between.passes().await;
        between.sends().await;
    }
    let later = (between.counts("first"), between.counts("second"));
    assert_eq!(
        (later.0.pushed, later.1.pushed),
        (after.0.pushed, after.1.pushed)
    );
    assert_eq!(later.0.pulled, after.0.pulled);
    // The second relay holds one entry of that slot, as the writer made
    // it.
    let held = held_at(&second, &notes);
    assert_eq!(held.len(), 1);
    assert_eq!(held[0].author, writer.key());
}

/// What a relay refused for room is said as what it is (decision
/// 2026-10-19 §2, rule 6), in the lines that `cordelia devices` prints
/// (the look's). The relay has room for the change entry and the
/// device's `applied/` word, and for nothing more. In one pass it refuses
/// the device's new word in the personal channel, and the words for the
/// personal channel are said. In a later pass, while that word waits to
/// be sent again, it refuses an entry of a name's channel, and the words
/// for that channel are said. Neither says "a new channel". This is a
/// full relay; a channel at its cap is answered the same on the wire.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relays_refusal_for_room_is_said_as_what_it_is() {
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.writes_its_kem_key();
    let cost = |entry: &Entry| entry_cost(entry.content.len());
    let personal = device.personal();
    let applied: u64 = entries::channel_entries_after(&device.db(), &personal, 0, 100)
        .unwrap()
        .iter()
        .map(|held| cost(&held.entry))
        .sum();
    // The change entry's slot is counted at room for two heads
    // (decision 2026-10-24 (removal), rule 15).
    // And its ML-KEM key in its key channel.
    let relay = relay_started(
        "relay",
        Some(2 * cost(&device.latest()) + applied + kem_cost()),
    );
    device.says_it_syncs("lab");
    device.connects("relay", &relay).await;
    // What `cordelia devices` says of the relay.
    let said = |device: &Device| -> String {
        let look = cordelia_api::look::look(
            &device.db(),
            &device.state.identity,
            &device.status(),
            device.now(),
        )
        .unwrap();
        let of_relay: Vec<&String> = look
            .says
            .iter()
            .filter(|line| line.contains("no room"))
            .collect();
        let [line] = of_relay.as_slice() else {
            panic!("{:?}", look.says);
        };
        (*line).clone()
    };

    // One pass: the personal channel's new word is refused.
    device.passes().await;
    let no_room = device.at("relay").no_room.expect("the refusal is kept");
    assert_eq!(no_room.of, RefusedOf::Personal);
    assert!(!no_room.over_allowance);
    let line = said(&device);
    assert!(
        line.starts_with("relay had no room for what you sent at "),
        "{line}"
    );
    assert!(
        line.ends_with(": the relay is full, or what your devices keep there is."),
        "{line}"
    );
    assert!(!line.contains("a new channel"), "{line}");

    // A later pass, while that word waits: an entry of a name's channel
    // is refused, and is the refusal kept.
    device.holds("notes");
    let refused = device.writes("notes", "a.md", "no room for this");
    device.passes().await;
    assert!(!holds_at(&relay, &device.channel("notes"), &refused.id()));
    let no_room = device.at("relay").no_room.expect("the refusal is kept");
    assert_eq!(no_room.of, RefusedOf::Name("notes".into()));
    let line = said(&device);
    assert!(
        line.starts_with("relay had no room for what you sent at "),
        "{line}"
    );
    assert!(
        line.ends_with(
            ": the relay is full, or your memory of notes there is as large as a relay keeps."
        ),
        "{line}"
    );
    assert!(!line.contains("a new channel"), "{line}");
}

/// A relay with no room for an entry: the entry is kept, and sent again
/// later, a little later each time, and the refusal is in what a status
/// reads. What the relay did take is not sent again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_that_a_relay_has_no_room_for_is_kept_and_sent_again_later() {
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let fits = device.writes("notes", "a.md", "this one fits");
    let does_not = device.writes("notes", "b.md", "and this one does not");
    let notes = device.channel("notes");
    // The relay has room for the change entry, the device's word that it
    // applied it, and one entry of the name: and for no more.
    device.writes_its_kem_key();
    device.writes_its_kem_key();
    let cost = |entry: &Entry| entry_cost(entry.content.len());
    let personal = device.personal();
    let personal: u64 = entries::channel_entries_after(&device.db(), &personal, 0, 100)
        .unwrap()
        .iter()
        .map(|held| cost(&held.entry))
        .sum();
    // The change entry's slot is counted at room for two heads
    // (decision 2026-10-24 (removal), rule 15).
    // And its ML-KEM key in its key channel.
    let room = 2 * cost(&device.latest()) + personal + cost(&fits) + kem_cost();
    let relay = relay_started("relay", Some(room));
    device.connects("relay", &relay).await;

    let at = device.now();
    device.passes().await;
    assert!(holds_at(&relay, &notes, &fits.id()));
    assert!(!holds_at(&relay, &notes, &does_not.id()));
    // The show was taken: the refusal is of an entry, and for room.
    let status = device.at("relay");
    assert_eq!(status.holds_latest, Some(true));
    let no_room = status.no_room.expect("the refusal is kept for the status");
    assert_eq!(no_room.of, RefusedOf::Name("notes".into()));
    assert!(!no_room.over_allowance);
    assert!((at..at + 5).contains(&no_room.at));
    // Its word that it has sent what it carried is written by that pass
    // (decision 2026-10-04 §8), over its word in the personal channel,
    // and goes now: what is counted below is of the notes alone.
    device.sends().await;
    let first = device.counts("relay");

    // It is left for a while: nothing is sent at once, by either pass.
    device.passes().await;
    device.sends().await;
    assert_eq!(device.counts("relay").pushes, first.pushes);
    // Four seconds on it is sent again: that entry, and not the one that
    // the relay holds.
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    let second = device.counts("relay");
    assert_eq!(
        (second.pushes, second.pushed),
        (first.pushes + 1, first.pushed + 1)
    );
    assert!(!holds_at(&relay, &notes, &does_not.id()));
    // And then after eight: not after four.
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    assert_eq!(device.counts("relay").pushes, second.pushes);
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    assert_eq!(device.counts("relay").pushes, second.pushes + 1);
    // The device still holds it, and the status still says why it waits.
    assert!(device.holds_of(&notes).contains(&does_not.id()));
    assert!(device.at("relay").no_room.is_some());
    assert_eq!(held_at(&relay, &notes).len(), 1);
}

/// A device goes on past what a relay refuses for room (decision
/// 2026-10-04 §16). A relay at its cap has no room for an entry: what
/// follows that entry is still offered, at once, and the entry is not
/// sent again while its wait lasts. A delete behind it reaches the
/// relay, which makes room, and the refused entry then fits. An entry
/// that is refused while the wait lasts does not make the wait longer.
/// Nothing that the relay holds is sent twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_behind_an_entry_that_found_no_room_reaches_the_relay_and_the_entry_then_fits() {
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let large = device.writes("notes", "a.md", &"a".repeat(8000));
    let refused = device.writes("notes", "b.md", &"b".repeat(3000));
    let notes = device.channel("notes");
    // The relay has room for the change entry, what the personal channel
    // holds, and the large entry: and for no entry more.
    device.writes_its_kem_key();
    device.writes_its_kem_key();
    device.writes_its_kem_key();
    let cost = |entry: &Entry| entry_cost(entry.content.len());
    let personal = device.personal();
    let personal: u64 = entries::channel_entries_after(&device.db(), &personal, 0, 100)
        .unwrap()
        .iter()
        .map(|held| cost(&held.entry))
        .sum();
    let slack = 512;
    // The change entry's slot is counted at room for two heads
    // (decision 2026-10-24 (removal), rule 15).
    // And its ML-KEM key in its key channel.
    let room = 2 * cost(&device.latest()) + personal + cost(&large) + slack + kem_cost();
    let relay = relay_started("relay", Some(room));
    device.connects("relay", &relay).await;

    device.passes().await;
    assert!(holds_at(&relay, &notes, &large.id()));
    assert!(!holds_at(&relay, &notes, &refused.id()));
    assert!(device.at("relay").no_room.is_some());
    // Its word that it has sent what it carried is written by that pass
    // (decision 2026-10-04 §8), over its word in the personal channel,
    // and goes now: what is counted below is of the notes alone.
    device.sends().await;
    let first = device.counts("relay");

    // What is written behind the refused entry is offered at once, and
    // alone: the relay has no room for it either.
    let behind = device.writes("notes", "c.md", &"c".repeat(500));
    device.sends().await;
    let second = device.counts("relay");
    assert_eq!(
        (second.pushes, second.pushed),
        (first.pushes + 1, first.pushed + 1),
        "what follows a refused entry is offered, and the refused one is not sent while it waits"
    );
    assert!(!holds_at(&relay, &notes, &behind.id()));

    // A delete of the large entry, behind both: it reaches the relay
    // while they wait, and the relay holds it over the large one.
    let delete = device.deletes("notes", "a.md");
    assert!(
        cost(&delete) + cost(&refused) + cost(&behind) <= cost(&large) + slack,
        "the delete makes room for both"
    );
    device.sends().await;
    let third = device.counts("relay");
    assert_eq!(
        (third.pushes, third.pushed),
        (second.pushes + 1, second.pushed + 1)
    );
    assert!(holds_at(&relay, &notes, &delete.id()));
    assert!(!holds_at(&relay, &notes, &large.id()));
    assert!(!holds_at(&relay, &notes, &refused.id()));
    // Nothing more goes while the wait lasts.
    device.sends().await;
    device.passes().await;
    assert_eq!(device.counts("relay").pushes, third.pushes);

    // Four seconds after the first refusal both are sent again, and
    // fit: the second refusal, which came while the wait lasted, did not
    // make it longer.
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    let fourth = device.counts("relay");
    assert_eq!(
        (fourth.pushes, fourth.pushed),
        (third.pushes + 1, third.pushed + 2)
    );
    let held: BTreeSet<[u8; 32]> = held_at(&relay, &notes).iter().map(Entry::id).collect();
    assert_eq!(
        held,
        BTreeSet::from([delete.id(), refused.id(), behind.id()])
    );
    // And nothing is sent after that, at once or once any wait is over:
    // nothing waits.
    device.sends().await;
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.sends().await;
    device.passes().await;
    assert_eq!(device.counts("relay").pushes, fourth.pushes);
    assert_eq!(held_at(&relay, &notes).len(), 3);
}

/// The first whole read of a name's channel since the start wakes the sync cycle: what a folder
/// has to publish waits for that (decision 2026-10-04 §2.3). A later pass wakes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_read_of_a_name_since_the_start_wakes_the_sync_cycle() {
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("relay", &relay).await;
    device.state.own_channels.set_up_with(1);
    let state = device.state.clone();
    let is_woken = || async {
        let woken = state.sync_control.woken();
        tokio::time::timeout(Duration::from_millis(100), woken)
            .await
            .is_ok()
    };
    is_woken().await;
    for first in [true, false] {
        device.passes().await;
        assert_eq!(is_woken().await, first);
    }
}

/// A relay that will not begin a channel, because the device's address
/// is over its allowance of new channels there, is sent nothing of that
/// channel until a wait has gone by: nothing that follows makes room for
/// it. It is then sent the channel from where it stopped, and the wait
/// doubles while it refuses. The other channels go on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_channel_that_a_relay_will_not_begin_is_left_whole_until_the_wait_has_gone_by() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let written = [
        device.writes("notes", "a.md", "one"),
        device.writes("notes", "b.md", "two"),
    ];
    let notes = device.channel("notes");
    // What the stand-in says of an entry of the name's channel: that it
    // will not begin the channel, until the test says that it takes it,
    // and that it has no room where the test says so.
    const TAKES: u64 = 1;
    const NO_ROOM: u64 = 2;
    let says = Arc::new(AtomicU64::new(0));
    let said = says.clone();
    relay.pushes(move |entry| match entry.channel == notes {
        true => match said.load(Ordering::SeqCst) {
            TAKES => PushAnswer::Stored,
            NO_ROOM => PushAnswer::Refused(EntryRefused::NoRoom),
            _ => PushAnswer::Refused(EntryRefused::OverLimit),
        },
        false => PushAnswer::Stored,
    });
    device.connects_to("relay", relay.port, relay.key).await;
    // What was pushed of the name's channel, by what each entry is named
    // by, one list for each push.
    let pushed_of_notes = |relay: &StandIn| -> Vec<Vec<[u8; 32]>> {
        relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(
                    push.entries
                        .iter()
                        .map(|entry| Entry::from_wire(entry).unwrap())
                        .filter(|entry| entry.channel == notes)
                        .map(|entry| entry.id())
                        .collect::<Vec<_>>(),
                ),
                _ => None,
            })
            .filter(|ids| !ids.is_empty())
            .collect()
    };
    let both = vec![written[0].id(), written[1].id()];

    device.passes().await;
    assert_eq!(pushed_of_notes(&relay), std::slice::from_ref(&both));
    let no_room = device.at("relay").no_room.expect("the refusal is kept");
    assert!(no_room.over_allowance);
    assert_eq!(no_room.of, RefusedOf::Name("notes".into()));

    // While the wait lasts nothing of the channel goes, what is written
    // meanwhile among it.
    let third = device.writes("notes", "c.md", "three");
    device.sends().await;
    device.passes().await;
    assert!(pushed_of_notes(&relay).is_empty());
    // After four seconds, all of it from where it stopped: nothing was
    // passed by.
    let all = vec![written[0].id(), written[1].id(), third.id()];
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    assert_eq!(pushed_of_notes(&relay), std::slice::from_ref(&all));
    // Refused again: then after eight, and not after four.
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    assert!(pushed_of_notes(&relay).is_empty());
    device.clock.run_ahead(Duration::from_secs(4));
    says.store(TAKES, Ordering::SeqCst);
    device.sends().await;
    assert_eq!(pushed_of_notes(&relay), [all]);
    // The relay took it: there is nothing more, and what is written next
    // goes at once.
    device.sends().await;
    assert!(pushed_of_notes(&relay).is_empty());
    let fourth = device.writes("notes", "d.md", "four");
    device.sends().await;
    assert_eq!(pushed_of_notes(&relay), [vec![fourth.id()]]);

    // Nothing waited there any more, so no wait was kept: the next
    // refusal is the first again, and what it refused is sent after
    // four seconds, and not after the sixteen that a third would give.
    says.store(NO_ROOM, Ordering::SeqCst);
    let fifth = device.writes("notes", "e.md", "five");
    device.sends().await;
    assert_eq!(pushed_of_notes(&relay), [vec![fifth.id()]]);
    device.sends().await;
    assert!(pushed_of_notes(&relay).is_empty());
    device.clock.run_ahead(Duration::from_secs(4));
    device.sends().await;
    assert_eq!(pushed_of_notes(&relay), [vec![fifth.id()]]);
}

/// A relay that holds another entry from a device in a slot, at the
/// revision of the one it is pushed, says so, and does not say "held":
/// the device signed two at one revision, as one that was put back from
/// a copy does. The device sends that entry there no more, and what a
/// status reads says that an entry of its own is at that relay in
/// another form. Its next edit goes above both, and is stored.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_holds_another_entry_at_that_revision_says_so_and_is_sent_it_no_more() {
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("relay", &relay).await;
    device.passes().await;
    // Its word that it has sent what it carried is written by that pass
    // (decision 2026-10-04 §8), and goes now: what is counted below is
    // of the notes alone.
    device.sends().await;
    assert_eq!(device.at("relay").another_form, 0);

    // The device writes a file. Before it is sent, the relay comes to
    // hold another entry that the device's key signed in that slot at
    // that revision, with another text.
    let own = device.writes("notes", "a.md", "what the device holds");
    let other = sealed(
        &device.state.identity,
        &device.name_secret("notes"),
        own.rev,
        "a.md",
        Value::Text("what an earlier copy of it held".into()),
    );
    assert_eq!((other.slot, other.author), (own.slot, own.author));
    assert_ne!(other.id(), own.id());
    assert_eq!(
        pushed_by_hand(&device, "relay", &[&other]).await,
        [PushAnswer::Stored]
    );
    // Pushed by hand, the device's own is answered as that: another is
    // held there. And the very entry that is held is answered "held".
    let notes = device.channel("notes");
    let own_entry = own.clone().into_entry();
    assert_eq!(
        pushed_by_hand(&device, "relay", &[&own_entry, &other]).await,
        [PushAnswer::Another, PushAnswer::Held]
    );

    // The device's pass sends its own, is told the same, and says so
    // where a status reads it. The relay holds the other, and not this
    // one.
    let before = device.counts("relay");
    device.passes().await;
    let after = device.counts("relay");
    assert_eq!(after.pushed, before.pushed + 1);
    assert_eq!(device.at("relay").another_form, 1);
    assert!(holds_at(&relay, &notes, &other.id()));
    assert!(!holds_at(&relay, &notes, &own.id()));
    // It is sent no more, by either pass.
    device.passes().await;
    device.sends().await;
    assert_eq!(device.counts("relay").pushed, after.pushed);
    assert_eq!(device.at("relay").another_form, 1);

    // The next edit goes above both, and is stored.
    let next = device.writes("notes", "a.md", "the next edit");
    assert!(next.rev > own.rev);
    device.sends().await;
    assert!(holds_at(&relay, &notes, &next.id()));
    assert!(!holds_at(&relay, &notes, &other.id()));
    // And nothing of the device's own is at the relay in another form
    // any more: what a status says is counted from what the store
    // holds, and the entry that was there in another form is replaced
    // (decision 2026-10-04 §16).
    device.passes().await;
    assert_eq!(device.at("relay").another_form, 0);
}

/// A device proves the key of each channel of its own once on a
/// connection, and that of each name that its personal channel lists and
/// that it does not hold. Again on a new connection, and again after a
/// day on one that lasts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_is_made_once_for_a_connection_again_on_a_new_one_and_again_after_a_day() {
    assert_eq!(CHANNEL_PROOF_AGAIN_SECS, 24 * 60 * 60);
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    // Its personal channel lists a name that it does not hold.
    let word = sealed(
        &device.state.identity,
        &device.personal_secret(),
        1,
        "name/work",
        Value::Text(String::new()),
    );
    let word = word.check().unwrap();
    take(&device.db(), &device.state.identity, &word, device.now()).unwrap();
    device.connects("relay", &relay).await;

    // The personal channel, the name it holds, the names of secrets, and
    // the name that is listed: four proofs, once.
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 4);
    for _ in 0..3 {
        device.passes().await;
        device.sends().await;
    }
    assert_eq!(device.counts("relay").proofs, 4);
    // The relay holds the two channels that the device wrote in, and was
    // handed nothing of the name that is listed.
    assert!(!held_at(&relay, &device.personal()).is_empty());
    assert!(held_at(&relay, &device.channel("work")).is_empty());

    // A minute short of a day: none. At a day: each again.
    device
        .clock
        .run_ahead(Duration::from_secs(CHANNEL_PROOF_AGAIN_SECS - 60));
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 4);
    device.clock.run_ahead(Duration::from_secs(60));
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 8);
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 8);

    // A new connection: each again, at once.
    device.connects("relay", &relay).await;
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 12);
    device.passes().await;
    assert_eq!(device.counts("relay").proofs, 12);
}

// ── What the adder of a device owes ──────────────────────────────────

/// A hand-over goes from the store of the device that made it two hours
/// after it was made, on the node's timer. A delete is written over it
/// and over each of its parts (decision 2026-12-16 (post-quantum seals),
/// rule 16) and pushed, and the relay then holds the deletes, and the
/// hand-over and its parts no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_over_is_dropped_after_two_hours_and_the_relay_then_holds_a_delete() {
    assert_eq!(HAND_OVER_KEPT_SECS, 2 * 60 * 60);
    let relay = relay_started("relay", None);
    let (mut adder, new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    let now = adder.now();
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        now,
    );
    let hand_over = added.unwrap().hand_over;
    let pair = hand_over.channel;
    adder.connects("relay", &relay).await;

    // The hand-over is sent, and the relay holds it, and the parts of the
    // change entry beside it (decision 2026-12-16 (post-quantum seals),
    // rule 16).
    let parts = cordelia_core::protocol::HAND_OVER_PARTS;
    let of_the_slot = |held: &[Entry]| -> Vec<Entry> {
        held.iter()
            .filter(|entry| entry.slot == hand_over.slot)
            .cloned()
            .collect()
    };
    adder.passes().await;
    let held = held_at(&relay, &pair);
    assert_eq!(held.len(), 1 + parts);
    let held = of_the_slot(&held);
    assert_eq!(held.len(), 1);
    assert_eq!((held[0].id(), held[0].delete), (hand_over.id(), false));
    // A minute short of two hours it is still in the device's store.
    adder
        .clock
        .run_ahead(Duration::from_secs(HAND_OVER_KEPT_SECS as u64 - 60));
    adder.passes().await;
    assert!(adder.holds_of(&pair).contains(&hand_over.id()));
    assert_eq!(of_the_slot(&held_at(&relay, &pair))[0].id(), hand_over.id());

    // At two hours the pass drops it, writes the deletes over it and its
    // parts, and pushes them.
    adder.clock.run_ahead(Duration::from_secs(60));
    adder.passes().await;
    assert!(!adder.holds_of(&pair).contains(&hand_over.id()));
    let held = held_at(&relay, &pair);
    assert_eq!(held.len(), 1 + parts);
    for entry in &held {
        assert_eq!(
            (entry.author, entry.rev, entry.delete),
            (adder.key(), hand_over.rev + 1, true)
        );
    }
    let held = of_the_slot(&held);
    assert_eq!(held.len(), 1, "the relay holds one entry of the slot");
    // What the device keeps of the hand-over is its revision.
    let kept = held_rows::handed_over(&adder.db(), &new.key()).unwrap();
    let kept = kept.unwrap();
    assert_eq!((kept.rev, kept.held), (hand_over.rev, false));
    // The delete is sent once.
    let sent = adder.counts("relay").pushed;
    for _ in 0..2 {
        adder.passes().await;
    }
    assert_eq!(adder.counts("relay").pushed, sent);
    // They went to every relay that was sent the hand-over: nothing is
    // kept of the pair channel at any relay after the next pass, and the
    // deletes stay in the store, above the hand-over and its parts.
    let (relay_key, personal) = (key_of(&relay), adder.personal());
    let db = adder.db();
    assert!(!kept_rows::keeps_any_anywhere(&db, &pair).unwrap());
    let stored = entries::channel_entries_after(&db, &pair, 0, 10).unwrap();
    assert_eq!(stored.len(), 1 + parts);
    assert!(stored.iter().all(|held| held.entry.delete));
    // What is kept of the device's own channels there stays.
    assert!(kept_rows::keeps_any(&db, &relay_key, &personal).unwrap());
}

/// What a device keeps of a relay that it is set up with no longer is
/// forgotten at the next whole pass in which every relay it is set up
/// with is connected, and not while one of them is out of reach: a
/// relay's key is known while it is connected. What it keeps in memory
/// goes with it: set up with that relay again, it is sent everything
/// from the start, at once, and not after the wait that a refusal there
/// had begun.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_kept_of_a_relay_that_is_set_up_no_longer_is_forgotten() {
    let (stays, goes) = (StandIn::started().await, StandIn::started().await);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let written = device.writes("notes", "a.md", "one");
    let (notes, personal) = (device.channel("notes"), device.personal());
    // The relay that will go does not begin the name's channel: nothing
    // of that channel is sent there until a wait has gone by.
    let begins = Arc::new(AtomicBool::new(false));
    let begun = begins.clone();
    goes.pushes(
        move |entry| match entry.channel == notes && !begun.load(Ordering::SeqCst) {
            true => PushAnswer::Refused(EntryRefused::OverLimit),
            false => PushAnswer::Stored,
        },
    );
    // What was pushed of the name's channel to the relay that goes.
    let pushed_of_notes = |goes: &StandIn| -> Vec<[u8; 32]> {
        goes.requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|entry| Entry::from_wire(&entry).unwrap())
            .filter(|entry| entry.channel == notes)
            .map(|entry| entry.id())
            .collect()
    };
    let keeps = |device: &Device, relay: &[u8; 32]| {
        kept_rows::keeps_any(&device.db(), relay, &personal).unwrap()
    };
    device.connects_to("stays", stays.port, stays.key).await;
    device.connects_to("goes", goes.port, goes.key).await;
    device.passes().await;
    assert!(keeps(&device, &stays.key) && keeps(&device, &goes.key));
    assert_eq!(pushed_of_notes(&goes), [written.id()]);
    // The wait lasts: nothing of the channel goes there.
    device.passes().await;
    assert!(pushed_of_notes(&goes).is_empty());

    // A pass is given the relays whose names resolved, which may be
    // fewer than the device is set up with. One that is not among them
    // is not taken for one that went: nothing is forgotten.
    let link = device.link("goes");
    device.relays.retain(|relay| relay.name != "goes");
    device.passes().await;
    assert!(keeps(&device, &goes.key));
    device.relays.push(Relay {
        name: "goes".into(),
        key: None,
        link: Some(link),
    });

    // Set up with it no longer, and the relay that stays is out of
    // reach: nothing is forgotten, since which relays the device is set
    // up with is not known by their keys.
    device.sets_up_no_longer("goes");
    device.disconnects("stays");
    device.passes().await;
    assert!(keeps(&device, &goes.key));
    // The pass that sends forgets nothing either.
    device.connects_to("stays", stays.port, stays.key).await;
    device.sends().await;
    assert!(keeps(&device, &goes.key));
    // The whole pass, with every relay connected: what was kept of the
    // one that went is forgotten, and of the one that stays, kept.
    device.passes().await;
    assert!(!keeps(&device, &goes.key));
    assert!(keeps(&device, &stays.key));

    // Set up with it again: it is sent everything from the start, and
    // the name's channel at once. The wait that its refusal had begun
    // went with the rest.
    begins.store(true, Ordering::SeqCst);
    device.connects_to("goes", goes.port, goes.key).await;
    device.passes().await;
    assert_eq!(pushed_of_notes(&goes), [written.id()]);
    assert!(keeps(&device, &goes.key));
}

// ── The pair channel of a key typed at `accept` ──────────────────────

/// The row of §5.1 that `on` stands in, by its name.
fn row_of(on: &Device) -> &'static str {
    let stands = cordelia_api::leaving::among(&on.db(), &on.state.identity).unwrap();
    cordelia_api::adding::Row::of(stands)
        .expect("a device that takes a key")
        .name()
}

/// The key of `of`, as `on` keeps it typed now, in the row it stands in.
fn types(on: &Device, of: &Device) -> TypedKey {
    // The row is read first: the database is held for one thing at a time.
    let row = row_of(on);
    acts::type_key(&on.db(), &of.key(), row, on.now()).unwrap();
    acts::typed_key(&on.db(), &of.key()).unwrap().unwrap()
}

/// Ask the relay that `device` calls `relay` for what the device of the
/// key `typed` hands over, through the one door for that.
async fn asks_for_hand_over(
    device: &Device,
    relay: &str,
    typed: &TypedKey,
) -> Result<PairRead, Refused> {
    let link = device.link(relay);
    let leave = device.engine.leave();
    leave.pair(&device.state, &link, typed, |_| false).await
}

/// One channel is read without leave: the pair channel of a key typed at
/// `accept`, within its hour (decision 2026-10-04 §4.6, §5.1). A device
/// that follows no phrase has no leave anywhere, and nothing to show: its
/// whole pass asks its relay for what the device of the typed key hands
/// over, and it is accepted. The key is then spent, nothing of the pair
/// channel is in the device's store, and no place is kept in it. The pass
/// that sends asks for no hand-over.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_typed_keys_pair_channel_is_read_without_leave_and_its_hand_over_accepted() {
    let relay = relay_started("relay", None);
    let (mut adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        adder.now(),
    );
    let pair = added.unwrap().hand_over.channel;
    adder.connects("relay", &relay).await;
    adder.passes().await;
    // The hand-over, and the parts of the change entry beside it (decision
    // 2026-12-16 (post-quantum seals), rule 16).
    let parts = cordelia_core::protocol::HAND_OVER_PARTS;
    assert_eq!(held_at(&relay, &pair).len(), 1 + parts);

    // The new device follows no phrase: it has no leave, and no channel
    // of its own.
    new.connects("relay", &relay).await;
    new.passes().await;
    assert_eq!(new.stands(), Stands::NoPhrase);
    assert!(new.has_leave("relay").is_err());
    assert_eq!(new.counts("relay"), Counts::default());

    // A person types the key. The pass that sends asks for nothing.
    let typed = types(&new, &adder);
    new.sends().await;
    assert_eq!(new.stands(), Stands::NoPhrase);
    // The whole pass asks, and what the relay holds is accepted: the
    // device follows the phrase, and has applied its statement. That is
    // a change of settings, counted before the work and once it is done.
    let counted = new.state.sync_control.generation();
    new.passes().await;
    assert_eq!(new.stands(), Stands::Applied);
    assert_eq!(new.latest().id(), adder.latest().id());
    assert_eq!(new.state.sync_control.generation(), counted + 2);
    // The key is spent, and reads nothing more.
    let kept = acts::typed_key(&new.db(), &adder.key()).unwrap().unwrap();
    assert!(kept.taken_at.is_some());
    assert!(kept.said.unwrap().contains("this device joined"));
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::NotNow)
    );
    // Nothing of the pair channel is in its store, and it keeps no
    // place in it: what came through the door went to `accept`, and
    // nowhere else.
    assert!(new.holds_of(&pair).is_empty());
    assert!(!kept_rows::keeps_any_anywhere(&new.db(), &pair).unwrap());
    // A whole pass is counted as it begins and as it ends.
    let (begun, ended) = new.state.own_channels.whole_passes();
    assert_eq!((begun, ended), (2, 2));
    new.sends().await;
    assert_eq!(new.state.own_channels.whole_passes(), (2, 2));
}

/// The hour of a typed key is judged by the node's clock, the one a test
/// sets (decision 2026-10-04 §6, decision 2026-10-09 §13): set to the end
/// of that hour, the key reads nothing, and nothing is asked of the
/// relay; set a second before it, the hand-over is read and taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_hour_of_a_typed_key_is_judged_by_the_nodes_clock() {
    let relay = relay_started("relay", None);
    let (mut adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        adder.now(),
    );
    added.unwrap();
    adder.connects("relay", &relay).await;
    adder.passes().await;
    new.connects("relay", &relay).await;
    let typed = types(&new, &adder);
    let an_hour = cordelia_core::protocol::PAIR_KEY_TYPED_SECS;

    new.state
        .sync_control
        .set_now(Some(typed.typed_at + an_hour));
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::NotNow)
    );
    assert_eq!(new.stands(), Stands::NoPhrase);

    new.state
        .sync_control
        .set_now(Some(typed.typed_at + an_hour - 1));
    assert_ne!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::NotNow)
    );
    assert_eq!(new.stands(), Stands::Applied);
}

/// A hand-over that is read from a pair channel and is not taken is no
/// change of settings (decision 2026-10-04 §4.2): nothing is counted, and
/// no sync cycle is stopped for it. Here the key was typed while the
/// device followed no phrase, and the device has made a phrase of its own
/// since: the yes was for another row, and the hand-over is refused.
///
/// Typed again where the device stands, the hand-over is taken, and that
/// is a change. The device is moved: it has left the phrase it had made,
/// and keeps no note of which relays had handed the channels it held, so
/// that a folder's first cycle in a channel it comes to waits until the
/// channel was fetched (§6).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_over_is_a_change_of_settings_only_where_it_is_taken() {
    let relay = relay_started("relay", None);
    let (mut adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        adder.now(),
    );
    added.unwrap();
    adder.connects("relay", &relay).await;
    adder.passes().await;

    let typed = types(&new, &adder);
    new.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
    let its_own = new.latest().id();
    new.connects("relay", &relay).await;
    let counted = new.state.sync_control.generation();
    let read = asks_for_hand_over(&new, "relay", &typed).await;
    let Ok(PairRead::Read(read)) = read else {
        panic!("{read:?}");
    };
    assert!(
        matches!(read.as_slice(), [Accepted::Refused(_)]),
        "{read:?}"
    );
    assert_eq!(new.latest().id(), its_own);
    assert_eq!(new.state.sync_control.generation(), counted);

    new.state.own_channels.set_up_with(1);
    let channel = [8u8; 32];
    let noted = std::time::Instant::now();
    new.state
        .own_channels
        .fetched_from(&channel, "relay", noted);
    assert!(new.state.own_channels.first_fetch_done(&channel, noted));
    let typed = types(&new, &adder);
    let read = asks_for_hand_over(&new, "relay", &typed).await;
    let Ok(PairRead::Read(read)) = read else {
        panic!("{read:?}");
    };
    assert!(matches!(read.as_slice(), [Accepted::Moved(_)]), "{read:?}");
    assert_eq!(new.latest().id(), adder.latest().id());
    assert_eq!(new.state.sync_control.generation(), counted + 2);
    assert!(!new.state.own_channels.first_fetch_done(&channel, noted));
}

/// A move at `cordelia accept` waits for the sync cycle's turn, and the
/// device is closed while it waits (decision 2026-10-24 (removal), rules 5
/// and 9). The laptop follows its own change, which lists the tablet. The
/// desktop, apart from it, removes the tablet and adds the laptop again by
/// a hand-over. Accepted, the hand-over's change is clear and counts the
/// laptop by its record: the laptop moves to it. The removed key and the
/// close commit first, so that while a cycle holds its turn the laptop
/// stands closed, and seals nothing under the change it leaves; once the
/// turn ends it has moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_at_accept_waits_for_the_cycle_with_the_device_closed() {
    let relay = relay_started("relay", None);
    let (mut desktop, mut laptop, tablet) = (
        Device::new("desktop"),
        Device::new("laptop"),
        Device::new("tablet"),
    );
    desktop.makes_the_phrase(&phrase());
    desktop.adds(&laptop);
    desktop.adds(&tablet);
    // Apart: the laptop's change lists the tablet; the desktop's removes
    // it, and lists the desktop alone. The desktop adds the laptop again.
    laptop.changes(&phrase(), &[&laptop, &desktop, &tablet], &[]);
    let removal = desktop.changes(&phrase(), &[&desktop], &[&tablet]);
    let now = desktop.now();
    add_device(
        &desktop.db(),
        &desktop.state.identity,
        &laptop.key(),
        "laptop",
        now,
    )
    .unwrap();
    desktop.connects("relay", &relay).await;
    desktop.passes().await;

    laptop.connects("relay", &relay).await;
    let typed = types(&laptop, &desktop);
    assert_eq!(laptop.stands(), Stands::Applied);
    let counted = laptop.state.sync_control.generation();
    // A cycle holds its turn while the hand-over is read.
    let turn = laptop.state.history.turn();
    let handle = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        let reading = scope.spawn(|| handle.block_on(asks_for_hand_over(&laptop, "relay", &typed)));
        // The move asks for its change of settings, and waits for the turn.
        let waited = std::time::Instant::now();
        while laptop.state.sync_control.generation() == counted {
            assert!(waited.elapsed() < Duration::from_secs(30), "no move asked");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(laptop.stands(), Stands::Stopped(State::Fork));
        let removed = cordelia_storage::person::removed_keys(&laptop.db()).unwrap();
        assert!(removed.contains(&tablet.key()));
        drop(turn);
        let read = reading.join().unwrap();
        let Ok(PairRead::Read(read)) = read else {
            panic!("{read:?}");
        };
        assert!(
            matches!(read.as_slice(), [Accepted::Applied(_)]),
            "{read:?}"
        );
    });
    assert_eq!(laptop.stands(), Stands::Applied);
    assert_eq!(laptop.latest().id(), removal.id());
}

/// A move in the pass waits for the sync cycle's turn, and the device is
/// closed while it waits (decision 2026-10-24 (removal), rules 5 and 9):
/// the pass holds the move back, so the head and its removed keys commit
/// at once with the device closed, and only the move waits. The laptop
/// follows its own change, which lists the tablet; the relay holds the
/// desktop's, made apart, which removes the tablet and lists the laptop.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_in_the_pass_waits_for_the_cycle_with_the_device_closed() {
    let relay = relay_started("relay", None);
    let (mut desktop, mut laptop, tablet) = (
        Device::new("desktop"),
        Device::new("laptop"),
        Device::new("tablet"),
    );
    desktop.makes_the_phrase(&phrase());
    desktop.adds(&laptop);
    desktop.adds(&tablet);
    laptop.changes(&phrase(), &[&laptop, &desktop, &tablet], &[]);
    let removal = desktop.changes(&phrase(), &[&desktop, &laptop], &[&tablet]);
    desktop.connects("relay", &relay).await;
    desktop.passes().await;
    assert!(holds_at(&relay, &removal.channel, &removal.id()));

    laptop.connects("relay", &relay).await;
    assert_eq!(laptop.stands(), Stands::Applied);
    let counted = laptop.state.sync_control.generation();
    // A cycle holds its turn while the laptop passes.
    let turn = laptop.state.history.turn();
    let handle = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        let passing = scope.spawn(|| handle.block_on(laptop.passes()));
        let waited = std::time::Instant::now();
        while laptop.state.sync_control.generation() == counted {
            assert!(waited.elapsed() < Duration::from_secs(30), "no move asked");
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(laptop.stands(), Stands::Stopped(State::Fork));
        let removed = cordelia_storage::person::removed_keys(&laptop.db()).unwrap();
        assert!(removed.contains(&tablet.key()));
        drop(turn);
        passing.join().unwrap();
    });
    assert_eq!(laptop.stands(), Stands::Applied);
    assert_eq!(laptop.latest().id(), removal.id());
}

/// The door for a typed key can do nothing else. It asks the relay
/// nothing for a key that the device does not keep as typed, or whose
/// hour has gone. For one it keeps, it proves the pair channel of that
/// key and this device, and pulls that channel's pages from the start,
/// and makes no other request. Of what comes back, only an entry of that channel
/// that the typed key signed is given to `accept`: anything else is
/// dropped, and nothing is stored. What it asks is counted with what
/// the device asks of a relay in a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_door_for_a_typed_key_proves_and_pulls_that_keys_pair_channel_and_nothing_else() {
    let relay = StandIn::started().await;
    let (adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    let now = adder.now();
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        now,
    );
    let added = added.unwrap();
    let hand_over = added.hand_over.clone();
    let pair_secret = derive::pair_secret(&new.state.identity, &adder.key()).unwrap();
    let pair = derive::channel_id(&pair_secret).unwrap();
    assert_eq!(hand_over.channel, pair);
    new.connects_to("relay", relay.port, relay.key).await;
    relay.requests();
    let stored = |device: &Device| -> i64 {
        let db = device.db();
        db.query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap()
    };

    // A key that the device does not keep as typed: nothing is asked.
    let not_typed = TypedKey {
        key: adder.key(),
        typed_at: new.now(),
        taken_at: None,
        said: None,
        stood: "no_phrase".into(),
    };
    assert_eq!(
        asks_for_hand_over(&new, "relay", &not_typed).await,
        Ok(PairRead::NotNow)
    );
    // A key that was typed an hour ago, and one typed at another time
    // than the device keeps it: nothing either.
    let an_hour = cordelia_core::protocol::PAIR_KEY_TYPED_SECS;
    let row = row_of(&new);
    acts::type_key(&new.db(), &adder.key(), row, new.now() - an_hour).unwrap();
    let old = acts::typed_key(&new.db(), &adder.key()).unwrap().unwrap();
    assert_eq!(
        asks_for_hand_over(&new, "relay", &old).await,
        Ok(PairRead::NotNow)
    );
    let typed = types(&new, &adder);
    let typed_before = TypedKey {
        typed_at: typed.typed_at - 5,
        ..typed.clone()
    };
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed_before).await,
        Ok(PairRead::NotNow)
    );
    // And another key than the one it keeps, though it is said to have
    // been typed at that very time.
    let another = TypedKey {
        key: Device::new("tablet").key(),
        ..typed.clone()
    };
    assert_eq!(
        asks_for_hand_over(&new, "relay", &another).await,
        Ok(PairRead::NotNow)
    );
    assert!(relay.requests().is_empty());

    // A key it keeps: the proof, of the pair channel and of no other.
    // The relay does not hold the channel, and is asked no more.
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::NotHeld)
    );
    let asked = relay.requests();
    assert_eq!(asked.len(), 1);
    assert!(
        matches!(&asked[0], WireMessage::ChannelProve(prove) if prove.channel == pair),
        "{asked:?}"
    );

    // The relay holds it, and hands a page: an entry of another channel
    // that the typed key signed, an entry of the pair channel that
    // another key signed, and bytes that are no entry. None is given to
    // `accept`, and none is stored.
    relay.holds_what_is_proved(true);
    let elsewhere = sealed(
        &adder.state.identity,
        &adder.personal_secret(),
        7,
        "hand-over",
        Value::Text("not here".into()),
    );
    let by_another = sealed(
        &new.state.identity,
        &pair_secret,
        9,
        "hand-over",
        Value::Text("not by the typed key".into()),
    );
    let handed = Arc::new(Mutex::new(vec![
        elsewhere.to_wire(),
        by_another.to_wire(),
        vec![1, 2, 3],
    ]));
    let hands = handed.clone();
    // All of it on the first page, and nothing after it.
    relay.pulls(move |pull| {
        let handed = hands.lock().unwrap();
        match pull.after {
            0 => EntryPulled {
                entries: handed.iter().map(|bytes| bytes.clone().into()).collect(),
                next: handed.len() as u64,
                mark: [3; 8],
            },
            after => EntryPulled {
                entries: Vec::new(),
                next: after,
                mark: [3; 8],
            },
        }
    });
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::Read(Vec::new()))
    );
    // The proof, the first page from the start, and the next from the
    // place the first reached, which says there is no more.
    let asked = relay.requests();
    assert_eq!(asked.len(), 3, "{asked:?}");
    assert!(matches!(&asked[0], WireMessage::ChannelProve(prove) if prove.channel == pair));
    match &asked[1] {
        WireMessage::EntryPull(pull) => {
            assert_eq!((pull.channel, pull.after), (pair, 0));
            assert_eq!(pull.mark, [0u8; 8], "from the start, under no mark");
        }
        other => panic!("not a pull: {other:?}"),
    }
    match &asked[2] {
        WireMessage::EntryPull(pull) => {
            assert_eq!((pull.channel, pull.mark, pull.after), (pair, [3; 8], 3));
        }
        other => panic!("not a pull: {other:?}"),
    }
    assert_eq!(new.stands(), Stands::NoPhrase);
    assert_eq!(stored(&new), 0);
    let kept = acts::typed_key(&new.db(), &adder.key()).unwrap().unwrap();
    assert_eq!((kept.taken_at, kept.said), (None, None));

    // The hand-over, and the parts of the change entry beside it (decision
    // 2026-12-16 (post-quantum seals), rule 16), among the rest: they are
    // given to `accept`, and the device follows the phrase. The rest is
    // still dropped.
    handed
        .lock()
        .unwrap()
        .extend(added.handed().iter().map(|entry| entry.to_wire()));
    let read = asks_for_hand_over(&new, "relay", &typed).await.unwrap();
    match read {
        PairRead::Read(each) => {
            assert_eq!(each.len(), 1);
            assert!(matches!(each[0], Accepted::Joined(_)), "{each:?}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(new.stands(), Stands::Applied);
    // Of the page, nothing is in its store: what it holds now is what
    // applying the statement wrote.
    assert!(new.holds_of(&pair).is_empty());
    assert!(!kept_rows::keeps_any_anywhere(&new.db(), &pair).unwrap());
    // Every request was a proof or a pull, of that one channel.
    let asked = relay.requests();
    assert!(asked.iter().all(|request| match request {
        WireMessage::ChannelProve(prove) => prove.channel == pair,
        WireMessage::EntryPull(pull) => pull.channel == pair,
        _ => false,
    }));

    // What the door asks is counted with what a device asks of a relay
    // in a minute: a key typed again and again is refused before the
    // relay would count a breach.
    relay.holds_what_is_proved(false);
    let mut refused = None;
    for _ in 0..OWN_ENTRY_REQUESTS_PER_MINUTE {
        let typed = types(&new, &adder);
        match asks_for_hand_over(&new, "relay", &typed).await {
            Ok(_) => {}
            Err(why) => {
                refused = Some(why);
                break;
            }
        }
    }
    assert_eq!(refused, Some(Refused::AskedEnough));
    assert!(relay.requests().len() <= OWN_ENTRY_REQUESTS_PER_MINUTE as usize);
}

/// The read of a pair channel at `accept` follows "more" (decision
/// 2026-10-22 (memory), rule 3). A page for a device holds one entry of
/// the largest size, and a hand-over is padded to that size: here the pair
/// channel holds an entry of the largest size by another key ahead of the
/// typed key's hand-over, and the stand-in pages as a relay of this
/// version pages for a device, within SMALL_PAGE_BYTES. The hand-over is
/// on the second page, and is found and accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pair_read_at_accept_finds_a_hand_over_behind_an_entry_of_the_largest_size() {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ENTRY_WIRE_BYTES};
    let relay = StandIn::started().await;
    let (adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    let now = adder.now();
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        now,
    );
    // The hand-over, and the parts of the change entry beside it (decision
    // 2026-12-16 (post-quantum seals), rule 16), as the relay holds them.
    let handed: Vec<Vec<u8>> = added
        .unwrap()
        .handed()
        .iter()
        .map(|entry| entry.to_wire())
        .collect();
    let pair_secret = derive::pair_secret(&new.state.identity, &adder.key()).unwrap();
    // Ahead of them, an entry of the largest size by another key: a small
    // page holds it and the first part, and not the hand-over.
    let ahead = sealed(
        &new.state.identity,
        &pair_secret,
        9,
        "n",
        Value::Text("x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - 1)),
    );
    let mut held = vec![ahead.to_wire()];
    held.extend(handed);
    assert_eq!(held.len(), 5);
    assert_eq!(held[0].len(), MAX_ENTRY_WIRE_BYTES);
    assert!(held[0].len() + held[1].len() <= SMALL_PAGE_BYTES);
    assert!(held[..3].iter().map(Vec::len).sum::<usize>() > SMALL_PAGE_BYTES);
    relay.holds_what_is_proved(true);
    relay.pulls(move |pull| small_page(&held, pull));
    new.connects_to("relay", relay.port, relay.key).await;
    relay.requests();

    let typed = types(&new, &adder);
    let read = asks_for_hand_over(&new, "relay", &typed).await;
    let Ok(PairRead::Read(read)) = read else {
        panic!("{read:?}");
    };
    assert!(
        matches!(read.as_slice(), [Accepted::Joined(_)]),
        "the hand-over on the second page was not found: {read:?}"
    );
    assert_eq!(new.stands(), Stands::Applied);
    // The proof, the first page, the second from where the first ended,
    // after the first part, and the third, which holds nothing: the
    // hand-over is judged with what was read beside it, the key is then
    // spent, and nothing more is asked.
    let pulls: Vec<u64> = relay
        .requests()
        .iter()
        .filter_map(|request| match request {
            WireMessage::EntryPull(pull) => Some(pull.after),
            _ => None,
        })
        .collect();
    assert_eq!(pulls, [0, 2, 5]);
}

/// The pulls that a stand-in saw, by the place each asked after.
fn pulls_seen(relay: &StandIn) -> Vec<u64> {
    relay
        .requests()
        .iter()
        .filter_map(|request| match request {
            WireMessage::EntryPull(pull) => Some(pull.after),
            _ => None,
        })
        .collect()
}

/// The pair read at accept stops at a page that holds entries and leaves
/// the place where it was (decision 2026-10-22 (memory), rule 3): a relay
/// that hands the same page whatever place is asked after is asked once,
/// and not RELAY_ENTRY_PULL_PAGES times.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pair_read_at_accept_stops_at_a_page_that_does_not_move_the_place() {
    let relay = StandIn::started().await;
    let (adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        adder.now(),
    );
    added.unwrap();
    let pair_secret = derive::pair_secret(&new.state.identity, &adder.key()).unwrap();
    let by_another = sealed(
        &new.state.identity,
        &pair_secret,
        9,
        "n",
        Value::Text("not by the typed key".into()),
    )
    .to_wire();
    relay.holds_what_is_proved(true);
    // The same page, under the mark and at the place that were asked
    // with: it holds an entry, and moves nothing.
    relay.pulls(move |pull| EntryPulled {
        entries: vec![by_another.clone().into()],
        next: pull.after,
        mark: pull.mark,
    });
    new.connects_to("relay", relay.port, relay.key).await;
    relay.requests();

    let typed = types(&new, &adder);
    assert_eq!(
        asks_for_hand_over(&new, "relay", &typed).await,
        Ok(PairRead::Read(Vec::new()))
    );
    assert_eq!(
        pulls_seen(&relay),
        [0],
        "a page that moved nothing was asked again"
    );
}

/// Where a page of the pair read after the first fails (decision
/// 2026-10-22 (memory), rule 3), the read ends. With nothing accepted
/// before it, the failure is said, as the first page's would be. With a
/// hand-over already judged, what was judged is kept and said: it is not
/// undone. Here the hand-over is refused (the device made a phrase of its
/// own after the key was typed), so the key still reads, and the next
/// page is asked for, and fails.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_pair_read_at_accept_ends_where_a_later_page_fails() {
    let relay = StandIn::started().await;
    let (adder, mut new) = (Device::new("desktop"), Device::new("laptop"));
    adder.makes_the_phrase(&phrase());
    adder.reads_the_kem_key_of(&new);
    let added = add_device(
        &adder.db(),
        &adder.state.identity,
        &new.key(),
        "laptop",
        adder.now(),
    );
    // The hand-over, and the parts of the change entry beside it (decision
    // 2026-12-16 (post-quantum seals), rule 16).
    let hand_over: Vec<Vec<u8>> = added
        .unwrap()
        .handed()
        .iter()
        .map(|entry| entry.to_wire())
        .collect();
    let pair_secret = derive::pair_secret(&new.state.identity, &adder.key()).unwrap();
    let by_another = sealed(
        &new.state.identity,
        &pair_secret,
        9,
        "n",
        Value::Text("not by the typed key".into()),
    )
    .to_wire();
    relay.holds_what_is_proved(true);
    // The first page holds what the test puts there; the next is reset.
    let first = Arc::new(Mutex::new(vec![by_another]));
    let page = first.clone();
    relay.pulls(move |_| {
        let page = page.lock().unwrap();
        EntryPulled {
            entries: page.iter().map(|entry| entry.clone().into()).collect(),
            next: page.len() as u64,
            mark: [6; 8],
        }
    });
    relay.hook(|request| match request {
        WireMessage::EntryPull(pull) if pull.after >= 1 && pull.mark == [6; 8] => Some(Say::Reset),
        _ => None,
    });
    new.connects_to("relay", relay.port, relay.key).await;
    relay.requests();

    // Nothing for the key on the first page: the failure of the second
    // is said.
    let typed = types(&new, &adder);
    let read = asks_for_hand_over(&new, "relay", &typed).await;
    assert!(matches!(read, Err(Refused::NotAnswered(_))), "{read:?}");
    assert_eq!(pulls_seen(&relay), [0, 1]);

    // The hand-over on the first page, judged and refused: that is kept,
    // and said, though the second page fails.
    let after = hand_over.len() as u64;
    *first.lock().unwrap() = hand_over;
    new.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
    let read = asks_for_hand_over(&new, "relay", &typed).await;
    let Ok(PairRead::Read(read)) = read else {
        panic!("what was judged before the failure was not said: {read:?}");
    };
    assert!(
        matches!(read.as_slice(), [Accepted::Refused(_)]),
        "{read:?}"
    );
    assert_eq!(pulls_seen(&relay), [0, after]);
}

/// A page of `held` as a relay of this version hands one to a device
/// (decision 2026-10-22 (memory), rule 3): from the place asked after, as
/// many as fit SMALL_PAGE_BYTES on the wire, and at least one.
fn small_page(held: &[Vec<u8>], pull: &EntryPull) -> EntryPulled {
    let mark = [4; 8];
    let after = if pull.mark == mark { pull.after } else { 0 };
    let mut bytes = 0;
    let entries: Vec<_> = held
        .iter()
        .skip(after as usize)
        .take_while(|entry| {
            bytes += entry.len();
            bytes == entry.len() || bytes <= SMALL_PAGE_BYTES
        })
        .map(|entry| entry.clone().into())
        .collect();
    EntryPulled {
        next: after + entries.len() as u64,
        entries,
        mark,
    }
}

// ── The door for a carry that a person asked for ─────────────────────

/// Ask the device's engine to read `channel` at each relay through the
/// door for a carry, as the node does where a command's work asked.
async fn reads_left(device: &Device, channel: [u8; 32], by: ProvedBy) -> Vec<LeftAt> {
    reads_left_at(device, channel, by, None).await
}

/// [`reads_left`], at the relays named in `only` alone where it names
/// some.
async fn reads_left_at(
    device: &Device,
    channel: [u8; 32],
    by: ProvedBy,
    only: Option<Vec<String>>,
) -> Vec<LeftAt> {
    let until = std::time::Instant::now() + Duration::from_secs(30);
    reads_left_from(device, channel, by, only, HashMap::new(), until).await
}

/// [`reads_left_at`], read on at each relay named in `from` from the
/// place given for it, until `until`.
async fn reads_left_from(
    device: &Device,
    channel: [u8; 32],
    by: ProvedBy,
    only: Option<Vec<String>>,
    from: HashMap<String, LeftPlace>,
    until: std::time::Instant,
) -> Vec<LeftAt> {
    reads_left_as(device, channel, by, only, from, until, false).await
}

/// [`reads_left_from`], for one turn alone where `one_turn` says so.
async fn reads_left_as(
    device: &Device,
    channel: [u8; 32],
    by: ProvedBy,
    only: Option<Vec<String>>,
    from: HashMap<String, LeftPlace>,
    until: std::time::Instant,
    one_turn: bool,
) -> Vec<LeftAt> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let ask = DoorAsk::Read {
        channel,
        by,
        only,
        from,
        one_turn,
        until,
        answer,
    };
    device.engine.door(&device.relays, ask).await;
    answered.await.unwrap()
}

/// **A turn ends with the page that brings it to CARRY_TURN_BYTES, as the
/// allowance of a minute counts it** (decision 2026-10-17 (recovery), rule
/// 14.2): each entry's content and 1 KB. A page of a hundred short entries
/// is one, though it comes to less than that on the wire: so a channel of
/// short entries takes one page of each round, as any other does.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_turn_of_short_entries_is_one_page() {
    const HELD: usize = 250;
    let relay = StandIn::started().await;
    let mut a = Device::new("laptop");
    a.makes_the_phrase(&phrase());
    a.holds("lab");
    let (old_secret, old) = (a.name_secret("lab"), a.channel("lab"));
    let held: Vec<Vec<u8>> = (0..HELD)
        .map(|n| {
            let text = Value::Text("on".into());
            sealed(&a.state.identity, &old_secret, 1, &format!("{n}.md"), text).to_wire()
        })
        .collect();
    a.changes(&phrase(), &[&a], &[]);
    a.connects_to("relay", relay.port, relay.key).await;
    relay.holds_what_is_proved(true);
    let hands = held.clone();
    relay.pulls(move |pull| {
        let limit = pull.limit as usize;
        let page = hands.iter().skip(pull.after as usize).take(limit).cloned();
        let page: Vec<Vec<u8>> = page.collect();
        EntryPulled {
            next: pull.after + page.len() as u64,
            entries: page.into_iter().map(Into::into).collect(),
            mark: [7; 8],
        }
    });
    let turn = |from: LeftPlace| {
        let by = ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
        let from = HashMap::from([("relay".to_string(), from)]);
        let until = std::time::Instant::now() + Duration::from_secs(30);
        reads_left_as(&a, old, by, None, from, until, true)
    };
    // How much came is said page by page, to whoever waits for the read.
    let own = &a.state.own_channels;
    own.set_reading(vec![cordelia_api::state::ReadingAt {
        relay: "relay".into(),
        done: 0,
        of: 1,
        bytes: 0,
        away: false,
    }]);
    let mut place = LeftPlace::START;
    let mut turns = Vec::new();
    let mut counted = 0;
    loop {
        let read = turn(place).await;
        let LeftRead::Read {
            entries,
            whole,
            reached,
        } = &read[0].read
        else {
            panic!("{read:?}");
        };
        let wire: usize = entries.iter().map(Vec::len).sum();
        if turns.is_empty() {
            assert!(wire < cordelia_core::protocol::CARRY_TURN_BYTES, "{wire}");
        }
        turns.push(entries.len());
        place = *reached;
        counted += (wire + entries.len() * cordelia_core::protocol::ENTRY_OVERHEAD_BYTES) as u64;
        let said = own.reading()[0].bytes;
        // Less what frames an entry on the wire, which counts for nothing.
        assert!(said > counted / 2 && said <= counted, "{said} of {counted}");
        if *whole {
            break;
        }
    }
    let page = cordelia_core::protocol::ENTRY_PAGE_MAX_ENTRIES as usize;
    assert_eq!(turns, [page, page, HELD - 2 * page]);
}

/// The entries that one relay handed through the door, each by what it
/// is named by; `None` where it handed none of the channel.
fn handed_ids(read: &LeftRead) -> Option<(BTreeSet<[u8; 32]>, bool)> {
    match read {
        LeftRead::Read { entries, whole, .. } => {
            let ids = entries
                .iter()
                .map(|bytes| Entry::from_wire(bytes).unwrap().id())
                .collect();
            Some((ids, *whole))
        }
        _ => None,
    }
}

/// The door for a carry that a person asked for (decision 2026-10-04
/// §7.3, §7.5, §9), against a relay: a device that has applied a change
/// reads, at its relay, the channel of a name in the generation that it
/// left. It is handed everything that the relay holds of it, to its end.
/// It stores none of it, keeps no place, and the relay holds what it
/// held. A device that follows no phrase reads the same way, with the
/// channel's secret, as a recovery does: no leave is asked. A relay that
/// is not connected is said to be that, and a relay that does not hold
/// the channel, or is given a proof that does not hold, says no.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_door_for_a_carry_reads_a_channel_that_was_left_and_stores_nothing() {
    let relay = relay_started("relay", None);
    let (mut a, mut b) = (Device::new("laptop"), Device::new("desktop"));
    a.makes_the_phrase(&phrase());
    a.adds(&b);
    for device in [&mut a, &mut b] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    a.writes("lab", "first.md", "what both hold");
    all_pass(&[&a, &b], 3).await;
    // The desktop writes, the relay is sent it, and the laptop does not
    // take it before it makes a change.
    b.writes("lab", "late.md", "the desktop's last words");
    b.passes().await;
    let (old_secret, old) = (b.name_secret("lab"), b.channel("lab"));
    let at_the_relay: BTreeSet<[u8; 32]> = held_at(&relay, &old).iter().map(Entry::id).collect();
    assert_eq!(at_the_relay.len(), 2);
    a.changes(&phrase(), &[&a, &b], &[]);
    a.passes().await;
    assert_ne!(a.channel("lab"), old);
    assert_eq!(a.text("lab", "late.md"), None);
    let stored = |device: &Device| -> i64 {
        let db = device.db();
        db.query_row("SELECT COUNT(*) FROM entries", [], |row| row.get(0))
            .unwrap()
    };
    let (stored_before, pulled_before) = (stored(&a), a.counts("relay").pulled);

    // With the secret of the generation that it left: everything that
    // the relay holds of the channel, to its end.
    let by_secret = || ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let read = reads_left(&a, old, by_secret()).await;
    assert_eq!(read.len(), 1);
    assert_eq!(read[0].relay, "relay");
    assert_eq!(
        handed_ids(&read[0].read),
        Some((at_the_relay.clone(), true))
    );
    // With the key of the connection that it was read on (decision
    // 2026-10-19 §4, rule 10).
    assert_eq!(read[0].key, Some(key_of(&relay)));
    // Nothing of it is stored, and no place is kept there.
    assert_eq!(stored(&a), stored_before);
    assert!(a.holds_of(&old).is_empty());
    assert!(!kept_rows::keeps_any_anywhere(&a.db(), &old).unwrap());
    assert_eq!(a.place("relay", &old), ([0u8; 8], 0));
    // What it was handed is counted with what it takes of the relay.
    assert_eq!(a.counts("relay").pulled, pulled_before + 2);
    // And the relay holds what it held: nothing was pushed there.
    let after: BTreeSet<[u8; 32]> = held_at(&relay, &old).iter().map(Entry::id).collect();
    assert_eq!(after, at_the_relay);

    // A device that follows no phrase reads the same way: no leave is
    // asked, and it has none to give.
    let mut new = Device::new("tablet");
    new.connects("relay", &relay).await;
    assert_eq!(new.stands(), Stands::NoPhrase);
    let read = reads_left(&new, old, by_secret()).await;
    assert_eq!(
        handed_ids(&read[0].read),
        Some((at_the_relay.clone(), true))
    );
    assert_eq!(stored(&new), 0);
    assert_eq!(new.stands(), Stands::NoPhrase);

    // With proofs that were made elsewhere, over the value of each
    // connection's session: the same. A proof that was made for another
    // connection does not hold, and a relay with no proof is not asked.
    let (answer, answered) = tokio::sync::oneshot::channel();
    a.engine.door(&a.relays, DoorAsk::Sessions { answer }).await;
    let sessions = answered.await.unwrap();
    assert_eq!(sessions.len(), 1);
    let (name, session) = (&sessions[0].0, sessions[0].1.unwrap());
    assert_eq!(name, "relay");
    let proof = cordelia_crypto::proof::make(&old_secret, &session, &a.key()).unwrap();
    let made = |relay: &str, session: [u8; 32], proof: [u8; 64]| {
        ProvedBy::Proofs(vec![ProofMade {
            relay: relay.into(),
            session,
            proof,
        }])
    };
    let read = reads_left(&a, old, made("relay", session, proof)).await;
    assert_eq!(
        handed_ids(&read[0].read),
        Some((at_the_relay.clone(), true))
    );
    let for_another = cordelia_crypto::proof::make(&old_secret, &session, &new.key()).unwrap();
    let read = reads_left(&a, old, made("relay", session, for_another)).await;
    assert_eq!(read[0].read, LeftRead::NotHeld);
    // **A proof goes with the session that it was made over** (§16),
    // and is sent on the connection with that session alone. One that
    // is said to be made over another is not sent, though it would
    // hold: the relay is answered for as one whose connection changed,
    // and never as one that holds none. So is a relay that no proof
    // was made for: it had no connection when the proofs were made.
    let pulled = a.counts("relay").pulled;
    let read = reads_left(&a, old, made("relay", [7; 32], proof)).await;
    assert_eq!(read[0].read, LeftRead::Changed);
    assert_eq!(read[0].key, Some(key_of(&relay)));
    let read = reads_left(&a, old, made("other", session, proof)).await;
    assert_eq!(read[0].read, LeftRead::Changed);
    assert_eq!(a.counts("relay").pulled, pulled);

    // A channel that the relay does not hold, and a secret that is not
    // the channel's: no, with nothing handed.
    let never = derive::own_secret(&old_secret, "never-held").unwrap();
    let not_held = derive::channel_id(&never).unwrap();
    let read = reads_left(
        &a,
        not_held,
        ProvedBy::Secret(zeroize::Zeroizing::new(never)),
    )
    .await;
    assert_eq!(read[0].read, LeftRead::NotHeld);
    let read = reads_left(&a, old, ProvedBy::Secret(zeroize::Zeroizing::new(never))).await;
    assert_eq!(read[0].read, LeftRead::NotHeld);

    // A relay that the device is set up with and does not reach is
    // answered for as that, in the order of the relays.
    a.set_up_with("far");
    let read = reads_left(&a, old, by_secret()).await;
    let said: Vec<(&str, bool)> = read
        .iter()
        .map(|at| (at.relay.as_str(), at.read == LeftRead::NotReached))
        .collect();
    assert_eq!(said, [("relay", false), ("far", true)]);
    // A relay that is not reached was read on no connection.
    assert_eq!(read[1].key, None);
    // Asked for at some of them, it is read at those alone, and no
    // other is answered for.
    for (only, reached) in [("relay", true), ("far", false)] {
        let read = reads_left_at(&a, old, by_secret(), Some(vec![only.to_string()])).await;
        assert_eq!(read.len(), 1, "{read:?}");
        assert_eq!(read[0].relay, only);
        assert_eq!(read[0].read != LeftRead::NotReached, reached);
    }
    let nowhere = reads_left_at(&a, old, by_secret(), Some(Vec::new())).await;
    assert!(nowhere.is_empty(), "{nowhere:?}");

    // A node that cannot go on reads nothing.
    a.state
        .held
        .hold(cordelia_api::state::Held::LaterDatabase("later".into()));
    let read = reads_left(&a, old, by_secret()).await;
    assert!(matches!(&read[0].read, LeftRead::NotRead(why) if why.contains("cannot go on")));
    a.state.held.release();
}

/// The door for a carry proves and pulls, and does nothing else
/// (decision 2026-10-04 §7.3, §7.5), against a stand-in that records
/// every request. It makes one proof, of that channel, and then pulls of
/// that channel alone: from the start under no mark, and then from each
/// place that it was handed, until a page holds nothing. It shows
/// nothing, and pushes nothing. An entry of another channel, and bytes
/// that are no entry, are dropped. **A channel of the device's own is
/// refused, with nothing asked of the relay:** there is one way in to
/// those. And what it asks is counted with what a device asks of a relay
/// in a minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_door_for_a_carry_proves_and_pulls_and_does_nothing_else() {
    let relay = StandIn::started().await;
    let mut a = Device::new("laptop");
    a.makes_the_phrase(&phrase());
    a.holds("lab");
    let (old_secret, old) = (a.name_secret("lab"), a.channel("lab"));
    let personal_before = a.personal_secret();
    let of_the_old = |rev: u64, file: &str| {
        sealed(
            &a.state.identity,
            &old_secret,
            rev,
            file,
            Value::Text(format!("{file} {rev}")),
        )
    };
    let pages = vec![
        vec![
            of_the_old(1, "a.md").to_wire(),
            of_the_old(1, "b.md").to_wire(),
        ],
        vec![
            of_the_old(1, "c.md").to_wire(),
            // An entry of another channel, and bytes that are no entry.
            sealed(
                &a.state.identity,
                &personal_before,
                3,
                "elsewhere",
                Value::Delete,
            )
            .to_wire(),
            vec![1, 2, 3],
        ],
        vec![],
    ];
    // What of those pages is an entry of the channel: three.
    let of_the_channel: BTreeSet<[u8; 32]> = pages
        .iter()
        .flatten()
        .filter_map(|bytes| Entry::from_wire(bytes).ok()?.check().ok())
        .filter(|entry| entry.channel == old)
        .map(|entry| entry.id())
        .collect();
    assert_eq!(of_the_channel.len(), 3);
    a.changes(&phrase(), &[&a], &[]);
    a.connects_to("relay", relay.port, relay.key).await;
    relay.requests();

    // The relay answers the proof with no: it is asked no more.
    let by_secret = || ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let read = reads_left(&a, old, by_secret()).await;
    assert_eq!(read[0].read, LeftRead::NotHeld);
    let asked = relay.requests();
    assert_eq!(asked.len(), 1, "{asked:?}");
    assert!(matches!(&asked[0], WireMessage::ChannelProve(prove) if prove.channel == old));

    // It holds the channel, and hands it in three pages.
    relay.holds_what_is_proved(true);
    let mark = [7u8; 8];
    let hands = pages.clone();
    relay.pulls(move |pull| {
        let page = hands.get(pull.after as usize).cloned().unwrap_or_default();
        EntryPulled {
            next: pull.after + u64::from(!page.is_empty()),
            entries: page.into_iter().map(Into::into).collect(),
            mark,
        }
    });
    let read = reads_left(&a, old, by_secret()).await;
    let (ids, whole) = handed_ids(&read[0].read).unwrap();
    assert!(whole);
    assert_eq!(ids, of_the_channel);
    // One proof, and then pulls of that channel alone: from the start
    // under no mark, and then from each place that it was handed.
    let asked = relay.requests();
    assert!(matches!(&asked[0], WireMessage::ChannelProve(prove) if prove.channel == old));
    let pulls: Vec<([u8; 8], u64)> = asked[1..]
        .iter()
        .map(|request| match request {
            WireMessage::EntryPull(pull) => {
                assert_eq!(pull.channel, old);
                (pull.mark, pull.after)
            }
            other => panic!("neither a proof nor a pull: {other:?}"),
        })
        .collect();
    assert_eq!(pulls, [([0u8; 8], 0), (mark, 1), (mark, 2)]);
    assert!(a.holds_of(&old).is_empty());

    // A page that does not move the place ends the reading: a relay
    // that hands the same page again and again is not asked for ever.
    let again = pages[0].clone();
    relay.pulls(move |pull| EntryPulled {
        entries: again.iter().cloned().map(Into::into).collect(),
        next: pull.after,
        mark: pull.mark,
    });
    let read = reads_left(&a, old, by_secret()).await;
    assert!(handed_ids(&read[0].read).unwrap().1);
    assert_eq!(relay.requests().len(), 2);

    // **A page of which nothing is an entry of the channel is not the
    // channel's end.** The relay hands a page of the channel, and then
    // one that holds an entry of another channel and bytes that are no
    // entry: the reading stops there, with what it had, and the channel
    // is said to be read in part.
    let (first, junk) = (pages[0].clone(), pages[1][1..].to_vec());
    relay.pulls(move |pull| {
        let page = match pull.after {
            0 => first.clone(),
            _ => junk.clone(),
        };
        EntryPulled {
            next: pull.after + 1,
            entries: page.into_iter().map(Into::into).collect(),
            mark,
        }
    });
    let read = reads_left(&a, old, by_secret()).await;
    let (ids, whole) = handed_ids(&read[0].read).unwrap();
    assert!(!whole, "{read:?}");
    assert_eq!(ids.len(), 2);
    assert_eq!(relay.requests().len(), 3);

    // A channel of the device's own is refused, and the relay is asked
    // nothing: the name's channel in the generation applied, and the
    // personal channel.
    for (channel, secret) in [
        (a.channel("lab"), a.name_secret("lab")),
        (a.personal(), a.personal_secret()),
    ] {
        let read = reads_left(
            &a,
            channel,
            ProvedBy::Secret(zeroize::Zeroizing::new(secret)),
        )
        .await;
        assert!(
            matches!(&read[0].read, LeftRead::NotRead(why) if why.contains("this device's own")),
            "{read:?}"
        );
    }
    assert!(relay.requests().is_empty());

    // What the door asks is counted with what a device asks of a relay
    // in a minute: a channel read again and again is refused before the
    // relay would count a breach.
    relay.holds_what_is_proved(false);
    let until = std::time::Instant::now() + Duration::from_secs(5);
    let mut asked_enough = false;
    for _ in 0..OWN_ENTRY_REQUESTS_PER_MINUTE {
        let proof = a
            .link("relay")
            .session()
            .and_then(|session| cordelia_crypto::proof::make(&old_secret, &session, &a.key()).ok())
            .unwrap();
        let page = a
            .engine
            .leave()
            .left(
                &a.state,
                &a.link("relay"),
                &old,
                &proof,
                ([0u8; 8], 0),
                true,
            )
            .await;
        if page == Err(LeftRefused::AskedEnough) {
            asked_enough = true;
            break;
        }
        assert!(
            std::time::Instant::now() < until || page.is_ok(),
            "{page:?}"
        );
    }
    assert!(asked_enough);
    assert!(relay.requests().len() <= OWN_ENTRY_REQUESTS_PER_MINUTE as usize);
}

/// **A read of a left channel goes on from a place, and says the place
/// it reached** (decision 2026-10-17 §3.2), against a stand-in that hands
/// a page of one entry. Asked from a place under the mark of the relay's
/// holding, the read pulls from that place, hands what follows it, and
/// says the place where the channel ended. **Asked under a mark that the
/// relay no longer has, it reads from the start:** the relay reads a
/// place of another holding as none, and the place reached is under the
/// mark it has now. Where the read stops before the channel's end (a
/// page of which nothing is an entry of the channel, a page that is no
/// answer, or the time gone by), the place reached is the one it would
/// ask from next: a read asked from it goes on, and hands nothing twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_of_a_left_channel_goes_on_from_a_place() {
    let relay = StandIn::started().await;
    let mut a = Device::new("laptop");
    a.makes_the_phrase(&phrase());
    a.holds("lab");
    let (old_secret, old) = (a.name_secret("lab"), a.channel("lab"));
    let held: Vec<Vec<u8>> = ["a.md", "b.md", "c.md", "d.md"]
        .iter()
        .map(|file| {
            let text = Value::Text(format!("{file} of the old"));
            sealed(&a.state.identity, &old_secret, 1, file, text).to_wire()
        })
        .collect();
    let id = |bytes: &Vec<u8>| Entry::from_wire(bytes).unwrap().id();
    let ids = |of: &[Vec<u8>]| of.iter().map(id).collect::<BTreeSet<_>>();
    a.changes(&phrase(), &[&a], &[]);
    a.connects_to("relay", relay.port, relay.key).await;
    relay.holds_what_is_proved(true);

    // The relay holds the channel under its mark, an entry at each
    // place from 1, and hands one in a page. A place under another mark
    // is no place in this holding: it is read from the start.
    let mark = [7u8; 8];
    let hands = held.clone();
    relay.pulls(move |pull| {
        let after = if pull.mark == mark { pull.after } else { 0 };
        let page: Vec<Vec<u8>> = hands.iter().skip(after as usize).take(1).cloned().collect();
        EntryPulled {
            next: after + page.len() as u64,
            entries: page.into_iter().map(Into::into).collect(),
            mark,
        }
    });
    let by_secret = || ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let place = |mark: [u8; 8], next: u64| LeftPlace { mark, next };
    let from = |at: LeftPlace| HashMap::from([("relay".to_string(), at)]);
    let soon = || std::time::Instant::now() + Duration::from_secs(30);
    let pulls = |relay: &StandIn| -> Vec<([u8; 8], u64)> {
        let asked = relay.requests();
        asked
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPull(pull) => Some((pull.mark, pull.after)),
                _ => None,
            })
            .collect()
    };
    relay.requests();

    // From a place: what follows it, to the channel's end, and the place
    // where it ended.
    let read = reads_left_from(&a, old, by_secret(), None, from(place(mark, 2)), soon()).await;
    let LeftRead::Read {
        entries,
        whole,
        reached,
    } = &read[0].read
    else {
        panic!("{read:?}");
    };
    assert!(*whole);
    assert_eq!(ids(entries), ids(&held[2..]));
    assert_eq!(*reached, place(mark, 4));
    assert_eq!(pulls(&relay), [(mark, 2), (mark, 3), (mark, 4)]);

    // Under a mark that the relay no longer has: from the start, and the
    // place reached is under the mark it has now.
    let read = reads_left_from(&a, old, by_secret(), None, from(place([9; 8], 2)), soon()).await;
    let LeftRead::Read {
        entries,
        whole,
        reached,
    } = &read[0].read
    else {
        panic!("{read:?}");
    };
    assert!(*whole);
    assert_eq!(ids(entries), ids(&held));
    assert_eq!(*reached, place(mark, 4));
    assert_eq!(pulls(&relay)[0], ([9; 8], 2));

    // The time gone by before a page is asked: nothing is read, and the
    // place reached is the one it was asked from.
    let gone = std::time::Instant::now();
    let read = reads_left_from(&a, old, by_secret(), None, from(place(mark, 3)), gone).await;
    let expected = LeftRead::Read {
        entries: Vec::new(),
        whole: false,
        reached: place(mark, 3),
    };
    assert_eq!(read[0].read, expected);
    assert!(pulls(&relay).is_empty());

    // The time goes by after some pages: the read is in part, and the
    // place reached is the one after the last page handed. A read asked
    // from it hands the rest, and nothing twice. Each page is handed a
    // while after it is asked for, so that the time goes by between two.
    let slow = held.clone();
    relay.pulls(move |pull| {
        std::thread::sleep(Duration::from_millis(400));
        let after = if pull.mark == mark { pull.after } else { 0 };
        let page: Vec<Vec<u8>> = slow.iter().skip(after as usize).take(1).cloned().collect();
        EntryPulled {
            next: after + page.len() as u64,
            entries: page.into_iter().map(Into::into).collect(),
            mark,
        }
    });
    let until = std::time::Instant::now() + Duration::from_millis(1000);
    let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), until).await;
    let LeftRead::Read {
        entries: first,
        whole,
        reached,
    } = read[0].read.clone()
    else {
        panic!("{read:?}");
    };
    let handed = first.len();
    assert!(!whole, "{read:?}");
    assert!((2..held.len()).contains(&handed), "{read:?}");
    assert_eq!(ids(&first), ids(&held[..handed]));
    assert_eq!(reached, place(mark, handed as u64));
    let read = reads_left_from(&a, old, by_secret(), None, from(reached), soon()).await;
    let LeftRead::Read {
        entries: rest,
        whole,
        ..
    } = &read[0].read
    else {
        panic!("{read:?}");
    };
    assert!(*whole);
    assert!(ids(&first).is_disjoint(&ids(rest)));
    assert_eq!(ids(rest), ids(&held[handed..]));
    relay.requests();

    // A place given only for a relay of another name: this relay is read
    // from the start, under no mark.
    let only_far = HashMap::from([("far".to_string(), place(mark, 2))]);
    let read = reads_left_from(&a, old, by_secret(), None, only_far, soon()).await;
    assert_eq!(handed_ids(&read[0].read), Some((ids(&held), true)));
    assert_eq!(pulls(&relay)[0], ([0; 8], 0));

    // A page of which nothing is an entry of the channel, and a page
    // that holds more than a page may, which is no answer: the read stops
    // with what it had, in part, at the place before that page. Asked
    // from it, the read goes on there.
    for after_the_first in [vec![vec![1u8, 2, 3]], vec![held[0].clone(); 101]] {
        let first = held[0].clone();
        relay.pulls(move |pull| {
            let page = match pull.after {
                0 => vec![first.clone()],
                _ => after_the_first.clone(),
            };
            EntryPulled {
                next: pull.after + 1,
                entries: page.into_iter().map(Into::into).collect(),
                mark,
            }
        });
        let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
        let LeftRead::Read {
            entries,
            whole,
            reached,
        } = &read[0].read
        else {
            panic!("{read:?}");
        };
        assert!(!*whole);
        assert_eq!(ids(entries), ids(&held[..1]));
        assert_eq!(*reached, place(mark, 1));
        let read = reads_left_from(&a, old, by_secret(), None, from(*reached), soon()).await;
        let again = handed_ids(&read[0].read);
        assert!(again.is_none_or(|(ids, _)| ids.is_empty()), "{read:?}");
        assert_eq!(pulls(&relay), [([0; 8], 0), (mark, 1), (mark, 1)]);
    }

    // The relay dropped the channel and took it again, under a new mark,
    // and holds nothing of it yet: the read is whole, and the place
    // reached is under the new mark, at its start.
    let new_mark = [8u8; 8];
    relay.pulls(move |_| EntryPulled {
        entries: Vec::new(),
        next: 0,
        mark: new_mark,
    });
    let read = reads_left_from(&a, old, by_secret(), None, from(place(mark, 3)), soon()).await;
    let expected = LeftRead::Read {
        entries: Vec::new(),
        whole: true,
        reached: place(new_mark, 0),
    };
    assert_eq!(read[0].read, expected);
    assert_eq!(pulls(&relay), [(mark, 3)]);
}

/// **A read of a left channel waits out a pull that the relay refuses
/// for now, and goes on to the channel's end** (decision 2026-10-17
/// §3.2), against a stand-in that hands a page of one entry. The relay
/// refuses one pull for now, as a relay does where what it handed the
/// connection in a minute, with the answers to shows, leaves no room for
/// the page: the connection is still open, and that is no end of what it
/// will hand. The read waits, asks for the same page again, and hands
/// the channel to its end, with nothing handed twice and the proof sent
/// once, whether the pull refused was the first after the proof or a
/// later one. A pull reset for another reason ends the read there, in
/// part.
///
/// **Each refusal for now at the carry door is counted for the relay,
/// over BAN_WINDOW_SECS, with every other** ([`Leave::refused_for_now`]):
/// the read asks again only while the relay is below its count. A second
/// refusal within the window, a page between or not, puts the relay at
/// its count: the read ends there in part, and **a read of the relay
/// after that, as a recovery's next round is, asks it nothing,** and
/// says that it was not read. Once the window has gone by it is read
/// again. A proof refused for now is counted too, ends the read with
/// nothing read, and is said as a proof's.
///
/// **It asks again only within a minute of the last page the relay
/// handed,** as a read of the device's own channel does: a refusal that
/// comes later than that ends the read there in part, and one that comes
/// within a minute of a page asks again, however long ago the read began.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_of_a_left_channel_waits_out_a_pull_refused_for_now() {
    let relay = StandIn::started().await;
    let mut a = Device::new("laptop");
    a.makes_the_phrase(&phrase());
    a.holds("lab");
    let (old_secret, old) = (a.name_secret("lab"), a.channel("lab"));
    let held: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| {
            let text = Value::Text(format!("{file} of the old"));
            sealed(&a.state.identity, &old_secret, 1, file, text).to_wire()
        })
        .collect();
    let id = |bytes: &Vec<u8>| Entry::from_wire(bytes).unwrap().id();
    let ids = |of: &[Vec<u8>]| of.iter().map(id).collect::<BTreeSet<_>>();
    a.changes(&phrase(), &[&a], &[]);
    a.connects_to("relay", relay.port, relay.key).await;
    relay.holds_what_is_proved(true);
    let mark = [7u8; 8];
    let hands = held.clone();
    relay.pulls(move |pull| {
        let after = if pull.mark == mark { pull.after } else { 0 };
        let page: Vec<Vec<u8>> = hands.iter().skip(after as usize).take(1).cloned().collect();
        EntryPulled {
            next: after + page.len() as u64,
            entries: page.into_iter().map(Into::into).collect(),
            mark,
        }
    });
    let by_secret = || ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let soon = || std::time::Instant::now() + Duration::from_secs(30);
    let asked = |relay: &StandIn| -> (usize, Vec<u64>) {
        let requests = relay.requests();
        let proofs = requests
            .iter()
            .filter(|one| matches!(one, WireMessage::ChannelProve(_)))
            .count();
        let pulls = requests
            .iter()
            .filter_map(|one| match one {
                WireMessage::EntryPull(pull) => Some(pull.after),
                _ => None,
            })
            .collect();
        (proofs, pulls)
    };
    relay.requests();

    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let window = || BAN_WINDOW + Duration::from_secs(1);

    // A pull refused for now: the first, just after the proof, and then
    // a later one. And a pull reset for another reason, which is not
    // counted. Each case begins with the window gone by.
    for (reset, at) in [(Say::NotNow, 0), (Say::NotNow, 1), (Say::Reset, 1)] {
        a.clock.run_ahead(window());
        let pulls = Arc::new(AtomicU64::new(0));
        let counted = Arc::clone(&pulls);
        let how = reset.clone();
        relay.hook(move |request| match request {
            WireMessage::EntryPull(_) if counted.fetch_add(1, Ordering::SeqCst) == at => {
                Some(how.clone())
            }
            _ => None,
        });
        let began = std::time::Instant::now();
        let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
        let LeftRead::Read {
            entries,
            whole,
            reached,
        } = &read[0].read
        else {
            panic!("{read:?}");
        };
        match reset {
            Say::NotNow => {
                assert!(*whole, "{read:?}");
                assert_eq!(entries.len(), 3);
                assert_eq!(ids(entries), ids(&held));
                assert_eq!(*reached, LeftPlace { mark, next: 3 });
                // The same page asked again, and the proof sent once.
                let mut pulled = vec![0, 1, 2, 3];
                pulled.insert(at as usize, at);
                assert_eq!(asked(&relay), (1, pulled), "{at}");
                // It waited before it asked again, and the refusal was
                // counted.
                assert!(began.elapsed() >= Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS));
                assert_eq!(refused(&a), 1);
            }
            _ => {
                assert!(!*whole, "{read:?}");
                assert_eq!(ids(entries), ids(&held[..1]));
                assert_eq!(*reached, LeftPlace { mark, next: 1 });
                assert_eq!(asked(&relay), (1, vec![0, 1]));
                assert_eq!(refused(&a), 0);
            }
        }
    }

    // Refused for now twice within the window, with a page between: the
    // relay is at its count at the second, and the read ends there in
    // part, with no wait.
    a.clock.run_ahead(window());
    let pulls = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pulls);
    let second: Arc<Mutex<Option<std::time::Instant>>> = Arc::default();
    let at_the_second = Arc::clone(&second);
    relay.hook(move |request| match request {
        WireMessage::EntryPull(_) => {
            let n = counted.fetch_add(1, Ordering::SeqCst);
            if n == 3 {
                *at_the_second.lock().unwrap() = Some(std::time::Instant::now());
            }
            [1, 3].contains(&n).then_some(Say::NotNow)
        }
        _ => None,
    });
    let began = std::time::Instant::now();
    let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
    let LeftRead::Read {
        entries,
        whole,
        reached,
    } = &read[0].read
    else {
        panic!("{read:?}");
    };
    // It waited out the first refusal, and not the second: at the count
    // it ends at once, well within the wait it would have made.
    let wait = Duration::from_secs(OUTBOX_FLUSH_INTERVAL_SECS);
    assert!(began.elapsed() >= wait, "{:?}", began.elapsed());
    let since = second
        .lock()
        .unwrap()
        .expect("the second refusal")
        .elapsed();
    assert!(since < wait, "{since:?}");
    assert!(!*whole, "{read:?}");
    assert_eq!(ids(entries), ids(&held[..2]));
    assert_eq!(*reached, LeftPlace { mark, next: 2 });
    assert_eq!(asked(&relay), (1, vec![0, 1, 1, 2]));
    assert_eq!(refused(&a), 2);

    // At its count, the relay is asked nothing by the next read, from
    // where the last ended: it was not read. Once the window has gone by,
    // the read goes on there to the channel's end.
    relay.hook(|_| None);
    let on = HashMap::from([("relay".to_string(), *reached)]);
    let read = reads_left_from(&a, old, by_secret(), None, on.clone(), soon()).await;
    let at_its_count =
        "the relay refused too many requests. This device asks it nothing more for a while.";
    assert_eq!(read[0].read, LeftRead::NotRead(at_its_count.into()));
    assert_eq!(asked(&relay), (0, vec![]));
    a.clock.run_ahead(window());
    let read = reads_left_from(&a, old, by_secret(), None, on, soon()).await;
    assert_eq!(handed_ids(&read[0].read), Some((ids(&held[2..]), true)));

    // A page more than a minute after the read began, and a refusal just
    // after it: the minute is the page's, and the read asks again and
    // goes on to the channel's end.
    a.clock.run_ahead(window());
    relay.requests();
    let clock = a.clock.clone();
    let pulls = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pulls);
    relay.hook(move |request| match request {
        WireMessage::EntryPull(_) => match counted.fetch_add(1, Ordering::SeqCst) {
            0 => {
                clock.run_ahead(Duration::from_secs(61));
                None
            }
            1 => Some(Say::NotNow),
            _ => None,
        },
        _ => None,
    });
    let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
    assert_eq!(handed_ids(&read[0].read), Some((ids(&held), true)));
    assert_eq!(asked(&relay), (1, vec![0, 1, 1, 2, 3]));

    // A refusal that comes more than a minute after the last page: the
    // read ends there in part, and does not ask again.
    a.clock.run_ahead(window());
    relay.requests();
    let clock = a.clock.clone();
    let pulls = Arc::new(AtomicU64::new(0));
    let counted = Arc::clone(&pulls);
    relay.hook(move |request| match request {
        WireMessage::EntryPull(_) if counted.fetch_add(1, Ordering::SeqCst) == 1 => {
            clock.run_ahead(Duration::from_secs(61));
            Some(Say::NotNow)
        }
        _ => None,
    });
    let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
    let LeftRead::Read { entries, whole, .. } = &read[0].read else {
        panic!("{read:?}");
    };
    assert!(!*whole, "{read:?}");
    assert_eq!(ids(entries), ids(&held[..1]));
    assert_eq!(asked(&relay), (1, vec![0, 1]));
    assert_eq!(refused(&a), 1);

    // A proof refused for now is said as a proof's: nothing was read,
    // and it is counted.
    a.clock.run_ahead(window());
    relay.requests();
    relay.hook(|request| matches!(request, WireMessage::ChannelProve(_)).then_some(Say::NotNow));
    let read = reads_left_from(&a, old, by_secret(), None, HashMap::new(), soon()).await;
    let said = "the relay refused the proof for now. It takes no more from this connection in \
                this minute.";
    assert_eq!(read[0].read, LeftRead::NotRead(said.into()));
    assert_eq!(asked(&relay), (1, vec![]));
    assert_eq!(refused(&a), 1);
}

/// **A read of a generation that was left counts each proof it sends,
/// and keeps places back for the device's own channels** (decision
/// 2026-10-04 §16), against a stand-in that sees every request. A relay
/// remembers the proofs of so many channels for one connection, of
/// channels that it holds or not, and looks at none beyond them: here
/// thirteen.
///
/// The device holds five channels of its own, the names of secrets among
/// them, and reads thirty of a
/// generation that was left, of which the relay holds none: it answers
/// each proof with no. Each of those proofs is counted all the same. On
/// one connection the device sends thirteen proofs and not one more:
/// eight for what it reads, and one for each channel of its own, whether
/// the pass or the read comes first there. **Where a read finds no room
/// it asks nothing of the relay, and says so;** on a connection that is
/// made again it goes on from the channel it was at, and every channel
/// is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_of_what_was_left_counts_its_proofs_and_keeps_places_for_the_devices_own() {
    const MOST: usize = 13;
    let relay = StandIn::started().await;
    let mut a = Device::proving_at_most("laptop", MOST);
    a.makes_the_phrase(&phrase());
    for name in ["one", "two", "three"] {
        a.holds(name);
    }
    let own: BTreeSet<[u8; 32]> = ["one", "two", "three"]
        .iter()
        .map(|name| a.channel(name))
        .chain([a.personal(), a.channel(SECRETS_CHANNEL_NAME)])
        .collect();
    // Thirty channels of a generation that was left, and three more:
    // names that the device does not hold, each with its secret.
    let left: Vec<([u8; 32], [u8; 32])> = (0..33)
        .map(|n| {
            let secret = derive::own_secret(&a.secret(), &format!("left-{n}")).unwrap();
            (secret, derive::channel_id(&secret).unwrap())
        })
        .collect();
    // The proofs that the relay saw since it was last asked: those of
    // the device's own channels, and those of channels that were left.
    let proofs = |relay: &StandIn| -> (usize, usize) {
        let proved: Vec<[u8; 32]> = relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::ChannelProve(prove) => Some(prove.channel),
                _ => None,
            })
            .collect();
        let of_its_own = proved.iter().filter(|channel| own.contains(*channel));
        let of_its_own = of_its_own.count();
        (of_its_own, proved.len() - of_its_own)
    };

    a.connects_to("relay", relay.port, relay.key).await;
    // On the first connection the pass comes first: a proof for each
    // channel of the device's own.
    a.passes().await;
    let mut on_this_connection = proofs(&relay);
    assert_eq!(on_this_connection, (5, 0));
    let mut connections = vec![];
    for (secret, channel) in &left[..30] {
        loop {
            let by = ProvedBy::Secret(zeroize::Zeroizing::new(*secret));
            let read = reads_left(&a, *channel, by).await;
            let (of_its_own, of_what_was_left) = proofs(&relay);
            on_this_connection.0 += of_its_own;
            on_this_connection.1 += of_what_was_left;
            match &read[0].read {
                // The relay holds none of it: the proof was sent, and
                // is counted.
                LeftRead::NotHeld => {
                    assert_eq!(of_what_was_left, 1);
                    break;
                }
                // No room: nothing was asked of the relay. The pass
                // still has a place for each channel of the device's
                // own, and the connection then has as many proofs as a
                // relay remembers, and not one more.
                LeftRead::NoRoom => {
                    assert_eq!((of_its_own, of_what_was_left), (0, 0));
                    a.passes().await;
                    on_this_connection.0 += proofs(&relay).0;
                    assert_eq!(on_this_connection, (5, MOST - 5));
                    connections.push(on_this_connection);
                    // Made again, a connection starts with none
                    // remembered: here the read comes first.
                    a.connects_to("relay", relay.port, relay.key).await;
                    on_this_connection = (0, 0);
                }
                other => panic!("{other:?}"),
            }
        }
    }
    // Thirty channels, eight on a connection: three connections that
    // were filled, and six on the fourth, where the pass then proves
    // each channel of the device's own.
    assert_eq!(connections, vec![(5, 8); 3]);
    assert_eq!(on_this_connection, (0, 6));
    a.passes().await;
    assert_eq!(proofs(&relay), (5, 0));
    // Two more are read there, and the connection is full: a third has
    // no room.
    let reads = |n: usize| {
        let (secret, channel) = left[n];
        reads_left(
            &a,
            channel,
            ProvedBy::Secret(zeroize::Zeroizing::new(secret)),
        )
    };
    for n in [30, 31] {
        assert_eq!(reads(n).await[0].read, LeftRead::NotHeld);
    }
    assert_eq!(reads(32).await[0].read, LeftRead::NoRoom);
    assert_eq!(proofs(&relay), (0, 2));
    // A channel that was read on this connection has its place there,
    // which the relay remembers: it is read again with no room asked.
    assert_eq!(reads(29).await[0].read, LeftRead::NotHeld);
    assert_eq!(proofs(&relay), (0, 1));
}

// ── A read of a channel of its own, with places of its own ───────────

/// Ask the device's engine to begin a read of `channel`, a channel of its
/// own, with places of its own (decision 2026-10-17 §4.2), and read its
/// first round for `lasts`, as the node does where a command's work
/// asked. Returns the read's ID, where it began.
async fn begins_a_read(device: &Device, channel: [u8; 32], lasts: Duration) -> Option<ReadId> {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let until = device.clock.now() + lasts;
    let ask = OwnAsk::Begin {
        channel,
        until,
        answer,
    };
    device.engine.own(&device.relays, ask).await;
    answered.await.unwrap()
}

/// Ask the device's engine to read one round more of the read named
/// `read`, for `lasts`. Returns whether the node keeps that read.
async fn reads_on(device: &Device, read: &ReadId, lasts: Duration) -> bool {
    let (answer, answered) = tokio::sync::oneshot::channel();
    let until = device.clock.now() + lasts;
    let ask = OwnAsk::ReadOn {
        read: *read,
        until,
        answer,
    };
    device.engine.own(&device.relays, ask).await;
    answered.await.unwrap()
}

/// What the read named `read` has of the relay that the device calls
/// `name`.
fn read_at(device: &Device, read: &ReadId, name: &str) -> OwnAt {
    let read = device
        .state
        .own_channels
        .reads()
        .get(read, device.clock.now())
        .unwrap();
    read.at(name).unwrap().clone()
}

/// A holding of one channel at a stand-in: its mark, and its entries as
/// they travel.
type Holding = Arc<Mutex<([u8; 8], Vec<Vec<u8>>)>>;

/// What a stand-in answers a pull with, where it holds `holding` of
/// `channel`: one entry a page, from the place asked after in that
/// holding, and from the start under another mark. Of any other channel
/// it hands nothing.
fn page_by_page(channel: [u8; 32], holding: Holding) -> impl FnMut(&EntryPull) -> EntryPulled {
    move |pull| {
        if pull.channel != channel {
            return EntryPulled {
                entries: Vec::new(),
                next: pull.after,
                mark: pull.mark,
            };
        }
        let (mark, held) = holding.lock().unwrap().clone();
        let after = if pull.mark == mark { pull.after } else { 0 };
        let entries: Vec<_> = held
            .iter()
            .skip(after as usize)
            .take(1)
            .map(|entry| entry.clone().into())
            .collect();
        EntryPulled {
            next: after + entries.len() as u64,
            entries,
            mark,
        }
    }
}

/// The places that each pull of `channel` among `requests` asked from.
fn pulled_from(requests: &[WireMessage], channel: &[u8; 32]) -> Vec<([u8; 8], u64)> {
    requests
        .iter()
        .filter_map(|request| match request {
            WireMessage::EntryPull(pull) if pull.channel == *channel => {
                Some((pull.mark, pull.after))
            }
            _ => None,
        })
        .collect()
}

/// A read with places of its own (decision 2026-10-17 §4.2 item 2),
/// against a stand-in: it reads the channel from the start, under the
/// mark of no holding, and not from the place that the pass keeps there;
/// it reads to the end of what the relay holds, and notes what it handed
/// in each slot. What it was handed is stored. The place that the device
/// keeps at the relay, and how far it sent the relay the channel, are as
/// they were, though the relay hands the channel under another holding,
/// which a pass would read as one that dropped what it was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_starts_from_the_start_and_leaves_the_stored_place_and_what_was_sent()
 {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let (mut device, desktop) = (Device::new("laptop"), Device::new("desktop"));
    device.makes_the_phrase(&phrase());
    device.adds(&desktop);
    device.holds("notes");
    desktop.holds("notes");
    let mine = [
        device.writes("notes", "a.md", "by the laptop"),
        device.writes("notes", "b.md", "by the laptop"),
    ];
    let notes = device.channel("notes");
    let wires: Vec<Vec<u8>> = mine.iter().map(|entry| entry.to_wire()).collect();
    let holding: Holding = Arc::new(Mutex::new(([9; 8], wires)));
    relay.pulls(page_by_page(notes, holding.clone()));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let key = relay.key;
    let kept = |device: &Device| kept_rows::kept(&device.db(), &key, &notes).unwrap();
    let before = kept(&device);
    assert_eq!(before.place, Some(([9; 8], 2)));
    assert!(before.sent_to > 0);

    // The relay holds the channel anew, under another mark, with an entry
    // of the desktop's beside the laptop's.
    let theirs = desktop.writes("notes", "c.md", "by the desktop");
    {
        let mut held = holding.lock().unwrap();
        held.0 = [8; 8];
        held.1.push(theirs.to_wire());
    }
    // On a new connection the read proves the channel itself, and the
    // relay answers no: that moves nothing that the device keeps either.
    relay.holds_what_is_proved(false);
    device.connects_to("relay", relay.port, relay.key).await;
    relay.requests();
    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    let read = read.expect("a read of a channel of the device's own begins");
    let pulled = pulled_from(&relay.requests(), &notes);
    assert_eq!(pulled, [([0; 8], 0), ([8; 8], 1), ([8; 8], 2), ([8; 8], 3)]);
    let at = read_at(&device, &read, "relay");
    assert_eq!(at.read, ReadAt::ToItsEnd);
    assert_eq!(at.place, ([8; 8], 3));
    let mut handed: Vec<[u8; 32]> = at.handed.values().flatten().map(|e| e.id()).collect();
    let mut all = vec![mine[0].id(), mine[1].id(), theirs.id()];
    handed.sort();
    all.sort();
    assert_eq!(handed, all);
    assert_eq!(at.handed[&theirs.slot].len(), 1);
    // What it was handed is stored, and nothing that the device keeps of
    // the relay moved.
    assert!(device.holds_of(&notes).contains(&theirs.id()));
    assert_eq!(kept(&device), before);
    // The control: a pass reads that holding as one that dropped what it
    // was sent, and keeps its place in it.
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(kept(&device).place, Some(([8; 8], 3)));
}

/// Whether the device's sync cycle has been asked for, and not yet
/// begun: the wake is taken, so that the next look starts afresh.
async fn cycle_asked(device: &Device) -> bool {
    let woken = device.state.sync_control.woken();
    tokio::time::timeout(Duration::ZERO, woken).await.is_ok()
}

/// **A read with places of its own that stores an entry of a name wakes
/// the sync cycle**, as a page of the pass does, so that the entry is
/// written to its file at once and not a cycle later. A read that
/// stores nothing new does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_that_stores_an_entry_of_a_name_wakes_the_sync_cycle() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let (mut device, desktop) = (Device::new("laptop"), Device::new("desktop"));
    device.makes_the_phrase(&phrase());
    device.adds(&desktop);
    device.holds("notes");
    desktop.holds("notes");
    let mine = device.writes("notes", "a.md", "by the laptop");
    let notes = device.channel("notes");
    let holding: Holding = Arc::new(Mutex::new(([9; 8], vec![mine.to_wire()])));
    relay.pulls(page_by_page(notes, holding.clone()));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // The relay comes to hold an entry of the desktop's, which no pass
    // has read yet.
    let theirs = desktop.writes("notes", "c.md", "by the desktop");
    holding.lock().unwrap().1.push(theirs.to_wire());
    cycle_asked(&device).await;
    assert!(!device.holds_of(&notes).contains(&theirs.id()));

    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    assert!(
        read.is_some(),
        "a read of a channel of the device's own begins"
    );
    assert!(device.holds_of(&notes).contains(&theirs.id()));
    assert!(
        cycle_asked(&device).await,
        "the read stored c.md, and the cycle was not woken"
    );

    // Read again, it stores nothing it did not hold.
    let again = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    assert!(again.is_some());
    assert!(
        !cycle_asked(&device).await,
        "a read that stored nothing woke the cycle"
    );
}

/// A read with places of its own runs outside the database's lock
/// (decision 2026-10-17 §4.2 item 3): while a relay is asked for each
/// page, the lock is free for anything else the node does.
///
/// The read runs on the test's runtime, and the test waits for it on its
/// own thread, with a time out: a read that held the lock would block
/// every thread of the runtime that asks for it, and the test fails
/// rather than waits. It then leaves that runtime as it is.
#[test]
fn a_read_with_places_of_its_own_does_not_hold_the_lock_while_it_reads() {
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(4)
        .enable_all()
        .build()
        .unwrap();
    let (device, relay, notes) = runtime.block_on(async {
        let relay = StandIn::started().await;
        relay.holds_what_is_proved(true);
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        let wires: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
            .iter()
            .map(|file| device.writes("notes", file, "a text").to_wire())
            .collect();
        let notes = device.channel("notes");
        relay.pulls(page_by_page(notes, Arc::new(Mutex::new(([9; 8], wires)))));
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        (device, relay, notes)
    });

    // As each pull of the channel arrives, the stand-in tries the lock.
    let free: Arc<Mutex<Vec<bool>>> = Arc::default();
    let (seen, state) = (free.clone(), device.state.clone());
    relay.hook(move |request| {
        if matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes) {
            seen.lock().unwrap().push(state.db.try_lock().is_ok());
        }
        None
    });
    let (engine, relays) = (device.engine.clone(), device.relays.clone());
    let until = device.clock.now() + Duration::from_secs(20);
    let (sent, ended) = std::sync::mpsc::channel();
    runtime.spawn(async move {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let ask = OwnAsk::Begin {
            channel: notes,
            until,
            answer,
        };
        engine.own(&relays, ask).await;
        let _ = sent.send(answered.await.unwrap());
    });
    let Ok(read) = ended.recv_timeout(Duration::from_secs(40)) else {
        // Its threads may be held for good: nothing of it is dropped.
        std::mem::forget((device, relay, runtime));
        panic!("the read did not end: it held the database's lock");
    };
    let read = read.expect("a read");
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::ToItsEnd);
    let free = free.lock().unwrap().clone();
    assert_eq!(free.len(), 4, "a page for each entry, and the end");
    assert!(free.iter().all(|free| *free), "{free:?}");
}

/// A read with places of its own is kept under its ID, and read on round
/// by round: each round goes on at a relay from the place that the read
/// reached there, and moves no place that the device keeps. A relay that
/// was not reached is not asked again. A read that the node does not
/// know is read nowhere, and a channel that is not the device's own is
/// not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_reads_on_under_its_id_from_the_place_it_reached() {
    let (relay, other) = (StandIn::started().await, StandIn::started().await);
    relay.holds_what_is_proved(true);
    other.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    // The relay hands one entry a page, without end.
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    relay.pulls(taking_a_moment(move |pull| {
        let after = if pull.mark == [9; 8] { pull.after } else { 0 };
        let entries = match pull.channel == notes {
            true => vec![entry.clone().into()],
            false => Vec::new(),
        };
        EntryPulled {
            next: after + entries.len() as u64,
            entries,
            mark: [9; 8],
        }
    }));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // A second relay, which the device has not reached. (It is set up
    // with it once it has woken: a relay that was never reached holds
    // every leave back while a device wakes.)
    device.set_up_with("other");
    let key = relay.key;
    let kept = |device: &Device| kept_rows::kept(&device.db(), &key, &notes).unwrap();
    let before = kept(&device);

    let lasts = Duration::from_millis(500);
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    let first = read_at(&device, &read, "relay");
    assert_eq!(first.read, ReadAt::Reading);
    let (mark, reached) = first.place;
    assert_eq!(mark, [9; 8]);
    assert!(reached > 1, "{reached}");
    assert_eq!(read_at(&device, &read, "other").read, ReadAt::NotReached);
    assert_eq!(kept(&device), before);

    // The next round goes on from there. (A pull that the round before
    // cut off at its time, from that same place, may still arrive.)
    relay.requests();
    assert!(reads_on(&device, &read, lasts).await);
    let pulled = pulled_from(&relay.requests(), &notes);
    assert_eq!(pulled.first(), Some(&([9; 8], reached)));
    let second = read_at(&device, &read, "relay");
    assert_eq!(second.read, ReadAt::Reading);
    assert!(second.place.1 > reached);
    assert_eq!(kept(&device), before);

    // The relay that was not reached is connected now, and is not asked.
    device.connects_to("other", other.port, other.key).await;
    other.requests();
    assert!(reads_on(&device, &read, lasts).await);
    assert!(pulled_from(&other.requests(), &notes).is_empty());
    assert_eq!(read_at(&device, &read, "other").read, ReadAt::NotReached);

    // A read the node does not know; a channel that is not its own: no
    // pull but the one, from the read's own place, that the round before
    // cut off at its time and that may still arrive.
    relay.requests();
    assert!(!reads_on(&device, &[7; 16], lasts).await);
    assert_eq!(begins_a_read(&device, [7; 32], lasts).await, None);
    let place = read_at(&device, &read, "relay").place;
    let pulled = pulled_from(&relay.requests(), &notes);
    assert!(
        pulled.iter().all(|one| *one == place) && pulled.len() <= 1,
        "{pulled:?}"
    );
    assert!(
        device
            .state
            .own_channels
            .reads()
            .get(&read, device.clock.now())
            .is_some()
    );

    // A node that is held up reads nothing (decision 2026-10-04 §10.1):
    // no read begins, and a round asks no relay.
    let held = cordelia_api::state::Held::EarlierDatabase("from before".into());
    device.state.held.hold(held);
    assert_eq!(begins_a_read(&device, notes, lasts).await, None);
    assert!(reads_on(&device, &read, lasts).await);
    assert!(pulled_from(&relay.requests(), &notes).is_empty());
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::InPart);
}

/// What a read with places of its own takes from a relay is within what
/// the device takes from that relay in a minute, with the pass, and not
/// beside it (decision 2026-10-17 §4.2 item 2): the read pulls until what
/// it took leaves no room for an entry of the largest size beside the
/// room that a relay keeps for the answer to a show, waits for room, and
/// is still read in part when its round ends; and the pass then takes
/// nothing more there in that minute.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_takes_within_what_the_pass_takes_from_a_relay() {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES};
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let secret = device.name_secret("notes");
    let author = NodeIdentity::from_seed(*device.state.identity.seed()).unwrap();
    let largest = move |n: u64| -> Vec<u8> {
        let name = format!("{n}.md");
        let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
        sealed(&author, &secret, 1, &name, Value::Text(text)).to_wire()
    };
    // The relay hands nothing of the name until the device has had its
    // pass, and then entries of the largest size, without end.
    let endless = Arc::new(AtomicBool::new(false));
    let handing = endless.clone();
    relay.pulls(move |pull| {
        if pull.channel != notes || !handing.load(Ordering::SeqCst) {
            return EntryPulled {
                entries: Vec::new(),
                next: pull.after,
                mark: pull.mark,
            };
        }
        let after = if pull.mark == [5; 8] { pull.after } else { 0 };
        EntryPulled {
            entries: vec![largest(after).into()],
            next: after + 1,
            mark: [5; 8],
        }
    });
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(device.counts("relay").pulled, 0);
    endless.store(true, Ordering::SeqCst);
    relay.requests();

    // A page of one entry of the largest size at a time: as many as leave
    // room for one more beside the room for the answer to a show.
    let read = begins_a_read(&device, notes, Duration::from_secs(3)).await;
    let read = read.unwrap();
    let most =
        (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES) / entry_cost(MAX_ITEM_BYTES);
    assert_eq!(most, 30);
    assert_eq!(pulled_from(&relay.requests(), &notes).len() as u64, most);
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::Reading, ([5; 8], most)));
    assert_eq!(device.counts("relay").pulled, most);

    // A round of a second, while there is no room, waits no longer than
    // its second, and asks nothing.
    let began = std::time::Instant::now();
    assert!(reads_on(&device, &read, Duration::from_secs(1)).await);
    let elapsed = began.elapsed();
    assert!(elapsed < Duration::from_millis(1800), "{elapsed:?}");
    assert!(pulled_from(&relay.requests(), &notes).is_empty());

    // The pass takes nothing more there in that minute.
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert!(pulled_from(&relay.requests(), &notes).is_empty());
}

/// What a read with places of its own asks of a relay is within what the
/// device asks of that relay in a minute on the streams of its channels,
/// with the pass: where that is asked, the read asks nothing more, waits
/// no longer than its round's time, and is still read in part when its
/// round ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_asks_within_what_the_device_asks_of_a_relay() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let link = device.link("relay");
    let proof = proof_on(&device, "relay", "notes");
    let entry = device.latest();
    let under = entry.id();
    let mut refused = None;
    for n in 0..OWN_ENTRY_REQUESTS_PER_MINUTE as usize {
        if n % 200 == 0 {
            device
                .engine
                .leave()
                .show(&link, &entry, true, true)
                .await
                .unwrap();
        }
        let asked = Asked {
            under: &under,
            request: &proof,
            gated: false,
        };
        let leave = device.engine.leave();
        let asked = leave.open(&device.state.db, &link, asked, |_| (), |_| (), |_, _| ());
        if let Err(why) = asked.await {
            refused = Some(why);
            break;
        }
    }
    assert_eq!(refused, Some(Refused::AskedEnough));
    relay.requests();

    let began = std::time::Instant::now();
    let read = begins_a_read(&device, notes, Duration::from_secs(1)).await;
    let elapsed = began.elapsed();
    assert!(elapsed < Duration::from_millis(1800), "{elapsed:?}");
    let read = read.unwrap();
    let asked: Vec<WireMessage> = relay.requests();
    let of_a_channel = |one: &&WireMessage| {
        matches!(
            one,
            WireMessage::EntryPull(_) | WireMessage::ChannelProve(_) | WireMessage::EntryPush(_)
        )
    };
    assert_eq!(asked.iter().filter(of_a_channel).count(), 0);
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::Reading, ([0; 8], 0)));
}

/// Wait, within thirty seconds, until `holds` says that what is said in
/// `what` has come to be.
async fn comes_to_be(what: &str, holds: impl Fn() -> bool) {
    for _ in 0..600 {
        if holds() {
            return;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    panic!("timed out waiting for: {what}");
}

/// What a stand-in answers a pull with, where it hands, of each channel
/// in `held`, its one entry on every page, without end, under the mark
/// `[9; 8]`. Of any other channel it hands nothing.
fn without_end(held: Vec<([u8; 32], Vec<u8>)>) -> impl FnMut(&EntryPull) -> EntryPulled {
    move |pull| {
        let after = if pull.mark == [9; 8] { pull.after } else { 0 };
        let entries: Vec<_> = held
            .iter()
            .filter(|(channel, _)| *channel == pull.channel)
            .map(|(_, entry)| entry.clone().into())
            .collect();
        EntryPulled {
            next: after + entries.len() as u64,
            entries,
            mark: [9; 8],
        }
    }
}

/// `pulled`, where the stand-in takes a moment over each page. With pages
/// that take no time, a fast machine has a read of half a second take all
/// that a device takes from a relay in a minute
/// (PUSH_BYTES_PER_PEER_PER_MINUTE), and leaves the next read none.
fn taking_a_moment(
    mut pulled: impl FnMut(&EntryPull) -> EntryPulled,
) -> impl FnMut(&EntryPull) -> EntryPulled {
    move |pull| {
        std::thread::sleep(Duration::from_millis(10));
        pulled(pull)
    }
}

/// A relay that refuses a pull for now, as one does where it has handed
/// the connection what it may in a minute with the answers to shows, is
/// asked again on the same connection once a little time has gone by:
/// the read goes on there, to the channel's end. A pull reset for any
/// other reason ends the read there in that round, as not reached.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_with_places_of_its_own_waits_out_a_pull_refused_for_now() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let wires: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let notes = device.channel("notes");
    relay.pulls(page_by_page(notes, Arc::new(Mutex::new(([9; 8], wires)))));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    for reset in [Say::NotNow, Say::Reset] {
        // Each from no refusal for now that the relay is counted to have
        // given.
        device.clock.run_ahead(BAN_WINDOW + Duration::from_secs(1));
        let (once, how) = (Arc::new(AtomicBool::new(true)), reset.clone());
        relay.hook(move |request| {
            let second = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes && pull.after == 1);
            (second && once.swap(false, Ordering::SeqCst)).then(|| how.clone())
        });
        relay.requests();
        let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
        let at = read_at(&device, &read.unwrap(), "relay");
        let pulled = pulled_from(&relay.requests(), &notes);
        match reset {
            Say::NotNow => {
                let all = [
                    ([0; 8], 0),
                    ([9; 8], 1),
                    ([9; 8], 1),
                    ([9; 8], 2),
                    ([9; 8], 3),
                ];
                assert_eq!(pulled, all);
                assert_eq!((at.read, at.place), (ReadAt::ToItsEnd, ([9; 8], 3)));
                assert_eq!(at.handed.len(), 3);
            }
            _ => {
                assert_eq!(pulled, [([0; 8], 0), ([9; 8], 1)]);
                assert_eq!((at.read, at.place), (ReadAt::InPart, ([9; 8], 1)));
            }
        }
    }
}

/// A relay that refuses every pull for now is asked again only short of
/// its count of breaches (BAN_THRESHOLD): a relay refuses a breach of its
/// rates with the same reset, and cuts off an address at that count. It
/// is then not reached in that round, so it does not hold the round to
/// its time, nor a read of another channel behind it, which asks it
/// nothing once it is at that count. A relay that
/// refuses a pull for now a minute after the last page it handed is not
/// reached at once. A relay that resets every pull otherwise is not
/// reached at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_refuses_every_pull_is_not_reached_and_holds_up_no_other_read() {
    use cordelia_core::protocol::BAN_THRESHOLD;
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (notes, lab) = (device.channel("notes"), device.channel("lab"));
    let lab_entry = device.writes("lab", "a.md", "a text").to_wire();
    relay.pulls(page_by_page(
        lab,
        Arc::new(Mutex::new(([9; 8], vec![lab_entry]))),
    ));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;

    // Reset otherwise: not reached at once.
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        of_notes.then_some(Say::Reset)
    });
    let began = std::time::Instant::now();
    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    assert_eq!(
        read_at(&device, &read.unwrap(), "relay").read,
        ReadAt::NotReached
    );
    assert!(began.elapsed() < Duration::from_secs(5));

    // Refused for now, every time: asked no more than BAN_THRESHOLD - 1
    // times, and a read of another channel, asked for meanwhile, reads on.
    let refused = Arc::new(AtomicU64::new(0));
    let counted = refused.clone();
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        if of_notes {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        of_notes.then_some(Say::NotNow)
    });
    let (engine, relays, clock) = (
        device.engine.clone(),
        device.relays.clone(),
        device.clock.clone(),
    );
    let first = tokio::spawn(async move {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let until = clock.now() + Duration::from_secs(115);
        let ask = OwnAsk::Begin {
            channel: notes,
            until,
            answer,
        };
        engine.own(&relays, ask).await;
        answered.await.unwrap().unwrap()
    });
    comes_to_be("a pull refused", || refused.load(Ordering::SeqCst) >= 1).await;
    relay.requests();
    let began = std::time::Instant::now();
    let second = begins_a_read(&device, lab, Duration::from_secs(20)).await;
    let waited = began.elapsed();
    let first = tokio::time::timeout(Duration::from_secs(5), first).await;
    let first = first.expect("the first read ends").unwrap();
    let at = read_at(&device, &first, "relay");
    assert_eq!(at.read, ReadAt::NotReached);
    let counted = device.engine.refused_for_now(&relay.key);
    assert_eq!(counted, (BAN_THRESHOLD - 1) as usize);
    assert_eq!(refused.load(Ordering::SeqCst), u64::from(BAN_THRESHOLD - 1));
    // The second read was not held up behind the first: it ended within
    // seconds, and the relay, at its count by then, was not asked for
    // the second channel at all.
    assert!(waited < Duration::from_secs(10), "{waited:?}");
    let second = read_at(&device, &second.unwrap(), "relay");
    assert_eq!(second.read, ReadAt::NotReached);
    assert!(pulled_from(&relay.requests(), &lab).is_empty());

    // Refused for now as a minute has gone by since the round began:
    // asked once, and not reached. (The refusals before have left the
    // window by then.)
    device.clock.run_ahead(BAN_WINDOW + Duration::from_secs(1));
    assert_eq!(device.engine.refused_for_now(&relay.key), 0);
    let (once, clock) = (Arc::new(AtomicBool::new(true)), device.clock.clone());
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        if !(of_notes && once.swap(false, Ordering::SeqCst)) {
            return None;
        }
        clock.run_ahead(A_MINUTE);
        Some(Say::NotNow)
    });
    relay.requests();
    let read = begins_a_read(&device, notes, Duration::from_secs(110)).await;
    let at = read_at(&device, &read.unwrap(), "relay");
    assert_eq!(at.read, ReadAt::NotReached);
    assert_eq!(device.engine.refused_for_now(&relay.key), 1);
    assert_eq!(pulled_from(&relay.requests(), &notes).len(), 1);
}

/// A proof, or a show, that a relay refuses for now counts for the relay
/// as a pull's refusal does: a proof refused on two connections leaves the
/// relay at its count, and the third read there sends no proof at all. A
/// show that it refuses for now counts the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_proof_or_a_show_that_a_relay_refuses_for_now_counts_for_it() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (notes, lab) = (device.channel("notes"), device.channel("lab"));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let proofs_of = |relay: &StandIn, channel: [u8; 32]| {
        let of = |one: &WireMessage| matches!(one, WireMessage::ChannelProve(prove) if prove.channel == channel);
        relay.requests().iter().filter(|one| of(one)).count()
    };
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let lasts = Duration::from_secs(10);

    // Proofs refused for now, each read on a new connection.
    relay.hook(move |request| {
        let of_lab = matches!(request, WireMessage::ChannelProve(prove) if prove.channel == lab);
        of_lab.then_some(Say::NotNow)
    });
    relay.requests();
    for (n, asked) in [(1, 1), (2, 1), (2, 0)] {
        device.connects_to("relay", relay.port, relay.key).await;
        let read = begins_a_read(&device, lab, lasts).await.unwrap();
        let at = read_at(&device, &read, "relay");
        assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
        assert_eq!(refused(&device), n);
        assert_eq!(proofs_of(&relay, lab), asked, "the read at {n}");
    }

    // A show refused for now: the read's leave has run out, and its show
    // is refused.
    device.clock.run_ahead(BAN_WINDOW + Duration::from_secs(1));
    assert_eq!(refused(&device), 0);
    relay.hook(move |request| {
        let shows = matches!(
            request,
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
        );
        shows.then_some(Say::NotNow)
    });
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::NotReached);
    assert_eq!(refused(&device), 1);
}

/// A read sends nothing while the relay is at its count of refusals for
/// now, not even a show made again: a short show refused for now is not
/// followed by a whole one at the count, and where the shows are answered
/// again, no show, proof or pull goes out until a refusal has left the
/// window. A pass is not held back by the count: its pull reaches the
/// relay. The count is of refusals already made, not of requests in
/// flight: a read's request sent below the count can still be refused at
/// the same moment as one from another door on the connection, and so be
/// the relay's third in its window, which the record accepts (decision
/// 2026-10-17 §11). This test does not send from two doors at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_sends_nothing_while_the_relay_is_at_its_count() {
    use cordelia_core::protocol::BAN_THRESHOLD;
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (notes, lab) = (device.channel("notes"), device.channel("lab"));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let lasts = Duration::from_secs(10);

    // One refusal: the proof of a channel on a new connection.
    device.connects_to("relay", relay.port, relay.key).await;
    relay.hook(move |request| {
        let of_lab = matches!(request, WireMessage::ChannelProve(prove) if prove.channel == lab);
        of_lab.then_some(Say::NotNow)
    });
    begins_a_read(&device, lab, lasts).await.unwrap();
    assert_eq!(refused(&device), 1);

    // The leave runs out, and every show is refused for now: the short
    // show is refused, which brings the relay to its count, and no whole
    // show follows it.
    device
        .clock
        .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
    relay.hook(move |request| {
        let shows = matches!(
            request,
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
        );
        shows.then_some(Say::NotNow)
    });
    relay.requests();
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::NotReached);
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);
    let shows: Vec<Seen> = relay.seen();
    assert_eq!(shows, [Seen::Short]);

    // Shows are answered again: still nothing at all is sent for a read.
    relay.hook(|_| None);
    device
        .clock
        .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
    let read = begins_a_read(&device, lab, lasts).await.unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::NotReached);
    assert_eq!(relay.seen(), []);
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);

    // With leave given, a read's request is held as the stream would be
    // opened, and sends nothing: a pass's goes.
    let link = device.link("relay");
    let entry = device.latest();
    let under = entry.id();
    device
        .engine
        .leave()
        .show(&link, &entry, true, true)
        .await
        .unwrap();
    relay.seen();
    let proof = proof_on(&device, "relay", "notes");
    for (gated, sent) in [(true, false), (false, true)] {
        let asked = Asked {
            under: &under,
            request: &proof,
            gated,
        };
        let opened = device
            .engine
            .leave()
            .open(&device.state.db, &link, asked, |_| (), |_| (), |_, _| ())
            .await;
        assert_eq!(matches!(opened, Err(Refused::RefusedEnough)), !sent);
        assert_eq!(relay.seen().len(), usize::from(sent), "gated: {gated}");
    }
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);

    // A pass is not held back by the count: its pull reaches the relay.
    device
        .clock
        .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
    relay.requests();
    device.passes().await;
    assert!(!pulled_from(&relay.requests(), &notes).is_empty());
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);
}

/// **A let-go's read asks a relay at its count of refusals for now
/// nothing** (decision 2026-10-17 §4.2 item 2): the read before a carried
/// name is let go goes through the read with places of its own, which
/// is held to the relay's count as every read is. At the count, `sync
/// unmap` of the name reaches the relay with no request, says that it
/// was not reached, and the name stays held.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_let_gos_read_asks_a_relay_at_its_count_nothing() {
    use cordelia_api::sync::unmapped;
    use cordelia_api::types::SyncUnmapRequest;
    use cordelia_core::protocol::BAN_THRESHOLD;
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::with_a_network("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let now = device.now();
    cordelia_api::names::hold_for_a_carry(&device.db(), &device.state.identity, "lab", now)
        .unwrap();
    device.writes("lab", "a.md", "brought in by a carry");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let lasts = Duration::from_secs(10);

    // The relay is brought to its count: a proof refused for now on a new
    // connection, and then a short show.
    device.connects_to("relay", relay.port, relay.key).await;
    relay.hook(move |request| {
        let of_notes =
            matches!(request, WireMessage::ChannelProve(prove) if prove.channel == notes);
        of_notes.then_some(Say::NotNow)
    });
    begins_a_read(&device, notes, lasts).await.unwrap();
    device
        .clock
        .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
    relay.hook(move |request| {
        let shows = matches!(
            request,
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
        );
        shows.then_some(Say::NotNow)
    });
    begins_a_read(&device, notes, lasts).await.unwrap();
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);
    relay.hook(|_| None);
    device
        .clock
        .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
    relay.requests();

    // The let-go, as the command asks it, with the node taking its read
    // up as the node's loop does.
    let body = SyncUnmapRequest {
        folder: "lab".into(),
        read: None,
        ..Default::default()
    };
    let serves = async {
        let ask = device.state.own_channels.wait_own().await;
        device.engine.own(&device.relays, ask).await;
    };
    let (refusal, ()) = tokio::join!(unmapped(&device.state, &body), serves);
    let Err(cordelia_api::error::ApiError::Conflict(why)) = refusal else {
        panic!("not refused");
    };
    assert!(
        why.starts_with(
            "lab is not removed from this device. When this device read its relays just now, \
             none of them had 1 of its versions"
        ),
        "{why}"
    );
    assert!(why.contains("\n  relay: not reached.\n"), "{why}");
    assert!(relay.requests().is_empty());
    assert_eq!(refused(&device), (BAN_THRESHOLD - 1) as usize);
    let lab = device.channel("lab");
    assert!(device.holds_of(&lab).len() == 1);
}

/// A request refused for now counts for the relay wherever it was made:
/// a pull through the door for a carry, a proof through the door for a
/// typed key, a push of a pass, and a pull of a pass, whose refusals then
/// keep a read from the relay.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_request_refused_for_now_counts_wherever_it_was_made() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (old_secret, old) = (device.name_secret("lab"), device.channel("lab"));
    device.changes(&phrase(), &[&device], &[]);
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let window = || BAN_WINDOW + Duration::from_secs(1);

    // A pull through the door for a carry: the first, which the read
    // waits out and asks again.
    let first = Arc::new(AtomicBool::new(true));
    relay.hook(move |request| {
        let of_old = matches!(request, WireMessage::EntryPull(pull) if pull.channel == old);
        (of_old && first.swap(false, Ordering::SeqCst)).then_some(Say::NotNow)
    });
    let by = ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    reads_left(&device, old, by).await;
    assert_eq!(refused(&device), 1);

    // A proof through the door for a typed key, on a device of its own.
    let mut new = Device::new("desktop");
    new.connects_to("relay", relay.port, relay.key).await;
    let typed = types(&new, &device);
    relay.hook(|request| matches!(request, WireMessage::ChannelProve(_)).then_some(Say::NotNow));
    assert!(asks_for_hand_over(&new, "relay", &typed).await.is_err());
    assert_eq!(new.engine.refused_for_now(&relay.key), 1);

    // A push of a pass.
    device.clock.run_ahead(window());
    assert_eq!(refused(&device), 0);
    relay.hook(|request| matches!(request, WireMessage::EntryPush(_)).then_some(Say::NotNow));
    device.writes("notes", "a.md", "a text");
    device.sends().await;
    assert_eq!(refused(&device), 1);

    // Two pulls of passes: then a read asks the relay nothing.
    device.clock.run_ahead(window());
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        of_notes.then_some(Say::NotNow)
    });
    for n in [1, 2] {
        device
            .clock
            .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
        device.passes().await;
        assert_eq!(refused(&device), n);
    }
    relay.hook(|_| None);
    relay.requests();
    let read = begins_a_read(&device, notes, Duration::from_secs(10)).await;
    assert_eq!(
        read_at(&device, &read.unwrap(), "relay").read,
        ReadAt::NotReached
    );
    assert!(pulled_from(&relay.requests(), &notes).is_empty());
}

/// **The door for a carry holds its pull to the relay's count of
/// refusals for now as the pull goes out** (decision 2026-10-17 §3.2), as
/// each request of a read is held: a refusal at another door may come
/// while the proof is answered. The relay answers a read's proof only
/// once two pulls of passes have been refused for now: the relay is then
/// at its count, and the read sends no pull, and says that the relay was
/// not read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_through_the_carry_door_holds_its_pull_to_the_count_after_its_proof() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (old_secret, old) = (device.name_secret("lab"), device.channel("lab"));
    device.changes(&phrase(), &[&device], &[]);
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);

    let go = Arc::new(tokio::sync::Notify::new());
    let told = Arc::clone(&go);
    relay.hook(move |request| match request {
        WireMessage::ChannelProve(prove) if prove.channel == old => {
            Some(Say::AnswerWhen(Arc::clone(&told)))
        }
        WireMessage::EntryPull(pull) if pull.channel == notes => Some(Say::NotNow),
        _ => None,
    });
    relay.requests();
    let by = ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let passes = async {
        for n in [1, 2] {
            device
                .clock
                .run_ahead(Duration::from_secs(SHOW_LEAVE_SECS + 1));
            device.passes().await;
            assert_eq!(refused(&device), n);
        }
        go.notify_one();
    };
    let (read, ()) = tokio::join!(reads_left(&device, old, by), passes);
    let at_its_count =
        "the relay refused too many requests. This device asks it nothing more for a while.";
    assert_eq!(read[0].read, LeftRead::NotRead(at_its_count.into()));
    let requests = relay.requests();
    let proved = requests
        .iter()
        .filter(|one| matches!(one, WireMessage::ChannelProve(prove) if prove.channel == old));
    assert_eq!(proved.count(), 1);
    assert!(pulled_from(&requests, &old).is_empty(), "{requests:?}");
}

/// The window in which a relay counts breaches, and a device what a
/// relay refused for now.
const BAN_WINDOW: Duration = Duration::from_secs(cordelia_core::protocol::BAN_WINDOW_SECS);

/// A pull that a stand-in is told to refuse for now: its channel, and the
/// place it is asked after.
type ToRefuse = ([u8; 32], u64);

/// What a relay refused for now is counted for the relay, by the device,
/// over BAN_WINDOW_SECS: a read asks it again only while it has refused
/// fewer than BAN_THRESHOLD - 1 requests so in that window.
///
/// - A page between two refusals does not reset the count: the second
///   refusal leaves the relay not reached, and a relay at that count is
///   not asked at all while they are within the window.
/// - A refusal in each of two rounds of one read counts as two, though
///   each was on a connection of its own.
/// - A second read at the relay, of another channel, starts from the
///   count that the first left.
/// - A refusal older than the window counts no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_relay_refused_for_now_is_counted_for_the_relay_over_the_window() {
    use cordelia_core::protocol::BAN_THRESHOLD;
    assert_eq!(BAN_THRESHOLD - 1, 2);
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (notes, lab) = (device.channel("notes"), device.channel("lab"));
    let wires: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let lab_entry = device.writes("lab", "a.md", "a text").to_wire();
    let notes_held: Holding = Arc::new(Mutex::new(([9; 8], wires)));
    let lab_held: Holding = Arc::new(Mutex::new(([9; 8], vec![lab_entry])));
    let (mut by_notes, mut by_lab) = (page_by_page(notes, notes_held), page_by_page(lab, lab_held));
    relay.pulls(move |pull| match pull.channel == lab {
        true => by_lab(pull),
        false => by_notes(pull),
    });
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // The stand-in refuses for now each pull of the places it is told,
    // once each.
    let refuse: Arc<Mutex<Vec<ToRefuse>>> = Arc::default();
    let told = refuse.clone();
    relay.hook(move |request| {
        let WireMessage::EntryPull(pull) = request else {
            return None;
        };
        let mut told = told.lock().unwrap();
        let at = told
            .iter()
            .position(|one| *one == (pull.channel, pull.after));
        at.map(|at| {
            told.remove(at);
            Say::NotNow
        })
    });
    let refused = |device: &Device| device.engine.refused_for_now(&relay.key);
    let lasts = Duration::from_secs(30);

    // A page between two refusals: the second leaves the relay not
    // reached, with the page it handed.
    *refuse.lock().unwrap() = vec![(notes, 0), (notes, 1)];
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::InPart, ([9; 8], 1)));
    assert_eq!(refused(&device), 2);

    // A relay at that count is not asked at all, by a read of another
    // channel, while both refusals are within the window: nearly ten
    // minutes later still.
    let asked_of_lab = |relay: &StandIn| {
        let of_lab = |one: &WireMessage| match one {
            WireMessage::EntryPull(pull) => pull.channel == lab,
            WireMessage::ChannelProve(prove) => prove.channel == lab,
            _ => false,
        };
        relay.requests().iter().filter(|one| of_lab(one)).count()
    };
    for ahead in [Duration::ZERO, BAN_WINDOW - Duration::from_secs(5)] {
        device.clock.run_ahead(ahead);
        assert_eq!(refused(&device), 2);
        // On a new connection: not even a proof is sent.
        device.connects_to("relay", relay.port, relay.key).await;
        relay.requests();
        let gated = begins_a_read(&device, lab, lasts).await.unwrap();
        let at = read_at(&device, &gated, "relay");
        assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
        assert_eq!(asked_of_lab(&relay), 0);
    }

    // A refusal in each of two rounds, on two connections: the first
    // round ends while it waits the first out, and the second refusal,
    // in the next round on a new connection, leaves the relay not
    // reached.
    device.clock.run_ahead(Duration::from_secs(10));
    assert_eq!(refused(&device), 0);
    *refuse.lock().unwrap() = vec![(notes, 0)];
    let read = begins_a_read(&device, notes, Duration::from_secs(1)).await;
    let read = read.unwrap();
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::Reading, ([0; 8], 0)));
    assert_eq!(refused(&device), 1);
    device.connects_to("relay", relay.port, relay.key).await;
    *refuse.lock().unwrap() = vec![(notes, 0)];
    assert!(reads_on(&device, &read, lasts).await);
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
    assert_eq!(refused(&device), 2);

    // A second read at the relay, of another channel, starts from the
    // count that the first left: one refusal there, and one here.
    device.clock.run_ahead(BAN_WINDOW + Duration::from_secs(1));
    *refuse.lock().unwrap() = vec![(notes, 0)];
    let first = begins_a_read(&device, notes, lasts).await.unwrap();
    let at = read_at(&device, &first, "relay");
    assert_eq!((at.read, at.place), (ReadAt::ToItsEnd, ([9; 8], 3)));
    assert_eq!(refused(&device), 1);
    *refuse.lock().unwrap() = vec![(lab, 0)];
    relay.requests();
    let second = begins_a_read(&device, lab, lasts).await.unwrap();
    let at = read_at(&device, &second, "relay");
    assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
    assert_eq!(refused(&device), 2);
    assert_eq!(pulled_from(&relay.requests(), &lab).len(), 1);

    // Once the window has gone by, a refusal is waited out again.
    device.clock.run_ahead(BAN_WINDOW + Duration::from_secs(1));
    assert_eq!(refused(&device), 0);
    *refuse.lock().unwrap() = vec![(lab, 0)];
    let third = begins_a_read(&device, lab, lasts).await.unwrap();
    let at = read_at(&device, &third, "relay");
    assert_eq!((at.read, at.place), (ReadAt::ToItsEnd, ([9; 8], 1)));
    assert_eq!(refused(&device), 1);
}

/// The minute in which a refusal for now is waited out is counted from
/// the last page the relay handed the read, not from the round's start:
/// a relay that handed a page fifty seconds into the round, and refuses
/// the next pull for now twenty seconds later, is waited out.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_for_now_is_waited_out_for_a_minute_from_the_last_page() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let wires: Vec<Vec<u8>> = ["a.md", "b.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let notes = device.channel("notes");
    relay.pulls(page_by_page(notes, Arc::new(Mutex::new(([9; 8], wires)))));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // (The time running ahead ends the leave too: a pull is then asked
    // again after a show, and the time runs ahead once.)
    let (refused, clock) = (Arc::new(AtomicBool::new(false)), device.clock.clone());
    let first = Arc::new(AtomicBool::new(false));
    relay.hook(move |request| {
        let WireMessage::EntryPull(pull) = request else {
            return None;
        };
        match (pull.channel == notes, pull.after) {
            (true, 0) if !first.swap(true, Ordering::SeqCst) => {
                clock.run_ahead(Duration::from_secs(50));
                None
            }
            (true, 1) if !refused.swap(true, Ordering::SeqCst) => {
                clock.run_ahead(Duration::from_secs(20));
                Some(Say::NotNow)
            }
            _ => None,
        }
    });
    let read = begins_a_read(&device, notes, Duration::from_secs(110)).await;
    let at = read_at(&device, &read.unwrap(), "relay");
    assert_eq!((at.read, at.place), (ReadAt::ToItsEnd, ([9; 8], 2)));
}

/// Neither a wait nor a request runs past a round's time: a round of a
/// second at a relay that refuses every pull for now, or that answers
/// nothing, ends within its second, and the relay is still read on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_ends_at_its_time_while_a_relay_is_waited_for_or_asked() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let silent = Arc::new(AtomicBool::new(false));
    let answers_nothing = silent.clone();
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        match answers_nothing.load(Ordering::SeqCst) {
            true => None,
            false => of_notes.then_some(Say::NotNow),
        }
    });
    let lasts = Duration::from_secs(1);
    let began = std::time::Instant::now();
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    assert!(
        began.elapsed() < Duration::from_millis(1800),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::Reading);

    silent.store(true, Ordering::SeqCst);
    relay.goes_silent();
    let began = std::time::Instant::now();
    assert!(reads_on(&device, &read, lasts).await);
    assert!(
        began.elapsed() < Duration::from_millis(1800),
        "{:?}",
        began.elapsed()
    );
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::Reading);
}

/// The proof that a read makes on a new connection is within the round's
/// time too: a relay that does not answer it does not hold the round past
/// its time, and the read stands there as it was.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_ends_at_its_time_while_its_proof_is_not_answered() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.connects_to("relay", relay.port, relay.key).await;
    relay.hook(move |request| {
        let of_notes =
            matches!(request, WireMessage::ChannelProve(prove) if prove.channel == notes);
        of_notes.then_some(Say::Nothing)
    });
    let began = std::time::Instant::now();
    let read = begins_a_read(&device, notes, Duration::from_secs(1)).await;
    let elapsed = began.elapsed();
    assert!(elapsed < Duration::from_millis(1800), "{elapsed:?}");
    let at = read_at(&device, &read.unwrap(), "relay");
    assert_eq!((at.read, at.place), (ReadAt::Reading, ([0; 8], 0)));
}

/// The minute that a test runs a device's clock ahead by.
const A_MINUTE: Duration = Duration::from_secs(60);

/// A connection that closes while a relay is read leaves that relay not
/// reached in the round, at once: a read does not wait on a connection
/// that was lost, though it was waiting out a pull refused for now.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_that_closes_mid_read_leaves_the_relay_not_reached() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let refused = Arc::new(AtomicU64::new(0));
    let counted = refused.clone();
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        if of_notes {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        of_notes.then_some(Say::NotNow)
    });
    let (engine, relays, clock) = (
        device.engine.clone(),
        device.relays.clone(),
        device.clock.clone(),
    );
    let read = tokio::spawn(async move {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let until = clock.now() + Duration::from_secs(30);
        let ask = OwnAsk::Begin {
            channel: notes,
            until,
            answer,
        };
        engine.own(&relays, ask).await;
        answered.await.unwrap().unwrap()
    });
    comes_to_be("a pull refused", || refused.load(Ordering::SeqCst) >= 1).await;
    device.disconnects("relay");
    // Well within the leave of ten seconds, which ends any wait.
    let read = tokio::time::timeout(Duration::from_secs(3), read).await;
    let read = read
        .expect("the read ends once the connection closes")
        .unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::NotReached);
}

/// A round whose asker has gone stops where it is, and its read is kept
/// no more: nothing more is asked of the relay for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_whose_asker_has_gone_stops() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    relay.pulls(taking_a_moment(without_end(vec![(notes, entry)])));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let pulls = Arc::new(AtomicU64::new(0));
    let counted = pulls.clone();
    relay.hook(move |request| {
        if matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes) {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        None
    });
    let read = begins_a_read(&device, notes, Duration::from_millis(300)).await;
    let read = read.unwrap();
    let before = pulls.load(Ordering::SeqCst);

    let (answer, answered) = tokio::sync::oneshot::channel();
    let until = device.clock.now() + Duration::from_secs(60);
    let ask = OwnAsk::ReadOn {
        read,
        until,
        answer,
    };
    let (engine, relays) = (device.engine.clone(), device.relays.clone());
    let round = tokio::spawn(async move { engine.own(&relays, ask).await });
    comes_to_be("the round pulls", || {
        pulls.load(Ordering::SeqCst) >= before + 3
    })
    .await;
    drop(answered);
    tokio::time::timeout(Duration::from_secs(5), round)
        .await
        .expect("the round stops")
        .unwrap();
    // Nothing more is asked: a pull already sent may still arrive, and
    // no other.
    let after = pulls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(pulls.load(Ordering::SeqCst) <= after + 1);
    assert!(!device.state.own_channels.reads().stands(&read));
    // Another read of the channel begins at once: no round holds it up.
    let began = std::time::Instant::now();
    let again = begins_a_read(&device, notes, Duration::from_millis(300)).await;
    assert!(again.is_some());
    assert!(began.elapsed() < Duration::from_secs(5));

    // So too where the asker of a read's first round has gone.
    let (answer, answered) = tokio::sync::oneshot::channel();
    let until = device.clock.now() + Duration::from_secs(60);
    let ask = OwnAsk::Begin {
        channel: notes,
        until,
        answer,
    };
    let (engine, relays) = (device.engine.clone(), device.relays.clone());
    let round = tokio::spawn(async move { engine.own(&relays, ask).await });
    let before = pulls.load(Ordering::SeqCst);
    comes_to_be("the first round pulls", || {
        pulls.load(Ordering::SeqCst) >= before + 3
    })
    .await;
    drop(answered);
    tokio::time::timeout(Duration::from_secs(5), round)
        .await
        .expect("the first round stops")
        .unwrap();
    let after = pulls.load(Ordering::SeqCst);
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert!(pulls.load(Ordering::SeqCst) <= after + 1);
}

/// A relay that answers a read's proof with no, as one that dropped the
/// channel does, is proved again by the pass on that connection, which
/// acts on the answer: what the device holds of the channel is sent
/// there again. (Where every place was forgotten, the pass's pull cannot
/// tell that the relay dropped the channel: only the proof does.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_answered_a_reads_proof_with_no_is_sent_the_channel_again() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let written = [
        device.writes("notes", "a.md", "a text"),
        device.writes("notes", "b.md", "a text"),
    ];
    let notes = device.channel("notes");
    let wires = written.iter().map(|entry| entry.to_wire()).collect();
    let holding: Holding = Arc::new(Mutex::new(([9; 8], wires)));
    relay.pulls(page_by_page(notes, holding.clone()));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.passes().await;

    // Every place is forgotten; the relay drops the channel, and the
    // device reaches it on a new connection.
    at_relays::read_again(&device.db()).unwrap();
    *holding.lock().unwrap() = ([0; 8], Vec::new());
    relay.holds_what_is_proved(false);
    device.connects_to("relay", relay.port, relay.key).await;
    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    let read = read.unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::HoldsNone);
    relay.requests();

    device.passes().await;
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    let pushed: BTreeSet<[u8; 32]> = relay
        .requests()
        .iter()
        .filter_map(|request| match request {
            WireMessage::EntryPush(push) => Some(push.entries.clone()),
            _ => None,
        })
        .flatten()
        .map(|bytes| Entry::from_wire(&bytes).unwrap())
        .filter(|entry| entry.channel == notes)
        .map(|entry| entry.id())
        .collect();
    let all: BTreeSet<[u8; 32]> = written.iter().map(|entry| entry.id()).collect();
    assert_eq!(pushed, all);
}

/// The whole pass, once the leave of the one before has run out.
async fn passes_later(device: &Device) {
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
}

/// Only a "no" given to a read's proof has the pass prove the channel
/// again, and once: a read whose proof was answered yes leaves the pass
/// nothing to prove on that connection, and once the pass has proved the
/// channel itself, it proves it no more there within the day.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_proves_again_only_after_a_no_given_to_a_read_and_once() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let proofs_of_notes = |relay: &StandIn| {
        let of_notes = |one: &WireMessage| matches!(one, WireMessage::ChannelProve(prove) if prove.channel == notes);
        relay.requests().iter().filter(|one| of_notes(one)).count()
    };

    // A yes, given to a read on a new connection: the pass proves nothing.
    relay.requests();
    device.connects_to("relay", relay.port, relay.key).await;
    begins_a_read(&device, notes, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(proofs_of_notes(&relay), 1);
    passes_later(&device).await;
    assert_eq!(proofs_of_notes(&relay), 0);

    // A no, given to a read on another: the pass proves it again, once.
    device.connects_to("relay", relay.port, relay.key).await;
    relay.holds_what_is_proved(false);
    begins_a_read(&device, notes, Duration::from_secs(10))
        .await
        .unwrap();
    assert_eq!(proofs_of_notes(&relay), 1);
    relay.holds_what_is_proved(true);
    passes_later(&device).await;
    assert_eq!(proofs_of_notes(&relay), 1);
    passes_later(&device).await;
    passes_later(&device).await;
    assert_eq!(proofs_of_notes(&relay), 0);
}

/// A read through the door for a carry takes from a relay in a minute no
/// more than leaves room for an entry of the largest size beside the room
/// that a relay keeps for the answer to a show, as a pass and a read of a
/// channel of the device's own do: at a relay that hands one entry of the
/// largest size a page, without end, it asks for that many pages.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_of_a_left_channel_takes_no_page_from_the_room_kept_for_a_show() {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES};
    let relay = StandIn::started().await;
    let mut a = Device::new("laptop");
    a.makes_the_phrase(&phrase());
    a.holds("lab");
    let (old_secret, old) = (a.name_secret("lab"), a.channel("lab"));
    a.changes(&phrase(), &[&a], &[]);
    let author = NodeIdentity::from_seed(*a.state.identity.seed()).unwrap();
    let largest = move |n: u64| -> Vec<u8> {
        let name = format!("{n}.md");
        let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
        sealed(&author, &old_secret, 1, &name, Value::Text(text)).to_wire()
    };
    relay.holds_what_is_proved(true);
    relay.pulls(move |pull| {
        let after = if pull.mark == [5; 8] { pull.after } else { 0 };
        let entries = match pull.channel == old {
            true => vec![largest(after).into()],
            false => Vec::new(),
        };
        EntryPulled {
            next: after + entries.len() as u64,
            entries,
            mark: [5; 8],
        }
    });
    a.connects_to("relay", relay.port, relay.key).await;
    a.passes().await;
    relay.requests();
    let by = ProvedBy::Secret(zeroize::Zeroizing::new(old_secret));
    let read = reads_left(&a, old, by).await;
    let (handed, whole) = handed_ids(&read[0].read).unwrap();
    let most =
        (PUSH_BYTES_PER_PEER_PER_MINUTE - SHOW_ANSWER_ROOM_BYTES) / entry_cost(MAX_ITEM_BYTES);
    assert_eq!(pulled_from(&relay.requests(), &old).len() as u64, most);
    assert_eq!((handed.len() as u64, whole), (most, false));
}

/// A round of a read lasts no longer than a carry may read a channel
/// (CARRY_READ_MAX_SECS), whatever its asker gave it: at a relay that
/// hands the channel without end, it ends once that time has gone by,
/// read in part.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_of_a_read_lasts_no_longer_than_a_carry_may_read() {
    use cordelia_core::protocol::CARRY_READ_MAX_SECS;
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    relay.pulls(without_end(vec![(notes, entry)]));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // The time runs ahead by that much at the fifth pull of the read.
    let (pulls, clock) = (Arc::new(AtomicU64::new(0)), device.clock.clone());
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        if of_notes && pulls.fetch_add(1, Ordering::SeqCst) == 4 {
            clock.run_ahead(Duration::from_secs(CARRY_READ_MAX_SECS));
        }
        None
    });

    let an_hour = Duration::from_secs(3600);
    let read = begins_a_read(&device, notes, an_hour);
    let read = tokio::time::timeout(Duration::from_secs(30), read).await;
    let read = read.expect("the round ends").unwrap();
    let at = read_at(&device, &read, "relay");
    assert_eq!(at.read, ReadAt::Reading);
    assert_eq!(at.place, ([9; 8], 5));
}

/// A read that another read of its channel took the place of stops at
/// its next page: the new one is not held up by it, and the one that
/// stopped is kept no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_read_that_another_read_of_its_channel_replaced_stops() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    relay.pulls(without_end(vec![(notes, entry)]));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let pulls = Arc::new(AtomicU64::new(0));
    let counted = pulls.clone();
    relay.hook(move |request| {
        if matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes) {
            counted.fetch_add(1, Ordering::SeqCst);
        }
        None
    });

    let (engine, relays, clock) = (
        device.engine.clone(),
        device.relays.clone(),
        device.clock.clone(),
    );
    let first = tokio::spawn(async move {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let until = clock.now() + Duration::from_secs(60);
        let ask = OwnAsk::Begin {
            channel: notes,
            until,
            answer,
        };
        engine.own(&relays, ask).await;
        answered.await.unwrap().unwrap()
    });
    comes_to_be("the first read pulls", || pulls.load(Ordering::SeqCst) >= 3).await;

    let second = begins_a_read(&device, notes, Duration::from_secs(1));
    let second = tokio::time::timeout(Duration::from_secs(20), second).await;
    let second = second.expect("the second read is not held up").unwrap();
    let first = tokio::time::timeout(Duration::from_secs(20), first).await;
    let first = first.expect("the first read stops").unwrap();
    let reads = device.state.own_channels.reads();
    assert!(!reads.stands(&first));
    assert!(read_at(&device, &second, "relay").place.1 > 0);
}

/// One round of a read runs at a time on the node: a round of another
/// channel's read that is asked for meanwhile waits for it, and asks a
/// relay nothing until it has ended.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_round_of_a_read_runs_at_a_time_on_the_node() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    let (notes, lab) = (device.channel("notes"), device.channel("lab"));
    let held = vec![
        (notes, device.writes("notes", "a.md", "a text").to_wire()),
        (lab, device.writes("lab", "a.md", "a text").to_wire()),
    ];
    relay.pulls(without_end(held));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let pulled: Arc<Mutex<Vec<[u8; 32]>>> = Arc::default();
    let seen = pulled.clone();
    relay.hook(move |request| {
        if let WireMessage::EntryPull(pull) = request {
            seen.lock().unwrap().push(pull.channel);
            // A page that takes no time has the first read ask all that a
            // device asks a relay in a minute, and leaves the second none.
            std::thread::sleep(Duration::from_millis(2));
        }
        None
    });

    let (engine, relays, clock) = (
        device.engine.clone(),
        device.relays.clone(),
        device.clock.clone(),
    );
    let first = tokio::spawn(async move {
        let (answer, answered) = tokio::sync::oneshot::channel();
        let until = clock.now() + Duration::from_millis(1500);
        let ask = OwnAsk::Begin {
            channel: notes,
            until,
            answer,
        };
        engine.own(&relays, ask).await;
        answered.await.unwrap().unwrap()
    });
    comes_to_be("the first read pulls", || {
        !pulled.lock().unwrap().is_empty()
    })
    .await;
    let second = begins_a_read(&device, lab, Duration::from_secs(3)).await;
    second.unwrap();
    first.await.unwrap();

    let pulled = pulled.lock().unwrap().clone();
    let last_of_notes = pulled.iter().rposition(|channel| *channel == notes);
    let first_of_lab = pulled.iter().position(|channel| *channel == lab);
    let (last_of_notes, first_of_lab) = (last_of_notes.unwrap(), first_of_lab.unwrap());
    assert!(
        last_of_notes < first_of_lab,
        "{last_of_notes} {first_of_lab}"
    );
}

/// A page that the device's database could not take leaves the relay
/// not reached in that round, and it is not asked again: nothing of the
/// page is held to have been handed.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_that_a_read_could_not_take_leaves_the_relay_not_reached() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let wires: Vec<Vec<u8>> = ["a.md", "b.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let notes = device.channel("notes");
    relay.pulls(page_by_page(notes, Arc::new(Mutex::new(([9; 8], wires)))));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    // The store fails as the first page is handed.
    let (once, state) = (Arc::new(AtomicBool::new(true)), device.state.clone());
    relay.hook(move |request| {
        let of_notes = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes);
        if of_notes && once.swap(false, Ordering::SeqCst) {
            let db = state.db.lock().unwrap();
            db.execute_batch("ALTER TABLE entries RENAME TO elsewhere")
                .unwrap();
        }
        None
    });

    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    let read = read.unwrap();
    device
        .db()
        .execute_batch("ALTER TABLE elsewhere RENAME TO entries")
        .unwrap();
    let at = read_at(&device, &read, "relay");
    assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
    assert!(at.handed.is_empty());
}

/// A page of more entries than a page may hold is no page to a read: it
/// is refused where it is read off the wire, nothing of it is taken, and
/// the read ends there in that round, as not reached. The relay is asked
/// once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_page_of_more_entries_than_a_page_holds_is_not_taken_by_a_read() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    let over = ENTRY_PAGE_MAX_ENTRIES as u64 + 1;
    let handing = Arc::new(AtomicBool::new(false));
    let hands = handing.clone();
    relay.pulls(move |pull| {
        let first = pull.channel == notes && pull.after == 0 && hands.load(Ordering::SeqCst);
        EntryPulled {
            entries: match first {
                true => (0..over).map(|_| entry.clone().into()).collect(),
                false => Vec::new(),
            },
            next: if first { over } else { pull.after },
            mark: [9; 8],
        }
    });
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    handing.store(true, Ordering::SeqCst);

    relay.requests();
    let read = begins_a_read(&device, notes, Duration::from_secs(30)).await;
    let at = read_at(&device, &read.unwrap(), "relay");
    assert_eq!((at.read, at.place), (ReadAt::NotReached, ([0; 8], 0)));
    assert!(at.handed.is_empty());
    assert_eq!(device.counts("relay").pulled, 0);
    assert_eq!(pulled_from(&relay.requests(), &notes).len(), 1);
}

/// Each round of a read is asked under the change entry that the read
/// began under: after the device applied a change, a round asks a relay
/// nothing, in that channel or in the one of the same name under the new
/// statement, and the relay is not read on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_round_after_a_change_asks_a_relay_nothing() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let notes = device.channel("notes");
    let entry = device.writes("notes", "a.md", "a text").to_wire();
    relay.pulls(without_end(vec![(notes, entry)]));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let lasts = Duration::from_millis(500);
    let read = begins_a_read(&device, notes, lasts).await.unwrap();
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::Reading);

    device.changes(&phrase(), &[&device], &[]);
    assert_ne!(device.channel("notes"), notes);
    let new_notes = device.channel("notes");
    relay.pulls(move |pull| EntryPulled {
        entries: Vec::new(),
        next: pull.after + u64::from(pull.channel == new_notes),
        mark: [9; 8],
    });
    relay.requests();
    assert!(reads_on(&device, &read, lasts).await);
    let asked = relay.requests();
    let of_a_channel = |one: &&WireMessage| {
        matches!(
            one,
            WireMessage::EntryPull(_) | WireMessage::ChannelProve(_) | WireMessage::EntryPush(_)
        )
    };
    assert_eq!(asked.iter().filter(of_a_channel).count(), 0, "{asked:?}");
    assert_eq!(read_at(&device, &read, "relay").read, ReadAt::InPart);
}

/// A pass's pull that is in flight when every place is forgotten (a read
/// with places of its own took a page by which a key came to count, or a
/// pass at another relay did) does not keep the place it would have
/// moved to: the place it was asked from is no longer the one kept, and
/// the channel is read again from the start there (decision 2026-10-04
/// §16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_in_flight_when_every_place_is_forgotten_keeps_no_place() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    let wires: Vec<Vec<u8>> = ["a.md", "b.md", "c.md"]
        .iter()
        .map(|file| device.writes("notes", file, "a text").to_wire())
        .collect();
    let notes = device.channel("notes");
    relay.pulls(page_by_page(notes, Arc::new(Mutex::new(([9; 8], wires)))));
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(device.place("relay", &notes), ([9; 8], 3));

    // The name is read from the start again, and every place is
    // forgotten while its second pull, from the place the first reached,
    // is in flight.
    at_relays::read_again(&device.db()).unwrap();
    let (once, state) = (Arc::new(AtomicBool::new(true)), device.state.clone());
    relay.hook(move |request| {
        let second = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes && pull.after == 1);
        if second && once.swap(false, Ordering::SeqCst) {
            at_relays::read_again(&state.db.lock().unwrap()).unwrap();
        }
        None
    });
    relay.requests();
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    let pulled = pulled_from(&relay.requests(), &notes);
    assert_eq!(
        pulled,
        [
            ([0; 8], 0),
            ([9; 8], 1),
            ([0; 8], 0),
            ([9; 8], 1),
            ([9; 8], 2),
            ([9; 8], 3)
        ]
    );
    assert_eq!(device.place("relay", &notes), ([9; 8], 3));

    // Forgotten while the pull from the channel's end is in flight: the
    // page holds nothing, and is no end of the channel. The pull goes on,
    // from the start, and the pass is not one that ended short.
    let (once, state) = (Arc::new(AtomicBool::new(true)), device.state.clone());
    relay.hook(move |request| {
        let last = matches!(request, WireMessage::EntryPull(pull) if pull.channel == notes && pull.after == 3);
        if last && once.swap(false, Ordering::SeqCst) {
            at_relays::read_again(&state.db.lock().unwrap()).unwrap();
        }
        None
    });
    relay.requests();
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    let own = &device.state.own_channels;
    let (_, short_before) = (own.whole_passes().1, own.last_short_pass());
    device.passes().await;
    let pulled = pulled_from(&relay.requests(), &notes);
    let again = [
        ([9; 8], 3),
        ([0; 8], 0),
        ([9; 8], 1),
        ([9; 8], 2),
        ([9; 8], 3),
    ];
    assert_eq!(pulled, again);
    assert_eq!(device.place("relay", &notes), ([9; 8], 3));
    assert_eq!(own.last_short_pass(), short_before);
}

// ── The node, as a process ───────────────────────────────────────────

/// A personal node, as a process of its own, with its timers: one that
/// follows no phrase opens no stream of this kind and says nothing of it
/// in its log. One whose store holds a phrase and an entry shows its
/// change entry to its relay, and sends what its store holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_personal_node_makes_its_passes_on_its_timers_and_none_without_a_phrase() {
    let relay = relay_started("relay", None);

    // A node that follows no phrase, as every device does until the
    // commands exist.
    let mut without = node("without", "personal", Some(relay.p2p));
    without.start();
    wait_for(
        "the node reaches its relay",
        &[&without, &relay],
        60,
        || has_hot_peer(&without),
    );
    // More than one whole pass, and several of the pass that sends.
    tokio::time::sleep(Duration::from_secs(13)).await;
    // Its ML-KEM key alone, in its key channel: a device that follows no
    // phrase is added by its key (decision 2026-12-16 (post-quantum
    // seals), rule 7).
    let key_channel = cordelia_crypto::key_channel::id(&key_of(&without)).unwrap();
    assert_eq!(channels_at(&relay), 1);
    assert_eq!(held_at(&relay, &key_channel).len(), 1);
    let log = std::fs::read_to_string(without.log()).unwrap();
    let of_this: Vec<&str> = log
        .lines()
        .filter(|line| line.contains("device_entries"))
        .collect();
    assert!(of_this.is_empty(), "{of_this:?}");
    without.stop();

    // A node whose store holds a phrase, a name and an entry, written
    // there before it starts by the functions that the commands will
    // call.
    let mut with = node("with", "personal", Some(relay.p2p));
    let (change, file, notes) = {
        let db = cordelia_storage::db::open(&with.data_dir().join("cordelia.db")).unwrap();
        let identity = NodeIdentity::from_file(&with.data_dir().join("identity.key")).unwrap();
        let now = chrono::Utc::now().timestamp();
        first_statement(&db, &identity, &phrase(), "with", now).unwrap();
        let notes = hold_name(&db, "notes", now).unwrap();
        let write = Write {
            name: "notes",
            file: "a.md",
            value: Value::Text("what the node's store holds".into()),
            planned: PlannedAgainst::NoVersion,
            merge: None,
        };
        let Published::Made(file) = publish(&db, &identity, &write, now).unwrap() else {
            panic!("the entry was not made");
        };
        let change = at_relays::to_show(&db).unwrap().unwrap().entry;
        (change, *file, notes)
    };
    with.start();
    wait_for(
        "the relay holds what the node sent",
        &[&with, &relay],
        90,
        || {
            (holds_at(&relay, &change.channel, &change.id())
                && holds_at(&relay, &notes, &file.id()))
            .then_some(())
        },
    );
    // The change entry, the personal channel and the name, and each
    // node's key channel.
    assert_eq!(channels_at(&relay), 5);
}

/// What a delete is held for, and a minute.
const PAST_THE_DELETES_DAYS: u64 = 90 * 24 * 60 * 60 + 60;

/// Time goes by for every entry that `relay` holds of `channel`, while it
/// is stopped, past a delete's 90 days. It sweeps them once another node
/// has agreed what time it is ([`a_stranger_connects`]).
fn relay_ages(relay: &mut Node, channel: &[u8; 32]) {
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        db.execute(
            "UPDATE entries SET stored_at = stored_at - ?1 WHERE channel_id = ?2",
            rusqlite::params![PAST_THE_DELETES_DAYS as i64, channel.as_slice()],
        )
        .unwrap();
    }
    relay.start();
    wait_for("relay healthy again", &[&*relay], 30, || healthy(relay));
}

/// A device that sweeps a slot keeps, for each author whose delete went,
/// the slot, the author and the delete's revision (decision 2026-10-04
/// §2.3, "What a sweep keeps"). An older revision of the file, handed by a
/// relay once the delete has gone from every device and from the relay
/// they share, is refused: the file stays deleted on the device that is
/// handed it, and on every other.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_revision_of_a_file_whose_delete_went_is_refused() {
    let mut relay = relay_started("relay", None);
    let other = StandIn::started().await;
    other.holds_what_is_proved(true);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    let first = laptop.writes("lab", "gone.md", "a first text");
    laptop.writes("lab", "gone.md", "a later text");
    all_pass(&[&laptop, &desktop], 3).await;
    let deleted = laptop.deletes("lab", "gone.md");
    all_pass(&[&laptop, &desktop], 3).await;
    let lab = laptop.channel("lab");
    // The other relay hands the first text at each pull of the channel.
    let wire = first.to_wire();
    let handed = Arc::new(AtomicU64::new(0));
    let count = handed.clone();
    other.pulls(move |pull| {
        let hands = pull.channel == lab;
        if hands {
            count.fetch_add(1, Ordering::SeqCst);
        }
        EntryPulled {
            entries: match hands {
                true => vec![serde_bytes::ByteBuf::from(wire.clone())],
                false => Vec::new(),
            },
            next: 1,
            mark: [7; 8],
        }
    });
    laptop.connects_to("other", other.port, other.key).await;
    laptop.passes().await;
    assert!(handed.load(Ordering::SeqCst) > 0);
    assert_eq!(laptop.text("lab", "gone.md").as_deref(), Some("Delete"));

    // The delete goes from both devices, and from the relay.
    for device in [&laptop, &desktop] {
        device
            .clock
            .run_ahead(Duration::from_secs(PAST_THE_DELETES_DAYS));
        device.engine.sweep_deletes();
        assert!(device.holds_of(&lab).is_empty());
    }
    relay_ages(&mut relay, &lab);
    let _stranger = a_stranger_connects(&relay).await;
    wait_for("the relay sweeps the delete", &[&relay], 30, || {
        held_at(&relay, &lab).is_empty().then_some(())
    });
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
    }
    laptop.connects_to("other", other.port, other.key).await;
    let before = handed.load(Ordering::SeqCst);
    for _ in 0..4 {
        for device in [&laptop, &desktop] {
            device.clock.run_ahead(Duration::from_secs(31));
            device.passes().await;
        }
    }
    assert!(handed.load(Ordering::SeqCst) > before);
    for device in [&laptop, &desktop] {
        assert_eq!(device.text("lab", "gone.md"), None);
        assert!(device.holds_of(&lab).is_empty());
    }
    assert!(!holds_at(&relay, &lab, &first.id()));

    // Made again, the file is above the delete that went: the other relay
    // still hands the first text, and the new one stands.
    let again = laptop.writes("lab", "gone.md", "made again");
    assert!(
        again.rev > deleted.rev,
        "{} over {}",
        again.rev,
        deleted.rev
    );
    for _ in 0..3 {
        for device in [&laptop, &desktop] {
            device.passes().await;
        }
    }
    for device in [&laptop, &desktop] {
        assert_eq!(device.text("lab", "gone.md").as_deref(), Some("made again"));
    }
}

/// A file deleted, swept and made again under its old name starts above
/// the delete that went (decision 2026-10-04 §2.3, "What a sweep keeps").
/// So a device that was off for all that time, and holds the old text,
/// takes the new one when it comes back, and what it sends to a relay
/// that holds nothing puts no old text back on the others.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_made_again_after_its_delete_went_reaches_a_device_that_was_off() {
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    for n in 1..=3 {
        laptop.writes("lab", "plan.md", &format!("old plan, version {n}"));
    }
    laptop.writes("lab", "other.md", "stays");
    all_pass(&[&laptop, &desktop], 3).await;
    assert_eq!(
        desktop.text("lab", "plan.md").as_deref(),
        Some("old plan, version 3")
    );
    desktop.disconnects("relay");

    let deleted = laptop.deletes("lab", "plan.md");
    all_pass(&[&laptop], 2).await;
    laptop
        .clock
        .run_ahead(Duration::from_secs(PAST_THE_DELETES_DAYS));
    laptop.engine.sweep_deletes();
    let lab = laptop.channel("lab");
    relay_ages(&mut relay, &lab);
    let _stranger = a_stranger_connects(&relay).await;
    wait_for("the relay sweeps the delete", &[&relay], 30, || {
        (held_at(&relay, &lab).len() == 1).then_some(())
    });
    laptop.connects("relay", &relay).await;
    let made = laptop.writes("lab", "plan.md", "the new plan");
    assert!(made.rev > deleted.rev, "{} over {}", made.rev, deleted.rev);
    all_pass(&[&laptop], 2).await;
    assert!(holds_at(&relay, &lab, &made.id()));

    // The desktop is back.
    desktop
        .clock
        .run_ahead(Duration::from_secs(PAST_THE_DELETES_DAYS));
    desktop.connects("relay", &relay).await;
    all_pass(&[&desktop, &laptop], 3).await;
    assert_eq!(
        desktop.text("lab", "plan.md").as_deref(),
        Some("the new plan")
    );
    assert_eq!(
        laptop.text("lab", "plan.md").as_deref(),
        Some("the new plan")
    );

    // It sends all it holds to a relay that holds nothing.
    let anew = relay_started("anew", None);
    desktop.connects("anew", &anew).await;
    all_pass(&[&desktop], 3).await;
    laptop.connects("anew", &anew).await;
    all_pass(&[&laptop, &desktop], 3).await;
    assert_eq!(
        laptop.text("lab", "plan.md").as_deref(),
        Some("the new plan")
    );
    assert_eq!(
        desktop.text("lab", "plan.md").as_deref(),
        Some("the new plan")
    );
}

/// A device drops from its own store each slot whose delete it has held
/// for 90 days (decision 2026-10-04 §2.3, §7.3), by its own clock.
/// **Once a day** (§16): the node's hourly timer asks, and the device
/// sweeps where a day has gone by since it last did, so that a channel
/// is read again from its start once a day at most. A node that is held
/// up sweeps nothing, and sweeps when it is held up no more. **The time
/// of a sweep is noted once it has succeeded:** one that failed is tried
/// again when the device is next asked, and not a day later.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_sweeps_the_deletes_it_has_held_for_90_days() {
    use cordelia_api::state::Held;
    use cordelia_core::protocol::DEVICE_DELETE_SWEEP_INTERVAL_SECS;
    let device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "stays.md", "a text");
    device.writes("notes", "gone.md", "a text that is deleted");
    device.deletes("notes", "gone.md");
    let channel = device.channel("notes");
    assert_eq!(device.holds_of(&channel).len(), 2);
    // A relay was sent all of it: a delete goes only once one was.
    {
        use cordelia_storage::at_relays;
        let db = device.db();
        let last = at_relays::last_taken(&db, &channel).unwrap();
        at_relays::sent(&db, &[7; 32], &channel, last).unwrap();
    }

    let held_for = Duration::from_secs(u64::from(KEYED_TOMBSTONE_RETENTION_DAYS) * 24 * 60 * 60);
    device.clock.run_ahead(held_for - Duration::from_secs(60));
    device.engine.sweep_deletes();
    assert_eq!(device.holds_of(&channel).len(), 2);

    // The delete comes of age. The device swept two minutes ago: asked
    // again, within the day, it does not sweep.
    assert_eq!(DEVICE_DELETE_SWEEP_INTERVAL_SECS, 24 * 60 * 60);
    let (day, hour) = (
        Duration::from_secs(DEVICE_DELETE_SWEEP_INTERVAL_SECS),
        Duration::from_secs(60 * 60),
    );
    device.clock.run_ahead(Duration::from_secs(120));
    device.engine.sweep_deletes();
    assert_eq!(device.holds_of(&channel).len(), 2, "swept twice in a day");
    device.clock.run_ahead(day - hour);
    device.engine.sweep_deletes();
    assert_eq!(device.holds_of(&channel).len(), 2, "swept twice in a day");
    // A day after it last swept.
    device.clock.run_ahead(hour);
    let held = Held::EarlierDatabase("the database is from before 0.2.0-alpha.19".into());
    device.state.held.hold(held);
    device.engine.sweep_deletes();
    assert_eq!(device.holds_of(&channel).len(), 2, "swept while held up");
    device.state.held.release();
    // A sweep that fails: the store cannot be written. Nothing went, and
    // no time is noted for it. Asked again, with no time gone by, the
    // device sweeps.
    let written = |can_be: bool| {
        device
            .db()
            .pragma_update(None, "query_only", !can_be)
            .unwrap()
    };
    written(false);
    device.engine.sweep_deletes();
    assert_eq!(
        device.holds_of(&channel).len(),
        2,
        "swept a store that cannot be written"
    );
    written(true);
    device.engine.sweep_deletes();
    assert_eq!(
        device.holds_of(&channel).len(),
        1,
        "a sweep that failed is tried a day later"
    );
    assert_eq!(device.text("notes", "stays.md").as_deref(), Some("a text"));
    assert_eq!(device.text("notes", "gone.md"), None);
}

/// **A delete goes only once some relay was sent it** (decision 2026-10-04
/// §2.3). The laptop reaches no relay for 91 days, and deletes a file on the
/// first of them. It sweeps as soon as it reaches one, before it sends
/// anything. The delete is still sent, and the file goes from the desktop.
/// The laptop's next sweep, a day later, takes the delete, and the desktop
/// keeps no old text that the laptop refuses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_delete_made_while_no_relay_was_reached_for_90_days_reaches_the_others() {
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "gone.md", "to be deleted");
    laptop.writes("lab", "stays.md", "stays");
    all_pass(&[&laptop, &desktop], 3).await;
    assert_eq!(
        desktop.text("lab", "gone.md").as_deref(),
        Some("to be deleted")
    );
    laptop.disconnects("relay");
    let deleted = laptop.deletes("lab", "gone.md");
    let lab = laptop.channel("lab");
    laptop
        .clock
        .run_ahead(Duration::from_secs(PAST_THE_DELETES_DAYS));

    laptop.connects("relay", &relay).await;
    laptop.engine.sweep_deletes();
    assert!(laptop.holds_of(&lab).contains(&deleted.id()));
    all_pass(&[&laptop, &desktop], 3).await;
    assert!(holds_at(&relay, &lab, &deleted.id()));
    for device in [&laptop, &desktop] {
        assert_eq!(device.text("lab", "gone.md").as_deref(), Some("Delete"));
        assert_eq!(device.text("lab", "stays.md").as_deref(), Some("stays"));
    }

    // It was sent: the next sweep takes it.
    laptop.clock.run_ahead(Duration::from_secs(25 * 60 * 60));
    laptop.engine.sweep_deletes();
    assert!(!laptop.holds_of(&lab).contains(&deleted.id()));
    assert_eq!(laptop.text("lab", "gone.md"), None);
}

/// **A file made again under a swept name reaches at once a device that
/// still holds the delete** (decision 2026-10-04 §2.3, "What a sweep
/// keeps"), against a relay. The laptop writes a file and deletes it.
/// Ninety days on, by the laptop's clock and by the relay's, each has
/// swept the delete, and the laptop makes the file again: above the
/// delete's revision, which it kept. The desktop is behind: it still
/// holds the delete, of the same author. It takes the new entry over it,
/// and at its own 90 days nothing of that file goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_file_made_again_under_a_swept_name_reaches_a_device_that_still_holds_the_delete() {
    use cordelia_core::protocol::KEYED_TOMBSTONE_RETENTION_DAYS;
    const HELD_SECS: u64 = KEYED_TOMBSTONE_RETENTION_DAYS as u64 * 24 * 60 * 60;
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "again.md", "first");
    laptop.writes("lab", "other.md", "stays");
    all_pass(&[&laptop, &desktop], 3).await;
    let deleted = laptop.deletes("lab", "again.md");
    all_pass(&[&laptop, &desktop], 3).await;
    let lab = laptop.channel("lab");
    for device in [&laptop, &desktop] {
        assert_eq!(device.holds_of(&lab).len(), 2);
        assert_eq!(device.text("lab", "again.md").as_deref(), Some("Delete"));
    }
    assert_eq!(held_at(&relay, &lab).len(), 2);

    // Ninety days on for the laptop: its delete goes, and its slot holds
    // nothing.
    laptop.clock.run_ahead(Duration::from_secs(HELD_SECS + 60));
    laptop.engine.sweep_deletes();
    assert_eq!(laptop.holds_of(&lab).len(), 1);
    // And for the relay. (While it is stopped, time goes by for the
    // delete that it holds.)
    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        let changed = db
            .execute(
                "UPDATE entries SET stored_at = stored_at - ?1
                 WHERE channel_id = ?2 AND is_delete = 1",
                rusqlite::params![(HELD_SECS + 60) as i64, lab.as_slice()],
            )
            .unwrap();
        assert_eq!(changed, 1);
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    // It sweeps once a node that connects agrees what time it is (decision
    // 2026-12-23 (forgetting), rule 1).
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
    }
    wait_for("the relay sweeps the old delete", &[&relay], 30, || {
        (held_at(&relay, &lab).len() == 1).then_some(())
    });

    // The laptop makes the file again: above the delete. The relay
    // takes it.
    let again = laptop.writes("lab", "again.md", "made again");
    assert!(
        again.rev > deleted.rev,
        "{} over {}",
        again.rev,
        deleted.rev
    );
    all_pass(&[&laptop], 2).await;
    assert!(holds_at(&relay, &lab, &again.id()));

    // The desktop still holds the delete, of the same author. It takes
    // the new entry over it.
    all_pass(&[&desktop], 2).await;
    assert!(desktop.holds_of(&lab).contains(&again.id()));
    assert_eq!(
        desktop.text("lab", "again.md").as_deref(),
        Some("made again")
    );

    // The desktop's own 90 days: nothing of that file goes.
    desktop.clock.run_ahead(Duration::from_secs(HELD_SECS + 60));
    desktop.engine.sweep_deletes();
    assert_eq!(desktop.holds_of(&lab).len(), 2);
    assert_eq!(
        desktop.text("lab", "again.md").as_deref(),
        Some("made again")
    );
    assert_eq!(desktop.text("lab", "other.md").as_deref(), Some("stays"));
}

/// A channel whose proof is not sent is passed by, and the whole pass
/// has not read every channel to its end: it says so, as a pass does
/// whose pull stopped short (decision 2026-10-04 §7.1, step 1). A device
/// proves no more channels on a connection than a relay remembers for
/// one: here, one. A device that proves each of its channels makes a
/// pass that says no such thing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_passed_a_channel_by_for_its_proof_has_not_read_everything() {
    // The whole passes that a device has ended, and the last of them
    // that ended before it had read every channel to its end.
    let passes = |device: &Device| {
        let own = &device.state.own_channels;
        (own.whole_passes().1, own.last_short_pass())
    };
    for (most_proved, short) in [(1, 1), (MAX_CHANNELS_PROVED_ON_A_CONNECTION, 0)] {
        let relay = StandIn::started().await;
        let mut device = Device::proving_at_most("laptop", most_proved);
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        device.writes("notes", "a.md", "a text");
        device.connects_to("relay", relay.port, relay.key).await;
        assert_eq!(passes(&device), (0, 0));
        device.passes().await;
        // The personal channel and the name's: each is proved and
        // pulled where there is room for its proof, and where there is
        // none the channel is not pulled. The names of secrets are proved
        // too, and not pulled where nobody has one.
        let asked = relay.requests();
        let proved = |one: &&WireMessage| matches!(one, WireMessage::ChannelProve(_));
        let pulled = |one: &&WireMessage| matches!(one, WireMessage::EntryPull(_));
        let (all, both) = (most_proved.min(3), most_proved.min(2));
        assert_eq!(asked.iter().filter(proved).count(), all, "{most_proved}");
        assert_eq!(asked.iter().filter(pulled).count(), both, "{most_proved}");
        assert_eq!(passes(&device), (1, short), "{most_proved}");
    }
}

/// A connection that lives across a statement proves every channel of
/// the new generation, at the bound (decision 2026-10-17 §4). The device
/// proves its six channels on a connection. A removal makes each of its
/// channels a new one, and the relay still remembers the old six.
///
/// Where a relay remembers the proofs of eight channels for one
/// connection, the new six do not all find a place: the device asks
/// the node to make the connection again, by the relay's key, and asks
/// nothing more on the one that is to be closed. Where the node answers
/// that it did not make it again, the next pass asks again; where it
/// did, no pass asks again. On the new connection it proves
/// every channel of the new generation. Where a relay remembers sixteen,
/// every new channel finds a place on the same connection, and nothing
/// is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_connection_whose_places_are_held_by_a_left_generation_is_made_again() {
    // The channels whose keys the relay was asked to prove since it was
    // last asked, in order.
    let proved = |relay: &StandIn| -> Vec<[u8; 32]> {
        let asked = relay.requests();
        asked
            .iter()
            .filter_map(|request| match request {
                WireMessage::ChannelProve(prove) => Some(prove.channel),
                _ => None,
            })
            .collect()
    };
    // Those that a pass proves: not the pair channel of the device that
    // was added, which it only sends to.
    let own = |a: &Device| -> BTreeSet<[u8; 32]> {
        let own = at_relays::channels(&a.db(), &a.state.identity).unwrap();
        let proved = own.iter().filter(|channel| channel.is_pulled());
        proved.map(|channel| channel.id).collect()
    };
    for (most, made_again) in [(8, true), (16, false)] {
        let relay = StandIn::started().await;
        let mut a = Device::proving_at_most("laptop", most);
        let b = Device::new("desktop");
        a.makes_the_phrase(&phrase());
        a.adds(&b);
        for name in ["one", "two", "three", "four"] {
            a.holds(name);
        }
        let before = own(&a);
        assert_eq!(
            before.len(),
            6,
            "the personal channel, four names, and the names of secrets"
        );

        a.connects_to("relay", relay.port, relay.key).await;
        a.passes().await;
        let mut on_the_first = proved(&relay);
        assert_eq!(
            on_the_first.iter().copied().collect::<BTreeSet<_>>(),
            before
        );
        assert!(
            door(&a, 200).await.is_none(),
            "{most}: asked with room left"
        );

        // The removal: every channel of the device's own is a new one.
        a.changes(&phrase(), &[&a], &[&b]);
        let after = own(&a);
        assert_eq!(after.len(), before.len());
        assert!(after.is_disjoint(&before));
        a.passes().await;
        on_the_first.extend(proved(&relay));
        if !made_again {
            // Room for all twelve: the new six are proved where they are.
            assert_eq!(on_the_first.len(), 12, "{most}");
            assert!(on_the_first.iter().rev().take(6).all(|c| after.contains(c)));
            assert!(
                door(&a, 200).await.is_none(),
                "{most}: asked with room left"
            );
            continue;
        }
        assert_eq!(
            on_the_first.len(),
            before.len(),
            "a proof on a connection being closed"
        );
        let asked = door(&a, 5_000).await;
        let asked = asked.expect("the device did not ask for the connection to be made again");
        let DoorAsk::Remake {
            relay: name,
            peer,
            answer,
        } = asked
        else {
            panic!("the device asked for something else");
        };
        assert_eq!((name.as_str(), peer), ("relay", Some(relay.key)));
        // While the node has not answered, a pass asks no more, and asks
        // nothing on that connection: it ends there, and is short.
        a.passes().await;
        assert!(
            door(&a, 200).await.is_none(),
            "asked again before an answer"
        );
        let own = &a.state.own_channels;
        assert_eq!(
            own.last_short_pass(),
            own.whole_passes().1,
            "the pass is short"
        );
        assert!(proved(&relay).is_empty());
        // The node did not make it again: it found no such connection.
        // The next pass asks again, and nothing more on that connection.
        let _ = answer.send(false);
        a.passes().await;
        assert!(proved(&relay).is_empty());
        let asked = door(&a, 5_000).await;
        let Some(DoorAsk::Remake { answer, .. }) = asked else {
            panic!("a refused remake was not asked again");
        };
        // This time the node makes it again: while it does, the device
        // asks no more, and nothing more on that connection.
        let _ = answer.send(true);
        a.passes().await;
        assert!(door(&a, 200).await.is_none(), "asked again");
        assert!(proved(&relay).is_empty());

        // The node makes it again: a new connection, with none remembered.
        a.connects_to("relay", relay.port, relay.key).await;
        a.passes().await;
        let on_the_second: BTreeSet<[u8; 32]> = proved(&relay).into_iter().collect();
        assert_eq!(on_the_second, after);
        assert!(door(&a, 200).await.is_none());
    }
}

/// What the device asked the node through its door within `wait`
/// milliseconds, where it asked anything: the test takes it up, as the
/// node would.
async fn door(device: &Device, wait: u64) -> Option<DoorAsk> {
    let asked = device.state.own_channels.wait_door();
    tokio::time::timeout(Duration::from_millis(wait), asked)
        .await
        .ok()
}

/// A node that is held up makes no pass (decision 2026-10-04 §10.1):
/// nothing is shown, asked, sent or taken, by the whole pass or by the
/// pass that sends, and no whole pass is counted. Held up no longer, it
/// passes as before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_is_held_up_makes_no_pass() {
    use cordelia_api::state::Held;
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "a.md", "a text");
    device.connects_to("relay", relay.port, relay.key).await;

    let held = Held::EarlierDatabase("the database is from before 0.2.0-alpha.19".into());
    device.state.held.hold(held);
    device.passes().await;
    device.sends().await;
    assert!(relay.requests().is_empty(), "{:?}", relay.requests());
    assert_eq!(device.state.own_channels.whole_passes(), (0, 0));

    device.state.held.release();
    device.passes().await;
    assert!(!relay.requests().is_empty());
    assert_eq!(device.state.own_channels.whole_passes(), (1, 1));
}

// ── The messages channel (decision 2026-10-09 §2.1, §8) ──────────────

/// The channels that each of `requests` is of: a proof's, a pull's, and
/// those of the entries of a push.
fn of_channels(requests: &[WireMessage]) -> Vec<[u8; 32]> {
    requests
        .iter()
        .flat_map(|request| match request {
            WireMessage::ChannelProve(prove) => vec![prove.channel],
            WireMessage::EntryPull(pull) => vec![pull.channel],
            WireMessage::EntryPush(push) => push
                .entries
                .iter()
                .map(|entry| Entry::from_wire(entry).unwrap().channel)
                .collect(),
            _ => Vec::new(),
        })
        .collect()
}

/// What a stand-in saw of the channel `channel` since it was last asked:
/// how many proofs, pulls and entries pushed.
fn asked_of(relay: &StandIn, channel: &[u8; 32]) -> (usize, usize, usize) {
    let mut asked = (0, 0, 0);
    for request in relay.requests() {
        let of = of_channels(std::slice::from_ref(&request));
        let here = of.iter().filter(|one| *one == channel).count();
        match request {
            WireMessage::ChannelProve(_) => asked.0 += here,
            WireMessage::EntryPull(_) => asked.1 += here,
            WireMessage::EntryPush(_) => asked.2 += here,
            _ => {}
        }
    }
    asked
}

/// Two devices of one person, each with sync on, each hold the messages
/// channel of their generation after a pass: the same channel, the
/// last that each goes through but for the names of secrets, which each has
/// fetched whole from the relay since it started.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_devices_of_one_person_each_hold_the_messages_channel_after_a_pass() {
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.holds("notes");
        device.syncs(true);
        device.connects("relay", &relay).await;
    }
    let messages = laptop.messages();
    assert_eq!(desktop.messages(), messages);
    let not_yet = std::time::Instant::now();
    for device in [&laptop, &desktop] {
        assert!(
            !device
                .state
                .own_channels
                .first_fetch_done(&messages, not_yet)
        );
    }

    all_pass(&[&laptop, &desktop], 2).await;
    for device in [&laptop, &desktop] {
        let own = at_relays::channels(&device.db(), &device.state.identity).unwrap();
        let last = &own[own.len() - 2];
        assert_eq!(
            (&last.kind, last.id),
            (&at_relays::Kind::Messages, messages)
        );
        let now = std::time::Instant::now();
        assert!(device.state.own_channels.first_fetch_done(&messages, now));
        assert!(!device.state.own_channels.no_place());
    }
    // Nothing of it was pushed: no device wrote in it.
    assert!(held_at(&relay, &messages).is_empty());
}

/// An entry that one device writes in a slot of its own in the messages
/// channel reaches the other through a relay: the relay holds it, as it
/// holds any entry of a channel from its secret, and the other device's
/// store takes it through the one door. One that a key which does not
/// count writes there is taken by neither.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_entry_in_the_messages_channel_reaches_the_other_device_through_a_relay() {
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.holds("notes");
        device.syncs(true);
        device.connects("relay", &relay).await;
    }
    all_pass(&[&laptop, &desktop], 2).await;
    let messages = laptop.messages();
    let channels_before = channels_at(&relay);

    let sent = laptop.writes_message(1, "notes", "the branch is ready to look at");
    assert_eq!(sent.channel, messages);
    laptop.sends().await;
    assert!(holds_at(&relay, &messages, &sent.id()));
    assert_eq!(channels_at(&relay), channels_before + 1);
    // Every entry of it is of one size at the relay.
    assert_eq!(sent.content.len(), 2048);

    desktop.passes().await;
    assert_eq!(desktop.holds_of(&messages), BTreeSet::from([sent.id()]));
    let secret = desktop.messages_secret();
    let held = entries::channel_entries_after(&desktop.db(), &messages, 0, 10).unwrap();
    let held = held[0].entry.clone().check().unwrap();
    let inside = held.open(&secret).unwrap();
    let taken = message::take(&inside.name, &laptop.key(), held.rev, &inside.value, |_| {
        true
    });
    match taken.unwrap() {
        message::Taken::Message { number, message } => {
            assert_eq!(number, 1);
            assert_eq!(message.body, "the branch is ready to look at");
        }
        other => panic!("{other:?}"),
    }

    // A key that does not count writes in the channel: the relay holds
    // it, and the desktop does not take it.
    let stranger = NodeIdentity::generate().unwrap();
    let name = message::message_name(&stranger.public_key(), 1).unwrap();
    let value = message::clearing_value();
    let theirs = sealed(
        &stranger,
        &laptop.messages_secret(),
        3,
        &name,
        Value::Other(value),
    );
    assert_eq!(
        pushed_by_hand(&laptop, "relay", &[&theirs]).await,
        [PushAnswer::Stored]
    );
    desktop.passes().await;
    assert!(!desktop.holds_of(&messages).contains(&theirs.id()));
    assert_eq!(desktop.holds_of(&messages).len(), 1);
}

/// What a device's pass gives the door, and so when its reader first
/// holds a message, is read from the node's clock, the one a test sets,
/// and so are the 30 days and the hourly task of messages (decision
/// 2026-10-09 §13): with desktop's clock set ten days behind the
/// system's, laptop's message is first held then, is shown until 30 days
/// after that and not at them, and the hourly task drops it then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_first_held_shown_and_dropped_by_the_nodes_clock() {
    const DAY: i64 = 24 * 60 * 60;
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.holds("notes");
        device.syncs(true);
        device.connects("relay", &relay).await;
    }
    all_pass(&[&laptop, &desktop], 2).await;
    let set = laptop.now() - 10 * DAY;
    desktop.state.sync_control.set_now(Some(set));

    laptop.writes_message(1, "notes", "by the node's clock");
    laptop.sends().await;
    desktop.passes().await;
    let first_held: i64 = desktop
        .db()
        .query_row("SELECT first_held FROM message_first_held", [], |row| {
            row.get(0)
        })
        .unwrap();
    assert_eq!(first_held, set);

    let shown_at = |at: i64| -> usize {
        desktop.state.sync_control.set_now(Some(at));
        desktop.state.sync_control.agreed();
        let now = desktop.state.sync_control.now();
        let db = desktop.db();
        cordelia_storage::messages::give_places(&db, &desktop.key(), now).unwrap();
        cordelia_storage::messages::shown(&db, now).unwrap().len()
    };
    let indexed = || -> i64 {
        desktop
            .db()
            .query_row("SELECT COUNT(*) FROM message_index", [], |row| row.get(0))
            .unwrap()
    };
    assert_eq!(shown_at(set + 30 * DAY - 60), 1);
    desktop.engine.messages_hourly();
    assert_eq!(indexed(), 1);
    assert_eq!(shown_at(set + 30 * DAY), 0);
    desktop.engine.messages_hourly();
    assert_eq!(indexed(), 0);
}

/// Where sync is off, the device neither proves, pulls nor pushes the
/// messages channel (decision 2026-10-09 §2.1, C12), though its store
/// holds an entry of it. With sync on, it does each.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn with_sync_off_the_messages_channel_is_neither_pushed_nor_pulled() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes_message(1, "notes", "written while sync was on");
    let messages = device.messages();
    device.connects_to("relay", relay.port, relay.key).await;

    device.syncs(false);
    device.passes().await;
    device.sends().await;
    let requests = relay.requests();
    assert!(!requests.is_empty());
    assert!(!of_channels(&requests).contains(&messages));
    assert!(
        !device
            .state
            .own_channels
            .first_fetch_done(&messages, std::time::Instant::now())
    );

    device.syncs(true);
    device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
    device.passes().await;
    assert_eq!(asked_of(&relay, &messages), (1, 1, 1));
}

/// A whole pass that reads the messages channel to its end records that
/// the relay has handed it (decision 2026-10-09 §2.3): before that a
/// device writes nothing in it after it starts. A pull of it that does
/// not reach its end records nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_reads_the_messages_channel_to_its_end_records_its_first_fetch() {
    for to_its_end in [false, true] {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.syncs(true);
        let messages = device.messages();
        let handed = device.writes_message(1, "notes", "a message").to_wire();
        // A relay that hands page after page of it, without end; or none.
        if !to_its_end {
            relay.pulls(move |pull| {
                let after = if pull.mark == [5; 8] { pull.after } else { 0 };
                let entries = match pull.channel == messages {
                    true => vec![handed.clone().into()],
                    false => Vec::new(),
                };
                EntryPulled {
                    entries,
                    next: after + 1,
                    mark: [5; 8],
                }
            });
        }
        device.connects_to("relay", relay.port, relay.key).await;
        let now = std::time::Instant::now();
        assert!(!device.state.own_channels.first_fetch_done(&messages, now));
        device.passes().await;
        let now = std::time::Instant::now();
        assert_eq!(
            device.state.own_channels.first_fetch_done(&messages, now),
            to_its_end
        );
    }
}

/// Past the limit on proofs a device has no messages, and says so
/// (decision 2026-10-09 §2.1, D13). Here a relay remembers the proofs of
/// three channels for one connection, and the personal channel and two
/// names come before the messages channel: it is not proved, pulled or
/// pushed, `no_place` is said, and the pass is not short. With room for
/// four it is proved, and nothing is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn past_the_limit_on_proofs_a_device_has_no_messages_and_says_so() {
    for (most_proved, no_place) in [(3, true), (4, false)] {
        let relay = StandIn::started().await;
        let mut device = Device::proving_at_most("laptop", most_proved);
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        device.holds("lab");
        device.syncs(true);
        device.writes_message(1, "notes", "a message");
        let messages = device.messages();
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        let own = &device.state.own_channels;
        assert_eq!(own.no_place(), no_place, "{most_proved}");
        // The status's `messages` object says so (§8).
        let get = actix_web::test::TestRequest::get().to_http_request();
        let state = actix_web::web::Data::from(device.state.clone());
        let status = cordelia_api::local::status(state, get).await.unwrap();
        let status = actix_web::body::to_bytes(status.into_body()).await.unwrap();
        let status: serde_json::Value = serde_json::from_slice(&status).unwrap();
        assert_eq!(status["messages"]["no_place"], no_place, "{most_proved}");
        let asked = asked_of(&relay, &messages);
        match no_place {
            true => assert_eq!(asked, (0, 0, 0)),
            false => assert_eq!(asked, (1, 1, 1)),
        }
        assert_eq!(own.whole_passes().1, 1);
        assert_eq!(own.last_short_pass(), 0, "{most_proved}");

        // The device writes in the channel, and sends: past the limit the
        // relay is asked nothing of it in the pass that sends either.
        device.writes_message(2, "notes", "another message");
        device.sends().await;
        let asked = asked_of(&relay, &messages);
        match no_place {
            true => assert_eq!(asked, (0, 0, 0), "{most_proved}"),
            false => assert_eq!(asked, (0, 0, 1), "{most_proved}"),
        }
        assert_eq!(device.state.own_channels.no_place(), no_place);
    }
}

/// A filled messages channel makes no pass short (decision 2026-10-09
/// §2.1, §8, D13): a relay that holds more of it than one pass takes, one
/// that does not answer its proof, and one that answers it with what is no
/// answer to a proof, leave the pass whole, so a command
/// that waits for a fetch is not told that it ended early. The same of a
/// name's channel makes the pass short. What the commands then print is
/// for the record's real-process test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_filled_messages_channel_makes_no_pass_short() {
    let short = |device: &Device| device.state.own_channels.last_short_pass();
    // More than a pass takes: page after page, without end, of the
    // messages channel or of a name's.
    for of_messages in [true, false] {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        device.syncs(true);
        let filled = match of_messages {
            true => device.messages(),
            false => device.channel("notes"),
        };
        let handed = match of_messages {
            true => device.writes_message(1, "notes", "a message"),
            false => device.writes("notes", "a.md", "a text"),
        };
        let handed = handed.to_wire();
        relay.pulls(move |pull| {
            let after = if pull.mark == [5; 8] { pull.after } else { 0 };
            let entries = match pull.channel == filled {
                true => vec![handed.clone().into()],
                false => Vec::new(),
            };
            EntryPulled {
                entries,
                next: after + 1,
                mark: [5; 8],
            }
        });
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        assert_eq!(
            asked_of(&relay, &filled).1,
            cordelia_core::protocol::RELAY_ENTRY_PULL_PAGES
        );
        assert_eq!(device.state.own_channels.whole_passes().1, 1);
        assert_eq!(short(&device), u64::from(!of_messages), "{of_messages}");
    }

    // A proof of the messages channel that is not answered.
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.syncs(true);
    let messages = device.messages();
    relay.hook(move |request| match request {
        WireMessage::ChannelProve(prove) if prove.channel == messages => Some(Say::Nothing),
        _ => None,
    });
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(asked_of(&relay, &messages), (1, 0, 0));
    assert_eq!(device.state.own_channels.whole_passes().1, 1);
    assert_eq!(short(&device), 0);

    // A proof of the messages channel answered with what is no answer to
    // a proof: the channel is passed by, and the pass is not short.
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.syncs(true);
    let messages = device.messages();
    relay.hook(move |request| match request {
        WireMessage::ChannelProve(prove) if prove.channel == messages => {
            Some(Say::Answer(ShowAnswer::Held))
        }
        _ => None,
    });
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(asked_of(&relay, &messages), (1, 0, 0));
    assert_eq!(device.state.own_channels.whole_passes().1, 1);
    assert_eq!(short(&device), 0);
}

/// A refusal for room of the messages channel, or for the address's
/// allowance of new channels, is said of no relay (decision 2026-10-09
/// §8): no refusal is said for the relay, and the messages channel is not
/// counted among what waits there, which are the facts a status reads. It
/// is sent again, as anything a relay refused is. The same refusal of a
/// name's entry is said. What the commands then print is for the record's
/// real-process test.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_refusal_for_room_of_the_messages_channel_is_said_of_no_relay() {
    for refused in [EntryRefused::NoRoom, EntryRefused::OverLimit] {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        device.syncs(true);
        let (messages, notes) = (device.messages(), device.channel("notes"));
        let refuses = Arc::new(AtomicBool::new(false));
        let notes_refused = refuses.clone();
        relay.pushes(move |entry| {
            let of_notes = entry.channel == notes && notes_refused.load(Ordering::SeqCst);
            match entry.channel == messages || of_notes {
                true => PushAnswer::Refused(refused),
                false => PushAnswer::Stored,
            }
        });
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        device.sends().await;
        let waits = || {
            let key = relay.key;
            cordelia_api::leaving::waits_at(&device.db(), &device.state.identity, &key).unwrap()
        };
        assert_eq!(waits(), 0);
        let before = device.at("relay");
        assert_eq!(before.no_room, None);

        device.writes_message(1, "notes", "a message");
        device.sends().await;
        assert_eq!(asked_of(&relay, &messages).2, 1, "{refused:?}");
        let after = device.at("relay");
        assert_eq!(after.no_room, None, "{refused:?}");
        assert_eq!(after, before);
        // A refusal for room is kept for the status's object and `send`,
        // and one for the allowance is not (decision 2026-10-09 §8, §10).
        assert_eq!(
            device.state.own_channels.no_room_for_messages(&messages),
            refused == EntryRefused::NoRoom,
            "{refused:?}"
        );
        assert_eq!(waits(), 0, "{refused:?}");
        // It is sent again once the wait has gone by.
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
        device.sends().await;
        assert_eq!(asked_of(&relay, &messages).2, 1, "{refused:?}");

        // The control: a name's entry refused so is said.
        refuses.store(true, Ordering::SeqCst);
        device.writes("notes", "a.md", "a text");
        device.sends().await;
        assert!(device.at("relay").no_room.is_some(), "{refused:?}");
        assert_eq!(waits(), 1, "{refused:?}");
    }
}

/// A relay that answers that it holds another entry from the device at
/// the revision of an entry of the messages channel is not said to hold
/// one of the device's own in another form (decision 2026-10-09 §8, F7):
/// what `cordelia devices` prints of that relay is as it was. The same
/// answer to a name's entry is said.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_answered_another_is_not_said_in_another_form() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.syncs(true);
    let (messages, notes) = (device.messages(), device.channel("notes"));
    relay.pushes(
        move |entry| match entry.channel == messages || entry.channel == notes {
            true => PushAnswer::Another,
            false => PushAnswer::Stored,
        },
    );
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    device.sends().await;

    device.writes_message(1, "notes", "a message");
    device.sends().await;
    device.passes().await;
    assert_eq!(asked_of(&relay, &messages).2, 1);
    assert_eq!(device.at("relay").another_form, 0);

    // The entry that clears it, and the device's list, answered so too.
    let secret = device.messages_secret();
    let written = |name: String, rev: u64, value: Vec<u8>| {
        let inside = message::inside(name, value);
        let entry = Entry::seal(&secret, &device.state.identity, rev, &inside);
        let entry = entry.unwrap().check().unwrap();
        entries::store(&device.db(), &entry, device.now()).unwrap();
    };
    written(
        message::message_name(&device.key(), 1).unwrap(),
        message::clearing_rev(1).unwrap(),
        message::clearing_value(),
    );
    device.sends().await;
    device.passes().await;
    assert_eq!(asked_of(&relay, &messages).2, 1, "the clearing");
    assert_eq!(device.at("relay").another_form, 0, "the clearing");
    let list = message::ReadMarks {
        marks: vec![[1; 16]],
    };
    written(
        message::read_name(&device.key()).unwrap(),
        1,
        list.to_value().unwrap(),
    );
    device.sends().await;
    device.passes().await;
    assert!(asked_of(&relay, &messages).2 >= 1, "the list");
    assert_eq!(device.at("relay").another_form, 0, "the list");

    device.writes("notes", "a.md", "a text");
    device.sends().await;
    device.passes().await;
    assert_eq!(device.at("relay").another_form, 1);
}

/// A pass that stops at the messages channel because the device came to
/// keep another change entry is short (decision 2026-10-09 §2.1, decision
/// 2026-10-04 §16): a statement was applied elsewhere in the middle of
/// it, here as the relay is asked the proof of the messages channel, and
/// the channels of the new generation were not read at this relay. The
/// control: where only that proof goes unanswered, the pass is not short.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_stops_at_the_messages_channel_after_a_statement_is_short() {
    for applied_elsewhere in [false, true] {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.holds("notes");
        device.syncs(true);
        let messages = device.messages();
        let change = device.makes_change(&phrase(), &[&device], &[]);
        let (state, now) = (device.state.clone(), device.now());
        relay.hook(move |request| match request {
            WireMessage::ChannelProve(prove) if prove.channel == messages => {
                if !applied_elsewhere {
                    return Some(Say::Nothing);
                }
                let db = state.db.lock().unwrap();
                let outcome = shown(&db, &state.identity, &change, now).unwrap();
                assert!(matches!(outcome, Shown::Applied(_)), "{outcome:?}");
                None
            }
            _ => None,
        });
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        assert_eq!(asked_of(&relay, &messages), (1, 0, 0));
        assert_eq!(device.messages() != messages, applied_elsewhere);
        let own = &device.state.own_channels;
        assert_eq!(own.whole_passes().1, 1);
        assert_eq!(
            own.last_short_pass(),
            u64::from(applied_elsewhere),
            "{applied_elsewhere}"
        );
    }
}

/// What the device says of the place of the messages channel is the room
/// that `prove` finds for it on the connection (decision 2026-10-09
/// §2.1). Here a relay remembers the proofs of four channels for one,
/// and the device proved four with sync off: the personal channel and
/// three names. The names of secrets, proved last, found no place. It holds
/// one of those names no more, and sync is on: its own channels, with the
/// messages channel and without that last one, are four, but the place of
/// the name it dropped is still taken on the connection. The messages
/// channel is not proved, and `no_place` is said. The device asks the
/// node to make the connection again, for the messages channel alone
/// (decision 2026-10-17 §4): the pass goes on, and is not short. With
/// room for six, one for each, it is proved, nothing is said, and nothing
/// is asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_taken_by_a_channel_held_no_more_leaves_the_messages_channel_none() {
    for (most_proved, no_place) in [(4, true), (6, false)] {
        let relay = StandIn::started().await;
        let mut device = Device::proving_at_most("laptop", most_proved);
        device.makes_the_phrase(&phrase());
        for name in ["lab", "notes", "old"] {
            device.holds(name);
        }
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        assert_eq!(device.counts("relay").proofs, most_proved.min(5) as u64);

        held_rows::drop_name(&device.db(), "old").unwrap();
        device.syncs(true);
        let own = at_relays::channels(&device.db(), &device.state.identity).unwrap();
        assert_eq!(own.len(), 5);
        let messages = device.messages();
        relay.requests();
        device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
        device.passes().await;
        let proved = usize::from(!no_place);
        assert_eq!(asked_of(&relay, &messages), (proved, proved, 0));
        let own = &device.state.own_channels;
        assert_eq!(own.no_place(), no_place, "{most_proved}");
        assert_eq!(own.last_short_pass(), 0, "{most_proved}");
        let asked = door(&device, 200).await;
        assert_eq!(
            matches!(asked, Some(DoorAsk::Remake { .. })),
            no_place,
            "{most_proved}"
        );
        // While the node has not answered, a later pass goes on as before:
        // it is not short, and asks no more.
        device.clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
        device.passes().await;
        let own = &device.state.own_channels;
        assert_eq!(own.whole_passes().1, 3, "{most_proved}");
        assert_eq!(own.last_short_pass(), 0, "{most_proved}");
        assert!(
            door(&device, 200).await.is_none(),
            "{most_proved}: asked again"
        );
        drop(asked);
    }
}

/// The messages channel of the generation that the device stands applied
/// under is not read through the door for a carry (decision 2026-10-09
/// §2.1), with sync off as with it on: the relay is asked nothing. The
/// control: a channel of a generation that was left is read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_messages_channel_is_not_read_through_the_door_for_a_carry() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let (old, old_secret) = (device.personal(), device.personal_secret());
    device.changes(&phrase(), &[&device], &[]);
    device.passes().await;
    relay.requests();

    let by = |secret: [u8; 32]| ProvedBy::Secret(zeroize::Zeroizing::new(secret));
    for sync in [false, true] {
        device.syncs(sync);
        let read = reads_left(&device, device.messages(), by(device.messages_secret())).await;
        assert!(
            matches!(&read[0].read, LeftRead::NotRead(why) if why.contains("this device's own")),
            "{sync}: {read:?}"
        );
        assert!(relay.requests().is_empty(), "{sync}");

        // The control.
        let read = reads_left(&device, old, by(old_secret)).await;
        assert!(
            !matches!(&read[0].read, LeftRead::NotRead(_)),
            "{sync}: {read:?}"
        );
        assert!(!relay.requests().is_empty(), "{sync}");
    }
}

/// What the device says of the place of the messages channel is said
/// afresh as every pass ends (decision 2026-10-09 §2.1): past the limit
/// on proofs it is said; with no relay connected it is said no more; on a
/// connection made again it is said again; and a device that has stopped,
/// and makes no pass at a relay, has no messages channel, and says
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_word_that_the_messages_channel_has_no_place_is_said_afresh() {
    let relay = StandIn::started().await;
    let mut device = Device::proving_at_most("laptop", 3);
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.holds("lab");
    device.syncs(true);
    let no_place = |device: &Device| device.state.own_channels.no_place();
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert!(no_place(&device));

    device.disconnects("relay");
    device.passes().await;
    assert!(!no_place(&device));

    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert!(no_place(&device));

    held_rows::set_state(&device.db(), State::Removed).unwrap();
    device.passes().await;
    device.sends().await;
    assert!(!no_place(&device));
}

// ── The sender of messages, across a relay ───────────────────────────

/// Laptop and desktop of one person, each saying that it syncs `notes`
/// and `work`, with sync on, each connected to `relay` and having passed
/// twice: each has fetched the messages channel.
async fn two_that_message(relay: &Node) -> (Device, Device) {
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.holds("notes");
        device.syncs(true);
        device.says_it_syncs("notes");
        device.says_it_syncs("work");
        device.connects("relay", relay).await;
    }
    all_pass(&[&laptop, &desktop], 2).await;
    (laptop, desktop)
}

/// A message that the sender writes reaches the other device through a
/// relay, and is shown there; the sender keeps its value only until
/// every relay it is set up with has taken it (decision 2026-10-09 §2.3).
/// Before the first fetch nothing is written.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_sent_reaches_the_other_device_and_is_kept_until_every_relay_took_it() {
    let relay = relay_started("relay", None);
    let fresh = Device::new("fresh");
    fresh.makes_the_phrase(&phrase());
    fresh.syncs(true);
    assert!(matches!(
        fresh.sends_message("notes", message::To::All, "too soon"),
        Err(NotSent::Refused(sender::Refused::NotFetched))
    ));

    let (laptop, desktop) = two_that_message(&relay).await;
    let sent = laptop
        .sends_message(
            "notes",
            message::To::Name("work".into()),
            "the branch is ready",
        )
        .unwrap();
    assert_eq!(sent.number, 1);
    assert_eq!(laptop.keeps_message(&sent.id), Some(vec![1]));
    laptop.sends().await;
    assert_eq!(laptop.keeps_message(&sent.id), None);
    desktop.passes().await;
    assert_eq!(desktop.shows_messages(), ["the branch is ready"]);
}

/// The device's store goes back to before a message it sent; offline,
/// after its first fetch, it sends again at that number. The relay holds
/// the other entry at that revision, and answers so: the message is
/// written again under the next number in that pass, and reaches the
/// other device, which shows both messages once each (decision 2026-10-09
/// §2.3, case 1, §11 "A device restored from a backup").
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_sent_offline_after_a_first_fetch_reaches_the_other_device_under_a_new_number() {
    let relay = relay_started("relay", None);
    let (mut laptop, desktop) = two_that_message(&relay).await;
    let to_work = || message::To::Name("work".into());
    laptop.sends_message("notes", to_work(), "one").unwrap();
    laptop.sends().await;
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("laptop.db");
    laptop
        .db()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    laptop
        .sends_message("notes", to_work(), "two, in a life forgotten")
        .unwrap();
    laptop.sends().await;

    *laptop.db() = cordelia_storage::db::open(&backup).unwrap();
    laptop.disconnects("relay");
    let sent = laptop
        .sends_message("notes", to_work(), "two, again")
        .unwrap();
    assert_eq!(sent.number, 2);
    laptop.connects("relay", &relay).await;
    laptop.passes().await;
    assert_eq!(laptop.keeps_message(&sent.id), None);
    let messages = laptop.messages();
    let revs: Vec<u64> = held_at(&relay, &messages)
        .iter()
        .filter(|entry| entry.author == laptop.key())
        .map(|entry| entry.rev)
        .collect();
    assert_eq!(BTreeSet::from_iter(revs), BTreeSet::from([2, 4, 6]));

    desktop.passes().await;
    let mut shown = desktop.shows_messages();
    shown.sort();
    assert_eq!(shown, ["one", "two, again", "two, in a life forgotten"]);
}

/// A relay that answers another to a message has it written again under
/// the next number in the same pass, and pushed there; one that answers
/// a higher revision is not written again (decision 2026-10-09 §2.3,
/// F6): the push answers are read as the record says.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relays_answer_to_a_message_is_read_for_sending_again() {
    for (answer, written) in [(PushAnswer::Another, true), (PushAnswer::Older, false)] {
        let relay = StandIn::started().await;
        relay.holds_what_is_proved(true);
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.syncs(true);
        device.says_it_syncs("notes");
        let messages = device.messages();
        let first = Arc::new(AtomicBool::new(true));
        let once = first.clone();
        relay.pushes(move |entry| {
            let is_first_message = entry.channel == messages && entry.rev == 2;
            match is_first_message && once.swap(false, Ordering::SeqCst) {
                true => answer,
                false => PushAnswer::Stored,
            }
        });
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        let sent = device
            .sends_message("notes", message::To::All, "a message")
            .unwrap();
        relay.requests();
        device.passes().await;
        let pushed: Vec<u64> = relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|bytes| Entry::from_wire(&bytes).unwrap())
            .filter(|entry| entry.channel == messages)
            .map(|entry| entry.rev)
            .collect();
        match written {
            true => {
                assert_eq!(pushed, [2, 4], "{answer:?}");
                assert_eq!(device.keeps_message(&sent.id), None);
            }
            false => {
                assert_eq!(pushed, [2], "{answer:?}");
                assert_eq!(device.keeps_message(&sent.id), Some(vec![1]));
            }
        }
    }
}

/// 30 days after a message was sent, its sender's hourly task writes the
/// entry that clears it, once the messages channel was fetched; the
/// relay takes it, and the other device that pulls it drops the message
/// (decision 2026-10-09 §2.3, §7.1, property 12).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_cleared_by_its_sender_leaves_the_other_devices_index() {
    let relay = relay_started("relay", None);
    let (laptop, desktop) = two_that_message(&relay).await;
    laptop
        .sends_message("notes", message::To::All, "for a month")
        .unwrap();
    laptop.sends().await;
    desktop.passes().await;
    assert_eq!(desktop.shows_messages(), ["for a month"]);

    laptop
        .clock
        .run_ahead(Duration::from_secs(30 * 24 * 60 * 60 + 60));
    laptop.engine.messages_hourly();
    let messages = laptop.messages();
    laptop.sends().await;
    let revs: Vec<u64> = held_at(&relay, &messages)
        .iter()
        .filter(|entry| entry.author == laptop.key())
        .map(|entry| entry.rev)
        .collect();
    assert_eq!(revs, [3]);
    desktop.passes().await;
    let rows: i64 = desktop
        .db()
        .query_row("SELECT COUNT(*) FROM message_index", [], |row| row.get(0))
        .unwrap();
    assert_eq!(rows, 0);
}

// ── What an agent read, across a relay (decision 2026-10-09 §7.2) ────

/// A mark made on one device reaches the other through a relay: the
/// desktop's agent of `work` reads a message, its list is pushed, the
/// relay holds it in the desktop's slot `read/<its key>`, and the laptop
/// keeps it as the desktop's latest list.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_mark_made_on_one_device_reaches_the_other_through_a_relay() {
    let relay = relay_started("relay", None);
    let (laptop, desktop) = two_that_message(&relay).await;
    let to_work = message::To::Name("work".into());
    let sent = laptop.sends_message("notes", to_work, "a request").unwrap();
    laptop.sends().await;
    desktop.passes().await;
    let marked = desktop.reads_message("work", &sent.id);
    assert_eq!(
        marked,
        marks::Marked {
            marked: true,
            list: Some(1)
        }
    );
    desktop.sends().await;
    let mark = message::read_mark(&sent.id, "work");
    let at_relay = desktop.list_in(&held_at(&relay, &laptop.messages()));
    assert_eq!(at_relay, Some((1, vec![mark])));

    laptop.passes().await;
    let kept: Vec<(Vec<u8>, Vec<u8>)> = laptop
        .db()
        .prepare("SELECT key, mark FROM message_lists")
        .unwrap()
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?)))
        .unwrap()
        .map(Result::unwrap)
        .collect();
    assert_eq!(kept, [(desktop.key().to_vec(), mark.to_vec())]);
}

/// A message that an agent of a name read on one device is not counted
/// unread for that name on the other, once the other has its list
/// (decision 2026-10-09 §7.2): the laptop's agent of `work` is shown the
/// laptop's own message from `notes` as unread until the desktop's agent
/// of `work` reads it and the laptop takes the desktop's list; it is still
/// unread for `notes` on the desktop, which no agent of that name read.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_read_on_one_device_is_not_counted_unread_on_the_other() {
    let relay = relay_started("relay", None);
    let (laptop, desktop) = two_that_message(&relay).await;
    let sent = laptop
        .sends_message("notes", message::To::All, "for every agent")
        .unwrap();
    laptop.sends().await;
    desktop.passes().await;
    assert_eq!(laptop.unread_by("work"), ["for every agent"]);
    assert!(desktop.reads_message("work", &sent.id).marked);
    desktop.sends().await;
    assert_eq!(laptop.unread_by("work"), ["for every agent"]);

    laptop.passes().await;
    assert_eq!(laptop.unread_by("work"), Vec::<String>::new());
    assert_eq!(desktop.unread_by("work"), Vec::<String>::new());
    assert_eq!(desktop.unread_by("notes"), ["for every agent"]);
    let counting = cordelia_api::person::who_counts(&laptop.db()).unwrap();
    let read_on = marks::read_on(&laptop.db(), &sent.id, "work", &counting).unwrap();
    assert_eq!(read_on.devices, [desktop.key()]);
}

/// A store restored from before a read takes its own later list back from
/// the relay, and the list it writes next holds both lives' marks, above
/// the relay's (decision 2026-10-09 §2.4, §7.2, §11): after the restore,
/// which is a start, an agent reads before the first fetch and nothing is
/// written; the pass pulls the later list, merges it, and writes the next.
/// The backup said 130 marks, more than a list holds: the later list's
/// mark goes above them, below the read made since the restore.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_device_merges_its_later_list_from_a_relay_and_writes_above_it() {
    let relay = relay_started("relay", None);
    let (laptop, desktop) = two_that_message(&relay).await;
    let to_work = || message::To::Name("work".into());
    let first = laptop.sends_message("notes", to_work(), "first").unwrap();
    let second = laptop.sends_message("notes", to_work(), "second").unwrap();
    laptop.sends().await;
    let said: Vec<[u8; 16]> = (1..=130u8).map(|k| [k; 16]).collect();
    for (seq, mark) in (1..).zip(&said) {
        desktop
            .db()
            .execute(
                "INSERT INTO message_read_here (mark, seq, made_at, merged_at)
                 VALUES (?1, ?2, 0, 0)",
                rusqlite::params![&mark[..], seq],
            )
            .unwrap();
    }
    desktop.passes().await;
    assert_eq!(
        desktop
            .list_in(&held_at(&relay, &laptop.messages()))
            .map(|list| list.0),
        Some(1)
    );
    let dir = tempfile::tempdir().unwrap();
    let backup = dir.path().join("desktop.db");
    desktop
        .db()
        .execute("VACUUM INTO ?1", [backup.to_str().unwrap()])
        .unwrap();
    assert_eq!(desktop.reads_message("work", &first.id).list, Some(2));
    desktop.sends().await;

    *desktop.db() = cordelia_storage::db::open(&backup).unwrap();
    let messages = desktop.messages();
    desktop.state.own_channels.forget_fetched(&messages);
    assert_eq!(desktop.reads_message("work", &second.id).list, None);
    desktop.passes().await;
    let mut both = vec![
        message::read_mark(&second.id, "work"),
        message::read_mark(&first.id, "work"),
    ];
    both.extend(said[12..].iter().rev());
    assert_eq!(
        desktop.list_in(&held_at(&relay, &messages)),
        Some((3, both))
    );
    laptop.passes().await;
    assert_eq!(laptop.unread_by("work"), Vec::<String>::new());
}

/// After a statement, the first list in the new generation is written by
/// the pass once the new messages channel is fetched, and holds the marks
/// of what is still shown (decision 2026-10-09 §2.4, §9.1, F8): the
/// desktop's agent read a message before a renewal; the laptop keeps the
/// desktop's list across it, and takes the new one from the new channel.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_first_list_after_a_statement_is_written_by_the_pass_in_the_new_channel() {
    let relay = relay_started("relay", None);
    let (laptop, desktop) = two_that_message(&relay).await;
    let sent = laptop
        .sends_message("notes", message::To::All, "before the renewal")
        .unwrap();
    laptop.sends().await;
    desktop.passes().await;
    desktop.reads_message("work", &sent.id);
    desktop.sends().await;
    laptop.passes().await;
    let old = laptop.messages();

    laptop.changes(&phrase(), &[&laptop, &desktop], &[]);
    all_pass(&[&laptop, &desktop], 3).await;
    let messages = desktop.messages();
    assert_eq!(laptop.messages(), messages);
    assert_ne!(messages, old);
    assert_eq!(laptop.unread_by("work"), Vec::<String>::new());
    let mark = message::read_mark(&sent.id, "work");
    assert_eq!(
        desktop.list_in(&held_at(&relay, &messages)),
        Some((1, vec![mark]))
    );
    // The laptop took the new list from the new channel.
    let list = held_at(&relay, &messages)
        .into_iter()
        .find(|entry| entry.author == desktop.key() && entry.slot == desktop.list_slot())
        .unwrap();
    assert!(laptop.holds_of(&messages).contains(&list.id()));
    laptop
        .db()
        .execute("DELETE FROM message_lists", [])
        .unwrap();
    assert_eq!(laptop.unread_by("work"), ["before the renewal"]);
}

/// A relay that answers that it holds another list of the device's at the
/// revision pushed has the list written again above it, and pushed; one
/// that answers that it holds a later one has nothing written (decision
/// 2026-10-09 §2.4).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_list_that_a_relay_holds_another_of_is_written_again_above_it() {
    for (answer, revs) in [
        (PushAnswer::Another, vec![1, 2]),
        (PushAnswer::Older, vec![1]),
    ] {
        let relay = StandIn::started().await;
        relay.holds_what_is_proved(true);
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.syncs(true);
        device.says_it_syncs("notes");
        device.says_it_syncs("work");
        let slot = device.list_slot();
        let first = Arc::new(AtomicBool::new(true));
        let once = first.clone();
        relay.pushes(
            move |entry| match entry.slot == slot && once.swap(false, Ordering::SeqCst) {
                true => answer,
                false => PushAnswer::Stored,
            },
        );
        device.connects_to("relay", relay.port, relay.key).await;
        device.passes().await;
        let to_work = message::To::Name("work".into());
        let sent = device.sends_message("notes", to_work, "a request").unwrap();
        assert_eq!(device.reads_message("work", &sent.id).list, Some(1));
        relay.requests();
        device.passes().await;
        device.passes().await;
        let pushed: Vec<u64> = relay
            .requests()
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|bytes| Entry::from_wire(&bytes).unwrap())
            .filter(|entry| entry.slot == slot)
            .map(|entry| entry.rev)
            .collect();
        assert_eq!(pushed, revs, "{answer:?}");
    }
}

// ── A relay out of reach (decision 2026-10-19) ───────────────────────────

/// The relay that the device calls `name`, as what is known of it is kept:
/// the devices of these tests give their relays no key.
fn relay_id(name: &str) -> RelayId {
    RelayId {
        name: name.into(),
        key: None,
    }
}

/// The device's node first started on this version before it was set up
/// with any relay: its first pass is no first start, and marks no relay,
/// so each relay lacks the change until it answers (decision 2026-10-19
/// §1).
fn started_before_its_relays(device: &Device) {
    let first = known::started(&device.db(), &[], device.now()).unwrap();
    assert!(first.first);
}

/// What the database keeps of the latest answer of the relay `name`.
fn answer_of(device: &Device, name: &str) -> Option<known::Answer> {
    let known = known::read(&device.db()).unwrap();
    known.of(&relay_id(name)).and_then(|of| of.answer)
}

/// Each answer to a show that says whether the relay holds the change
/// writes over the one before, through the pass (decision 2026-10-19 §1,
/// rule 2): "took" and "held" say that it holds it; "no room", "over the
/// allowance", word of another, and another that it hands, that it does
/// not. What the status says of the relay is about the kept entry, and
/// says why it lacks it, by the latest answer that said so: no room, over
/// the allowance, or another change (decision 2026-10-19 §5, S8).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_answer_that_says_writes_over_the_one_before() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    let later = || {
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS))
    };
    let kept = device.latest().id();
    let says = |answer: ShowAnswer| Say::Answer(answer);
    let other = says(ShowAnswer::Other {
        rev: 9,
        id: [7; 32],
    });
    let cases = [
        (
            says(ShowAnswer::Taken),
            says(ShowAnswer::Taken),
            Holds::Holds,
        ),
        (
            says(ShowAnswer::Refused(EntryRefused::NoRoom)),
            says(ShowAnswer::Refused(EntryRefused::NoRoom)),
            Holds::Lacks,
        ),
        (says(ShowAnswer::Held), says(ShowAnswer::Held), Holds::Holds),
        (
            says(ShowAnswer::Refused(EntryRefused::OverLimit)),
            says(ShowAnswer::Refused(EntryRefused::OverLimit)),
            Holds::Lacks,
        ),
        (says(ShowAnswer::Held), says(ShowAnswer::Held), Holds::Holds),
        (other.clone(), other, Holds::Lacks),
        (says(ShowAnswer::Held), says(ShowAnswer::Held), Holds::Holds),
        (
            says(ShowAnswer::Whole),
            says(ShowAnswer::Another(vec![1, 2, 3])),
            Holds::Lacks,
        ),
    ];
    for (short, whole, holds) in cases {
        relay.says(short.clone(), whole.clone());
        later();
        device.passes().await;
        let answer = answer_of(&device, "relay").expect("an answer is kept");
        assert_eq!(answer.entry, kept);
        assert_eq!(answer.holds, holds == Holds::Holds, "{short:?} {whole:?}");
        assert_eq!(answer.by, relay.key);
        let reach = device.at("relay").reach;
        assert_eq!(reach.holds, holds, "{short:?} {whole:?}");
        assert!(reach.reached, "{short:?} {whole:?}");
        assert_eq!(reach.about, Some(kept), "{short:?} {whole:?}");
        let lacks_for = match &whole {
            Say::Answer(ShowAnswer::Refused(refused)) => match &reach.lacks_for {
                Some(cordelia_api::state::LacksFor::Room(no_room)) => {
                    assert!(no_room.of.is_the_change());
                    Some(no_room.over_allowance == (*refused == EntryRefused::OverLimit))
                }
                other => panic!("{other:?} for {whole:?}"),
            },
            Say::Answer(ShowAnswer::Other { .. } | ShowAnswer::Another(_)) => Some(matches!(
                reach.lacks_for,
                Some(cordelia_api::state::LacksFor::Another { .. })
            )),
            _ => reach.lacks_for.is_none().then_some(true),
        };
        assert_eq!(
            lacks_for,
            Some(true),
            "{short:?} {whole:?}: {:?}",
            reach.lacks_for
        );
    }
}

/// "Show it whole" to a whole show, "not signed", a reset, a time-out and
/// a reply that is no answer to a show write nothing of what is kept of
/// the relay (decision 2026-10-19 §1): its latest answer stands. And the
/// relay is reached no more.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn show_whole_not_signed_a_reset_and_a_time_out_write_nothing() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    let later = || {
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS))
    };
    device.passes().await;
    let held = answer_of(&device, "relay").expect("held is kept");
    assert!(held.holds);
    let neither = [
        Say::Answer(ShowAnswer::Whole),
        Say::Answer(ShowAnswer::Refused(EntryRefused::NotSigned)),
        Say::Reset,
        Say::NotAShow,
        Say::Nothing,
    ];
    for says in neither {
        relay.says(says.clone(), says.clone());
        later();
        device.passes().await;
        assert_eq!(answer_of(&device, "relay"), Some(held), "{says:?}");
        let reach = device.at("relay").reach;
        assert!(!reach.reached, "{says:?}");
        assert_eq!(reach.holds, Holds::Holds, "{says:?}: what it said stands");
        // It is reached again by an answer that says.
        relay.says(Say::Answer(ShowAnswer::Held), Say::Answer(ShowAnswer::Held));
        later();
        device.passes().await;
        assert!(device.at("relay").reach.reached, "{says:?}");
    }
}

/// Each answer that says neither that the relay holds the entry nor that
/// it does not is a failed attempt (decision 2026-10-19 §1): on a
/// connection that stays open, a relay whose shows get only such answers
/// is out of reach five minutes on, and lacks the change, having said
/// nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn each_answer_of_the_third_kind_is_a_failed_attempt() {
    let neither = [
        Say::Answer(ShowAnswer::Refused(EntryRefused::NotSigned)),
        Say::Answer(ShowAnswer::Whole),
        Say::NotAShow,
        Say::Reset,
        Say::Nothing,
    ];
    for says in neither {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        started_before_its_relays(&device);
        device.makes_the_phrase(&phrase());
        device.connects_to("relay", relay.port, relay.key).await;
        relay.says(says.clone(), says.clone());
        device.passes().await;
        assert!(relay.seen().contains(&Seen::Whole), "{says:?}: shown");
        let reach = device.at("relay").reach;
        assert!(
            !reach.reached && reach.out_of_reach_since.is_none(),
            "{says:?}"
        );
        device.clock.run_ahead(Duration::from_secs(
            cordelia_core::protocol::OUT_OF_REACH_SECS,
        ));
        device.passes().await;
        let reach = device.at("relay").reach;
        assert!(reach.out_of_reach_since.is_some(), "{says:?}");
        assert_eq!(reach.class, Some(Class::OutLacking), "{says:?}");
        assert!(
            device.link("relay").is_open(),
            "{says:?}: the connection stays"
        );
    }
}

/// "Show it whole" to a short show is no answer: the device shows the
/// entry whole, and the answer to that is what counts (decision
/// 2026-10-19 §1).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn whole_to_a_short_show_is_no_answer() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    let later = || {
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS))
    };
    let whole = Say::Answer(ShowAnswer::Whole);
    // First shown whole on the connection; then in short.
    device.passes().await;
    relay.seen();
    relay.says(whole.clone(), Say::Answer(ShowAnswer::Taken));
    later();
    device.passes().await;
    assert_eq!(relay.seen()[..2], [Seen::Short, Seen::Whole]);
    assert!(device.at("relay").reach.reached);
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    // "Show it whole", and then "not signed" to the whole entry: no
    // answer that says, and nothing is written over what was kept.
    let before = answer_of(&device, "relay");
    relay.says(
        whole,
        Say::Answer(ShowAnswer::Refused(EntryRefused::NotSigned)),
    );
    later();
    device.passes().await;
    assert_eq!(relay.seen()[..2], [Seen::Short, Seen::Whole]);
    assert!(!device.at("relay").reach.reached);
    assert_eq!(answer_of(&device, "relay"), before);
}

/// A wake after no connection does not move another relay's reference
/// (decision 2026-10-19 §1): relay B is down and fails each dial; relay A
/// drops and comes back every three minutes, and each return makes the
/// device wake. B is out of reach five minutes after the start all the
/// same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_after_no_connection_does_not_move_another_relays_reference() {
    let a = StandIn::started().await;
    let mut device = Device::new("laptop");
    started_before_its_relays(&device);
    device.makes_the_phrase(&phrase());
    device.set_up_with("b");
    device.connects_to("a", a.port, a.key).await;
    device.passes().await;
    let start = device.at("b").reach.reference;
    let b = relay_id("b");
    let mut secs = 0;
    while secs < 330 {
        device.clock.run_ahead(Duration::from_secs(30));
        secs += 30;
        // The dial loop's attempt at B, which fails.
        device.engine.reach().dial_begins(&b);
        device.engine.reach().dial_ends(&b, false);
        if secs % 180 == 0 {
            // A drops: a pass finds no connection, and the device wakes
            // when A is back.
            device.disconnects("a");
            device.passes().await;
            device.connects_to("a", a.port, a.key).await;
        }
        device.passes().await;
        assert_eq!(device.at("b").reach.reference, start, "at {secs} s");
        let out = device.at("b").reach.out_of_reach_since.is_some();
        assert_eq!(out, secs >= 300, "at {secs} s");
    }
    assert_eq!(device.at("b").reach.class, Some(Class::OutLacking));
    // A sleep, which the pass finds, moves it: B is out of reach no more.
    device.clock.slept(Duration::from_secs(3600));
    device.passes().await;
    let reach = device.at("b").reach;
    assert!(reach.reference >= start + 3600, "{reach:?}");
    assert_eq!(reach.out_of_reach_since, None);
}

/// A wake after no connection does not restart the five minutes of the
/// status line's amber (decision 2026-10-19, rule 11, §11): relay B lacks
/// the change and is down; two minutes on, a change is made; relay A drops
/// and comes back every three minutes, and each return makes the device
/// wake. What the line counts of B passes five minutes five minutes after
/// the change, and not before, all the same; a sleep counts again from the
/// wake. (That the line is amber past five minutes of this count is held by
/// the indicator's tests.)
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_wake_after_no_connection_does_not_restart_the_ambers_five_minutes() {
    let a = StandIn::started().await;
    let mut device = Device::new("laptop");
    started_before_its_relays(&device);
    let phrase = phrase();
    device.makes_the_phrase(&phrase);
    device.set_up_with("b");
    device.connects_to("a", a.port, a.key).await;
    device.passes().await;
    device.clock.run_ahead(Duration::from_secs(120));
    device.passes().await;
    let before = device
        .at("b")
        .reach
        .lacking_secs
        .expect("B lacks the change");
    assert!(before >= 120, "{before}");
    // The change: the five minutes start from it.
    device.changes(&phrase, &[&device], &[]);
    device.passes().await;
    let mut secs = 0;
    while secs < 390 {
        device.clock.run_ahead(Duration::from_secs(30));
        secs += 30;
        if secs % 180 == 0 {
            device.disconnects("a");
            device.passes().await;
            device.connects_to("a", a.port, a.key).await;
        }
        device.passes().await;
        let reach = device.at("b").reach;
        assert_eq!(reach.holds, Holds::Lacks, "at {secs} s");
        let lacking = reach.lacking_secs.expect("B lacks the change");
        assert!(
            (secs..secs + 5).contains(&lacking),
            "at {secs} s: {lacking}"
        );
        // Past the line's five minutes only once they are over, counted
        // from the change.
        if secs < STATUS_AMBER_WAIT_SECS {
            assert!(lacking <= STATUS_AMBER_WAIT_SECS, "at {secs} s: {lacking}");
        } else if secs > STATUS_AMBER_WAIT_SECS {
            assert!(lacking > STATUS_AMBER_WAIT_SECS, "at {secs} s: {lacking}");
        }
    }
    device.clock.slept(Duration::from_secs(3600));
    device.passes().await;
    let lacking = device.at("b").reach.lacking_secs.unwrap();
    assert!(lacking < 5, "{lacking}");
}

/// What the status says the device woke at (decision 2026-10-19 §5, D2
/// and T1): when it first reached a relay after reaching none; where it
/// reaches none, since when, from its start, the pass that found no
/// connection, or a sleep. A pass that finds it awake moves nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_status_says_when_the_device_woke() {
    let a = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.set_up_with("a");
    // Each moment is read before the pass that notes it, within a second.
    let woke_at = |device: &Device, at: i64| {
        let woke = device.status().woke_at.expect("a time is said");
        assert!((at..=at + 1).contains(&woke), "{woke} for {at}");
    };
    let started = device.now();
    device.passes().await;
    woke_at(&device, started);
    device.clock.run_ahead(Duration::from_secs(60));
    device.connects_to("a", a.port, a.key).await;
    // The pass notes the wake as it begins: read after it, the moment
    // could fall a second late.
    let woke = device.now();
    device.passes().await;
    woke_at(&device, woke);
    device.clock.run_ahead(Duration::from_secs(60));
    device.passes().await;
    woke_at(&device, woke);
    device.disconnects("a");
    let none = device.now();
    device.passes().await;
    woke_at(&device, none);
    device.clock.run_ahead(Duration::from_secs(60));
    device.passes().await;
    woke_at(&device, none);
    // A sleep while it reaches none: since the wake from it.
    device.clock.slept(Duration::from_secs(3600));
    device.passes().await;
    let after = device.status().woke_at.unwrap();
    assert!(after >= none + 3600, "{after}");
    device.clock.run_ahead(Duration::from_secs(60));
    device.connects_to("a", a.port, a.key).await;
    let woke = device.now();
    device.passes().await;
    woke_at(&device, woke);
}

/// A relay given no key holds the change only while the device is
/// connected to it with the key that answered (decision 2026-10-19 §1):
/// its name may name another host now. Connected again to that key, it
/// holds the change; to another key, it lacks it until that key answers.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_given_no_key_holds_only_while_connected_to_the_key_that_answered() {
    let (first, second) = (StandIn::started().await, StandIn::started().await);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", first.port, first.key).await;
    first.says(
        Say::Answer(ShowAnswer::Taken),
        Say::Answer(ShowAnswer::Taken),
    );
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    // Its name now names a host where nothing answers.
    device.disconnects("relay");
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Lacks);
    // Another key answers there, and says nothing yet.
    second.says(Say::Reset, Say::Reset);
    device.connects_to("relay", second.port, second.key).await;
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Lacks);
    // The key that answered, again: it holds the change, by its answer.
    first.says(Say::Reset, Say::Reset);
    device.connects_to("relay", first.port, first.key).await;
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    // The other key, once it says that it holds it.
    second.says(Say::Answer(ShowAnswer::Held), Say::Answer(ShowAnswer::Held));
    device.connects_to("relay", second.port, second.key).await;
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    assert_eq!(answer_of(&device, "relay").unwrap().by, second.key);
}

/// A relay that held the change and then answers "no room" at every show
/// is REFUSING five minutes after it came to lack it (decision 2026-10-19
/// §1), through the pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_held_and_then_refuses_is_refusing_five_minutes_on() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    relay.says(
        Say::Answer(ShowAnswer::Taken),
        Say::Answer(ShowAnswer::Taken),
    );
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    let no_room = Say::Answer(ShowAnswer::Refused(EntryRefused::NoRoom));
    relay.says(no_room.clone(), no_room);
    for minute in 1..=5 {
        device.clock.run_ahead(Duration::from_secs(60));
        device.passes().await;
        let reach = device.at("relay").reach;
        assert!(reach.reached, "{minute}");
        assert_eq!(reach.holds, Holds::Lacks, "{minute}");
        // It came to lack it at the first "no room", a minute in: five
        // minutes have not gone by since.
        assert_eq!(reach.class, None, "{minute}");
    }
    device.clock.run_ahead(Duration::from_secs(60));
    device.passes().await;
    assert_eq!(device.at("relay").reach.class, Some(Class::Refusing));
}

/// What the node at `device` lists of the relay it dials at `host`
/// (`/api/v1/peers`).
fn relay_listed(device: &Node, host: &str) -> Option<serde_json::Value> {
    let listed = device.get("/api/v1/peers")?;
    let relays = listed["relays"].as_array()?;
    relays.iter().find(|relay| relay["host"] == host).cloned()
}

/// Whether the relay that `device` dials at `host` holds the latest
/// change that it keeps, as `POST /api/v1/devices/list` says.
fn holds_the_change(device: &Node, host: &str) -> Option<()> {
    let seen = person_of(device);
    let relays = seen["relays"].as_array()?;
    let relay = relays.iter().find(|relay| relay["relay"] == host)?;
    (relay["holds_latest"] == true).then_some(())
}

/// A relay that lacks the change is dialled every half minute (decision
/// 2026-10-19, rule 3), with real processes. A laptop has relays A and B.
/// B is stopped, and stays down long enough that its wait is at the cap
/// of a node that has another relay connected. A change is made: within
/// 40 seconds B's "last tried" moves, and from then on is never more than
/// 40 seconds old while A is connected. B is started again: within 40
/// seconds it holds the change.
#[test]
#[ignore = "it waits for a relay's wait to grow to the cap: about thirteen minutes"]
fn a_relay_that_lacks_the_change_is_dialled_every_half_minute() {
    let mut a = node("relay-a", "relay", None);
    let mut b = node("relay-b", "relay", None);
    a.start();
    b.start();
    wait_for("the relays are healthy", &[&a, &b], 30, || {
        healthy(&a)?;
        healthy(&b)
    });
    let (at_a, at_b) = (
        format!("127.0.0.1:{}", a.p2p),
        format!("127.0.0.1:{}", b.p2p),
    );
    let id = |relay: &Node| relay.cli(&["id"]).trim().to_string();
    let relays = [(at_a.clone(), Some(id(&a))), (at_b.clone(), Some(id(&b)))];
    let mut laptop = node_with_relays("laptop", "personal", &relays);
    laptop.start();
    let all = [&a, &b, &laptop];
    wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
    let words = makes_a_phrase(&laptop, "laptop");
    wait_for("both relays hold the first change", &all, 120, || {
        holds_the_change(&laptop, &at_a)?;
        holds_the_change(&laptop, &at_b)
    });

    // B goes down, and stays down until its dials are a quarter of an
    // hour apart: its last dial is then a minute old, and the next one
    // far off.
    b.stop();
    let all = [&a, &laptop];
    let tried = |relay: &str| {
        relay_listed(&laptop, relay).and_then(|listed| listed["last_tried_secs"].as_u64())
    };
    std::thread::sleep(Duration::from_secs(640));
    wait_for("B's last dial is a minute old", &all, 300, || {
        tried(&at_b).filter(|secs| *secs >= 60).map(|_| ())
    });

    // A change: B lacks it, and is dialled within 40 seconds.
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made");
    wait_for("B is dialled again", &all, 40, || {
        tried(&at_b).filter(|secs| *secs < 40).map(|_| ())
    });
    // And from then on at least every 40 seconds, while A is connected.
    for _ in 0..120 {
        std::thread::sleep(Duration::from_secs(1));
        let listed = relay_listed(&laptop, &at_a).unwrap();
        assert_eq!(listed["state"], "connected", "{listed}");
        let secs = tried(&at_b).expect("B is listed as tried");
        assert!(secs <= 40, "B was last dialled {secs} s ago");
    }

    // B is back: it is dialled, shown the change, and holds it.
    b.start();
    wait_for("B holds the change", &[&a, &b, &laptop], 40, || {
        holds_the_change(&laptop, &at_b)
    });
    drop(at);
}

/// A relay given a key in the configuration is known by its name and key
/// together (decision 2026-10-19 §1): its answer is kept under both, and
/// another relay under the same name with no key has none.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_given_a_key_is_known_by_its_name_and_its_key() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    device.relay_mut("relay").key = Some(relay.key);
    relay.says(
        Say::Answer(ShowAnswer::Taken),
        Say::Answer(ShowAnswer::Taken),
    );
    device.passes().await;
    let known = known::read(&device.db()).unwrap();
    let keyed = RelayId {
        name: "relay".into(),
        key: Some(relay.key),
    };
    assert!(known.of(&keyed).and_then(|of| of.answer).is_some());
    assert_eq!(known.of(&relay_id("relay")).and_then(|of| of.answer), None);
    assert_eq!(device.at("relay").reach.key, Some(relay.key));
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
}

/// A relay lacks the change, for the pace of its dials, only while the
/// device has a change entry to show (decision 2026-10-19, rule 3): not
/// while it follows no phrase. And the pass notes when the kept change
/// entry came to be kept, as the device comes to keep another.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_lacks_the_change_only_where_the_device_has_one_to_show() {
    let mut device = Device::new("laptop");
    started_before_its_relays(&device);
    device.set_up_with("relay");
    device.passes().await;
    assert!(!device.engine.reach().lacks(&relay_id("relay")));
    device.makes_the_phrase(&phrase());
    device.passes().await;
    assert!(device.engine.reach().lacks(&relay_id("relay")));
    let first = device.latest().id();
    let kept = known::read(&device.db()).unwrap().kept.unwrap();
    assert_eq!(kept.entry, first);
    let second = device.changes(&phrase(), &[&device], &[]);
    device.clock.run_ahead(Duration::from_secs(60));
    device.passes().await;
    let kept = known::read(&device.db()).unwrap().kept.unwrap();
    assert_eq!(kept.entry, second.id());
    assert!(
        device
            .engine
            .reach()
            .came_to_lack()
            .contains(&relay_id("relay"))
    );
}

/// A relay that holds the change and refuses, for room, what of the
/// device's own waits there at each offer for five minutes is STUCK
/// (decision 2026-10-19 §1), through the pass; one at which nothing waits
/// is OK; and one that takes some of what is offered starts the five
/// minutes again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_refuses_what_waits_for_five_minutes_is_stuck() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    relay.holds_what_is_proved(true);
    device.passes().await;
    device.passes().await;
    let reach = device.at("relay").reach;
    assert_eq!(reach.class, Some(Class::Ok), "{reach:?}");
    let first = device.writes("notes", "a.md", "the first");
    device.writes("notes", "b.md", "the second");
    let refused = PushAnswer::Refused(EntryRefused::NoRoom);
    relay.pushes(move |_| refused);
    device.passes().await;
    assert_eq!(
        device.at("relay").reach.waits,
        Some(cordelia_api::state::Waits::Moving)
    );
    for _ in 0..5 {
        device.clock.run_ahead(Duration::from_secs(61));
        device.passes().await;
    }
    assert_eq!(device.at("relay").reach.class, Some(Class::Stuck));
    // It takes the first file and refuses the second: not stuck.
    let slot = first.slot;
    relay.pushes(move |entry| match entry.slot == slot {
        true => PushAnswer::Stored,
        false => PushAnswer::Refused(EntryRefused::NoRoom),
    });
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.passes().await;
    let reach = device.at("relay").reach;
    assert_eq!(
        reach.waits,
        Some(cordelia_api::state::Waits::Moving),
        "{reach:?}"
    );
    assert_eq!(reach.class, None);
}

/// This device's own entry in the slot of its carried word, as its store
/// holds it (decision 2026-10-19 §4, rule 4): the word, or its delete.
fn carried_word_of(device: &Device) -> Option<Value> {
    let secret = device.personal_secret();
    let name = cordelia_api::person::reached_name(&device.key()).unwrap();
    let slot = slot_id(&derive::slot_key(&secret).unwrap(), &name);
    let (personal, key) = (device.personal(), device.key());
    let held = entries::author_entry(&device.db(), &personal, &slot, &key).unwrap()?;
    Some(held.entry.check().unwrap().open(&secret).unwrap().value)
}

/// A whole pass writes the carried word where one relay is OK and the
/// other is out of reach (decision 2026-10-19 §4, rule 4), and writes
/// `sent`, deleting the word, once every relay is connected and nothing
/// that was carried waits at either. The status says whether the next
/// whole pass would write either word, and each relay's key where the
/// device knows it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_writes_the_carried_word_where_the_other_relay_is_out_of_reach() {
    let (a, b) = (StandIn::started().await, StandIn::started().await);
    a.holds_what_is_proved(true);
    b.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    started_before_its_relays(&device);
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.writes("notes", "a.md", "one");
    device.set_up_with("b");
    device.connects_to("a", a.port, a.key).await;
    // A change: what the device holds is carried into the new channels.
    device.changes(&phrase(), &[&device], &[]);
    let b_id = relay_id("b");
    let mut secs = 0;
    while secs < 300 {
        device.passes().await;
        assert_eq!(carried_word_of(&device), None, "at {secs} s");
        assert!(!device.status().word_to_come, "at {secs} s");
        device.clock.run_ahead(Duration::from_secs(30));
        secs += 30;
        device.engine.reach().dial_begins(&b_id);
        device.engine.reach().dial_ends(&b_id, false);
    }
    assert!(!says_sent(&device));
    // B is out of reach and lacks the change; A is OK. A pass that only
    // sends writes no word, and says that the next whole pass would.
    device.sends().await;
    assert_eq!(device.at("b").reach.class, Some(Class::OutLacking));
    assert_eq!(device.at("a").reach.class, Some(Class::Ok));
    assert!(device.status().word_to_come);
    assert_eq!(carried_word_of(&device), None);
    // A pass given fewer relays than the node is configured with is not
    // believed: it writes no word.
    device.state.own_channels.set_up_with(3);
    device.passes().await;
    assert_eq!(carried_word_of(&device), None);
    assert!(!device.status().word_to_come);
    device.state.own_channels.set_up_with(2);
    device.passes().await;
    let word = carried_word_of(&device).expect("the carried word is written");
    assert_eq!(
        cordelia_crypto::reached::CarriedWord::from_value(&word),
        Ok(cordelia_crypto::reached::CarriedWord {
            number: 2,
            keys: vec![a.key],
            more: 0,
            not_yet: 1,
        })
    );
    assert!(!says_sent(&device));
    assert!(!device.status().word_to_come);
    assert_eq!(device.at("a").key, Some(a.key));
    assert_eq!(device.at("b").key, None);

    // B is reached, and takes everything: `sent`, and the word deleted.
    device.connects_to("b", b.port, b.key).await;
    for _ in 0..3 {
        device
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
        device.passes().await;
    }
    assert!(says_sent(&device));
    assert_eq!(carried_word_of(&device), Some(Value::Delete));
    assert_eq!(device.at("b").key, Some(b.key));
    assert!(!device.status().word_to_come);
    // Not connected, B is known by the key that gave its latest answer.
    device.disconnects("b");
    device.passes().await;
    assert_eq!(device.at("b").key, Some(b.key));
}

/// A relay that the device is connected to is known by the key of that
/// connection before it has answered anything (decision 2026-10-19, rule
/// 6): its rows of what was sent are kept by that key.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_is_known_by_the_key_of_its_connection_before_it_answers() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    relay.says(Say::Reset, Say::Reset);
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(answer_of(&device, "relay"), None);
    assert_eq!(device.at("relay").key, Some(relay.key));
}

/// An answer that the relay does not hold the change is believed though
/// it could not be written down (decision 2026-10-19 §1): where the
/// database takes no write, a relay that held the entry and now answers
/// "no room" lacks it, and is not taken to hold it by what was written
/// before.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_answer_that_it_lacks_the_change_is_believed_though_it_was_not_written() {
    let relay = StandIn::started().await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    assert_eq!(device.at("relay").reach.holds, Holds::Holds);
    let no_room = Say::Answer(ShowAnswer::Refused(EntryRefused::NoRoom));
    relay.says(no_room.clone(), no_room);
    device.db().execute_batch("PRAGMA query_only = ON").unwrap();
    device
        .clock
        .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
    device.passes().await;
    let reach = device.at("relay").reach;
    device
        .db()
        .execute_batch("PRAGMA query_only = OFF")
        .unwrap();
    assert!(
        answer_of(&device, "relay").unwrap().holds,
        "not written down"
    );
    assert_eq!(reach.holds, Holds::Lacks, "{reach:?}");
}

// ── The counters (decision 2026-10-22 §1.2, §7.3) ────────────────────

/// The value of the line `name` in `text`, the text of
/// `/api/v1/metrics/load`.
fn value_of(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|line| line.strip_prefix(name)?.strip_prefix(' '))
        .unwrap_or_else(|| panic!("no line {name} in {text}"))
        .parse()
        .unwrap()
}

/// What a device counts it asked a relay is what the relay counts it
/// read, kind by kind and byte by byte (decision 2026-10-22 §1.2; §6, the
/// second check of a run): a device that makes its phrase, holds a name,
/// passes and sends, against a relay process read through its route. The
/// relay answered every request, counts the device's one connection open,
/// and its takes of the lock are of the kinds of what it was asked; the
/// device's takes in a pass are of a pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_device_counts_it_asked_is_what_its_relay_counts_it_read() {
    use cordelia_core::load::{Kind, Stream};
    let relay = relay_started("relay", None);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("relay", &relay).await;
    device.passes().await;
    device.writes("notes", "a.md", "the first");
    device.sends().await;
    // Each take of the device's own lock in a pass is of a pass, those in
    // the task of each relay's turn too (decision 2026-10-22 §1.1, rule 4).
    let takes = |device: &Device| {
        let times = device.state.db.times();
        (times.hold(Kind::Pass).count, times.hold(Kind::Other).count)
    };
    let before = takes(&device);
    device.passes().await;
    let after = takes(&device);
    assert!(after.0 > before.0, "{before:?} {after:?}");
    assert_eq!(after.1, before.1, "a take in a pass that is not of a pass");

    let asked = device.state.load.device.of(&key_of(&relay));
    let text = relay.get_text("/api/v1/metrics/load");
    for stream in Stream::ALL {
        let (i, kind) = (stream as usize, stream.name());
        let read = value_of(
            &text,
            &format!("cordelia_requests_total{{kind=\"{kind}\"}}"),
        );
        assert_eq!(read, asked.asked[i], "{kind}");
        let bytes = format!("cordelia_stream_bytes_total{{kind=\"{kind}\",direction=\"in\"}}");
        assert_eq!(value_of(&text, &bytes), asked.asked_bytes[i], "{kind}");
        let answered = format!("cordelia_answers_total{{kind=\"{kind}\",answer=\"answered\"}}");
        assert_eq!(value_of(&text, &answered), read, "{kind}");
    }
    for stream in [
        Stream::ShowWhole,
        Stream::ShowShort,
        Stream::Proof,
        Stream::Pull,
        Stream::Push,
    ] {
        assert!(asked.asked[stream as usize] > 0, "{stream:?}: {asked:?}");
        let held = format!(
            "cordelia_lock_hold_microseconds_count{{kind=\"{}\"}}",
            stream.name()
        );
        assert!(value_of(&text, &held) > 0, "{held}");
    }
    assert_eq!(asked.asked[Stream::Relays as usize], 0);
    assert_eq!((asked.held_back, asked.refused_for_now), (0, 0));
    assert_eq!(value_of(&text, "cordelia_connections_open"), 1);
    assert_eq!(
        value_of(
            &text,
            "cordelia_lock_hold_microseconds_count{kind=\"relays\"}"
        ),
        0
    );

    // A request of the relay's local API takes its lock as the local API:
    // every route is wrapped so (decision 2026-10-22 §1.1, rule 4). Its
    // status takes the lock.
    let api = |text: &str| {
        let line = "cordelia_lock_hold_microseconds_count{kind=\"api\"}";
        value_of(text, line)
    };
    let before = api(&relay.get_text("/api/v1/metrics/load"));
    assert!(relay.get("/api/v1/status").is_some());
    let after = api(&relay.get_text("/api/v1/metrics/load"));
    assert!(after > before, "{before} {after}");
}

/// A device's sync cycle takes its lock as the cycle, and a request of its
/// local API as the local API (decision 2026-10-22 §1.1, rule 4): a device
/// process, read through its route. Its cycle runs as it starts, and every
/// five seconds.
#[test]
fn a_device_process_takes_its_lock_as_its_sync_cycle_and_its_local_api() {
    let mut device = node("laptop", "personal", None);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    let holds = |kind: &str| {
        let line = format!("cordelia_lock_hold_microseconds_count{{kind=\"{kind}\"}}");
        value_of(&device.get_text("/api/v1/metrics/load"), &line)
    };
    wait_for("a take of the sync cycle", &[&device], 30, || {
        (holds("cycle") > 0).then_some(())
    });
    let before = holds("api");
    assert!(device.get("/api/v1/status").is_some());
    let after = holds("api");
    assert!(after > before, "{before} {after}");
}

/// A relay counts a connection it turns away by why, and its churns where
/// warm churn closes nothing, and says its governor's peers apart from its
/// connections (decision 2026-10-22 §1.2): a relay that churns every two
/// seconds, with 16 devices from one address and no cold peer. That is
/// as many as one address may connect (issue #40): each is taken. One
/// more device from that address is turned away for the address. Each
/// churn is counted, and nothing as closed by warm churn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_counts_who_it_turns_away_and_each_churn_where_warm_churn_closes_nothing() {
    let mut relay = node("relay", "relay", None);
    relay.churn_every_secs(2);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let most = cordelia_core::protocol::MAX_CONNECTIONS_PER_IP;
    assert_eq!(most, 16);
    let mut devices = Vec::new();
    for _ in 0..most {
        let mut device = Device::new("laptop");
        device.connects("relay", &relay).await;
        devices.push(device);
    }
    let mut one_more = Device::new("desktop");
    let at = format!("127.0.0.1:{}", relay.p2p).parse().unwrap();
    assert!(one_more.manager.connect_to(at).await.is_err());

    let text = || relay.get_text("/api/v1/metrics/load");
    wait_for("three churns", &[&relay], 30, || {
        (value_of(&text(), "cordelia_churns_total") >= 3).then_some(())
    });
    let said = text();
    let away = |why: &str| {
        value_of(
            &said,
            &format!("cordelia_connections_turned_away_total{{why=\"{why}\"}}"),
        )
    };
    assert_eq!(away("address"), 1);
    assert_eq!(
        (away("bound"), away("subnet"), away("refused_for_a_time")),
        (0, 0, 0)
    );
    for peer in ["device", "relay"] {
        let closed = format!("cordelia_closed_by_warm_churn_total{{peer=\"{peer}\"}}");
        assert_eq!(value_of(&said, &closed), 0, "{peer}");
    }
    assert_eq!(value_of(&said, "cordelia_connections_open"), most as u64);
    let peers = |state: &str| {
        value_of(
            &said,
            &format!("cordelia_governor_peers{{state=\"{state}\"}}"),
        )
    };
    let all = most as u64;
    assert_eq!((peers("hot") + peers("warm"), peers("cold")), (all, 0));
    assert_eq!(value_of(&said, "cordelia_connections_closed_total"), 0);
}

/// A relay closes no connection by warm churn (decision 2026-10-22 §7.6,
/// change A; issue #68). A relay that churns every two seconds lists a
/// second relay, and three devices are connected to it. Its governor
/// keeps no peer hot, so each peer is warm, the listed relay among them:
/// where warm churn would reach it. A fourth device connects and goes, so
/// the relay holds a cold peer: that is when warm churn would close a warm
/// one. Through six churns every device keeps the connection it had, and
/// the link to the listed relay is not closed. The relay counts each
/// churn, and nothing closed by warm churn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_closes_no_connection_by_warm_churn() {
    const CHURNS: u64 = 6;
    let mut listed = node("relay-two", "relay", None);
    listed.start();
    wait_for("the listed relay healthy", &[&listed], 30, || {
        healthy(&listed)
    });
    let listed_at = format!("127.0.0.1:{}", listed.p2p);
    let listed_key = listed.cli(&["id"]).trim().to_string();
    let mut relay = node_with_relays("relay-one", "relay", &[(listed_at, Some(listed_key))]);
    relay.churn_every_secs(2);
    // No peer hot: a relay keeps a listed relay hot (hot_min_relays), and
    // warm churn reaches only a warm peer.
    let config = std::fs::read_to_string(relay.config()).unwrap();
    let hot = "hot_min = 1\nhot_max = 10\n";
    assert_eq!(config.matches(hot).count(), 1, "{config}");
    let none_hot = "hot_min = 0\nhot_max = 0\nhot_min_relays = 0\n";
    std::fs::write(relay.config(), config.replace(hot, none_hot)).unwrap();
    relay.start();
    let both = [&relay, &listed];
    wait_for("relay healthy", &both, 30, || healthy(&relay));
    wait_for(
        "the relay is connected to the relay it lists",
        &both,
        60,
        || {
            relays_of(&relay)
                .first()
                .is_some_and(|r| r["state"] == "connected")
                .then_some(())
        },
    );

    let mut devices = Vec::new();
    for _ in 0..3 {
        let mut device = Device::new("laptop");
        device.connects("relay", &relay).await;
        devices.push(device);
    }
    let mut gone = Device::new("desktop");
    gone.connects("relay", &relay).await;
    gone.disconnects("relay");
    let text = || relay.get_text("/api/v1/metrics/load");
    let peers = |text: &str, state: &str| {
        value_of(
            text,
            &format!("cordelia_governor_peers{{state=\"{state}\"}}"),
        )
    };
    wait_for("the device that went is a cold peer", &both, 30, || {
        (peers(&text(), "cold") >= 1).then_some(())
    });
    // Each connected peer is warm, the listed relay among them.
    let said = text();
    assert_eq!(
        (peers(&said, "hot"), peers(&said, "warm")),
        (0, 4),
        "{said}"
    );
    let link_closures = |text: &str| -> u64 {
        text.lines()
            .filter_map(|line| line.strip_prefix("cordelia_relay_link_closures_total{"))
            .filter_map(|rest| rest.rsplit_once(' ')?.1.parse::<u64>().ok())
            .sum()
    };
    let before = text();
    let (churned, closed_links) = (
        value_of(&before, "cordelia_churns_total"),
        link_closures(&before),
    );
    wait_for("six churns with a cold peer", &both, 60, || {
        let now = text();
        for device in &devices {
            let reason = device.connection("relay").close_reason();
            assert!(reason.is_none(), "{} was closed: {reason:?}", device.label);
        }
        (value_of(&now, "cordelia_churns_total") >= churned + CHURNS).then_some(())
    });

    let said = text();
    for peer in ["device", "relay"] {
        let closed = format!("cordelia_closed_by_warm_churn_total{{peer=\"{peer}\"}}");
        assert_eq!(value_of(&said, &closed), 0, "{peer}");
    }
    assert!(peers(&said, "cold") >= 1, "{said}");
    assert_eq!(link_closures(&said), closed_links, "{said}");
    for device in &devices {
        assert!(device.connection("relay").close_reason().is_none());
    }
}

// ── The pass of shared channels (decision 2026-10-10 §8.4) ───────────

impl Device {
    /// The device's configuration knows the relay it calls `name` by the
    /// key that answers there: a card's relay is one of its own only so
    /// (decision 2026-10-10 §8.2).
    fn knows_key_of(&mut self, name: &str) {
        let key = self.link(name).relay().0;
        self.relay_mut(name).key = Some(key);
    }

    /// The device files a shared channel as `name`, made here, at the
    /// relays `relays` by their keys, as a person's act does: it holds it.
    /// Returns its ID and its secret.
    fn files_shared(&self, name: &str, relays: &[[u8; 32]]) -> ([u8; 32], [u8; 32]) {
        use cordelia_api::lists::{Do, Done, act};
        use cordelia_crypto::acts::{Came, Filing};
        use cordelia_crypto::share::{Card, Relays};
        let card = Card::make(Relays::new(relays).unwrap()).unwrap();
        let (channel, secret) = (card.channel_id().unwrap(), card.secret().unwrap());
        let filing = Filing {
            channel,
            card,
            name: name.into(),
            came: Came::Made,
        };
        let done = act(
            &self.db(),
            &self.state.identity,
            Do::File(filing),
            self.now(),
        )
        .unwrap();
        assert!(matches!(done, Done::Made(_)), "{done:?}");
        (channel, secret)
    }

    /// The device writes its empty anew record in the shared channel whose
    /// secret is `secret`, at `rev`, through the one door: what it writes
    /// when it comes to hold a channel (decision 2026-10-10 §7).
    fn writes_anew(&self, secret: &[u8; 32], rev: u64) -> CheckedEntry {
        use cordelia_crypto::shared::{Anew, anew_name};
        let me = NodeIdentity::from_seed(*self.state.identity.seed()).unwrap();
        let value = Value::Other(Anew::Empty.to_value().unwrap());
        let entry = sealed(&me, secret, rev, &anew_name(&self.key()).unwrap(), value);
        let entry = entry.check().unwrap();
        let taken = take(&self.db(), &self.state.identity, &entry, self.now()).unwrap();
        assert!(
            matches!(taken, cordelia_api::take::Taken::Shared { .. }),
            "{taken:?}"
        );
        entry
    }

    /// What the shared pass asked of the relay it calls `name`.
    fn shared_counts(&self, name: &str) -> cordelia_node::device_entries::SharedCounts {
        self.engine.shared_counts(name)
    }

    /// What the device's counters hold of the relay it calls `name`
    /// (decision 2026-10-22 §1.2).
    fn device_counts(&self, name: &str) -> cordelia_core::load::DeviceRead {
        self.state.load.device.of(&self.link(name).relay().0)
    }
}

/// Message `number` of `author` in the shared channel whose secret is
/// `secret`, on the wire: an entry of 2,048 bytes in its slot (decision
/// 2026-10-10 §2.3).
fn shared_message(author: &NodeIdentity, secret: &[u8; 32], number: u64) -> Vec<u8> {
    use cordelia_crypto::shared::SharedMessage;
    let said = SharedMessage {
        asks: false,
        sent: 1_800_000_000,
        nonce: [number as u8; 16],
        thread: [0; 16],
        answers: [0; 16],
        link: None,
        body: format!("message {number}"),
    };
    let value = Value::Other(said.to_value().unwrap());
    let name = message::message_name(&author.public_key(), number).unwrap();
    let rev = message::message_rev(number).unwrap();
    sealed(author, secret, rev, &name, value).to_wire()
}

/// An entry of the largest size, by `author`, in the channel whose secret
/// is `secret`: one that a member can push at a relay, and that a device's
/// door refuses as no shared entry, after the relay has handed it.
fn largest_in(author: &NodeIdentity, secret: &[u8; 32], n: u64) -> Vec<u8> {
    use cordelia_core::protocol::{MAX_ENTRY_NAME_AND_VALUE_BYTES, MAX_ITEM_BYTES};
    let name = format!("{n}");
    let text = "x".repeat(MAX_ENTRY_NAME_AND_VALUE_BYTES - name.len());
    let entry = sealed(author, secret, n + 1, &name, Value::Text(text));
    assert_eq!(entry.content.len(), MAX_ITEM_BYTES);
    entry.to_wire()
}

/// What a stand-in hands of each channel, by its ID: a page from the place
/// asked, of at most the `limit` asked and SMALL_PAGE_BYTES of entries and
/// at least one, as a relay pages a device; for a channel `endless` names,
/// entries without end.
/// Entries without end, by their place.
type Endless = Box<dyn Fn(u64) -> Vec<u8> + Send>;

#[derive(Default)]
struct SharedHolding {
    held: HashMap<[u8; 32], Vec<Vec<u8>>>,
    endless: HashMap<[u8; 32], Endless>,
}

impl SharedHolding {
    fn page(&self, pull: &EntryPull) -> EntryPulled {
        let after = if pull.mark == [5; 8] { pull.after } else { 0 };
        let entry = |n: u64| -> Option<Vec<u8>> {
            if let Some(endless) = self.endless.get(&pull.channel) {
                return Some(endless(n));
            }
            self.held.get(&pull.channel)?.get(n as usize).cloned()
        };
        let mut entries: Vec<Vec<u8>> = Vec::new();
        let mut bytes = 0;
        let mut n = after;
        while entries.len() < pull.limit as usize {
            let Some(one) = entry(n) else { break };
            if !entries.is_empty() && bytes + one.len() > SMALL_PAGE_BYTES {
                break;
            }
            bytes += one.len();
            entries.push(one);
            n += 1;
        }
        EntryPulled {
            next: after + entries.len() as u64,
            entries: entries.into_iter().map(Into::into).collect(),
            mark: [5; 8],
        }
    }
}

/// The pulls among `requests` of the channels `of`, in order, each by the
/// channel's place in `of`.
fn shared_pulls(requests: &[WireMessage], of: &[[u8; 32]]) -> Vec<usize> {
    requests
        .iter()
        .filter_map(|one| match one {
            WireMessage::EntryPull(pull) => of.iter().position(|c| *c == pull.channel),
            _ => None,
        })
        .collect()
}

/// Every request among `requests` that names one of the channels `of`.
fn naming(requests: &[WireMessage], of: &[[u8; 32]]) -> usize {
    requests
        .iter()
        .filter(|one| {
            let named = match one {
                WireMessage::ChannelProve(prove) => vec![prove.channel],
                WireMessage::EntryPull(pull) => vec![pull.channel],
                WireMessage::EntryPush(push) => push
                    .entries
                    .iter()
                    .map(|e| Entry::from_wire(e).unwrap().channel)
                    .collect(),
                _ => Vec::new(),
            };
            named.iter().any(|channel| of.contains(channel))
        })
        .count()
}

/// **A shared channel lives only at its relays that are the device's own,
/// by key** (decision 2026-10-10 §8.2, §8.4; property 14). The device is
/// set up with three relays: it knows the first two by their keys, and the
/// third by its address alone. A channel whose card names the first is
/// proved, pulled and pushed there, after the device's own channels, and
/// the second is asked nothing of it; a channel whose card names the third
/// is asked of no relay, since the configuration does not know that relay
/// by its key. With sync off, no stream of a shared channel is opened.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_channel_is_asked_only_at_its_relays_that_are_the_devices_own() {
    let (one, two, three) = (
        StandIn::started().await,
        StandIn::started().await,
        StandIn::started().await,
    );
    for relay in [&one, &two, &three] {
        relay.holds_what_is_proved(true);
    }
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.connects_to("one", one.port, one.key).await;
    device.connects_to("two", two.port, two.key).await;
    device.connects_to("three", three.port, three.key).await;
    device.knows_key_of("one");
    device.knows_key_of("two");
    let (here, here_secret) = device.files_shared("review", &[one.key]);
    let (third, third_secret) = device.files_shared("third", &[three.key]);
    let mine = device.writes_anew(&here_secret, 1);
    device.writes_anew(&third_secret, 1);

    device.passes().await;
    let at_one = one.requests();
    let of = |requests: &[WireMessage], kind: Seen| {
        requests
            .iter()
            .filter(|one| match (one, kind) {
                (WireMessage::ChannelProve(p), Seen::Prove) => p.channel == here,
                (WireMessage::EntryPull(p), Seen::Pull) => p.channel == here,
                (WireMessage::EntryPush(p), Seen::Push) => p
                    .entries
                    .iter()
                    .any(|e| Entry::from_wire(e).unwrap().id() == mine.id()),
                _ => false,
            })
            .count()
    };
    assert_eq!(of(&at_one, Seen::Prove), 1);
    assert_eq!(of(&at_one, Seen::Pull), 1);
    assert_eq!(of(&at_one, Seen::Push), 1);
    // After the device's own channels there: its first proof is of one of
    // its own.
    let first_shared = at_one
        .iter()
        .position(|r| naming(std::slice::from_ref(r), &[here]) > 0);
    let first_own = at_one
        .iter()
        .position(|r| matches!(r, WireMessage::ChannelProve(p) if p.channel != here));
    assert!(first_own < first_shared, "{first_own:?} {first_shared:?}");
    assert_eq!(naming(&two.requests(), &[here, third]), 0);
    assert_eq!(naming(&three.requests(), &[here, third]), 0);
    let counts = device.shared_counts("one");
    assert_eq!((counts.proofs, counts.pages, counts.pushes), (1, 1, 1));

    // The pass that sends pushes only what waits: it was taken.
    device.sends().await;
    assert_eq!(naming(&one.requests(), &[here]), 0);
    // A later record waits, and goes at the pass that sends.
    let later = device.writes_anew(&here_secret, 2);
    device.sends().await;
    let pushed = one.requests();
    assert_eq!(naming(&pushed, &[here]), 1);
    assert!(matches!(&pushed[..], [WireMessage::EntryPush(p)]
        if Entry::from_wire(&p.entries[0]).unwrap().id() == later.id()));

    // Sync off: nothing of a shared channel, anywhere.
    let waiting = device.writes_anew(&here_secret, 3);
    device.syncs(false);
    assert!(
        device.db().query_row(
            "SELECT COUNT(*) FROM entries WHERE channel_id = ?1 AND rev = 3",
            [&waiting.channel[..]],
            |row| row.get::<_, i64>(0),
        ) == Ok(1)
    );
    device.passes().await;
    device.sends().await;
    for relay in [&one, &two, &three] {
        assert_eq!(naming(&relay.requests(), &[here, third]), 0);
    }
}

/// **The shared pass counts what it asks of a relay against a counter of
/// its own** (decision 2026-10-10 §8.4): at most SHARED_REQUESTS_PER_MINUTE
/// in a minute, and never against what the device asks for its own
/// channels. With sixteen shared channels proved on each new connection,
/// pass after pass within a minute, the shared pass stops at its counter;
/// what it did not ask is not counted as held back by the device's pace;
/// and the device's own channels are asked for at every pass all the same.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_shared_pass_asks_a_relay_within_its_own_counter() {
    use cordelia_core::protocol::{SHARED_MAX_CHANNELS, SHARED_REQUESTS_PER_MINUTE};
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.holds("notes");
    let notes = device.channel("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.knows_key_of("relay");
    let channels: Vec<[u8; 32]> = (0..SHARED_MAX_CHANNELS)
        .map(|n| device.files_shared(&format!("s{n}"), &[relay.key]).0)
        .collect();
    let began = std::time::Instant::now();
    let (mut shared, mut own_pulls, mut kem) = (0, 0, 0);
    // Each pass on a new connection: every channel is proved again.
    for _ in 0..25 {
        device.connects_to("relay", relay.port, relay.key).await;
        device.knows_key_of("relay");
        device.passes().await;
        let requests = relay.requests_with_kem();
        shared += naming(&requests, &channels);
        kem += requests
            .iter()
            .filter(|request| seen_as(request) == Seen::Kem)
            .count();
        let of_notes =
            |r: &&WireMessage| matches!(r, WireMessage::EntryPull(p) if p.channel == notes);
        let pulls_of_notes = requests.iter().filter(of_notes).count();
        assert!(
            pulls_of_notes >= 1,
            "the device's own channel is pulled at every pass"
        );
        own_pulls += pulls_of_notes;
    }
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "within one minute"
    );
    // The push of its ML-KEM key on each new connection is counted with
    // it (decision 2026-12-16 (post-quantum seals), rule 7).
    assert!(kem > 0);
    assert_eq!(shared + kem, SHARED_REQUESTS_PER_MINUTE as usize);
    assert!(device.shared_counts("relay").asked_enough > 0);
    assert_eq!(own_pulls, 25);
    let counts = device.device_counts("relay");
    assert_eq!(
        counts.held_back, 0,
        "nothing the shared pass did not ask is held back"
    );
}

/// **Shared traffic never refuses a device's own requests or bytes**
/// (decision 2026-10-10 §8.4, §13 item 24). Sixteen shared channels live at
/// a relay: one is read from its start, where a member's entries of 64 KiB
/// wait without end, and fifteen hold three pages of messages each; an
/// anew record of the device's waits in each, and the relay refuses every
/// shared push for room, so that each is pushed again.
///
/// - Between two pages of any shared channel, each other is asked for at
///   most one page.
/// - What the relay hands the shared pass in the minute is within its
///   quarter of the 2 MiB, and what the shared pass pushes within its
///   quarter of the 1.5 MiB: five anew records of 64 KiB (decision
///   2026-12-16 (post-quantum seals), rule 15), each refused, and none
///   past it at the passes that send in that minute.
/// - In the same minute, the device's own channel then takes the bytes it
///   asks for up to three quarters of the 2 MiB, less the room a relay
///   keeps for a show's answer; its own push goes; and none of its own
///   requests is held back by its pace.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shared_traffic_never_refuses_a_devices_own_requests() {
    use cordelia_core::protocol::{
        MAX_ITEM_BYTES, OUTBOX_BYTES_PER_MINUTE, PUSH_BYTES_PER_PEER_PER_MINUTE,
        SHARED_ANEW_CONTENT_BYTES, SHARED_BYTES_PER_MINUTE, SHARED_MAX_CHANNELS,
        SHARED_PUSH_BYTES_PER_MINUTE,
    };
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.holds("notes");
    let notes = device.channel("notes");
    let notes_secret = device.name_secret("notes");
    device.connects_to("relay", relay.port, relay.key).await;
    device.knows_key_of("relay");
    let filed: Vec<([u8; 32], [u8; 32])> = (0..SHARED_MAX_CHANNELS)
        .map(|n| device.files_shared(&format!("s{n}"), &[relay.key]))
        .collect();
    let channels: Vec<[u8; 32]> = filed.iter().map(|(id, _)| *id).collect();
    for (_, secret) in &filed {
        device.writes_anew(secret, 1);
    }
    let member = NodeIdentity::generate().unwrap();
    let mut holding = SharedHolding::default();
    let (first, first_secret) = filed[0];
    let member_seed = *member.seed();
    holding.endless.insert(
        first,
        Box::new(move |n| {
            let member = NodeIdentity::from_seed(member_seed).unwrap();
            largest_in(&member, &first_secret, n)
        }),
    );
    for (channel, secret) in &filed[1..] {
        let three = (1..=3)
            .map(|n| shared_message(&member, secret, n))
            .collect();
        holding.held.insert(*channel, three);
    }
    let holding = Arc::new(Mutex::new(holding));
    let serves = holding.clone();
    relay.pulls(move |pull| serves.lock().unwrap().page(pull));
    let shared_ids = channels.clone();
    relay.pushes(move |entry| match shared_ids.contains(&entry.channel) {
        true => PushAnswer::Refused(EntryRefused::NoRoom),
        false => PushAnswer::Stored,
    });
    let began = std::time::Instant::now();

    // The whole pass: the device's own channel holds nothing yet.
    device.passes().await;
    let requests = relay.requests();
    let pulls = shared_pulls(&requests, &channels);
    assert!(pulls.iter().filter(|c| **c == 0).count() >= 2, "{pulls:?}");
    // In turn: each channel is asked for a page before any is asked for a
    // second.
    let first: std::collections::HashSet<usize> =
        pulls[..SHARED_MAX_CHANNELS].iter().copied().collect();
    assert_eq!(first.len(), SHARED_MAX_CHANNELS, "{pulls:?}");
    // Between two pages of one channel, each other at most one.
    for (at, channel) in pulls.iter().enumerate() {
        let Some(next) = pulls[at + 1..].iter().position(|c| c == channel) else {
            continue;
        };
        let between = &pulls[at + 1..at + 1 + next];
        for other in 0..SHARED_MAX_CHANNELS {
            let asked = between.iter().filter(|c| **c == other).count();
            assert!(
                asked <= 1,
                "{other} asked {asked} times between two of {channel}: {pulls:?}"
            );
        }
    }
    // Each page is asked with a limit of no more entries of the largest
    // size than the share has room for: seven at first, and fewer as it
    // is spent.
    let limits: Vec<u32> = requests
        .iter()
        .filter_map(|one| match one {
            WireMessage::EntryPull(pull) if channels.contains(&pull.channel) => Some(pull.limit),
            _ => None,
        })
        .collect();
    let largest = entry_cost(MAX_ITEM_BYTES);
    assert_eq!(limits[0] as u64, SHARED_BYTES_PER_MINUTE / largest);
    assert_eq!(limits[0], 7);
    assert!(limits.windows(2).all(|two| two[1] <= two[0]), "{limits:?}");
    assert_eq!(*limits.last().unwrap(), 1, "{limits:?}");
    let handed = device.shared_counts("relay").handed;
    assert!(handed <= SHARED_BYTES_PER_MINUTE, "{handed}");
    // What the shared pass took is in the device's whole count too.
    let (taken, _) = device.engine.in_the_last_minute("relay");
    assert!(taken >= handed, "{taken} < {handed}");
    assert!(
        handed + entry_cost(MAX_ITEM_BYTES) > SHARED_BYTES_PER_MINUTE,
        "the share was used"
    );
    let anew = entry_cost(SHARED_ANEW_CONTENT_BYTES);
    let fit = SHARED_PUSH_BYTES_PER_MINUTE / anew;
    assert!(fit < SHARED_MAX_CHANNELS as u64);
    let counts = device.shared_counts("relay");
    assert_eq!(counts.pushed, fit);
    assert_eq!(counts.refused, fit);

    // The passes that send push nothing past the quarter in the minute.
    device.sends().await;
    device.sends().await;
    let counts = device.shared_counts("relay");
    let pushed = counts.pushed * anew;
    assert_eq!(counts.pushed, fit, "nothing past the quarter");
    assert!(pushed <= SHARED_PUSH_BYTES_PER_MINUTE, "{pushed}");
    assert!(
        pushed + anew > SHARED_PUSH_BYTES_PER_MINUTE,
        "the share was used"
    );
    // What the shared pass pushed is in the device's whole count too.
    let (_, paced) = device.engine.in_the_last_minute("relay");
    assert!(paced >= pushed, "{paced} < {pushed}");

    // The device's own channel now holds entries of the largest size, and
    // the device writes a file of its own.
    let me = NodeIdentity::from_seed(*device.state.identity.seed()).unwrap();
    holding
        .lock()
        .unwrap()
        .endless
        .insert(notes, Box::new(move |n| largest_in(&me, &notes_secret, n)));
    let written = device.writes("notes", "a.md", "mine");
    let before = device.counts("relay").pulled;
    // Pass after pass, as the node passes, until the device takes no more
    // in this minute: a pass reads so many pages of a channel.
    let mut requests = Vec::new();
    loop {
        let pulled = device.counts("relay").pulled;
        device.passes().await;
        requests.extend(relay.requests());
        if device.counts("relay").pulled == pulled {
            break;
        }
    }
    let own_pulled = device.counts("relay").pulled - before;
    let own_bytes = own_pulled * entry_cost(MAX_ITEM_BYTES);
    let three_quarters = PUSH_BYTES_PER_PEER_PER_MINUTE * 3 / 4 - SHOW_ANSWER_ROOM_BYTES;
    assert!(
        own_bytes >= three_quarters,
        "{own_bytes} < {three_quarters}"
    );
    assert!(
        requests
            .iter()
            .any(|r| matches!(r, WireMessage::EntryPush(p)
            if p.entries.iter().any(|e| Entry::from_wire(e).unwrap().id() == written.id()))),
        "its own push went"
    );
    const {
        assert!(
            OUTBOX_BYTES_PER_MINUTE - SHARED_PUSH_BYTES_PER_MINUTE
                >= OUTBOX_BYTES_PER_MINUTE * 3 / 4
        )
    };
    assert_eq!(device.device_counts("relay").held_back, 0);
    // The relay never handed more than it may in a minute.
    let (taken, _) = device.engine.in_the_last_minute("relay");
    assert!(taken <= PUSH_BYTES_PER_PEER_PER_MINUTE, "{taken}");
    assert!(
        began.elapsed() < Duration::from_secs(60),
        "within one minute"
    );
}

/// **Shared channels push in turn** (decision 2026-10-10 §8.4): a channel
/// that the relay refuses for room, pushed again at every pass, does not
/// come first in each and take the quarter from the others. The quarter
/// holds five anew records of 64 KiB (decision 2026-12-16 (post-quantum
/// seals), rule 15). Three channels' records are pushed, and the first's
/// is refused; it alone is pushed at the next pass; then each other
/// channel writes its record again, and the pass after begins with the
/// channel after the first, so that the one the quarter still has room
/// for is the second's, and the first waits its turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_channel_refused_for_room_waits_its_turn_to_push() {
    use cordelia_core::protocol::{SHARED_ANEW_CONTENT_BYTES, SHARED_PUSH_BYTES_PER_MINUTE};
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.connects_to("relay", relay.port, relay.key).await;
    device.knows_key_of("relay");
    let filed: Vec<([u8; 32], [u8; 32])> = (0..3)
        .map(|n| device.files_shared(&format!("s{n}"), &[relay.key]))
        .collect();
    let channels: Vec<[u8; 32]> = filed.iter().map(|(id, _)| *id).collect();
    for (_, secret) in &filed {
        device.writes_anew(secret, 1);
    }
    let first = channels[0];
    relay.pushes(move |entry| match entry.channel == first {
        true => PushAnswer::Refused(EntryRefused::NoRoom),
        false => PushAnswer::Stored,
    });
    let pushes = |requests: &[WireMessage]| -> Vec<usize> {
        requests
            .iter()
            .filter_map(|one| match one {
                WireMessage::EntryPush(push) => {
                    let entry = Entry::from_wire(push.entries.first()?).ok()?;
                    channels
                        .iter()
                        .position(|channel| *channel == entry.channel)
                }
                _ => None,
            })
            .collect()
    };
    let anew = entry_cost(SHARED_ANEW_CONTENT_BYTES);
    // Five anew records fit in the quarter: three, one, and one.
    assert_eq!(SHARED_PUSH_BYTES_PER_MINUTE / anew, 5);

    device.passes().await;
    assert_eq!(pushes(&relay.requests()), [0, 1, 2]);
    // The refusal for room goes to the status's `shared` object, of that
    // channel at that relay, and to no level (decision 2026-10-10 §9).
    let said = device.state.own_channels.shared_said();
    assert_eq!(said.refused_at.get(&(first, relay.key)), Some(&1));
    assert_eq!(said.refused_at.len(), 1, "{:?}", said.refused_at);
    device.sends().await;
    assert_eq!(pushes(&relay.requests()), [0]);
    for (_, secret) in &filed[1..] {
        device.writes_anew(secret, 2);
    }
    device.sends().await;
    assert_eq!(pushes(&relay.requests()), [1]);
    assert_eq!(device.shared_counts("relay").pushed, 5);
}

/// What the door does not store of a shared channel, since no honest member
/// writes it (decision 2026-10-10 §2.3, rule 3), is said in the status's
/// `shared` object (§9), of that channel: a member's delete in its anew
/// slot, handed by the relay, is counted there once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_the_door_does_not_store_of_a_shared_channel_is_said_for_the_status() {
    use cordelia_crypto::shared::anew_name;
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.connects_to("relay", relay.port, relay.key).await;
    device.knows_key_of("relay");
    let (shared, secret) = device.files_shared("review", &[relay.key]);
    let member = NodeIdentity::from_seed([0x4d; 32]).unwrap();
    let name = anew_name(&member.public_key()).unwrap();
    let delete = sealed(&member, &secret, 2, &name, Value::Delete).to_wire();
    relay.pulls(move |pull| EntryPulled {
        entries: match pull.channel == shared {
            true => vec![delete.clone().into()],
            false => Vec::new(),
        },
        next: pull.after,
        mark: pull.mark,
    });
    device.passes().await;
    let said = device.state.own_channels.shared_said();
    assert_eq!(
        said.not_stored.get(&shared),
        Some(&1),
        "{:?}",
        said.not_stored
    );
}

/// **The door of a share pair channel** (decision 2026-10-10 §2.3, §8.4):
/// Alice's laptop pushes a share it wrote in its share pair channel with
/// Bob's desktop, of a channel it holds, at a relay of their own, and
/// pushes nothing else there, nor a share it wrote again once a removal
/// left the channel not clean (the read of #281 for the shared gate,
/// medium);
/// Bob's desktop, given Alice's key, derives the channel itself, proves it,
/// and hands each entry that Alice's key signed there to the judge, and
/// nothing else. A key that reads nothing now asks the relay nothing, and
/// neither does a device with sync off. Each request counts against the
/// shared pass's counter, not the device's own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_share_pair_door_pushes_a_share_and_hands_the_typed_keys_entries_to_the_judge() {
    use cordelia_api::shared_pass;
    use cordelia_crypto::share::{Card, Relays, Share, share_name};
    let relay = relay_started("relay", None);
    let mut alice = Device::new("laptop");
    alice.makes_the_phrase(&phrase());
    alice.syncs(true);
    let mut bob = Device::new("desktop");
    bob.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
    bob.syncs(true);
    alice.connects("relay", &relay).await;
    bob.connects("relay", &relay).await;
    // No door of a shared channel opens before a node's first pass (decision
    // 2026-12-24 (no clean break), rule 9).
    alice.passes().await;
    let relay_key = key_of(&relay);

    // Alice's share of a channel she holds, in the share pair channel of
    // her key and Bob's.
    let (pair, secret) = shared_pass::share_pair(&alice.state.identity, &bob.key()).unwrap();
    let (id, _) = alice.files_shared("review", &[relay_key]);
    let held = cordelia_storage::shared::channel(&alice.db(), &id)
        .unwrap()
        .unwrap();
    let card = Card::from_bytes(&held.card).unwrap();
    assert_eq!(card.relays(), &Relays::new(&[relay_key]).unwrap());
    let share = Share {
        made: alice.now() as u64,
        for_key: bob.key(),
        card,
    };
    let me = NodeIdentity::from_seed(*alice.state.identity.seed()).unwrap();
    let entry = sealed(
        &me,
        &secret,
        alice.now() as u64,
        &share_name(&id),
        Value::Other(share.to_value(&me.public_key(), &bob.kem()).unwrap()),
    )
    .check()
    .unwrap();
    entries::store(&alice.db(), &entry, alice.now()).unwrap();
    let link = alice.link("relay");
    let leave = alice.engine.leave();
    let pushed = leave
        .share_pair_push(&alice.state, &link, &bob.key(), &id, &entry)
        .await
        .unwrap();
    assert_eq!(pushed, cordelia_api::at_relays::Pushed::Holds);
    assert!(holds_at(&relay, &pair, &entry.id()));
    // Not while a change to the person's devices waits to be dealt with
    // (decision 2026-12-24 (no clean break), rule 9): the door says so.
    leave.could_not_apply(true);
    let refused = leave
        .share_pair_push(&alice.state, &link, &bob.key(), &id, &entry)
        .await;
    assert_eq!(
        refused,
        Err(
            cordelia_node::device_entries::leave::SharedRefused::NotUsable(
                shared_pass::NotUsable::NotApplied
            )
        )
    );
    leave.could_not_apply(false);
    // Not for another key, nor named for another channel, and nothing it
    // did not write.
    let other = NodeIdentity::generate().unwrap().public_key();
    assert!(
        leave
            .share_pair_push(&alice.state, &link, &other, &id, &entry)
            .await
            .is_err()
    );
    assert!(
        leave
            .share_pair_push(&alice.state, &link, &bob.key(), &[9; 32], &entry)
            .await
            .is_err()
    );

    // Another key's entry in that channel, which the relay holds.
    let carol = NodeIdentity::generate().unwrap();
    let theirs = sealed(&carol, &secret, 1, "share/x", Value::Other(vec![1; 16]));
    // (Pushed by hand through the one way in, whose leave a show gives.)
    alice.passes().await;
    let answers = pushed_by_hand(&alice, "relay", &[&theirs]).await;
    assert_eq!(answers, [PushAnswer::Stored]);
    // Bob reads it through the door, given Alice's key.
    let link = bob.link("relay");
    let leave = bob.engine.leave();
    let judged = |_: &rusqlite::Connection,
                  entry: &CheckedEntry,
                  _: i64|
     -> Result<Option<[u8; 32]>, String> { Ok(Some(entry.id())) };
    // Each page asked with the limit given, and what the relay handed in
    // each given to `counted`: with a limit of one, a page for each entry,
    // Carol's counted though the judge is not given it.
    let handed = std::sync::Mutex::new(Vec::new());
    let counted = |bytes: u64| handed.lock().unwrap().push(bytes);
    let read = leave
        .share_pair(
            &bob.state,
            &link,
            &alice.key(),
            1,
            counted,
            |_, _| true,
            judged,
        )
        .await
        .unwrap();
    assert_eq!(
        read,
        cordelia_node::device_entries::SharePairRead::Read(vec![entry.id()])
    );
    let cost = |entry: &CheckedEntry| entry_cost(entry.content.len());
    let carols = theirs.clone().check().unwrap();
    assert_eq!(
        handed.lock().unwrap().as_slice(),
        [cost(&entry), cost(&carols), 0]
    );
    // Given another key, the channel is another, and holds nothing of it.
    let read = leave
        .share_pair(&bob.state, &link, &other, 100, |_| (), |_, _| true, judged)
        .await
        .unwrap();
    assert_eq!(read, cordelia_node::device_entries::SharePairRead::NotHeld);
    // A key that reads nothing now, and sync off, ask nothing.
    let asked = bob.device_counts("relay").asked;
    let read = leave
        .share_pair(
            &bob.state,
            &link,
            &alice.key(),
            100,
            |_| (),
            |_, _| false,
            judged,
        )
        .await
        .unwrap();
    assert_eq!(read, cordelia_node::device_entries::SharePairRead::NotNow);
    bob.syncs(false);
    let read = leave
        .share_pair(
            &bob.state,
            &link,
            &alice.key(),
            100,
            |_| (),
            |_, _| true,
            judged,
        )
        .await
        .unwrap();
    assert_eq!(read, cordelia_node::device_entries::SharePairRead::NotNow);
    assert_eq!(bob.device_counts("relay").asked, asked);
    // Counted by stream in the device's counters, and never held back.
    assert_eq!(bob.device_counts("relay").held_back, 0);
    // A share picked before a removal, pushed after it (the read of #281
    // for the shared gate, medium): Alice writes the share again, and
    // before it is pushed a removal leaves the channel not clean. Nothing
    // is pushed, and the relay holds only the first.
    let again = sealed(
        &me,
        &secret,
        alice.now() as u64 + 1,
        &share_name(&id),
        Value::Other(share.to_value(&me.public_key(), &bob.kem()).unwrap()),
    )
    .check()
    .unwrap();
    entries::store(&alice.db(), &again, alice.now()).unwrap();
    // Kept as `make_share` keeps it, so that no pass takes its channel for
    // a pair channel of a hand-over.
    cordelia_storage::shared_sharing::note_share(
        &alice.db(),
        &cordelia_storage::shared_sharing::ShareRow {
            key: bob.key(),
            channel: id,
            pair,
            relays: Relays::new(&[relay_key]).unwrap().to_bytes(),
            rev: again.rev,
            made: alice.now(),
            gone: false,
            by_node: false,
        },
    )
    .unwrap();
    cordelia_storage::shared_anew::not_clean(&alice.db(), &id, alice.now(), false).unwrap();
    let leave = alice.engine.leave();
    let link = alice.link("relay");
    let refused = leave
        .share_pair_push(&alice.state, &link, &bob.key(), &id, &again)
        .await;
    assert!(
        matches!(
            refused,
            Err(
                cordelia_node::device_entries::leave::SharedRefused::NotUsable(
                    shared_pass::NotUsable::NotHeld
                )
            )
        ),
        "{refused:?}"
    );
    assert!(!holds_at(&relay, &pair, &again.id()));
    assert!(holds_at(&relay, &pair, &entry.id()));
}

/// **A shared request that a relay refuses for now is counted for the relay
/// as every door counts one** (decision 2026-10-10 §8.4): so it holds back
/// the device's own reads at that relay as any refusal does. And the shared
/// pass stops at that relay until the next pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_request_refused_for_now_counts_as_every_refusal_does() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.connects_to("relay", relay.port, relay.key).await;
    device.knows_key_of("relay");
    let channels: Vec<[u8; 32]> = (0..3)
        .map(|n| device.files_shared(&format!("s{n}"), &[relay.key]).0)
        .collect();
    let shared = channels.clone();
    // The second channel's first pull is refused for now.
    let refused = Arc::new(AtomicBool::new(false));
    relay.hook(move |request| match request {
        WireMessage::EntryPull(pull)
            if pull.channel == shared[1] && !refused.swap(true, Ordering::SeqCst) =>
        {
            Some(Say::NotNow)
        }
        _ => None,
    });
    assert_eq!(device.engine.refused_for_now(&relay.key), 0);
    device.passes().await;
    let requests = relay.requests();
    // The first channel's pull, the second's refused, and the shared pass
    // asked nothing more there.
    assert_eq!(shared_pulls(&requests, &channels), [0, 1]);
    assert_eq!(device.engine.refused_for_now(&relay.key), 1);
    assert_eq!(device.device_counts("relay").refused_for_now, 1);
    assert_eq!(device.device_counts("relay").held_back, 0);
    // The next pass begins where this one stopped: with the channel refused.
    relay.hook(|_| None);
    device.passes().await;
    let next = shared_pulls(&relay.requests(), &channels);
    assert_eq!(next.first(), Some(&1), "{next:?}");
    assert_eq!(next.len(), channels.len());
}

/// **Shared channels are proved after every channel of the device's own**
/// (decision 2026-10-10 §8.4): a shared channel's proof does not take a
/// place among a connection's proofs that a channel of the device's own
/// needs and has not had. Where the relay did not answer the device's own
/// proofs in a turn, and the connection has room for those alone, the
/// shared channel is not proved there; with a place left beside them, it
/// is.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_proof_takes_no_place_a_channel_of_the_devices_own_needs() {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    for (most, proved) in [(3, false), (4, true)] {
        // Its own channels: the personal channel, the messages channel, and
        // the names of secrets.
        let mut device = Device::proving_at_most("laptop", most);
        device.makes_the_phrase(&phrase());
        device.syncs(true);
        device.connects_to("relay", relay.port, relay.key).await;
        device.knows_key_of("relay");
        let (shared, _) = device.files_shared("review", &[relay.key]);
        let own = [
            device.personal(),
            device.messages(),
            device.channel(SECRETS_CHANNEL_NAME),
        ];
        relay.hook(move |request| match request {
            WireMessage::ChannelProve(prove) if own.contains(&prove.channel) => Some(Say::NotNow),
            _ => None,
        });
        relay.requests();
        device.passes().await;
        let asked = relay
            .requests()
            .iter()
            .any(|one| matches!(one, WireMessage::ChannelProve(p) if p.channel == shared));
        assert_eq!(asked, proved, "with room for {most}");
        assert_eq!(device.shared_counts("relay").proofs, u64::from(proved));
    }
}

/// The places that key channels took on a connection are given back
/// (decision 2026-10-17 §4). A device wants the keys of other devices, as
/// a repository's list names them, and reads two of their channels a pass,
/// until they hold every place that a connection has. Then a key more, or
/// a new shared channel, finds no place: for either alone the device has
/// the connection made again, once. On the new one the shared channel is
/// proved. (The test takes the asking up as the node would, and holds its
/// answer: the node closes the old connection at once.)
///
/// A key that no channel and no list at the relay names is not asked for
/// there (decision 2026-12-16 (post-quantum seals), rule 7), and takes no
/// place, however long it is wanted.
///
/// Where the device proves so many channels that a new connection would
/// give back hardly any, nothing is asked: the shared channel waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn places_that_key_channels_took_are_given_back_to_a_shared_channel() {
    use cordelia_storage::follows;
    const MOST: usize = 17;
    const REPOSITORY: &str = "example.org/team/project";
    let proves = |relay: &StandIn, channel: [u8; 32]| {
        relay
            .requests()
            .iter()
            .any(|one| matches!(one, WireMessage::ChannelProve(p) if p.channel == channel))
    };
    // Its own channels are the personal channel, the messages channel, the
    // names of secrets and a channel for each name: 3 of the 17 places, or
    // 16. So 14 keys fill the first connection and leave none wanting; 20
    // leave some.
    for (names, keys, shares, given_back) in [
        (0, 20, false, true),
        (0, 14, true, true),
        (13, 20, true, false),
    ] {
        let case = format!("{names} names, {keys} keys, shared: {shares}");
        let relay = StandIn::started().await;
        relay.holds_what_is_proved(true);
        let mut device = Device::proving_at_most("laptop", MOST);
        device.makes_the_phrase(&phrase());
        device.syncs(true);
        for name in 0..names {
            device.holds(&format!("name-{name}"));
        }
        device.connects_to("relay", relay.port, relay.key).await;
        device.knows_key_of("relay");
        let wanted: Vec<[u8; 32]> = (1..=keys)
            .map(|key| NodeIdentity::from_seed([key; 32]).unwrap().public_key())
            .collect();
        for key in &wanted {
            cordelia_storage::kem_keys::ask(&device.db(), key, false, device.now()).unwrap();
        }
        // No list names them yet: none is asked for.
        for _ in 0..2 {
            device.passes().await;
        }
        let asked_for: Vec<[u8; 32]> = relay
            .requests()
            .iter()
            .filter_map(|one| match one {
                WireMessage::ChannelProve(proves) => Some(proves.channel),
                _ => None,
            })
            .collect();
        for key in &wanted {
            let channel = cordelia_crypto::key_channel::id(key).unwrap();
            assert!(!asked_for.contains(&channel), "named by nothing: {case}");
        }
        // A repository's list names each, and its channel line this relay.
        let mut list = cordelia_api::members::ChannelLine {
            channel: [7; 32],
            relays: vec![relay.key],
            without: Vec::new(),
        }
        .to_line()
        .unwrap();
        for (n, key) in wanted.iter().enumerate() {
            let id = cordelia_crypto::bech32::encode_public_key(key).unwrap();
            list.push_str(&format!("\n{id} m{n}"));
        }
        let read = follows::LastRead {
            commit: "a".repeat(40),
            at: device.now(),
            from_clone: true,
        };
        {
            let db = device.db();
            follows::follow(&db, REPOSITORY, "origin", "/nowhere", device.now()).unwrap();
            follows::read_done(&db, REPOSITORY, &read, list.as_bytes(), None).unwrap();
        }
        // Seven passes read 14 keys: as many as there are places for.
        for _ in 0..7 {
            device.passes().await;
        }
        assert!(door(&device, 200).await.is_none(), "with room left: {case}");
        let shared = shares.then(|| device.files_shared("review", &[relay.key]).0);
        relay.requests();
        // One pass finds no place, and the next asks.
        let mut asked = None;
        for _ in 0..2 {
            device.passes().await;
            if let Some(shared) = shared {
                assert!(!proves(&relay, shared), "there was a place: {case}");
            }
            asked = match asked {
                None => door(&device, 200).await,
                some => some,
            };
        }
        if !given_back {
            assert!(asked.is_none(), "asked for hardly any place: {case}");
            continue;
        }
        let Some(DoorAsk::Remake { peer, answer, .. }) = asked else {
            panic!("not asked for the connection to be made again: {case}");
        };
        assert_eq!(peer, Some(relay.key));
        let _ = answer.send(true);
        device.passes().await;
        assert!(door(&device, 200).await.is_none(), "asked again: {case}");

        device.connects_to("relay", relay.port, relay.key).await;
        device.knows_key_of("relay");
        relay.requests();
        device.passes().await;
        if let Some(shared) = shared {
            assert!(proves(&relay, shared), "no place on the new connection");
        }
        assert!(door(&device, 200).await.is_none(), "{case}");
    }
}

// ── Every head (decision 2026-10-24 (removal), rule 18, and rule 5) ──

/// A laptop that follows its own change 2 and sets aside two changes made
/// apart from it, each clear: a tablet's change 2, and a desktop's change
/// 3 (decision 2026-10-24 (removal), rules 8 and 11). Returns the laptop,
/// the change entry it follows, the head at 2 and the head at 3.
fn keeping_heads() -> (Device, CheckedEntry, CheckedEntry, CheckedEntry) {
    let (laptop, desktop, tablet) = (
        Device::new("laptop"),
        Device::new("desktop"),
        Device::new("tablet"),
    );
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.adds(&tablet);
    let all = [&laptop, &desktop, &tablet];
    let followed = laptop.changes(&phrase(), &all, &[]);
    let at_two = tablet.makes_change(&phrase(), &all, &[]);
    desktop.changes(&phrase(), &all, &[]);
    let at_three = desktop.makes_change(&phrase(), &all, &[]);
    for head in [&at_two, &at_three] {
        let outcome = shown(&laptop.db(), &laptop.state.identity, head, laptop.now()).unwrap();
        assert!(matches!(outcome, Shown::SetAside), "{outcome:?}");
    }
    assert_eq!((followed.rev, at_two.rev, at_three.rev), (2, 2, 3));
    assert_eq!(laptop.stands(), Stands::Applied);
    (laptop, followed, at_two, at_three)
}

/// The change entries that `requests` showed, in their order: each by what
/// it is named by, and whether it was shown whole.
fn shows_in(requests: &[WireMessage]) -> Vec<([u8; 32], bool)> {
    requests
        .iter()
        .filter_map(|request| match request {
            WireMessage::EntryShow(show) => {
                Some((Entry::from_wire(&show.entry).unwrap().id(), true))
            }
            WireMessage::EntryShowShort(show) => Some((show.id, false)),
            _ => None,
        })
        .collect()
}

/// What a stand-in answers a show of the change entry named `id` with, by
/// the entries of `answers`: `None` where the script says.
fn answering(
    answers: Vec<([u8; 32], ShowAnswer)>,
) -> impl FnMut(&WireMessage) -> Option<Say> + Send + 'static {
    move |request| {
        let id = match request {
            WireMessage::EntryShow(show) => Entry::from_wire(&show.entry).ok()?.id(),
            WireMessage::EntryShowShort(show) => show.id,
            _ => return None,
        };
        answers
            .iter()
            .find(|(of, _)| *of == id)
            .map(|(_, answer)| Say::Answer(answer.clone()))
    }
}

/// A device shows the change it follows first, and then each head it sets
/// aside, the lowest number first (decision 2026-10-24 (removal), rule 18):
/// at a relay that names the role `heads`, every one; at one that does not,
/// as a relay of the version before, none numbered above the change it
/// follows. Each is shown whole once on a connection, and in short after.
///
/// Taken out: the heads shown (only the change followed is shown: both
/// fail); the bar on a head above at a relay that does not name the role
/// (the head at 3 is shown there: the first fails); every head at one that
/// names it (the bar there too: the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_shows_the_change_it_follows_first_and_then_each_head_set_aside() {
    let (mut laptop, followed, at_two, at_three) = keeping_heads();
    let (f, two, three) = (followed.id(), at_two.id(), at_three.id());

    // A relay of the version before: no head above the change followed.
    let before = StandIn::started().await;
    laptop.connects_to("before", before.port, before.key).await;
    assert!(!laptop.link("before").keeps_heads());
    laptop.passes().await;
    assert_eq!(shows_in(&before.requests()), [(f, true), (two, true)]);
    assert_eq!(laptop.has_leave("before"), Ok(()));
    laptop.passes().await;
    assert_eq!(shows_in(&before.requests()), [(f, false), (two, false)]);

    // A relay of this version: every head.
    let heads = StandIn::naming(&["relay", "heads"]).await;
    laptop.connects_to("heads", heads.port, heads.key).await;
    assert!(laptop.link("heads").keeps_heads());
    laptop.passes().await;
    assert_eq!(
        shows_in(&heads.requests()),
        [(f, true), (two, true), (three, true)]
    );
    assert_eq!(laptop.has_leave("heads"), Ok(()));
    laptop.passes().await;
    assert_eq!(
        shows_in(&heads.requests()),
        [(f, false), (two, false), (three, false)]
    );
    // The relay of the version before was shown the same two, at each of
    // those two passes, and never the head above.
    assert_eq!(
        shows_in(&before.requests()),
        [(f, false), (two, false), (f, false), (two, false)]
    );
}

/// Leave comes from the answer to the change followed, and the show of a
/// head set aside neither takes it away nor gives it; only that answer is
/// the relay's latest (decision 2026-10-24 (removal), rule 18).
///
/// Taken out: a head's answer ending the leave (a "show it whole" to the
/// whole head ends it: the first fails); a head's answer giving it (it is
/// given for the head, and the change followed has none: the second
/// fails); a head's answer noted as the relay's latest (a head refused for
/// room has the relay lack the change: the third fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn leave_comes_from_the_answer_to_the_change_followed_and_a_head_neither_takes_nor_gives_it()
{
    let (mut laptop, followed, at_two, _) = keeping_heads();
    let (f, two) = (followed.id(), at_two.id());
    let relay = StandIn::started().await;
    let held = ShowAnswer::Held;

    // The head is answered "show it whole" to its whole show: no answer.
    relay.hook(answering(vec![(f, held.clone()), (two, ShowAnswer::Whole)]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true), (two, true)]);
    assert_eq!(laptop.has_leave("relay"), Ok(()));

    // The head is answered "held".
    relay.hook(answering(vec![(f, held.clone()), (two, held.clone())]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true), (two, true)]);
    assert_eq!(laptop.has_leave("relay"), Ok(()));

    // The head is refused for room: the relay holds the change followed.
    relay.hook(answering(vec![
        (f, held),
        (two, ShowAnswer::Refused(EntryRefused::NoRoom)),
    ]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true), (two, true)]);
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    assert_eq!(laptop.at("relay").holds_latest, Some(true));
    assert_eq!(laptop.at("relay").no_room, None);
}

/// An answer that hands a head the device keeps gives no leave, and does
/// not end the round: the device shows the change followed again, and has
/// leave from that answer (decision 2026-10-24 (removal), rule 18). A head
/// that a relay answers with another entry is not shown there again on
/// the connection; on a new one it is.
///
/// Taken out: the round going on after such a hand (it ends with no leave:
/// the first fails); a head answered with another entry shown again on the
/// connection (the last but one fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_hand_of_a_head_the_device_keeps_gives_no_leave_and_the_round_goes_on() {
    let (mut laptop, followed, at_two, _) = keeping_heads();
    let (f, two) = (followed.id(), at_two.id());
    let relay = StandIn::started().await;

    // The first show of the change followed is handed the head at 2, which
    // the device keeps; every show after is answered "held".
    let mut first = true;
    let hand = ShowAnswer::Another(at_two.to_wire());
    relay.hook(move |request| {
        let shown = shows_in(std::slice::from_ref(request));
        let (id, _) = *shown.first()?;
        let answer = match (id == f, first) {
            (true, true) => {
                first = false;
                hand.clone()
            }
            _ => ShowAnswer::Held,
        };
        Some(Say::Answer(answer))
    });
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    // The head was handed whole on the connection: it is shown in short.
    assert_eq!(
        shows_in(&relay.requests()),
        [(f, true), (f, false), (two, false)]
    );
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    assert_eq!(laptop.at("relay").holds_latest, Some(true));

    // The head is answered with another entry, the change followed: it is
    // not shown there again on this connection.
    let entry = ShowAnswer::Another(followed.to_wire());
    relay.hook(answering(vec![(f, ShowAnswer::Held), (two, entry)]));
    laptop.passes().await;
    assert_eq!(
        shows_in(&relay.requests()),
        [(f, false), (two, false), (f, false)]
    );
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, false)]);
    // On a new connection it is.
    relay.hook(answering(vec![
        (f, ShowAnswer::Held),
        (two, ShowAnswer::Held),
    ]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true), (two, true)]);
}

/// While the show of the change followed waits after an answer that gave
/// no leave, each head set aside is still shown, on every pass (decision
/// 2026-10-24 (removal), rule 18); the change followed is not, and the
/// round gives no leave and changes nothing that the status says of the
/// relay.
///
/// Taken out: the round ended at the wait (no head is shown on the second
/// pass: the second assertion fails); a round of heads alone counted as an
/// attempt at the relay (the relay is no longer reached: the last fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn while_the_show_of_the_change_followed_waits_each_head_is_shown() {
    let (mut laptop, followed, at_two, _) = keeping_heads();
    let (f, two) = (followed.id(), at_two.id());
    let relay = StandIn::started().await;
    // The relay holds another change, and names it to the whole show:
    // it lacks the change followed, gives no leave, and the show waits.
    let other = ShowAnswer::Other {
        rev: followed.rev + 1,
        id: [7; 32],
    };
    relay.hook(answering(vec![(f, other), (two, ShowAnswer::Held)]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true)]);
    let before = laptop.at("relay");
    assert_eq!(before.holds_latest, Some(false));
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(two, true)]);
    assert_eq!(laptop.has_leave("relay"), Err(NoLeave::NotGiven));
    assert_eq!(laptop.at("relay"), before);
}

/// At a relay that names the role `heads`, a head answered with another
/// entry is shown again at the next pass on the same connection, in short
/// (decision 2026-10-24 (removal), rule 18): a relay of this version
/// remembers what it was shown whole, so the show costs little, and one
/// that had no room for the head when it answered may have it later.
///
/// Taken out: the role asked before a head is put by on the connection (it
/// is never shown there again: the second assertion fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_a_relay_that_keeps_heads_a_head_answered_with_another_is_shown_again() {
    let (mut laptop, followed, at_two, _) = keeping_heads();
    let (f, two) = (followed.id(), at_two.id());
    let relay = StandIn::naming(&["relay", "heads"]).await;
    let entry = ShowAnswer::Another(followed.to_wire());
    relay.hook(answering(vec![(f, ShowAnswer::Held), (two, entry)]));
    laptop.connects_to("relay", relay.port, relay.key).await;
    assert!(laptop.link("relay").keeps_heads());
    laptop.passes().await;
    let shown = shows_in(&relay.requests());
    assert!(shown.contains(&(two, true)), "{shown:?}");
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    // Room freed: the relay takes the head now.
    relay.hook(answering(vec![
        (f, ShowAnswer::Held),
        (two, ShowAnswer::Taken),
    ]));
    laptop.passes().await;
    let shown = shows_in(&relay.requests());
    assert!(shown.contains(&(two, false)), "{shown:?}");
    assert_eq!(laptop.has_leave("relay"), Ok(()));
}

/// A show that fails at a relay that names the role `heads` drops the
/// connection, so that a new one is handed every head again (the review of
/// the whole build, its H2): the relay remembers each head it handed on a
/// connection, and an answer that handed a removal and was lost after the
/// relay wrote it would leave the device told "held" at its next show
/// there. At a relay that names no role `heads` the connection stays. So
/// does it at one that names the role and refuses the show for now
/// (ERR_RATE_LIMIT), which it does before it hands anything (the review of
/// the fixes of the whole build, its M3); a show answered with what is no
/// answer to one drops it.
///
/// Taken out: the drop (the connection stays open: the first fails); the
/// show refused for now let be (the connection is dropped: the assertion
/// of a refused show fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_failed_show_at_a_relay_that_keeps_heads_drops_the_connection() {
    let (mut laptop, _, _, _) = keeping_heads();
    let heads = StandIn::naming(&["relay", "heads"]).await;
    heads.says(Say::Reset, Say::Reset);
    laptop.connects_to("heads", heads.port, heads.key).await;
    assert!(laptop.link("heads").keeps_heads());
    laptop.passes().await;
    assert!(
        !shows_in(&heads.requests()).is_empty(),
        "the device showed nothing"
    );
    assert!(
        !laptop.link("heads").is_open(),
        "a failed show at a relay that keeps heads left its connection open"
    );
    assert_ne!(laptop.has_leave("heads"), Ok(()));

    // At a relay of the version before, the same failure keeps it.
    let before = StandIn::started().await;
    before.says(Say::Reset, Say::Reset);
    laptop.connects_to("before", before.port, before.key).await;
    assert!(!laptop.link("before").keeps_heads());
    laptop.passes().await;
    assert!(!shows_in(&before.requests()).is_empty());
    assert!(laptop.link("before").is_open());

    // Refused for now at a relay that keeps heads: nothing was handed,
    // and the connection stays, pass after pass.
    let busy = StandIn::naming(&["relay", "heads"]).await;
    busy.says(Say::NotNow, Say::NotNow);
    laptop.connects_to("busy", busy.port, busy.key).await;
    assert!(laptop.link("busy").keeps_heads());
    for _ in 0..2 {
        laptop.passes().await;
        assert!(!shows_in(&busy.requests()).is_empty());
        assert!(
            laptop.link("busy").is_open(),
            "a show refused for now dropped the connection"
        );
    }
    assert_ne!(laptop.has_leave("busy"), Ok(()));

    // Answered with what is no answer to a show: dropped.
    let wrong = StandIn::naming(&["relay", "heads"]).await;
    wrong.says(Say::NotAShow, Say::NotAShow);
    laptop.connects_to("wrong", wrong.port, wrong.key).await;
    laptop.passes().await;
    assert!(!shows_in(&wrong.requests()).is_empty());
    assert!(!laptop.link("wrong").is_open());
}

/// Test 8 of decision 2026-10-24 (removal), section 7: a relay of the
/// version before (it names no role `heads`) answers each show with a
/// change that the device keeps as a head set aside, numbered above the
/// change it follows. The device has leave there after the second such
/// answer in a round, never shows the relay that head, and names the relay
/// as lacking the change followed (rule 18). Once the relay holds the
/// change followed, the device shows it the head at its number, and never
/// the one above.
///
/// Taken out: rule 18's leave (the device has none: the first fails); its
/// bar on a head above (the device shows it: the last fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_of_the_version_before_that_hands_a_head_set_aside_twice_gives_leave() {
    let (mut laptop, followed, at_two, at_three) = keeping_heads();
    let (f, two, three) = (followed.id(), at_two.id(), at_three.id());
    let relay = StandIn::started().await;
    let hand = Say::Answer(ShowAnswer::Another(at_three.to_wire()));
    relay.says(hand.clone(), hand);
    laptop.connects_to("relay", relay.port, relay.key).await;
    assert!(!laptop.link("relay").keeps_heads());
    for _ in 0..3 {
        laptop.passes().await;
        assert_eq!(laptop.has_leave("relay"), Ok(()));
        let requests = relay.requests();
        let shown = shows_in(&requests);
        assert_eq!(shown.len(), 2, "{shown:?}");
        assert!(shown.iter().all(|(id, _)| *id == f), "{shown:?}");
        // It goes on syncing through the relay: it pulls its channel.
        assert!(
            requests
                .iter()
                .any(|request| matches!(request, WireMessage::EntryPull(_))),
            "nothing was pulled"
        );
        // The relay is named as lacking the change followed.
        assert_eq!(laptop.at("relay").holds_latest, Some(false));
        assert_eq!(laptop.stands(), Stands::Applied);
    }

    // The relay holds the change followed: the head at 2 is shown, and
    // never the one above.
    let held = Say::Answer(ShowAnswer::Held);
    relay.says(held.clone(), held);
    laptop.passes().await;
    laptop.passes().await;
    let shown = shows_in(&relay.requests());
    assert!(shown.contains(&(two, true)), "{shown:?}");
    assert!(!shown.iter().any(|(id, _)| *id == three), "{shown:?}");
    assert_eq!(laptop.at("relay").holds_latest, Some(true));
}

/// A relay that names the role `heads` and hands the same head twice in a
/// round ends the round with no leave (decision 2026-10-24 (removal), rule
/// 18): a relay of this version hands a head twice only once every head it
/// keeps was handed, and it neither holds the entry shown, nor took it,
/// nor refused it. It lacks the change, and the status says so.
///
/// Taken out: the role read (it is taken for a relay of the version
/// before, and gives leave: the first fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_keeps_heads_and_hands_one_twice_gives_no_leave() {
    let (mut laptop, followed, _, at_three) = keeping_heads();
    let relay = StandIn::naming(&["relay", "heads"]).await;
    let hand = Say::Answer(ShowAnswer::Another(at_three.to_wire()));
    relay.says(hand.clone(), hand);
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(laptop.has_leave("relay"), Err(NoLeave::NotGiven));
    let shown = shows_in(&relay.requests());
    assert_eq!(shown, [(followed.id(), true), (followed.id(), false)]);
    assert_eq!(laptop.at("relay").holds_latest, Some(false));
}

/// An `Other` is always followed by a whole show (decision 2026-10-24
/// (removal), rule 18): also where it names a head that the device keeps.
/// The whole show is what is answered, and gives leave.
///
/// Taken out: the early return on a head kept (the round ends at the
/// `Other`, with no leave: both fail).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_other_is_always_followed_by_a_whole_show() {
    let (mut laptop, followed, at_two, _) = keeping_heads();
    let (f, two) = (followed.id(), at_two.id());
    let relay = StandIn::started().await;
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(shows_in(&relay.requests()), [(f, true), (two, true)]);

    let other = Say::Answer(ShowAnswer::Other {
        rev: at_two.rev,
        id: two,
    });
    relay.says(other, Say::Answer(ShowAnswer::Held));
    relay.hook(answering(vec![(two, ShowAnswer::Held)]));
    laptop.passes().await;
    assert_eq!(
        shows_in(&relay.requests()),
        [(f, false), (f, true), (two, false)]
    );
    assert_eq!(laptop.has_leave("relay"), Ok(()));
}

/// A round has room for 23 shows (decision 2026-10-24 (removal), rule 18):
/// a device that keeps eight heads, at a relay that keeps the same eight
/// and hands seven of them on the connection, one at a show and each named
/// first to a short show, ends its round with leave, and shows each head.
///
/// Taken out: a round of six shows (it ends before the relay says that it
/// holds the change followed: no leave); an `Other` of a head kept ending
/// the round (the same).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_that_keeps_eight_heads_ends_its_round_at_a_relay_that_keeps_eight() {
    let relay = relay_started("relay", None);
    let mut devices: Vec<Device> = ["laptop", "desktop", "tablet", "phone", "a", "b", "c", "d"]
        .into_iter()
        .map(Device::new)
        .collect();
    devices[0].makes_the_phrase(&phrase());
    for n in 1..devices.len() {
        devices[0].adds(&devices[n]);
    }
    // Each makes a change 2 of its own, apart from every other's.
    let changes: Vec<CheckedEntry> = {
        let all: Vec<&Device> = devices.iter().collect();
        devices
            .iter()
            .map(|device| device.changes(&phrase(), &all, &[]))
            .collect()
    };
    // The relay keeps the seven others, each shown it by its own device.
    for device in devices.iter_mut().skip(1) {
        device.connects("relay", &relay).await;
        device.passes().await;
        device.disconnects("relay");
    }
    let laptop = &devices[0];
    for change in &changes[1..] {
        let outcome = shown(&laptop.db(), &laptop.state.identity, change, laptop.now()).unwrap();
        assert!(matches!(outcome, Shown::SetAside), "{outcome:?}");
    }
    let shows = at_relays::to_show(&laptop.db()).unwrap().unwrap();
    assert_eq!(shows.heads.len(), 7);

    let mut laptop = devices.swap_remove(0);
    laptop.connects("relay", &relay).await;
    laptop.passes().await;
    let counts = laptop.counts("relay");
    let shows = counts.whole_shows + counts.short_shows;
    assert!(shows <= 23, "{counts:?}");
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    assert_eq!(laptop.at("relay").holds_latest, Some(true));
    let mut held: Vec<[u8; 32]> = held_at(&relay, &changes[0].channel)
        .iter()
        .map(|entry| entry.id())
        .collect();
    held.sort();
    let mut all: Vec<[u8; 32]> = changes.iter().map(|change| change.id()).collect();
    all.sort();
    assert_eq!(held, all);
}

/// At a wake, a relay is heard once its answer is judged, and not when it
/// arrives (decision 2026-10-24 (removal), rule 5): while relay A's answer,
/// a change for the device to apply, waits for the sync cycle's turn, the
/// pass that sends starts at no relay, relay B included, which has
/// answered "held".
///
/// Taken out: the relay heard as its answer arrives (relay B is pushed what
/// waits under the change the device leaves: the assertion fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn at_a_wake_a_relay_is_heard_once_its_answer_is_judged() {
    let (a, b) = (StandIn::started().await, StandIn::started().await);
    let (mut laptop, desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.holds("notes");
    laptop.writes("notes", "a.md", "waits to be sent");
    let change = desktop.changes(&phrase(), &[&laptop, &desktop], &[]);
    // Relay A holds the change: it answers a whole show with it.
    a.says(
        Say::Answer(ShowAnswer::Whole),
        Say::Answer(ShowAnswer::Another(change.to_wire())),
    );
    laptop.connects_to("a", a.port, a.key).await;
    laptop.connects_to("b", b.port, b.key).await;
    assert!(laptop.engine.leave().is_waking());

    let turn = laptop.state.history.turn();
    let handle = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        let passing = scope.spawn(|| handle.block_on(laptop.passes()));
        // Both relays have answered the wake's shows.
        let waited = std::time::Instant::now();
        let mut shown = (false, false);
        while shown != (true, true) {
            assert!(waited.elapsed() < Duration::from_secs(30), "no shows");
            std::thread::sleep(Duration::from_millis(20));
            shown.0 |= !shows_in(&a.requests()).is_empty();
            shown.1 |= !shows_in(&b.requests()).is_empty();
        }
        std::thread::sleep(Duration::from_millis(500));
        // Relay A's answer waits for the cycle's turn: the pass that sends
        // starts nowhere.
        assert!(laptop.engine.leave().is_waking());
        let sends = scope
            .spawn(|| {
                handle.block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), laptop.sends()).await
                })
            })
            .join()
            .unwrap();
        assert!(sends.is_ok(), "the pass that sends waited");
        std::thread::sleep(Duration::from_millis(500));
        assert!(
            !b.seen().contains(&Seen::Push),
            "relay B was sent what waits while relay A's answer was judged"
        );
        drop(turn);
        passing.join().unwrap();
    });
    assert_eq!(laptop.latest().id(), change.id());
    assert!(!laptop.engine.leave().is_waking());
}

/// A change made after the one followed that removes a key is known at
/// once (decision 2026-10-24 (removal), rule 5): while relay A's answer, the
/// desktop's change that removes the tablet, waits for the sync cycle's
/// turn to be applied, the device is closed from the commit that keeps the
/// keys it removes. Relay B, which still holds the change followed and has
/// given leave, is pushed nothing sealed under it by the pass that sends.
/// Once the turn ends the change is applied.
///
/// Relay B's turn in the whole pass ends at its show, which fails: each
/// relay has its turn and none waits for another, and a turn at B that went
/// on before relay A's answer was judged could push what waits, as a device
/// that knows of no removal may. So B resets every show, the short one and
/// the whole one that follows it (issue #278: with the short one alone
/// reset, B's whole show gave leave, and on a busy machine B was pushed
/// before A's answer came). The pass that sends goes on once the device is
/// closed.
///
/// Taken out: the keys and the close committed before the apply waits (the
/// device stands applied while it waits: the wait for it to be closed
/// fails, and where the pass that sends goes on half a second after the
/// whole show at relay A, as it did before, relay B is pushed what waits
/// under the change that the tablet holds, and the check of B fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_after_the_one_followed_that_removes_a_key_is_known_at_once() {
    let (a, b) = (StandIn::started().await, StandIn::started().await);
    let (mut laptop, desktop, tablet) = (
        Device::new("laptop"),
        Device::new("desktop"),
        Device::new("tablet"),
    );
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.adds(&tablet);
    laptop.holds("notes");
    let change = desktop.changes(&phrase(), &[&laptop, &desktop], &[&tablet]);
    laptop.connects_to("a", a.port, a.key).await;
    laptop.connects_to("b", b.port, b.key).await;
    laptop.passes().await;
    assert_eq!(laptop.has_leave("b"), Ok(()));
    laptop.sends().await;
    a.requests();
    b.requests();

    // Relay A comes to hold the desktop's change; relay B does not, and
    // resets each show, which gives no leave and ends none: the leave it
    // gave stands. A short show that is reset is followed by a whole one,
    // which B resets too.
    a.says(
        Say::Answer(ShowAnswer::Whole),
        Say::Answer(ShowAnswer::Another(change.to_wire())),
    );
    b.hook(|request| {
        matches!(
            request,
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
        )
        .then_some(Say::Reset)
    });
    laptop.writes("notes", "a.md", "waits to be sent");
    let turn = laptop.state.history.turn();
    let handle = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        let passing = scope.spawn(|| handle.block_on(laptop.passes()));
        // The apply waits for the cycle's turn, with the device closed.
        let waited = std::time::Instant::now();
        while laptop.stands() != Stands::Stopped(State::Fork) {
            assert!(
                waited.elapsed() < Duration::from_secs(30),
                "the device is not closed while the apply waits: {:?}",
                laptop.stands()
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let sends = scope
            .spawn(|| {
                handle.block_on(async {
                    tokio::time::timeout(Duration::from_secs(5), laptop.sends()).await
                })
            })
            .join()
            .unwrap();
        assert!(sends.is_ok(), "the pass that sends waited");
        assert!(
            !b.seen().contains(&Seen::Push),
            "relay B was pushed what waits while relay A's answer waited for the turn"
        );
        drop(turn);
        passing.join().unwrap();
    });
    assert_eq!(laptop.latest().id(), change.id());
    assert_eq!(laptop.stands(), Stands::Applied);
}

/// A push open at the commit after which the device may use the connection
/// no more, and not yet answered, is reset (decision 2026-10-24 (removal),
/// rule 5): from the commit that closes the device the stream is let go at
/// once, and it does not wait out the relay's answer. Before it, the
/// device had leave there; from it, it has none.
///
/// Taken out: the reset (the push waits for the relay until the stream's
/// timeout: the assertion of time fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_push_open_at_the_commit_that_closes_the_device_is_reset() {
    let relay = StandIn::started().await;
    let (mut laptop, desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.holds("notes");
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    assert_eq!(laptop.has_leave("relay"), Ok(()));
    relay.requests();

    // The relay takes the next push and answers nothing.
    relay.hook(|request| matches!(request, WireMessage::EntryPush(_)).then_some(Say::Nothing));
    laptop.writes("notes", "a.md", "on its way at the commit");
    let handle = tokio::runtime::Handle::current();
    std::thread::scope(|scope| {
        let sending = scope.spawn(|| {
            let began = std::time::Instant::now();
            handle.block_on(laptop.sends());
            began.elapsed()
        });
        let waited = std::time::Instant::now();
        while !relay.seen().contains(&Seen::Push) {
            assert!(waited.elapsed() < Duration::from_secs(10), "no push");
            std::thread::sleep(Duration::from_millis(10));
        }
        // The commit that closes the device: its own key kept as removed,
        // set so by hand. The change it follows is not clear from here.
        let closed_at = std::time::Instant::now();
        cordelia_storage::person::keep_removed(&laptop.db(), &[laptop.key()], 2).unwrap();
        assert_eq!(laptop.stands(), Stands::Closed);
        assert_eq!(laptop.has_leave("relay"), Err(NoLeave::Closed));
        sending.join().unwrap();
        let after = closed_at.elapsed();
        assert!(
            after < Duration::from_secs(3),
            "the push waited {after:?} after the commit"
        );
    });
}

/// A closed device sends the delete that it wrote over a hand-over that a
/// relay was sent, and nothing else (decision 2026-10-24 (removal), rules
/// 4, 5 and 10): the hand-over carries the secret it follows, which is not
/// clear, and is dropped from its store; the delete withdraws it at the
/// relay, and one over each of its parts withdraws those (decision
/// 2026-12-16 (post-quantum seals), rule 16). What it wrote in a channel
/// of its own waits.
///
/// Taken out: the delete sent (the relay is sent nothing: the first
/// fails); the hand-over dropped on a closed device (no delete is written:
/// the same).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_closed_device_sends_the_delete_over_a_hand_over_and_nothing_else() {
    let relay = StandIn::started().await;
    let (mut laptop, desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.holds("notes");
    let now = laptop.now();
    laptop.reads_the_kem_key_of(&desktop);
    let added = add_device(
        &laptop.db(),
        &laptop.state.identity,
        &desktop.key(),
        "desktop",
        now,
    );
    let pair = added.unwrap().hand_over.channel;
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.passes().await;
    // The hand-over reached the relay.
    let pushed = |requests: &[WireMessage]| -> Vec<Entry> {
        requests
            .iter()
            .filter_map(|request| match request {
                WireMessage::EntryPush(push) => Some(push.entries.clone()),
                _ => None,
            })
            .flatten()
            .map(|bytes| Entry::from_wire(&bytes).unwrap())
            .collect()
    };
    let first = pushed(&relay.requests());
    assert!(
        first
            .iter()
            .any(|entry| entry.channel == pair && !entry.delete)
    );

    // What it writes in a channel of its own waits. The device is then
    // closed: a key it knows to be removed holds the secret it follows,
    // set so by hand.
    laptop.writes("notes", "a.md", "waits while closed");
    cordelia_storage::person::keep_removed(&laptop.db(), &[desktop.key()], 2).unwrap();
    assert_eq!(laptop.stands(), Stands::Closed);
    laptop.passes().await;
    laptop.sends().await;
    laptop.passes().await;
    let sent = pushed(&relay.requests());
    assert_eq!(
        sent.len(),
        1 + cordelia_core::protocol::HAND_OVER_PARTS,
        "{sent:?}"
    );
    for entry in &sent {
        assert!(entry.delete && entry.channel == pair && entry.author == laptop.key());
    }
    assert_eq!(laptop.has_leave("relay"), Err(NoLeave::Closed));
}

// ── A change in what a device keeps wakes its pass (rule 19) ─────────

/// Whatever asked the device for a whole pass before now is let go, so
/// that [`woken`] says what happened after.
async fn drained(device: &Device) {
    while tokio::time::timeout(
        Duration::from_millis(20),
        device.state.own_channels.wait_asked(),
    )
    .await
    .is_ok()
    {}
}

/// Whether something asked the device for a whole pass since it was
/// [`drained`]: the wake of decision 2026-10-24 (removal), rule 19.
async fn woken(device: &Device) -> bool {
    tokio::time::timeout(
        Duration::from_millis(50),
        device.state.own_channels.wait_asked(),
    )
    .await
    .is_ok()
}

/// Rule 19 where a device applies a change a relay hands it (the review of
/// the whole build, its M5): it shows at every relay at once.
///
/// Taken out: the wake after an apply (the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_apply_wakes_the_pass() {
    let relay = relay_started("relay", None);
    let [maker, other, third] = three_in_step(&relay).await;
    let change = maker.changes(&phrase(), &[&maker, &other, &third], &[]);
    maker.passes().await;
    drained(&other).await;
    other.passes().await;
    assert_eq!(other.latest().id(), change.id());
    assert!(woken(&other).await, "an apply did not wake the pass");
}

/// Rule 19 where a device sets a head aside: a change made apart from the
/// one it follows, both clear.
///
/// Taken out: the wake after a head set aside (the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_head_set_aside_wakes_the_pass() {
    let relay = relay_started("relay", None);
    let (mut one, mut other) = (Device::new("desktop"), Device::new("laptop"));
    one.makes_the_phrase(&phrase());
    one.adds(&other);
    for device in [&mut one, &mut other] {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    all_pass(&[&one, &other], 2).await;
    let by_one = one.changes(&phrase(), &[&one, &other], &[]);
    other.changes(&phrase(), &[&one, &other], &[]);
    one.passes().await;
    drained(&other).await;
    other.passes().await;
    let shows = at_relays::to_show(&other.db()).unwrap().unwrap();
    assert_eq!(shows.set_aside, vec![by_one.id()]);
    assert!(
        woken(&other).await,
        "a head set aside did not wake the pass"
    );
}

/// Rule 19 where a device closes: two removals made apart, each of a
/// device the other lists.
///
/// Taken out: both wakes of a close, the one where what the change removes
/// commits and the one where it is kept closed (the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_close_wakes_the_pass() {
    let relay = relay_started("relay", None);
    let mut devices = [
        Device::new("desktop"),
        Device::new("laptop"),
        Device::new("tablet"),
        Device::new("phone"),
    ];
    devices[0].makes_the_phrase(&phrase());
    for n in 1..4 {
        devices[0].adds(&devices[n]);
    }
    for device in &mut devices {
        device.holds("notes");
        device.connects("relay", &relay).await;
    }
    let [desktop, laptop, tablet, phone] = &devices;
    all_pass(&[desktop, laptop, tablet, phone], 3).await;
    desktop.changes(&phrase(), &[desktop, laptop, phone], &[tablet]);
    laptop.changes(&phrase(), &[desktop, laptop, tablet], &[phone]);
    desktop.passes().await;
    drained(laptop).await;
    laptop.passes().await;
    assert_eq!(laptop.stands(), Stands::Stopped(State::Fork));
    assert!(woken(laptop).await, "a close did not wake the pass");
}

/// Rule 19 where a device moves at the start of a pass: closed by what it
/// knows of removals growing, it keeps a clear head that counts it.
///
/// Taken out: the wake after a move (the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_move_wakes_the_pass() {
    let relay = relay_started("relay", None);
    let [desktop, laptop, tablet] = three_in_step(&relay).await;
    // The desktop's change lists the tablet no more; the laptop's, made
    // apart, still does. Both are clear: the laptop sets the desktop's
    // aside and goes on.
    let by_desktop = desktop.changes(&phrase(), &[&desktop, &laptop], &[]);
    laptop.changes(&phrase(), &[&desktop, &laptop, &tablet], &[]);
    desktop.passes().await;
    laptop.passes().await;
    assert_eq!(laptop.stands(), Stands::Applied);
    // It comes to know the tablet removed: the change it follows lists
    // it, and is not clear. Its next pass moves it to the desktop's.
    cordelia_storage::person::keep_removed(&laptop.db(), &[tablet.key()], laptop.now()).unwrap();
    assert_eq!(laptop.stands(), Stands::Closed);
    drained(&laptop).await;
    laptop.passes().await;
    assert_eq!(laptop.latest().id(), by_desktop.id());
    assert!(woken(&laptop).await, "a move did not wake the pass");
}

/// Rule 19 where what a pull takes changes what the device keeps: an
/// entry of a removed key's that opens under the secret it follows closes
/// it at the door (the review of the whole build, its M3 and M5).
///
/// Taken out: the wake after the pull (the second fails).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pull_that_closes_the_device_wakes_the_pass() {
    let relay = relay_started("relay", None);
    let [desktop, laptop, _tablet] = three_in_step(&relay).await;
    // A key the laptop knows to be removed, which holds the secret it
    // follows: a branch that never heard of its removal added it again.
    let stolen = NodeIdentity::generate().unwrap();
    cordelia_storage::person::keep_removed(&laptop.db(), &[stolen.public_key()], laptop.now())
        .unwrap();
    assert_eq!(laptop.stands(), Stands::Applied);
    let by_stolen = sealed(
        &stolen,
        &laptop.name_secret("notes"),
        1,
        "s.md",
        Value::Text("written with a secret it was handed again".into()),
    );
    assert_eq!(
        pushed_by_hand(&desktop, "relay", &[&by_stolen]).await,
        [PushAnswer::Stored]
    );
    drained(&laptop).await;
    laptop.passes().await;
    assert_eq!(laptop.stands(), Stands::Stopped(State::Fork));
    assert!(
        woken(&laptop).await,
        "a pull that closed the device did not wake the pass"
    );
}

// ── One bad relay of two (decision 2026-10-10 §3.4; decision 2026-10-04
//    §2.4, item 3, and §16) ───────────────────────────────────────────

/// How a relay keeps a read of its channels from ending.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NeverWhole {
    /// It answers a pull with a page that holds no entry.
    BadPage,
    /// It hands an entry that it was sent, again and again, each time at a
    /// place further on.
    Endless,
    /// It answers no proof, and keeps the stream open.
    Silent,
}

/// A stand-in at which no read of a channel ever ends, as `how` says. What
/// it is shown it says that it holds.
async fn never_whole(how: NeverWhole) -> StandIn {
    let relay = StandIn::started().await;
    relay.holds_what_is_proved(true);
    let sent: Arc<Mutex<HashMap<[u8; 32], Vec<u8>>>> = Arc::default();
    let kept = sent.clone();
    relay.pushes(move |entry| {
        let mut kept = kept.lock().unwrap();
        kept.entry(entry.channel).or_insert(entry.to_wire());
        PushAnswer::Stored
    });
    relay.pulls(move |pull| {
        let one = match how {
            NeverWhole::BadPage => Some(vec![0u8; 16]),
            _ => sent.lock().unwrap().get(&pull.channel).cloned(),
        };
        EntryPulled {
            next: pull.after + u64::from(one.is_some()),
            entries: one.into_iter().map(Into::into).collect(),
            mark: [7; 8],
        }
    });
    if how == NeverWhole::Silent {
        relay.hook(|request| {
            matches!(request, WireMessage::ChannelProve(_)).then_some(Say::Nothing)
        });
    }
    relay
}

impl Device {
    /// Whether it writes in the shared channel `channel`.
    fn writes_in(&self, channel: &[u8; 32]) -> bool {
        cordelia_api::sharing::writes_there_now(&self.db(), &self.state.identity, channel).unwrap()
    }

    /// The agent `agent` subscribes to the shared channel `channel`, or
    /// does so no longer.
    fn subscribes(&self, channel: [u8; 32], agent: &str, subscribed: bool) {
        let act = cordelia_api::lists::Do::Subscribe(cordelia_crypto::acts::Subscription {
            channel,
            agent: agent.into(),
            subscribed,
        });
        cordelia_api::lists::act(&self.db(), &self.state.identity, act, self.now()).unwrap();
    }

    /// The channels that an agent of this device's person is subscribed to,
    /// as this device holds it.
    fn subscriptions(&self) -> Vec<[u8; 32]> {
        let holds = cordelia_api::lists::holds(&self.db()).unwrap();
        holds
            .subscriptions
            .iter()
            .filter(|(act, _)| act.item.subscribed)
            .map(|(act, _)| act.item.channel)
            .collect()
    }

    /// The channel this device files as `name`, where it files one.
    fn filed_as(&self, name: &str) -> Vec<[u8; 32]> {
        cordelia_api::sharing::filed(&self.db())
            .unwrap()
            .into_iter()
            .filter(|filing| filing.name == name)
            .map(|filing| filing.channel)
            .collect()
    }

    /// The person resets the shared channel `name` on this device, at the
    /// relay whose key is `relay`, with nobody to ask about. Returns the
    /// new channel.
    fn resets(&self, name: &str, relay: [u8; 32]) -> [u8; 32] {
        use cordelia_api::shared_anew::{anew_plan, make_anew};
        let own_relays = [cordelia_api::sharing::OwnRelay {
            name: "honest".into(),
            key: relay,
        }];
        let db = self.db();
        let (me, now) = (&self.state.identity, self.now());
        let nobody: Option<(&[_], &[_])> = Some((&[], &[]));
        let (_, plan) = anew_plan(&db, me, &own_relays, name, None, &[], nobody, now).unwrap();
        make_anew(&db, me, &own_relays, &plan.unwrap().what, now).unwrap();
        drop(db);
        self.filed_as(name)[0]
    }

    /// An agent of this device sends `body` in the shared channel
    /// `channel`.
    fn says_in(&self, channel: [u8; 32], body: &str) -> Result<Sent, NotSent> {
        let at = At {
            now: self.engine.unix(),
            fetched: true,
            no_place: false,
            mapped: true,
            per_folder_per_hour: 20,
            shared_fetched: true,
            shared_reached: true,
            held_back: self.state.own_channels.held_back(),
        };
        let request = Request {
            from: "proj".into(),
            address: sender::Address::Shared(channel),
            asks: false,
            link: None,
            body: body.into(),
            thread: [0; 16],
            answers: [0; 16],
        };
        sender::send(
            &self.db(),
            &self.state.identity,
            &at,
            &request,
            sender::no_reply,
        )
    }
}

/// Two devices of one person, each set up with `honest`, which they call
/// so and know by its key, with sync on and `notes` held. Each has read
/// what the other wrote.
async fn two_that_share(honest: &Node) -> (Device, Device) {
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.reads_the_kem_key_of(&desktop);
    desktop.reads_the_kem_key_of(&laptop);
    for device in [&mut laptop, &mut desktop] {
        device.syncs(true);
        device.holds("notes");
        device.connects("honest", honest).await;
        device.knows_key_of("honest");
        // As the node says it at its start, for what asks where a shared
        // channel was read.
        let honest = device.relay_mut("honest").id();
        device.state.own_channels.set_up_as(vec![honest]);
    }
    all_pass(&[&laptop, &desktop], 3).await;
    (laptop, desktop)
}

/// **One relay that never lets a read finish keeps nothing of the person's
/// lists from their other device** (decision 2026-10-10 §3.4). The desktop
/// uses two relays, and at one of them no read ever ends. The laptop
/// resets a shared channel, drops another, and unsubscribes from a third.
/// The other relay hands the desktop the laptop's list whole, and that is
/// enough: it writes in the reset and the dropped channel no more, and a
/// message for the old channel is refused. So whoever still holds the old
/// channel's seed reads nothing written after.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_never_ends_a_read_holds_back_no_reset_drop_or_unsubscribe() {
    for how in [NeverWhole::BadPage, NeverWhole::Endless, NeverWhole::Silent] {
        let honest = relay_started("relay", None);
        let bad = never_whole(how).await;
        let (laptop, mut desktop) = two_that_share(&honest).await;
        let key = key_of(&honest);
        let (old, old_secret) = laptop.files_shared("review", &[key]);
        let (dropped, _) = laptop.files_shared("other", &[key]);
        let (stays, _) = laptop.files_shared("stays", &[key]);
        laptop.subscribes(old, "proj", true);
        laptop.subscribes(stays, "proj", true);
        all_pass(&[&laptop, &desktop], 3).await;
        for channel in [&old, &dropped, &stays] {
            assert!(desktop.writes_in(channel), "{how:?}");
        }
        assert_eq!(desktop.subscriptions().len(), 2, "{how:?}");
        desktop.connects_to("bad", bad.port, bad.key).await;
        desktop.passes().await;

        let new = laptop.resets("review", key);
        assert_ne!(new, old);
        cordelia_api::sharing::make_drop(
            &laptop.db(),
            &laptop.state.identity,
            &dropped,
            "other",
            laptop.now(),
        )
        .unwrap();
        laptop.subscribes(stays, "proj", false);
        for _ in 0..2 {
            for device in [&laptop, &desktop] {
                device.clock.run_ahead(Duration::from_secs(61));
                device.passes().await;
            }
        }

        // No pass of the desktop's read everything everywhere.
        let own = &desktop.state.own_channels;
        assert_eq!(own.last_short_pass(), own.whole_passes().1, "{how:?}");
        // It follows the laptop all the same.
        assert!(!desktop.writes_in(&old), "{how:?}: writes in the old one");
        assert!(
            !desktop.writes_in(&dropped),
            "{how:?}: writes in the dropped"
        );
        assert_eq!(desktop.filed_as("review"), [new], "{how:?}");
        assert!(desktop.writes_in(&new), "{how:?}");
        assert!(desktop.writes_in(&stays), "{how:?}");
        assert!(!desktop.subscriptions().contains(&stays), "{how:?}");

        // A message for the old channel is refused, and nothing of it is at
        // a relay for a holder of the old seed.
        let sent = desktop.says_in(old, "written after the reset");
        assert!(sent.is_err(), "{how:?}: {sent:?}");
        desktop.clock.run_ahead(Duration::from_secs(61));
        desktop.passes().await;
        let messages = held_at(&honest, &old)
            .into_iter()
            .filter_map(|entry| entry.check().ok()?.open(&old_secret).ok())
            .filter(|inside| inside.name.starts_with("msg/"))
            .count();
        assert_eq!(messages, 0, "{how:?}");
    }
}

/// **What one relay can do that says it is whole and withholds the newest
/// list** (decision 2026-10-10 §3.4, the cost of one relay being enough).
/// Beside an honest relay it does nothing: the lists are worked out from
/// everything the device holds, whichever relay handed it. Alone, it keeps
/// the device where it was, as a relay that is away does: the device
/// follows the reset once it reaches an honest one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_withholds_the_newest_list_does_nothing_beside_an_honest_one() {
    let honest = relay_started("relay", None);
    // It says yes to each proof, and hands a page of nothing to each pull:
    // each read there ends at once.
    let lying = StandIn::started().await;
    lying.holds_what_is_proved(true);
    let (laptop, mut desktop) = two_that_share(&honest).await;
    let key = key_of(&honest);
    let (old, _) = laptop.files_shared("review", &[key]);
    all_pass(&[&laptop, &desktop], 3).await;
    assert!(desktop.writes_in(&old));
    desktop.connects_to("lying", lying.port, lying.key).await;

    // Alone with it, the desktop hears nothing of the reset, and every read
    // is whole.
    desktop.disconnects("honest");
    let new = laptop.resets("review", key);
    all_pass(&[&laptop, &desktop], 2).await;
    assert!(desktop.writes_in(&old));
    assert_eq!(desktop.filed_as("review"), [old]);

    // Beside the honest one it follows at the first pass.
    desktop.connects("honest", &honest).await;
    desktop.clock.run_ahead(Duration::from_secs(61));
    desktop.passes().await;
    assert!(!desktop.writes_in(&old));
    assert_eq!(desktop.filed_as("review"), [new]);
}

/// **The reset after the switch, and the steps after the upgrade, wait for
/// every relay that is reached** (decision 2026-12-16 (post-quantum seals),
/// rule 13; decision 2026-12-19 (one reset), rules 3 and 4): one that was
/// read whole is not enough for them, as it is for the lists. The laptop
/// made the reset that both devices owe. At the desktop, one relay says it
/// is whole and hands nothing, and the read at the other has not ended: the
/// laptop's reset may be there. So the desktop resets nothing. Once it has
/// read every relay it reaches, it follows the laptop's reset, and the
/// person has made one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reset_that_is_owed_waits_for_every_relay_that_is_reached() {
    let honest = relay_started("relay", None);
    let (laptop, mut desktop) = two_that_share(&honest).await;
    let key = key_of(&honest);
    let (old, _) = laptop.files_shared("review", &[key]);
    all_pass(&[&laptop, &desktop], 3).await;
    // Both owe the reset, and have yet to run the steps after an upgrade,
    // as where this version took their databases over.
    let owed = |device: &Device| -> i64 {
        device
            .db()
            .query_row("SELECT COUNT(*) FROM shared_switch_owed", [], |row| {
                row.get(0)
            })
            .unwrap()
    };
    let steps_ran = |device: &Device| {
        meta::get(&device.db(), meta::SHARED_ONE_RESET)
            .unwrap()
            .is_some()
    };
    for device in [&laptop, &desktop] {
        device
            .db()
            .execute(
                "INSERT INTO shared_switch_owed (channel) VALUES (?1)",
                [old.as_slice()],
            )
            .unwrap();
        assert_eq!(owed(device), 1);
    }
    // The desktop's engine is one that has just started: it asks whether
    // the steps have run.
    meta::remove(&desktop.db(), meta::SHARED_ONE_RESET).unwrap();
    desktop.engine = DeviceEntries::proving_at_most(
        desktop.state.clone(),
        desktop.clock.clone(),
        MAX_CHANNELS_PROVED_ON_A_CONNECTION,
    );

    // The laptop reads its one relay whole, and makes the reset.
    laptop.clock.run_ahead(Duration::from_secs(61));
    laptop.passes().await;
    let made = laptop.filed_as("review");
    assert_eq!((made.len(), owed(&laptop)), (1, 0));
    assert_ne!(made, [old]);
    laptop.passes().await;

    // The desktop reaches two others: one is whole, and one never is.
    let lying = StandIn::started().await;
    lying.holds_what_is_proved(true);
    let slow = never_whole(NeverWhole::BadPage).await;
    desktop.disconnects("honest");
    desktop.connects_to("lying", lying.port, lying.key).await;
    desktop.connects_to("slow", slow.port, slow.key).await;
    for _ in 0..3 {
        desktop.clock.run_ahead(Duration::from_secs(61));
        desktop.passes().await;
    }
    assert_eq!(desktop.filed_as("review"), [old], "a second reset");
    assert_eq!(owed(&desktop), 1);
    assert!(!steps_ran(&desktop));

    // Every relay it reaches read: it follows the one reset, and makes
    // none.
    desktop.sets_up_no_longer("slow");
    desktop.connects("honest", &honest).await;
    for _ in 0..2 {
        desktop.clock.run_ahead(Duration::from_secs(61));
        desktop.passes().await;
    }
    assert_eq!(desktop.filed_as("review"), made);
    assert_eq!(owed(&desktop), 0);
    assert!(steps_ran(&desktop));
    all_pass(&[&laptop, &desktop], 2).await;
    assert_eq!(laptop.filed_as("review"), made);
}

/// How often a device reads each channel of its own again from its start.
const A_WEEK: Duration = Duration::from_secs(7 * 24 * 60 * 60);

/// `relay` is stopped, and whoever took it over answers in its place, under
/// its key: a stand-in that takes what it is sent and keeps nothing of it.
async fn taken_over(relay: &mut Node) -> StandIn {
    relay.stop();
    let identity = NodeIdentity::from_file(&relay.data_dir().join("identity.key")).unwrap();
    let stand_in = StandIn::with_the_key_of(identity, &["relay"]).await;
    stand_in.holds_what_is_proved(true);
    stand_in
}

/// `relay` starts again, with its own key and its own store, and each of
/// `devices` connects to it.
async fn is_clean_again(relay: &mut Node, devices: &mut [&mut Device]) {
    relay.start();
    wait_for("relay healthy again", &[&*relay], 30, || healthy(relay));
    for device in devices {
        device.connects("relay", relay).await;
    }
}

/// **A place past the end of what a relay holds is no place** (decision
/// 2026-10-04 §2.4, item 3). A relay is in other hands for a while, and
/// tells the desktop to go on from a place that no entry has. Once the
/// relay is itself again, it hands the desktop the channel from its start,
/// at the desktop's first pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_place_past_the_end_of_what_a_relay_holds_is_read_from_the_start() {
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "a.md", "before");
    all_pass(&[&laptop, &desktop], 3).await;
    let lab = laptop.channel("lab");
    let (mark, place) = desktop.place("relay", &lab);
    assert_eq!(place, 1);

    let in_other_hands = taken_over(&mut relay).await;
    in_other_hands.pulls(|pull| EntryPulled {
        entries: Vec::new(),
        next: u64::MAX,
        mark: pull.mark,
    });
    desktop
        .connects_to("relay", in_other_hands.port, in_other_hands.key)
        .await;
    desktop.passes().await;
    assert!(desktop.place("relay", &lab).1 > place);

    is_clean_again(&mut relay, &mut [&mut laptop, &mut desktop]).await;
    laptop.writes("lab", "b.md", "after");
    laptop.passes().await;
    desktop.passes().await;
    assert_eq!(desktop.text("lab", "b.md").as_deref(), Some("after"));
    assert_eq!(desktop.place("relay", &lab), (mark, 2));
}

/// **Once a week a device reads each channel of its own again from its
/// start at each relay, and sends again what of its own the relay does not
/// hold** (decision 2026-10-04 §16). A relay in other hands told the
/// desktop to go on from a place one too far, and said "stored" of a file
/// that it threw away. Neither shows: the place is one that the relay gives
/// out soon after, and what a relay holds is not asked. At the next read
/// from the start the desktop has the file it was made to pass over, and
/// the relay has the desktop's.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_reads_its_channels_again_each_week_and_sends_what_a_relay_lost() {
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "a.md", "before");
    desktop.writes("lab", "deleted.md", "to be deleted");
    all_pass(&[&laptop, &desktop], 3).await;
    let lab = laptop.channel("lab");
    let (mark, place) = desktop.place("relay", &lab);
    assert_eq!(place, 2);

    let in_other_hands = taken_over(&mut relay).await;
    in_other_hands.pulls(move |pull| EntryPulled {
        entries: Vec::new(),
        next: match pull.channel == lab {
            true => place + 1,
            false => pull.after,
        },
        mark: pull.mark,
    });
    desktop
        .connects_to("relay", in_other_hands.port, in_other_hands.key)
        .await;
    let lost = desktop.writes("lab", "lost.md", "sent to a relay that threw it away");
    let deleted = desktop.deletes("lab", "deleted.md");
    desktop.passes().await;
    desktop.passes().await;
    assert_eq!(desktop.place("relay", &lab), (mark, place + 1));

    is_clean_again(&mut relay, &mut [&mut laptop, &mut desktop]).await;
    laptop.writes("lab", "passed over.md", "at the place one too far");
    all_pass(&[&laptop, &desktop], 3).await;
    assert_eq!(desktop.text("lab", "passed over.md"), None);
    assert!(!holds_at(&relay, &lab, &lost.id()));
    assert_eq!(laptop.text("lab", "lost.md"), None);

    // The week is up.
    desktop.clock.run_ahead(A_WEEK);
    for _ in 0..3 {
        desktop.clock.run_ahead(Duration::from_secs(61));
        desktop.passes().await;
    }
    assert_eq!(
        desktop.text("lab", "passed over.md").as_deref(),
        Some("at the place one too far")
    );
    for entry in [&lost, &deleted] {
        assert!(holds_at(&relay, &lab, &entry.id()));
    }
    laptop.passes().await;
    assert!(laptop.text("lab", "lost.md").is_some());
    assert_eq!(laptop.text("lab", "deleted.md").as_deref(), Some("Delete"));
}

/// The files of `relay`'s database, by name, with what each holds.
fn database_of(relay: &Node) -> Vec<(std::path::PathBuf, Option<Vec<u8>>)> {
    ["cordelia.db", "cordelia.db-wal", "cordelia.db-shm"]
        .iter()
        .map(|name| relay.data_dir().join(name))
        .map(|path| (path.clone(), std::fs::read(&path).ok()))
        .collect()
}

/// `relay`, which is stopped, has the database `kept` again.
fn restored_from(kept: &[(std::path::PathBuf, Option<Vec<u8>>)]) {
    for (path, held) in kept {
        match held {
            Some(held) => std::fs::write(path, held).unwrap(),
            None => {
                let _ = std::fs::remove_file(path);
            }
        }
    }
}

/// **A relay whose store was restored from a backup** counts its places
/// again from an earlier one, under the mark it had, with nobody at fault.
/// A device that comes back before the relay's count has passed its place
/// is handed the channel from its start, and sends again what of its own
/// went with the store. One that comes back after is put right at its
/// weekly read (decision 2026-10-04 §2.4, item 3, and §16).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_restored_from_a_backup_is_filled_and_read_again() {
    let mut relay = relay_started("relay", None);
    let mut laptop = Device::new("laptop");
    let (mut desktop, mut tablet) = (Device::new("desktop"), Device::new("tablet"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.adds(&tablet);
    for device in [&mut laptop, &mut desktop, &mut tablet] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "a.md", "before the backup");
    all_pass(&[&laptop, &desktop, &tablet], 3).await;
    let lab = laptop.channel("lab");
    relay.stop();
    let backup = database_of(&relay);
    is_clean_again(&mut relay, &mut [&mut laptop]).await;
    // After the backup, and with the others off, the laptop sends two
    // more.
    let after = ["b.md", "c.md"].map(|file| laptop.writes("lab", file, "after the backup"));
    all_pass(&[&laptop], 3).await;
    assert_eq!(laptop.place("relay", &lab).1, 3);

    // Restored. The laptop is first to come back: its place is past the
    // relay's last.
    relay.stop();
    restored_from(&backup);
    is_clean_again(&mut relay, &mut [&mut laptop, &mut desktop]).await;
    assert_eq!(held_at(&relay, &lab).len(), 1);
    laptop.passes().await;
    laptop.passes().await;
    for entry in &after {
        assert!(holds_at(&relay, &lab, &entry.id()));
    }
    desktop.passes().await;
    assert!(desktop.text("lab", "c.md").is_some());

    // Restored again. The tablet is first, and writes as many as were
    // lost: the laptop's place is one that the relay has given out again.
    laptop.passes().await;
    let (_, stood) = laptop.place("relay", &lab);
    assert_eq!(stood, 3);
    relay.stop();
    restored_from(&backup);
    is_clean_again(&mut relay, &mut [&mut tablet]).await;
    for file in ["d.md", "e.md"] {
        tablet.writes("lab", file, "written since");
    }
    all_pass(&[&tablet], 3).await;
    assert_eq!(held_at(&relay, &lab).len(), 3);
    laptop.connects("relay", &relay).await;
    all_pass(&[&laptop], 3).await;
    assert_eq!(laptop.place("relay", &lab).1, stood);
    assert_eq!(laptop.text("lab", "d.md"), None);
    assert!(!holds_at(&relay, &lab, &after[0].id()));
    laptop.clock.run_ahead(A_WEEK);
    for _ in 0..3 {
        laptop.clock.run_ahead(Duration::from_secs(61));
        laptop.passes().await;
    }
    assert!(laptop.text("lab", "d.md").is_some());
    for entry in &after {
        assert!(holds_at(&relay, &lab, &entry.id()));
    }
}

/// The statement by which the relay guide gives each channel of a restored
/// database a new mark, as the guide has it.
fn new_marks() -> &'static str {
    let guide = include_str!("../../../deploy/relay/README.md");
    let from = guide.find("UPDATE relay_channels").expect("in the guide");
    let said = &guide[from..];
    &said[..said.find('"').unwrap()]
}

/// **With the new marks that the relay guide gives a restored store, each
/// device puts the relay right at its first pass** (deploy/relay/README.md,
/// section 6), though the relay has given its place out again since: it
/// reads the channel from its start, and sends all that it holds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_restored_relay_with_new_marks_is_put_right_at_once() {
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "a.md", "before the backup");
    all_pass(&[&laptop, &desktop], 3).await;
    let lab = laptop.channel("lab");
    relay.stop();
    let backup = database_of(&relay);
    is_clean_again(&mut relay, &mut [&mut laptop]).await;
    let lost = laptop.writes("lab", "b.md", "after the backup");
    all_pass(&[&laptop], 3).await;
    let (mark, place) = laptop.place("relay", &lab);
    assert_eq!(place, 2);

    relay.stop();
    restored_from(&backup);
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        let channels: i64 = db
            .query_row("SELECT COUNT(*) FROM relay_channels", [], |row| row.get(0))
            .unwrap();
        assert_eq!(db.execute(new_marks(), []).unwrap() as i64, channels);
        let marks: i64 = db
            .query_row(
                "SELECT COUNT(DISTINCT mark) FROM relay_channels",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(marks, channels);
    }
    is_clean_again(&mut relay, &mut [&mut desktop]).await;
    desktop.writes("lab", "c.md", "at the place that the laptop had");
    all_pass(&[&desktop], 3).await;
    assert_eq!(held_at(&relay, &lab).len(), 2);

    laptop.connects("relay", &relay).await;
    laptop.passes().await;
    assert!(laptop.text("lab", "c.md").is_some());
    assert!(holds_at(&relay, &lab, &lost.id()));
    assert_ne!(laptop.place("relay", &lab).0, mark);
}

/// What the status says of the relay that `device` calls "bad": since when
/// its reads have not ended. It says nothing of any other.
fn said_short(device: &Device) -> Option<i64> {
    let status = device.status();
    let others = status.relays.iter().filter(|at| at.relay != "bad");
    assert!(others.into_iter().all(|at| at.read_short_since.is_none()));
    device.at("bad").read_short_since
}

const MINUTE: Duration = Duration::from_secs(60);

/// **A relay whose reads never end does not show as well** (decision
/// 2026-10-19 §4, rule 15). For fifteen minutes nothing is said of it: a
/// full channel takes most of that to read. Then the status says since when,
/// though the relay is reached and holds the latest change, and nothing is
/// said of the relay beside it. A new connection to it starts no new fifteen
/// minutes; a night away does. The first pass that reads it whole ends it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_whose_reads_never_end_does_not_show_as_well() {
    let honest = relay_started("relay", None);
    let bad = never_whole(NeverWhole::BadPage).await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects("honest", &honest).await;
    device.connects_to("bad", bad.port, bad.key).await;

    // One short pass, and a night away. The first pass of the morning is
    // short too: it is the first of its own fifteen minutes.
    device.passes().await;
    assert_eq!(said_short(&device), None);
    device.disconnects("bad");
    device.clock.run_ahead(600 * MINUTE);
    device.connects_to("bad", bad.port, bad.key).await;
    device.passes().await;
    assert_eq!(said_short(&device), None);
    let began = device.now();

    device.clock.run_ahead(7 * MINUTE);
    device.passes().await;
    device.connects_to("bad", bad.port, bad.key).await;
    device.passes().await;
    assert_eq!(said_short(&device), None);
    device.clock.run_ahead(8 * MINUTE);
    device.passes().await;
    let since = said_short(&device).expect("said after fifteen minutes");
    assert!((began - 60..=began).contains(&since), "{since} {began}");
    let at = device.at("bad");
    assert_eq!((at.holds_latest, at.reach.reached), (Some(true), true));

    bad.pulls(|pull| EntryPulled {
        entries: Vec::new(),
        next: pull.after,
        mark: pull.mark,
    });
    device.clock.run_ahead(MINUTE);
    device.passes().await;
    assert_eq!(said_short(&device), None);
}

/// **A relay that brings something new shows as well** (decision 2026-10-19
/// §4, rule 15), however long a read of it takes: a device that reads a
/// large memory for the first time is short for many passes. The relay hands
/// a channel without end, ten entries in a pass. For as long as they are new
/// nothing is said of it. Once it only hands again what the device holds,
/// fifteen minutes begin.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_relay_that_brings_something_new_shows_as_well() {
    const FILES: usize = 60;
    let bad = never_whole(NeverWhole::Endless).await;
    let (mut laptop, desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&laptop, &desktop] {
        device.holds("notes");
    }
    // What another device of the person's wrote.
    let written: Vec<Vec<u8>> = (0..FILES)
        .map(|n| {
            let file = desktop.writes("notes", &format!("{n}.md"), "a text");
            file.to_wire()
        })
        .collect();
    let notes = laptop.channel("notes");
    bad.pulls(move |pull| match pull.channel == notes {
        true => EntryPulled {
            entries: vec![written[pull.after as usize % FILES].clone().into()],
            next: pull.after + 1,
            mark: [7; 8],
        },
        false => EntryPulled {
            entries: Vec::new(),
            next: pull.after,
            mark: pull.mark,
        },
    });
    laptop.connects_to("bad", bad.port, bad.key).await;
    while laptop.holds_of(&notes).len() < FILES {
        let before = laptop.holds_of(&notes).len();
        laptop.clock.run_ahead(8 * MINUTE);
        laptop.passes().await;
        assert!(laptop.holds_of(&notes).len() > before);
        assert_eq!(said_short(&laptop), None);
        let own = &laptop.state.own_channels;
        assert_eq!(own.last_short_pass(), own.whole_passes().1);
    }
    // Nothing new from here on.
    for minutes in [8, 7, 7] {
        laptop.clock.run_ahead(minutes * MINUTE);
        laptop.passes().await;
        assert_eq!(said_short(&laptop), None, "{minutes}");
    }
    laptop.clock.run_ahead(MINUTE);
    laptop.passes().await;
    assert!(said_short(&laptop).is_some());
    // It is the one relay, so a folder publishes nothing in the channel (decision 2026-10-04
    // §2.3).
    let now = laptop.clock.now();
    assert!(!laptop.state.own_channels.was_fetched(&notes, now));
}

/// **News in one channel hides no fault in another** (decision 2026-10-19
/// §4, rule 15). At each pass the relay brings a new file in one channel,
/// which it hands to its end, and a page that is no page in another. After
/// fifteen minutes the status says so.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn news_in_one_channel_hides_no_fault_in_another() {
    let bad = StandIn::started().await;
    bad.holds_what_is_proved(true);
    let (mut laptop, desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&laptop, &desktop] {
        device.holds("notes");
        device.holds("other");
    }
    let news: Vec<Vec<u8>> = (0..4)
        .map(|n| {
            let file = desktop.writes("other", &format!("{n}.md"), "a text");
            file.to_wire()
        })
        .collect();
    let (notes, other) = (laptop.channel("notes"), laptop.channel("other"));
    let there = Arc::new(AtomicU64::new(0));
    let so_far = there.clone();
    bad.pulls(move |pull| {
        let page = |entry: Vec<u8>| EntryPulled {
            entries: vec![entry.into()],
            next: pull.after + 1,
            mark: [7; 8],
        };
        if pull.channel == notes {
            return page(vec![0u8; 16]);
        }
        if pull.channel == other && pull.after < so_far.load(Ordering::SeqCst) {
            return page(news[pull.after as usize].clone());
        }
        EntryPulled {
            entries: Vec::new(),
            next: pull.after,
            mark: [7; 8],
        }
    });
    laptop.connects_to("bad", bad.port, bad.key).await;
    for n in 1..=3 {
        there.store(n, Ordering::SeqCst);
        laptop.passes().await;
        assert_eq!(laptop.holds_of(&other).len() as u64, n);
        // At 0, 8 and 16 minutes.
        assert_eq!(said_short(&laptop).is_some(), n == 3, "{n}");
        laptop.clock.run_ahead(8 * MINUTE);
    }
}

/// **What a relay's reads were before a sleep is not told of after it**
/// (decision 2026-10-19 §4, rule 15). Ten short minutes in the evening, a
/// night asleep, and six in the morning are not sixteen: the device's own
/// clock stands still in a sleep, and does not show it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn short_reads_before_a_sleep_are_not_told_of_after_it() {
    let bad = never_whole(NeverWhole::BadPage).await;
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device.holds("notes");
    device.connects_to("bad", bad.port, bad.key).await;
    device.passes().await;
    device.clock.run_ahead(10 * MINUTE);
    device.passes().await;
    assert_eq!(said_short(&device), None);
    device.clock.slept(600 * MINUTE);
    device.connects_to("bad", bad.port, bad.key).await;
    for minutes in [0, 3, 3] {
        device.clock.run_ahead(minutes * MINUTE);
        device.passes().await;
        assert_eq!(said_short(&device), None, "{minutes}");
    }
    // Fifteen of the morning's own.
    device.clock.run_ahead(9 * MINUTE);
    device.passes().await;
    let since = said_short(&device).expect("fifteen minutes of the morning");
    assert!((device.now() - since) / 60 <= 16);
}

/// **A deleted file stays deleted once every node has swept the delete**
/// (decision 2026-10-04 §16), with nobody at fault. The laptop and the
/// desktop both carried a file at a change of the person's devices, and the
/// desktop's copy was held back: the laptop's was at the relay. The laptop
/// deletes the file. Ninety-one days on, the relay and both devices have
/// swept. Each device reads the channel again from its start, finds nothing
/// of the file, and sends nothing of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_deleted_file_stays_deleted_once_every_node_has_swept_the_delete() {
    const DAYS_91: u64 = 91 * 24 * 60 * 60;
    let mut relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    let phrase = phrase();
    laptop.makes_the_phrase(&phrase);
    laptop.adds(&desktop);
    laptop.reads_the_kem_key_of(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.holds("lab");
    }
    laptop.writes("lab", "gone.md", "to be deleted");
    laptop.writes("lab", "stays.md", "stays");
    all_pass(&[&laptop, &desktop], 3).await;
    laptop.changes(&phrase, &[&laptop, &desktop], &[]);
    all_pass(&[&laptop, &desktop], 4).await;
    let lab = laptop.channel("lab");
    assert_eq!(desktop.channel("lab"), lab);
    // The laptop's two copies are at the relay, and neither of the
    // desktop's.
    let by_the_laptop = held_at(&relay, &lab)
        .iter()
        .filter(|entry| entry.author == laptop.key())
        .count();
    assert_eq!((held_at(&relay, &lab).len(), by_the_laptop), (2, 2));
    laptop.deletes("lab", "gone.md");
    all_pass(&[&laptop, &desktop], 3).await;
    for device in [&laptop, &desktop] {
        assert_eq!(device.text("lab", "gone.md").as_deref(), Some("Delete"));
    }

    relay.stop();
    {
        let db = rusqlite::Connection::open(relay.data_dir().join("cordelia.db")).unwrap();
        db.execute(
            "UPDATE entries SET stored_at = stored_at - ?1",
            [DAYS_91 as i64],
        )
        .unwrap();
    }
    for device in [&laptop, &desktop] {
        device.clock.run_ahead(Duration::from_secs(DAYS_91));
    }
    is_clean_again(&mut relay, &mut [&mut laptop, &mut desktop]).await;
    wait_for("the relay sweeps the delete", &[&relay], 30, || {
        (held_at(&relay, &lab).len() == 1).then_some(())
    });
    for device in [&laptop, &desktop] {
        device.engine.sweep_deletes();
    }
    let read = |device: &Device| device.counts("relay").pulled;
    let before = (read(&laptop), read(&desktop));
    for _ in 0..4 {
        for device in [&laptop, &desktop] {
            device.clock.run_ahead(Duration::from_secs(61));
            device.passes().await;
        }
    }
    // Each read it from its start: it was handed the file that stays.
    assert!(read(&laptop) > before.0 && read(&desktop) > before.1);
    assert_eq!(held_at(&relay, &lab).len(), 1);
    assert_eq!(laptop.text("lab", "gone.md"), None);
    let on_the_desktop = desktop.text("lab", "gone.md");
    assert!(
        on_the_desktop.is_none() || on_the_desktop.as_deref() == Some("Delete"),
        "{on_the_desktop:?}"
    );
    for device in [&laptop, &desktop] {
        assert_eq!(device.text("lab", "stays.md").as_deref(), Some("stays"));
    }
}

// ── The names of a person's secrets (decision 2026-12-22 (secrets), rule 8) ──

use cordelia_api::secret_names::{self, Done};
use cordelia_core::protocol::{SECRETS_ASK_AGAIN_SECS, SECRETS_CHANNEL_NAME};
use cordelia_core::secrets::{Reference, SecretName};

impl Device {
    /// `name` is added here, as `cordelia secret add` adds one.
    fn adds_a_secret(&self, name: &str) {
        let (db, to) = (self.db(), Reference::of("work", "secret", name, "token"));
        let (own, name) = (&self.state.identity, SecretName::of(name).unwrap());
        let done = secret_names::add(&db, own, &name, &to.unwrap(), None, false, self.now());
        assert_eq!(done.unwrap(), Done::Yes);
    }

    /// The secrets it lists, in order of name.
    fn secrets(&self) -> Vec<String> {
        let listed = secret_names::list(&self.db(), &Default::default())
            .unwrap()
            .secrets;
        let mut names: Vec<String> = listed.iter().map(|one| one.name.to_string()).collect();
        names.sort();
        names
    }
}

impl StandIn {
    /// How many proofs of `channel` it was asked, and how many pulls.
    fn asked_of(&self, channel: &[u8; 32]) -> (usize, usize) {
        let script = self.script.lock().unwrap();
        let count = |is: &dyn Fn(&WireMessage) -> bool| {
            script
                .seen
                .iter()
                .filter(|(_, request)| is(request))
                .count()
        };
        (
            count(&|r| matches!(r, WireMessage::ChannelProve(prove) if prove.channel == *channel)),
            count(&|r| matches!(r, WireMessage::EntryPull(pull) if pull.channel == *channel)),
        )
    }
}

/// **What everybody pays who never turns secrets on:** one proof on each
/// connection, and one pull in ten minutes at a relay that holds none. Any
/// other channel is pulled in each pass, and so is this one where secrets are
/// on. While a command waits for everything, as a removal does, it is pulled in
/// each pass too. No relay holds a channel for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_person_with_no_secrets_pays_for_a_proof_and_little_more() {
    let (stand_in, relay) = (StandIn::started().await, relay_started("relay", None));
    let mut device = Device::new("laptop");
    device.makes_the_phrase(&phrase());
    device
        .connects_to("stand-in", stand_in.port, stand_in.key)
        .await;
    device.connects("relay", &relay).await;
    let secrets = device.channel(SECRETS_CHANNEL_NAME);
    for _ in 0..10 {
        device.passes().await;
    }
    assert_eq!(stand_in.asked_of(&device.personal()), (1, 10));
    assert_eq!(stand_in.asked_of(&secrets), (1, 0));
    let ten_minutes = Duration::from_secs(SECRETS_ASK_AGAIN_SECS);
    for pulls in [1, 2] {
        device.clock.run_ahead(ten_minutes);
        for _ in 0..3 {
            device.passes().await;
        }
        assert_eq!(stand_in.asked_of(&secrets), (1, pulls));
    }
    let wants = device.state.own_channels.wants_everything();
    for _ in 0..3 {
        device.passes().await;
    }
    assert_eq!(stand_in.asked_of(&secrets), (1, 5));
    drop(wants);
    device.passes().await;
    assert_eq!(stand_in.asked_of(&secrets), (1, 5));
    // On a real relay: the phrase's channel, the personal channel, and the one
    // of this device's own key.
    assert_eq!(channels_at(&relay), 3);
    assert!(held_at(&relay, &secrets).is_empty());
    // And a pass that does not pull it is whole.
    assert_eq!(device.state.own_channels.last_short_pass(), 0);

    device.state.secrets.set(true);
    for _ in 0..3 {
        device.passes().await;
    }
    assert_eq!(stand_in.asked_of(&secrets), (1, 8));
}

/// **In a pass that a change of devices waits for, the names of secrets count as
/// any channel of the person's** (rule 8): where a relay does not hand them, or
/// stops before what was carried there is sent, the pass is short, and the
/// command says so. In any other pass neither makes it short: no status turns on
/// them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_pass_that_a_change_waits_for_counts_the_names_of_secrets() {
    for (stops, wanted) in [(false, false), (false, true), (true, false), (true, true)] {
        let relay = StandIn::started().await;
        let mut device = Device::new("laptop");
        device.makes_the_phrase(&phrase());
        device.state.secrets.set(true);
        device.adds_a_secret("github");
        device.changes(&phrase(), &[&device], &[]);
        let secrets = device.channel(SECRETS_CHANNEL_NAME);
        let (clock, mut pushed) = (device.clock.clone(), false);
        relay.hook(move |request| match request {
            WireMessage::EntryPull(pull) if pull.channel == secrets && !stops => Some(Say::Reset),
            WireMessage::EntryPush(_)
                if of_channels(std::slice::from_ref(request)) == [secrets] =>
            {
                // The leave runs out as it is in hand, and no show gives another.
                pushed = true;
                clock.run_ahead(Duration::from_secs(SHOW_LEAVE_SECS));
                Some(Say::Reset)
            }
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_) if pushed => {
                Some(Say::NotAShow)
            }
            _ => None,
        });
        device.connects_to("relay", relay.port, relay.key).await;
        let wants = wanted.then(|| device.state.own_channels.wants_everything());
        device.passes().await;
        assert_eq!(asked_of(&relay, &secrets), (1, 1, usize::from(stops)));
        let own = &device.state.own_channels;
        assert_eq!(own.whole_passes().1, 1);
        assert_eq!(own.last_short_pass() > 0, wanted, "{stops} {wanted}");
        assert_eq!(
            own.last_pass_read_all_at("relay") == 0,
            wanted,
            "{stops} {wanted}"
        );
        drop(wants);
    }
}

/// **A device with secrets off holds the names all the same** (rules 8 and 10).
/// It hears of the first one that another device sets within ten minutes, and
/// of each later one in its next pass. It carries them all at a removal that is
/// made on it, and sends them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_with_secrets_off_holds_the_names_and_carries_them() {
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    let tablet = Device::new("tablet");
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    laptop.adds(&tablet);
    laptop.state.secrets.set(true);
    for device in [&mut laptop, &mut desktop] {
        device.connects("relay", &relay).await;
        device.passes().await;
    }
    // Each has read who counts by now.
    for device in [&laptop, &desktop] {
        device.passes().await;
    }
    laptop.adds_a_secret("github");
    laptop.sends().await;
    desktop.passes().await;
    assert_eq!(
        desktop.secrets(),
        [""; 0],
        "the relay had none a moment ago"
    );
    desktop
        .clock
        .run_ahead(Duration::from_secs(SECRETS_ASK_AGAIN_SECS));
    desktop.passes().await;
    assert_eq!(desktop.secrets(), ["github"]);
    laptop.adds_a_secret("db");
    laptop.sends().await;
    desktop.passes().await;
    assert_eq!(desktop.secrets(), ["db", "github"]);

    let old = desktop.channel(SECRETS_CHANNEL_NAME);
    desktop.changes(&phrase(), &[&laptop, &desktop], &[&tablet]);
    desktop.passes().await;
    desktop.sends().await;
    let new = desktop.channel(SECRETS_CHANNEL_NAME);
    assert_ne!(old, new);
    assert_eq!(held_at(&relay, &new).len(), 2);
    assert_eq!(desktop.secrets(), ["db", "github"]);
    laptop.passes().await;
    laptop.passes().await;
    assert_eq!(laptop.secrets(), ["db", "github"]);
}

/// A name that a device had in no channel moves in once the relay handed all
/// that it holds, with secrets off too: here on a device that joins another
/// that has a name of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_names_of_a_device_move_in_after_a_pass() {
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    desktop.adds_a_secret("of-the-desktop");
    laptop.makes_the_phrase(&phrase());
    laptop.adds_a_secret("of-the-laptop");
    laptop.connects("relay", &relay).await;
    laptop.passes().await;
    laptop.adds(&desktop);
    laptop.passes().await;
    let secrets = desktop.channel(SECRETS_CHANNEL_NAME);
    assert!(desktop.holds_of(&secrets).is_empty());
    assert_eq!(desktop.secrets(), ["of-the-desktop"]);
    desktop.connects("relay", &relay).await;
    desktop.passes().await;
    desktop.sends().await;
    assert_eq!(desktop.secrets(), ["of-the-desktop", "of-the-laptop"]);
    assert_eq!(held_at(&relay, &secrets).len(), 2);
}

/// **A relay with no room for the names of secrets sets no status** (rule 8):
/// none for the channel, and none that waits there. The device says that it has
/// sent what it carried, and tries again by itself. And on a connection with no
/// place left for a proof they take the place of nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_relay_refuses_of_the_names_of_secrets_sets_no_status() {
    let relay = StandIn::started().await;
    // The personal channel, the name and the messages: no place is left.
    let mut device = Device::proving_at_most("laptop", 4);
    device.makes_the_phrase(&phrase());
    device.syncs(true);
    device.holds("notes");
    device.writes("notes", "a.md", "a text");
    device.adds_a_secret("github");
    let secrets = device.channel(SECRETS_CHANNEL_NAME);
    relay.pushes(move |entry| match entry.channel == secrets {
        true => PushAnswer::Refused(EntryRefused::NoRoom),
        false => PushAnswer::Stored,
    });
    device.connects_to("relay", relay.port, relay.key).await;
    for _ in 0..3 {
        device.passes().await;
        device.sends().await;
    }
    assert_eq!(relay.asked_of(&secrets), (1, 3));
    let at = device.at("relay");
    assert_eq!(
        (at.no_room, at.reach.class),
        (None, Some(Class::Ok)),
        "{:?}",
        device.status()
    );
    assert_eq!(device.state.own_channels.last_short_pass(), 0);
    let own = &device.state.identity;
    assert_eq!(secret_names::sent_nowhere(&device.db(), own).unwrap(), 1);
    // One name more, and no place is left for them: the memory has its own.
    device.disconnects("relay");
    device.holds("more");
    device.connects_to("relay", relay.port, relay.key).await;
    device.passes().await;
    let more = device.channel("more");
    assert_eq!(relay.asked_of(&more), (1, 1));
    assert_eq!(relay.asked_of(&secrets), (1, 3));
    assert_eq!(device.state.own_channels.last_short_pass(), 0);
}

// ── A change that a device has not dealt with (decision 2026-12-24 (no
//    clean break), rule 9) ───────────────────────────────────────────

/// The change entry `entry` as a later version could write it: a part that
/// this version cannot open, and everything else as it was, signed by the
/// phrase and by its channel.
fn in_a_later_form(entry: &CheckedEntry) -> CheckedEntry {
    use cordelia_core::protocol::{LABEL_ENTRY_AUTHOR, LABEL_ENTRY_CHANNEL};
    let phrase = phrase();
    let author = phrase.signing_key().unwrap();
    let channel = derive::signing_key(&phrase.channel_secret().unwrap()).unwrap();
    let mut later = Entry::from_wire(&entry.to_wire()).unwrap();
    later.content[100] ^= 1;
    let form = later.signed_bytes();
    later.author_signature = author.sign(&[LABEL_ENTRY_AUTHOR, &form[..]].concat());
    later.channel_signature = channel.sign(&[LABEL_ENTRY_CHANNEL, &form[..]].concat());
    later.check().unwrap()
}

/// A person's desktop, laptop and tablet, the last of which is to be removed.
/// The desktop and the laptop reach two relays, `lacks` and `has`, and sync
/// "notes". The laptop holds a shared channel too, which lives at both.
struct Removal {
    lacks: Node,
    has: Node,
    maker: Device,
    behind: Device,
    gone: Device,
    /// The channel of "notes" under the change that all of them follow.
    notes: [u8; 32],
    /// The shared channel's ID and secret.
    shared: ([u8; 32], [u8; 32]),
}

impl Removal {
    async fn new() -> Self {
        let (lacks, has) = (relay_started("lacks", None), relay_started("has", None));
        let (mut maker, mut behind) = (Device::new("desktop"), Device::new("laptop"));
        let gone = Device::new("tablet");
        maker.makes_the_phrase(&phrase());
        maker.adds(&behind);
        maker.adds(&gone);
        behind.syncs(true);
        for device in [&mut maker, &mut behind] {
            device.holds("notes");
            device.connects("lacks", &lacks).await;
            device.connects("has", &has).await;
            device.knows_key_of("lacks");
            device.knows_key_of("has");
        }
        all_pass(&[&maker, &behind], 3).await;
        let shared = behind.files_shared("review", &[key_of(&lacks), key_of(&has)]);
        behind.writes_anew(&shared.1, 1);
        behind.passes().await;
        let notes = behind.channel("notes");
        Self {
            lacks,
            has,
            maker,
            behind,
            gone,
            notes,
            shared,
        }
    }

    /// The change that removes the tablet, which no device has applied yet.
    fn change(&self) -> CheckedEntry {
        let stay = [&self.maker, &self.behind];
        self.maker.makes_change(&phrase(), &stay, &[&self.gone])
    }

    /// `entry`, a change entry, is at the relay `has`.
    async fn is_at_has(&self, entry: &CheckedEntry) {
        let show = WireMessage::EntryShow(cordelia_network::messages::EntryShow {
            entry: entry.to_wire(),
        });
        let (mut send, mut recv) = self.maker.connection("has").open_bi().await.unwrap();
        let mut stream = tokio::io::join(&mut recv, &mut send);
        let answer = codec::send_request(&mut stream, Protocol::EntryShow, &show)
            .await
            .unwrap();
        assert!(
            matches!(&answer, WireMessage::EntryShown(shown) if shown.answer == ShowAnswer::Taken),
            "{answer:?}"
        );
    }

    /// The laptop writes a memory and a shared message, which wait to be sent.
    fn waits(&self, number: u64) -> [CheckedEntry; 2] {
        let laptop = &self.behind;
        let memory = laptop.writes("notes", &format!("{number}.md"), "waits");
        let me = NodeIdentity::from_seed(*laptop.state.identity.seed()).unwrap();
        let said = Entry::from_wire(&shared_message(&me, &self.shared.1, number)).unwrap();
        let said = said.check().unwrap();
        take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();
        [memory, said]
    }

    /// Which of `waits` a relay holds, in the channels that the removed tablet
    /// reads.
    fn left(&self, waits: &[CheckedEntry; 2]) -> Vec<&'static str> {
        let mut left = Vec::new();
        for relay in [&self.lacks, &self.has] {
            if holds_at(relay, &self.notes, &waits[0].id()) {
                left.push("a memory");
            }
            if holds_at(relay, &self.shared.0, &waits[1].id()) {
                left.push("a shared message");
            }
        }
        left
    }

    /// Passes of each kind, as a node makes them: the whole one, the one that
    /// a writer asks for, and the timer's.
    async fn goes_on(&self) {
        for _ in 0..2 {
            self.behind.passes().await;
            self.behind.sends_as_asked().await;
            self.behind.sends().await;
        }
    }

    /// The laptop's node stops and starts again.
    fn starts_again(&mut self) {
        let laptop = &mut self.behind;
        laptop.engine = DeviceEntries::new(laptop.state.clone(), laptop.clock.clone());
    }

    fn cannot_go_on(&self) -> Option<CannotGoOn> {
        self.behind.status().cannot_go_on
    }

    /// The laptop's store takes no write from now, as on a full disk, or takes
    /// them again.
    fn takes_no_write(&self, full: bool) {
        let pragma = if full { "ON" } else { "OFF" };
        let set = format!("PRAGMA query_only = {pragma}");
        self.behind.db().execute_batch(&set).unwrap();
    }
}

/// **A device that a relay answered with a change that it cannot read sends
/// nothing anywhere until it is past it** (rule 9; T16). A later version made
/// the change, and it can be a removal: here it is one. The laptop is answered
/// with it by one relay. From then on neither its memory nor its shared
/// messages reach either relay, and its status says why. It stays so when that
/// relay is out of reach and the node starts again. Then the desktop makes
/// another change, in a form that the laptop reads and made after that one: the
/// laptop applies it, and goes on. What waited goes in the channels of the
/// change it follows now, and nothing of it ever goes where the tablet reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_cannot_be_read_stops_every_send() {
    let mut s = Removal::new().await;
    let change = s.change();
    s.is_at_has(&in_a_later_form(&change)).await;
    s.behind.passes().await;
    let not_read = Some(CannotGoOn::NotRead {
        relay: "has".into(),
    });
    assert_eq!(s.cannot_go_on(), not_read);

    let waits = s.waits(1);
    s.goes_on().await;
    assert_eq!(s.left(&waits), Vec::<&str>::new());
    for relay in ["lacks", "has"] {
        assert_eq!(s.behind.has_leave(relay), Err(NoLeave::NotApplied));
    }
    assert_eq!(s.cannot_go_on(), not_read);
    assert_eq!(s.behind.stands(), Stands::Applied);

    // The relay that has the change is gone, and the node starts again. The
    // other relay answers, and the wait for the first goes by.
    s.behind.disconnects("has");
    s.starts_again();
    s.goes_on().await;
    s.behind
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    s.goes_on().await;
    assert_eq!(s.left(&waits), Vec::<&str>::new());
    assert_eq!(s.cannot_go_on(), not_read);

    // A change made after it, which this version reads.
    let db = |device: &Device, entry: &CheckedEntry| {
        shown(&device.db(), &device.state.identity, entry, device.now()).unwrap()
    };
    assert!(matches!(db(&s.maker, &change), Shown::Applied(_)));
    let next = s.maker.changes(&phrase(), &[&s.maker, &s.behind], &[]);
    s.maker.passes().await;
    let has = s.has.p2p;
    s.behind.connects_to("has", has, key_of(&s.has)).await;
    s.behind.knows_key_of("has");
    s.goes_on().await;
    assert_eq!(s.behind.latest().id(), next.id());
    assert_eq!(s.cannot_go_on(), None);
    assert_eq!(cordelia_api::undealt::all(&s.behind.db()).unwrap(), []);
    all_pass(&[&s.maker, &s.behind], 2).await;
    assert_eq!(s.maker.text("notes", "1.md").as_deref(), Some("waits"));
    assert_eq!(s.left(&waits), Vec::<&str>::new());
}

/// **After an update the change is read at once, with no relay to hand it
/// again** (rule 9). The version before could not read the removal, and kept
/// it. The laptop starts, as after the update, and reaches only the relay that
/// does not have the change. It applies it at its first pass, shows it to that
/// relay, and what waited goes in the new channels alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_an_update_the_change_is_read_before_anything_is_sent() {
    let mut s = Removal::new().await;
    let change = s.change();
    cordelia_api::undealt::note(&s.behind.db(), "has", &change).unwrap();
    s.behind.disconnects("has");
    let waits = s.waits(1);
    s.starts_again();
    assert!(s.behind.engine.leave().is_not_applied(), "from its start");
    s.goes_on().await;
    s.behind
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    s.goes_on().await;
    assert_eq!(s.behind.latest().id(), change.id());
    assert_eq!(s.cannot_go_on(), None);
    assert_eq!(cordelia_api::undealt::all(&s.behind.db()).unwrap(), []);
    assert!(holds_at(&s.lacks, &change.channel, &change.id()));
    assert_eq!(s.left(&waits), Vec::<&str>::new());
    assert_eq!(s.behind.has_leave("lacks"), Ok(()));
    assert_ne!(s.behind.channel("notes"), s.notes);
    assert!(!held_at(&s.lacks, &s.behind.channel("notes")).is_empty());
}

/// **A change that a device read and could not apply stops its shared channels
/// too** (rule 9), and its status says so for as long as it lasts: where the
/// store fails as the change is applied, and where the disk is full. In the
/// first case the device keeps which key the change removes, and is closed by
/// that. A full disk can have room for that and no more, or for nothing at all:
/// the status says to make room, in either case (decision 2026-12-25 (full
/// disk), rule 3). Each is red. Nothing leaves in the pass in which it is
/// answered with the change, nor in any after. Once the store is whole, the
/// change is applied and the device goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_could_not_be_applied_stops_every_send() {
    for (breaks, mends, is_full) in [
        (
            "ALTER TABLE person_carried RENAME TO elsewhere",
            "ALTER TABLE elsewhere RENAME TO person_carried",
            false,
        ),
        (
            "CREATE TRIGGER is_full BEFORE INSERT ON person_secrets
                 BEGIN SELECT RAISE(ABORT, 'database or disk is full'); END",
            "DROP TRIGGER is_full",
            true,
        ),
        // SQLite can also undo the whole transaction by itself.
        (
            "CREATE TRIGGER is_full BEFORE INSERT ON person_secrets
                 BEGIN SELECT RAISE(ROLLBACK, 'database or disk is full'); END",
            "DROP TRIGGER is_full",
            true,
        ),
        ("PRAGMA query_only = ON", "PRAGMA query_only = OFF", true),
    ] {
        let mut s = Removal::new().await;
        let change = s.change();
        s.is_at_has(&change).await;
        // It hears of the change at the one relay that it reaches.
        s.behind.disconnects("lacks");
        let waits = s.waits(1);
        s.behind.db().execute_batch(breaks).unwrap();
        s.goes_on().await;
        s.behind
            .connects_to("lacks", s.lacks.p2p, key_of(&s.lacks))
            .await;
        s.behind.knows_key_of("lacks");
        for _ in 0..3 {
            s.goes_on().await;
            assert_eq!(s.left(&waits), Vec::<&str>::new(), "{breaks}");
            let says = s.cannot_go_on();
            let as_it_is = match &says {
                Some(CannotGoOn::Closed | CannotGoOn::Fork) => !is_full,
                Some(CannotGoOn::TakesNoWrite { .. }) => is_full,
                _ => false,
            };
            assert!(as_it_is, "{breaks}: {says:?}");
            // What `cordelia devices` and the status say. The look opens a
            // transaction, which a real full disk lets it do.
            let (laptop, at) = (&s.behind, s.behind.status());
            let (conn, identity) = (laptop.db(), &laptop.state.identity);
            conn.execute_batch("PRAGMA query_only = OFF").unwrap();
            let look = cordelia_api::look::look(&conn, identity, &at, laptop.now()).unwrap();
            if breaks.starts_with("PRAGMA") {
                conn.execute_batch(breaks).unwrap();
            }
            drop(conn);
            let says = look.cannot_go_on.unwrap();
            assert_eq!(says.contains("Make room on the disk"), is_full, "{says}");
            assert_eq!(look.takes_no_write, is_full);
            assert!(s.behind.engine.leave().is_not_applied(), "{breaks}");
        }
        s.behind.db().execute_batch(mends).unwrap();
        s.goes_on().await;
        assert_eq!(s.behind.latest().id(), change.id(), "{breaks}");
        assert_eq!(s.cannot_go_on(), None, "{breaks}");
        assert_eq!(s.left(&waits), Vec::<&str>::new(), "{breaks}");
    }
}

/// **An older change that a relay gives again stops nothing** (rule 9): the one
/// that this version cannot read, and the genuine ones that it can. The device
/// follows a change made after each, as their lineages say. It has leave, and
/// its status says nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_older_change_given_again_stops_nothing() {
    let mut maker = Device::new("desktop");
    let other = Device::new("laptop");
    maker.makes_the_phrase(&phrase());
    maker.adds(&other);
    maker.holds("notes");
    let relay = StandIn::naming(&["relay", "heads"]).await;
    maker.connects_to("relay", relay.port, relay.key).await;
    let first = maker.latest();
    let second = maker.changes(&phrase(), &[&maker, &other], &[]);
    maker.changes(&phrase(), &[&maker, &other], &[]);
    for older in [first.clone(), second.clone(), in_a_later_form(&second)] {
        // Once, and "held" from then on.
        let mut given = Some(older.to_wire());
        relay.script.lock().unwrap().hook = Some(Box::new(move |request| {
            let shows = matches!(
                request,
                WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
            );
            let entry = given.take_if(|_| shows)?;
            Some(Say::Answer(ShowAnswer::Another(entry)))
        }));
        maker.passes().await;
        assert_eq!(maker.status().cannot_go_on, None);
        assert!(!maker.engine.leave().is_not_applied());
        assert_eq!(cordelia_api::undealt::all(&maker.db()).unwrap(), []);
        // It shows there again once the wait after an answer that gave no
        // leave has gone by, and has leave.
        maker
            .clock
            .run_ahead(Duration::from_secs(OUTBOX_REFUSED_RETRY_MAX_SECS));
        maker.passes().await;
        assert_eq!(maker.has_leave("relay"), Ok(()));
    }
    // Nor does one that somebody else wrote.
    let stranger = Device::new("phone");
    stranger.makes_the_phrase(&Phrase::generate().unwrap());
    let entry = stranger.latest().to_wire();
    relay.says(
        Say::Answer(ShowAnswer::Held),
        Say::Answer(ShowAnswer::Another(entry)),
    );
    maker.passes().await;
    assert!(!maker.engine.leave().is_not_applied());
}

/// What leaves in the very pass in which a device is answered with a change
/// that it cannot deal with is what left before the answer came (rule 9): its
/// relays are asked at once, and it cannot know what no relay has told it. With
/// the relay that has the change answering last, a memory reaches the other.
/// With it answering first, nothing does.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn nothing_is_sent_once_the_answer_is_there() {
    for has_answers_first in [false, true] {
        let (maker, mut behind) = (Device::new("desktop"), Device::new("laptop"));
        maker.makes_the_phrase(&phrase());
        maker.adds(&behind);
        behind.holds("notes");
        let (lacks, has) = (
            StandIn::naming(&["relay", "heads"]).await,
            StandIn::naming(&["relay", "heads"]).await,
        );
        lacks.script.lock().unwrap().proves = true;
        has.script.lock().unwrap().proves = true;
        behind.connects_to("lacks", lacks.port, lacks.key).await;
        behind.connects_to("has", has.port, has.key).await;
        // It is awake: its first passes are over.
        behind.passes().await;
        behind.passes().await;
        behind.writes("notes", "a.md", "waits");
        let pushes = |of: &StandIn| {
            let script = of.script.lock().unwrap();
            let is_push = |(p, _): &&(Protocol, WireMessage)| *p == Protocol::EntryPush;
            script.seen.iter().filter(is_push).count()
        };
        let before = pushes(&lacks);
        let change = in_a_later_form(&maker.makes_change(&phrase(), &[&maker, &behind], &[]));
        has.says(
            Say::Answer(ShowAnswer::Other {
                rev: change.rev,
                id: change.id(),
            }),
            Say::Answer(ShowAnswer::Another(change.to_wire())),
        );
        // The other of the two waits, for at most five seconds, until what is
        // to come first has come.
        let is_show = |request: &WireMessage| {
            matches!(
                request,
                WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
            )
        };
        let waits_for = |done: Box<dyn Fn() -> bool + Send>| -> Hook {
            Box::new(move |request| {
                for _ in 0..500 {
                    if !is_show(request) || done() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
                None
            })
        };
        if has_answers_first {
            let engine = behind.engine.clone();
            let judged = Box::new(move || engine.leave().is_not_applied());
            lacks.script.lock().unwrap().hook = Some(waits_for(judged));
        } else {
            let script = lacks.script.clone();
            let pushed = Box::new(move || {
                let script = script.lock().unwrap();
                let is_push = |(p, _): &&(Protocol, WireMessage)| *p == Protocol::EntryPush;
                script.seen.iter().filter(is_push).count() > before
            });
            has.script.lock().unwrap().hook = Some(waits_for(pushed));
        }
        behind.passes().await;
        assert!(behind.engine.leave().is_not_applied());
        assert_eq!(pushes(&lacks) > before, !has_answers_first);
        let after = pushes(&lacks);
        behind.passes().await;
        behind.sends().await;
        assert_eq!(pushes(&lacks), after, "once it is there, nothing is sent");
    }
}

/// **What a change held is sent as soon as the change is dealt with, by the
/// timer's next pass** (rule 9), also where nothing is written as that is so.
/// The laptop keeps a change that was made apart, set aside. Its relay hands it
/// the one before that, which is older news, at a moment when the store can
/// neither be read there nor written: so the laptop knows of it in memory
/// alone, and sends nothing. The store is well again, and the change is one that
/// the laptop is past: nothing waits, and no row changed. The timer's passes end before
/// their turns where nothing was written since a pass that found nothing to
/// send. One that was held is no such pass.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_a_change_held_goes_at_the_next_pass_of_the_timer() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let relay = StandIn::naming(&["relay", "heads"]).await;
    relay.script.lock().unwrap().proves = true;
    let (maker, mut laptop) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&laptop);
    laptop.syncs(true);
    // Two changes made apart: the laptop follows the first, and sets aside the
    // one that was made after the other.
    let made = || maker.makes_change(&phrase(), &[&maker, &laptop], &[]);
    let (followed, older) = (made(), made());
    let outcome = shown(&maker.db(), &maker.state.identity, &older, maker.now()).unwrap();
    assert!(matches!(outcome, Shown::Applied(_)), "{outcome:?}");
    let apart = made();
    let sees = |entry: &CheckedEntry| {
        shown(&laptop.db(), &laptop.state.identity, entry, laptop.now()).unwrap()
    };
    assert!(matches!(sees(&followed), Shown::Applied(_)));
    assert_eq!(sees(&apart), Shown::SetAside);
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.knows_key_of("relay");
    let (_, secret) = laptop.files_shared("review", &[relay.key]);
    laptop.writes_anew(&secret, 1);
    for _ in 0..3 {
        laptop.passes().await;
        laptop.sends().await;
    }
    let me = NodeIdentity::from_seed(*laptop.state.identity.seed()).unwrap();
    let said = Entry::from_wire(&shared_message(&me, &secret, 1)).unwrap();
    let said = said.check().unwrap();
    let is_there = || {
        let script = relay.script.lock().unwrap();
        script.seen.iter().any(|(_, request)| match request {
            WireMessage::EntryPush(push) => {
                let mut entries = push.entries.iter();
                entries.any(|entry| Entry::from_wire(entry).unwrap().id() == said.id())
            }
            _ => false,
        })
    };
    take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();

    // The store fails as the answer comes: what is set aside does not read, and
    // the note of the change is not written.
    let state = laptop.state.clone();
    let (mut given, note) = (Some(older.to_wire()), "node_meta");
    relay.script.lock().unwrap().hook = Some(Box::new(move |request| {
        let shows = matches!(
            request,
            WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_)
        );
        let entry = given.take_if(|_| shows)?;
        let fails = move |context: AuthContext<'_>| match context.action {
            AuthAction::Read {
                column_name: "set_aside_at",
                ..
            } => Authorization::Deny,
            AuthAction::Insert { table_name } | AuthAction::Update { table_name, .. }
                if table_name == note =>
            {
                Authorization::Deny
            }
            _ => Authorization::Allow,
        };
        state.db.lock().unwrap().authorizer(Some(fails));
        Some(Say::Answer(ShowAnswer::Another(entry)))
    }));
    laptop.passes().await;
    let held = || {
        assert!(laptop.engine.leave().is_not_applied());
        assert!(!is_there(), "nothing goes while it is held");
    };
    held();
    for _ in 0..2 {
        laptop.sends().await;
        held();
        laptop.sends_as_asked().await;
        held();
    }

    laptop
        .db()
        .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
    assert_eq!(cordelia_api::undealt::all(&laptop.db()).unwrap(), []);
    laptop.sends().await;
    assert!(!laptop.engine.leave().is_not_applied());
    assert!(is_there(), "the timer's next pass sends it");
}

/// The same where the device comes to know of the change in the middle of a
/// pass, from a turn at another relay: what the doors then refuse waits, and
/// the pass did not find nothing to send. Here the mark is set as the relay is
/// asked for the shared channel's page, before the push of the same turn.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_is_held_in_the_middle_of_a_pass_goes_at_the_next() {
    let relay = StandIn::naming(&["relay", "heads"]).await;
    relay.script.lock().unwrap().proves = true;
    let mut laptop = Device::new("laptop");
    laptop.makes_the_phrase(&phrase());
    laptop.syncs(true);
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.knows_key_of("relay");
    let (channel, secret) = laptop.files_shared("review", &[relay.key]);
    laptop.writes_anew(&secret, 1);
    for _ in 0..3 {
        laptop.passes().await;
        laptop.sends().await;
    }
    let me = NodeIdentity::from_seed(*laptop.state.identity.seed()).unwrap();
    let said = Entry::from_wire(&shared_message(&me, &secret, 1)).unwrap();
    let said = said.check().unwrap();
    take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();
    let is_there = || {
        let script = relay.script.lock().unwrap();
        script.seen.iter().any(|(_, request)| match request {
            WireMessage::EntryPush(push) => {
                let mut entries = push.entries.iter();
                entries.any(|entry| Entry::from_wire(entry).unwrap().id() == said.id())
            }
            _ => false,
        })
    };
    // The page holds a message of another member's.
    let alice = NodeIdentity::generate().unwrap();
    let from_alice = shared_message(&alice, &secret, 1);
    let hers = Entry::from_wire(&from_alice).unwrap().id();
    relay.script.lock().unwrap().pulled = Some(Box::new(move |pull| {
        let first = pull.channel == channel && pull.after == 0;
        EntryPulled {
            entries: match first {
                true => vec![from_alice.clone().into()],
                false => Vec::new(),
            },
            next: if first { 1 } else { pull.after },
            mark: if first { [7; 8] } else { pull.mark },
        }
    }));
    let holds_hers = || laptop.holds_of(&channel).contains(&hers);
    let (engine, mut once) = (laptop.engine.clone(), true);
    relay.script.lock().unwrap().hook = Some(Box::new(move |request| {
        let asked = matches!(request, WireMessage::EntryPull(pull) if pull.channel == channel);
        if asked && std::mem::take(&mut once) {
            engine.leave().could_not_apply(true);
        }
        None
    }));
    laptop.passes().await;
    assert!(laptop.engine.leave().is_not_applied());
    assert!(!is_there());
    assert!(!holds_hers(), "what comes back meanwhile is not taken");
    laptop.sends().await;
    assert!(is_there(), "the timer's next pass sends it");
    laptop.passes().await;
    assert!(holds_hers(), "nor passed over: it is asked for again");
}

/// **A change that came while the store took no write is written down as soon as
/// it does** (rule 9), so a restart does not forget it: the laptop cannot read
/// the change, and its relay is out of reach when the node starts again.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_the_store_could_not_keep_is_written_down_later() {
    let mut s = Removal::new().await;
    s.is_at_has(&in_a_later_form(&s.change())).await;
    let kept = |s: &Removal| cordelia_api::undealt::all(&s.behind.db()).unwrap().len();
    s.takes_no_write(true);
    s.behind.passes().await;
    let not_read = Some(CannotGoOn::NotRead {
        relay: "has".into(),
    });
    assert_eq!(kept(&s), 0);
    // To update Cordelia is no help before there is room.
    let full = s.cannot_go_on();
    assert!(
        matches!(full, Some(CannotGoOn::TakesNoWrite { .. })),
        "{full:?}"
    );
    s.takes_no_write(false);
    s.behind.sends().await;
    assert_eq!((s.cannot_go_on(), kept(&s)), (not_read.clone(), 1));

    let waits = s.waits(1);
    s.behind.disconnects("has");
    s.starts_again();
    s.goes_on().await;
    s.behind
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    s.goes_on().await;
    assert_eq!(s.cannot_go_on(), not_read);
    assert_eq!(s.left(&waits), Vec::<&str>::new());
}

/// **A device whose store takes no write sends nothing** (rule 9): it could not
/// write down a removal either. The laptop is answered with a removal while its
/// disk is full, and is started again while it still is, with the relay that has
/// the removal out of reach. It sends nothing, and says why. So does a laptop
/// that nothing was given: it goes on once there is room, with no restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_device_whose_store_takes_no_write_sends_nothing() {
    use cordelia_api::state::HeldBack;
    for removed in [true, false] {
        let mut s = Removal::new().await;
        let change = s.change();
        if removed {
            s.is_at_has(&change).await;
        }
        let waits = s.waits(1);
        s.takes_no_write(true);
        if removed {
            s.behind.disconnects("lacks");
            s.goes_on().await;
            assert!(matches!(
                s.cannot_go_on(),
                Some(CannotGoOn::TakesNoWrite { .. })
            ));
            s.behind.disconnects("has");
            let (port, key) = (s.lacks.p2p, key_of(&s.lacks));
            s.behind.connects_to("lacks", port, key).await;
            s.behind.knows_key_of("lacks");
        }
        s.starts_again();
        for _ in 0..3 {
            s.goes_on().await;
            assert_eq!(s.left(&waits), Vec::<&str>::new(), "removed: {removed}");
            assert!(
                matches!(s.cannot_go_on(), Some(CannotGoOn::TakesNoWrite { .. })),
                "removed: {removed}: {:?}",
                s.cannot_go_on()
            );
            let held = s.behind.state.own_channels.held_back();
            assert_eq!(held, Some(HeldBack::TakesNoWrite));
            s.behind
                .clock
                .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
        }

        if removed {
            let (port, key) = (s.has.p2p, key_of(&s.has));
            s.behind.connects_to("has", port, key).await;
            s.behind.knows_key_of("has");
        }
        s.takes_no_write(false);
        s.goes_on().await;
        assert_eq!(s.cannot_go_on(), None, "removed: {removed}");
        assert_eq!(s.behind.state.own_channels.held_back(), None);
        assert_eq!(s.behind.latest().id() == change.id(), removed);
        assert_eq!(s.left(&waits).is_empty(), removed);
    }
}

/// **A device shows every relay each change that waits to be dealt with**
/// (decision 2026-12-25 (full disk), rule 1): one that it cannot read, one that
/// it cannot apply, and one that its store could not keep. The relay that lacked
/// it holds it from the pass in which it came, or the next. The pass is asked at
/// once, and once: a relay that gives the change again wakes nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_change_that_waits_is_shown_to_every_relay_at_once() {
    let elsewhere = "ALTER TABLE person_carried RENAME TO elsewhere";
    for (reads, breaks) in [
        (false, None),
        (true, Some(elsewhere)),
        (true, Some("PRAGMA query_only = ON")),
    ] {
        let s = Removal::new().await;
        let change = match reads {
            true => s.change(),
            false => in_a_later_form(&s.change()),
        };
        s.is_at_has(&change).await;
        if let Some(breaks) = breaks {
            s.behind.db().execute_batch(breaks).unwrap();
        }
        assert!(!holds_at(&s.lacks, &change.channel, &change.id()));
        drained(&s.behind).await;
        s.behind.passes().await;
        assert!(
            woken(&s.behind).await,
            "{reads} {breaks:?}: no pass was asked"
        );
        s.behind.passes().await;
        assert!(holds_at(&s.lacks, &change.channel, &change.id()));
        drained(&s.behind).await;
        for _ in 0..3 {
            s.behind.passes().await;
        }
        assert!(!woken(&s.behind).await, "{reads} {breaks:?}: asked again");
        assert!(s.behind.engine.leave().is_not_applied());
    }
}

/// **After a restart, another relay gives back a change that the store could not
/// keep, before anything is sent** (decision 2026-12-25 (full disk), rule 1).
/// The laptop's disk is full as a removal comes from the one relay that it
/// reaches. Then it reaches another, which lacks the removal, and gives it to it.
/// Its node stops before there is room. As it starts again there is room, and
/// the first relay is out of reach.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn after_a_restart_another_relay_gives_back_a_change_that_was_not_kept() {
    let mut s = Removal::new().await;
    let change = s.change();
    s.is_at_has(&change).await;
    let waits = s.waits(1);
    s.takes_no_write(true);
    s.behind.disconnects("lacks");
    s.goes_on().await;
    s.behind
        .connects_to("lacks", s.lacks.p2p, key_of(&s.lacks))
        .await;
    s.behind.knows_key_of("lacks");
    s.goes_on().await;
    assert_ne!(s.behind.latest().id(), change.id());
    s.behind.disconnects("has");
    s.takes_no_write(false);
    assert!(
        cordelia_api::undealt::all(&s.behind.db())
            .unwrap()
            .is_empty()
    );
    s.starts_again();
    s.behind
        .clock
        .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    for _ in 0..3 {
        s.goes_on().await;
        s.behind
            .clock
            .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    }
    assert_eq!(s.behind.latest().id(), change.id());
    assert_eq!(s.cannot_go_on(), None);
    assert_eq!(s.left(&waits), Vec::<&str>::new());
}

/// **Where what was kept does not read, the device says so, and sends nothing**
/// (rule 9): it kept a change, and does not know which. It is red for as long as
/// that is so, and the reason is said. Once it reads, the device goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn what_was_kept_and_does_not_read_is_said_and_stops_every_send() {
    let mut s = Removal::new().await;
    let waits = s.waits(1);
    let kept = meta::PERSON_CHANGES_NOT_DEALT_WITH;
    meta::set(&s.behind.db(), kept, "[{}]").unwrap();
    s.starts_again();
    for _ in 0..3 {
        s.goes_on().await;
        assert_eq!(s.left(&waits), Vec::<&str>::new());
        let Some(CannotGoOn::NotApplied { why, .. }) = s.cannot_go_on() else {
            panic!("{:?}", s.cannot_go_on());
        };
        assert!(why.contains("the changes not dealt with"), "{why}");
        s.behind
            .clock
            .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
    }
    let (laptop, at) = (&s.behind, s.behind.status());
    let look = cordelia_api::look::look(&laptop.db(), &laptop.state.identity, &at, laptop.now());
    assert!(look.unwrap().cannot_go_on.is_some(), "the status is red");
    meta::remove(&s.behind.db(), kept).unwrap();
    s.goes_on().await;
    assert_eq!(s.cannot_go_on(), None);
    assert!(!s.left(&waits).is_empty());
}

/// **While a change waits, an agent's message is refused, and not lost after
/// "Sent"** (rule 9): a message would wait in the channel of the change that the
/// device then leaves, and a change carries none over. The refusal says why, and
/// what to do. What a folder writes is kept, and goes once the change is dealt
/// with; and so does a message then.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_message_is_refused_while_a_change_waits() {
    use cordelia_api::state::HeldBack;
    let s = Removal::new().await;
    for device in [&s.maker, &s.behind] {
        device.syncs(true);
        device.says_it_syncs("notes");
        device.says_it_syncs("work");
    }
    all_pass(&[&s.maker, &s.behind], 3).await;
    // Nobody is removed: a change that only a later version reads.
    let stay = [&s.maker, &s.behind, &s.gone];
    let change = s.maker.makes_change(&phrase(), &stay, &[]);
    s.is_at_has(&in_a_later_form(&change)).await;
    s.behind.passes().await;
    let refused = |sent: Result<Sent, NotSent>| match sent {
        Err(NotSent::Refused(why)) => why,
        other => panic!("{other:?}"),
    };
    let why = sender::Refused::HeldBack(HeldBack::NotRead);
    let own = |body: &str| s.behind.sends_message("notes", message::To::All, body);
    assert_eq!(refused(own("while it is held")), why);
    assert_eq!(refused(s.behind.says_in(s.shared.0, "there too")), why);
    assert!(why.to_string().contains("Update Cordelia on this device."));
    let waits = s.waits(1);
    s.goes_on().await;

    let taken = shown(
        &s.maker.db(),
        &s.maker.state.identity,
        &change,
        s.maker.now(),
    );
    assert!(matches!(taken.unwrap(), Shown::Applied(_)));
    s.maker.changes(&phrase(), &stay, &[]);
    s.maker.passes().await;
    s.goes_on().await;
    assert_eq!(s.cannot_go_on(), None);
    own("once it is dealt with").expect("a message goes again");
    for _ in 0..2 {
        s.goes_on().await;
        s.maker.passes().await;
    }
    assert_eq!(s.maker.text("notes", "1.md").as_deref(), Some("waits"));
    assert_eq!(s.maker.shows_messages(), ["once it is dealt with"]);
    // Nobody was removed, so the shared channel stays, and what waited there.
    assert!(s.left(&waits).contains(&"a shared message"));
}

/// A device that has stopped keeps the change that waits (rule 9), across a
/// restart too: it takes no change until a person adds it again, and then it is
/// still there to be dealt with.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_stopped_device_keeps_the_change_that_waits() {
    let mut s = Removal::new().await;
    s.is_at_has(&in_a_later_form(&s.change())).await;
    s.behind.passes().await;
    let kept = |s: &Removal| cordelia_api::undealt::all(&s.behind.db()).unwrap().len();
    assert_eq!(kept(&s), 1);
    // Another change, made apart, lists the laptop nowhere.
    let without = s.maker.makes_change(&phrase(), &[&s.maker, &s.gone], &[]);
    let (laptop, now) = (&s.behind, s.behind.now());
    let became = shown(&laptop.db(), &laptop.state.identity, &without, now).unwrap();
    assert_eq!(became, Shown::NotListed);
    s.goes_on().await;
    assert_eq!(kept(&s), 1);
    s.behind.disconnects("has");
    s.starts_again();
    s.goes_on().await;
    assert_eq!(kept(&s), 1);
    assert!(s.behind.engine.leave().is_not_applied());
}

/// **The way out of a change that no version reads is a new recovery phrase**
/// (rule 9), and so it is where what was kept does not read: the laptop leaves
/// the phrase that the change is of, as `cordelia phrase` has it do, and goes on.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_new_phrase_ends_the_wait_for_a_change_that_no_version_reads() {
    for reads in [true, false] {
        let mut s = Removal::new().await;
        if reads {
            s.is_at_has(&in_a_later_form(&s.change())).await;
        } else {
            let kept = meta::PERSON_CHANGES_NOT_DEALT_WITH;
            meta::set(&s.behind.db(), kept, "[{}]").unwrap();
            s.starts_again();
        }
        s.goes_on().await;
        assert!(s.behind.engine.leave().is_not_applied(), "{reads}");
        let (laptop, now) = (&s.behind, s.behind.now());
        cordelia_api::leaving::forget(&laptop.db(), &laptop.state.identity, false, now).unwrap();
        laptop.makes_the_phrase(&Phrase::parse(OTHER_WORDS).unwrap());
        s.behind
            .clock
            .run_ahead(Duration::from_secs(WAKE_WAIT_SECS));
        s.goes_on().await;
        assert_eq!(s.cannot_go_on(), None, "{reads}");
        assert!(!s.behind.engine.leave().is_not_applied(), "{reads}");
        assert_eq!(cordelia_api::undealt::all(&s.behind.db()).unwrap(), []);
        for relay in ["lacks", "has"] {
            assert_eq!(s.behind.has_leave(relay), Ok(()), "{reads} {relay}");
        }
    }
}

/// **A push that is open, and not yet answered, is reset as the device comes to
/// know of a change that it has not dealt with** (rule 9; decision 2026-10-24
/// (removal), rule 5): of a channel of its own and of a shared one. A relay that
/// answers nothing would hold it open for the stream's ten seconds.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn an_open_push_is_reset_as_a_change_comes_to_wait() {
    for shared in [false, true] {
        let relay = StandIn::naming(&["relay", "heads"]).await;
        let (laptop, _, said) = one_with_a_shared_channel(&relay).await;
        match shared {
            true => {
                take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();
            }
            false => {
                laptop.writes("notes", "a.md", "waits");
            }
        }
        let engine = laptop.engine.clone();
        relay.script.lock().unwrap().hook = Some(Box::new(move |request| {
            if !matches!(request, WireMessage::EntryPush(_)) {
                return None;
            }
            let engine = engine.clone();
            std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(200));
                engine.leave().could_not_apply(true);
            });
            Some(Say::Nothing)
        }));
        let began = std::time::Instant::now();
        laptop.sends_as_asked().await;
        assert!(laptop.engine.leave().is_not_applied());
        assert!(
            began.elapsed() < Duration::from_secs(5),
            "shared: {shared}: {:?}",
            began.elapsed()
        );
    }
}

/// A laptop at `relay`, a stand-in, that holds "notes" and a shared channel, with
/// nothing to send; the shared channel's ID; and a message there that it has not
/// written yet.
async fn one_with_a_shared_channel(relay: &StandIn) -> (Device, [u8; 32], CheckedEntry) {
    relay.script.lock().unwrap().proves = true;
    let mut laptop = Device::new("laptop");
    laptop.makes_the_phrase(&phrase());
    laptop.syncs(true);
    laptop.holds("notes");
    laptop.connects_to("relay", relay.port, relay.key).await;
    laptop.knows_key_of("relay");
    let (channel, secret) = laptop.files_shared("review", &[relay.key]);
    laptop.writes_anew(&secret, 1);
    for _ in 0..3 {
        laptop.passes().await;
        laptop.sends().await;
    }
    let me = NodeIdentity::from_seed(*laptop.state.identity.seed()).unwrap();
    let said = Entry::from_wire(&shared_message(&me, &secret, 1)).unwrap();
    (laptop, channel, said.check().unwrap())
}

/// The mark comes between the moment a shared push is picked and the moment its
/// stream is open: nothing of it is sent (rule 9), the pass does not say that
/// nothing waited, and the timer's next pass sends it. The mark is set as the
/// store is asked what was sent there, at each of the times that a pass asks it.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_push_picked_before_a_change_came_is_not_sent() {
    use rusqlite::hooks::{AuthAction, AuthContext, Authorization};
    let mut held_after = 0;
    for nth in 1..=5 {
        let relay = StandIn::naming(&["relay", "heads"]).await;
        let (laptop, _, said) = one_with_a_shared_channel(&relay).await;
        take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();
        let pushes = || {
            let script = relay.script.lock().unwrap();
            let is_push =
                |(protocol, _): &&(Protocol, WireMessage)| *protocol == Protocol::EntryPush;
            script.seen.iter().filter(is_push).count()
        };
        let before = pushes();
        let engine = laptop.engine.clone();
        let left = AtomicU64::new(nth);
        laptop.db().flush_prepared_statement_cache();
        laptop
            .db()
            .authorizer(Some(move |context: AuthContext<'_>| {
                if let AuthAction::Read {
                    table_name: "shared_relay_sent",
                    column_name: "answer",
                } = context.action
                    && left.fetch_sub(1, Ordering::SeqCst) == 1
                {
                    engine.leave().could_not_apply(true);
                }
                Authorization::Allow
            }));
        laptop.sends_as_asked().await;
        laptop
            .db()
            .authorizer(None::<fn(AuthContext<'_>) -> Authorization>);
        if !laptop.engine.leave().is_not_applied() {
            continue;
        }
        held_after += 1;
        assert_eq!(
            pushes(),
            before,
            "at {nth}: nothing is sent once it is there"
        );
        laptop.sends().await;
        assert_eq!(pushes(), before + 1, "at {nth}: the next pass sends it");
    }
    assert!(held_after > 0, "the mark was never set");
}

/// The status says that the device sends nothing as soon as it does, and not
/// only as the pass that found it ends: here a turn at another relay goes on
/// for eight seconds in the same pass (decision 2026-12-24 (no clean break),
/// rule 9). Whoever sends a message meanwhile is refused, and the status says
/// why.
#[tokio::test(flavor = "multi_thread", worker_threads = 6)]
async fn a_status_says_a_hold_as_it_begins() {
    let (maker, mut behind) = (Device::new("desktop"), Device::new("laptop"));
    maker.makes_the_phrase(&phrase());
    maker.adds(&behind);
    behind.holds("notes");
    let (lacks, has) = (
        StandIn::naming(&["relay", "heads"]).await,
        StandIn::naming(&["relay", "heads"]).await,
    );
    lacks.script.lock().unwrap().proves = true;
    has.script.lock().unwrap().proves = true;
    behind.connects_to("lacks", lacks.port, lacks.key).await;
    behind.connects_to("has", has.port, has.key).await;
    behind.passes().await;
    behind.passes().await;
    let change = in_a_later_form(&maker.makes_change(&phrase(), &[&maker, &behind], &[]));
    has.says(
        Say::Answer(ShowAnswer::Other {
            rev: change.rev,
            id: change.id(),
        }),
        Say::Answer(ShowAnswer::Another(change.to_wire())),
    );
    lacks.script.lock().unwrap().hook = Some(Box::new(|request| match request {
        WireMessage::EntryPull(_) | WireMessage::ChannelProve(_) => {
            std::thread::sleep(Duration::from_secs(8));
            None
        }
        _ => None,
    }));
    let state = behind.state.clone();
    let watch = std::thread::spawn(move || {
        for _ in 0..1_500 {
            if state.own_channels.held_back().is_some() {
                let held = std::time::Instant::now();
                while state.own_channels.read().cannot_go_on.is_none() {
                    std::thread::sleep(Duration::from_millis(5));
                }
                return Some(held.elapsed());
            }
            std::thread::sleep(Duration::from_millis(5));
        }
        None
    });
    behind.passes().await;
    let late = watch.join().unwrap().expect("the device holds");
    assert!(late < Duration::from_secs(1), "said {late:?} after");
}

// ── One read transaction for each hold (decision 2026-12-26 (what was
//    found stands), rule 6) ──────────────────────────────────────────

/// The statements that ran on the connection which [`ran`] traces.
static RAN: Mutex<Vec<String>> = Mutex::new(Vec::new());

fn ran(sql: &str) {
    RAN.lock().unwrap().push(sql.trim_start().to_string());
}

/// **What one hold of the lock reads in one transaction, it only reads:** a
/// write there would end where an error has nobody to go to. Two devices of one
/// person and a relay, with a name, messages, a shared channel and something of
/// each kind to send and to take, make every kind of pass, and are asked each
/// thing that a status line asks. On both, each transaction that such a hold
/// begins holds reads alone, and there are many of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_hold_that_reads_in_one_transaction_writes() {
    use actix_web::test::{TestRequest, call_service, init_service};
    let relay = relay_started("relay", None);
    let (mut laptop, mut desktop) = (Device::new("laptop"), Device::new("desktop"));
    laptop.makes_the_phrase(&phrase());
    laptop.adds(&desktop);
    for device in [&mut laptop, &mut desktop] {
        device.syncs(true);
        device.holds("notes");
        device.says_it_syncs("notes");
        device.connects("relay", &relay).await;
        device.knows_key_of("relay");
    }
    let (_, secret) = laptop.files_shared("review", &[key_of(&relay)]);
    laptop.writes_anew(&secret, 1);
    let me = NodeIdentity::from_seed(*laptop.state.identity.seed()).unwrap();
    for device in [&laptop, &desktop] {
        device.db().trace(Some(ran));
    }
    for round in 1..=3 {
        laptop.writes("notes", "plan.md", &format!("the plan, {round}"));
        desktop.writes("notes", "other.md", &format!("something else, {round}"));
        laptop.writes_message(round, "notes", "for the other device");
        let said = Entry::from_wire(&shared_message(&me, &secret, round)).unwrap();
        let said = said.check().unwrap();
        take(&laptop.db(), &laptop.state.identity, &said, laptop.now()).unwrap();
        for device in [&laptop, &desktop] {
            device.passes().await;
            device.sends().await;
            device.sends_as_asked().await;
            let state = actix_web::web::Data::from(device.state.clone());
            let app = actix_web::App::new()
                .app_data(state)
                .configure(cordelia_api::configure_device_routes);
            let node = init_service(app).await;
            for asked in [
                TestRequest::get().uri("/api/v1/status"),
                TestRequest::post().uri("/api/v1/sync/status"),
                TestRequest::post().uri("/api/v1/devices/list"),
            ] {
                let asked = asked.set_json(serde_json::json!({})).to_request();
                assert!(call_service(&node, asked).await.status().is_success());
            }
        }
    }
    for device in [&laptop, &desktop] {
        device.db().trace(None);
    }
    assert_eq!(desktop.text("notes", "plan.md").unwrap(), "the plan, 3");
    let ran = RAN.lock().unwrap();
    let reads = ["SELECT", "WITH", "PRAGMA data_version"];
    let (mut within, mut holds, mut read) = (false, 0, 0);
    for sql in ran.iter() {
        match (sql.as_str(), within) {
            ("BEGIN", false) => within = true,
            ("COMMIT", true) => (within, holds) = (false, holds + 1),
            (sql, true) => {
                assert!(reads.iter().any(|by| sql.starts_with(by)), "{sql}");
                read += 1;
            }
            _ => {}
        }
    }
    assert!(!within, "one was not ended");
    assert!(
        holds > 300 && read > 3 * holds,
        "{holds} holds, {read} reads"
    );
}
