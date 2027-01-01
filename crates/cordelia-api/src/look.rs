//! One place to look (decision 2026-10-04 §8): what a device knows of its
//! person's devices, and what it says of itself.
//!
//! [`look`] reads it all from the device's database in one transaction,
//! with where the device stands at its relays as the node last said it:
//!
//! - where the device stands: it follows no phrase, has applied a
//!   statement, or cannot go on, and why (§4.3, §4.5, §5.2);
//! - every device of the statement it has applied, with whether each has
//!   written that it has applied it;
//! - every device added since, with who added it, and every record that
//!   is not counted, with why (§6);
//! - every key the statement removed;
//! - every key that the device counted before the statement and that is
//!   in neither of its lists, by its label and never by its key: a key is
//!   not offered to copy from a list (§6);
//! - every device that has said it left (§5.2);
//! - for each relay, whether it holds the latest change entry, and
//!   whether the device has heard from it since it woke (§4.6);
//! - the keys that a person typed at `cordelia accept`, and what became
//!   of each (§5.1);
//! - **the notices**: a device whose key signed what no version of Cordelia
//!   writes, a device added since the last change, a device that has left,
//!   and a key that is not in the last change, each shown until a person
//!   clears it on this device, at a terminal ([`clear`]).
//!
//! What it says is said in words here ([`Look::says`]), so that `cordelia
//! status`, `cordelia status --json` and `cordelia devices` say the same.
//!
//! Wherever a device is shown, the first four words of its key's
//! fingerprint are shown beside its label: a label is whatever the device
//! that added a key called it, and two keys can have one label (§6).
//!
//! The names that no device lists yet in the generation applied are here
//! too ([`crate::names::not_listed_yet`]), with whether each device says
//! that it has sent what it carried, and the files whose record a change
//! could not carry (§4.2, §7.3). What a device has still to send, by
//! name, is asked of what it keeps of each relay it reaches, and is the
//! caller's to add ([`crate::leaving::names_to_go`]).

use rusqlite::Connection;
use serde::Serialize;

use cordelia_core::protocol::{
    FALLBACK_PEER_KEYS, FALLBACK_PEERS, MAX_STATEMENT_NUMBER, PAIR_KEY_TYPED_SECS,
    REMOVAL_NOT_APPLIED_SHOWN_DAYS, STATEMENTS_LEFT_SAID_BELOW,
};
use cordelia_crypto::addition::SignedAddition;
use cordelia_crypto::bech32::{encode_channel_id, encode_public_key};
use cordelia_crypto::change_entry;
use cordelia_crypto::derive;
use cordelia_crypto::entry::Value;
use cordelia_crypto::fingerprint;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::reached::CarriedWord;
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::statement::Statement;
use cordelia_crypto::version;
use cordelia_storage::acts;
use cordelia_storage::entries;
use cordelia_storage::meta;
use cordelia_storage::person::{self as held_rows, KeptAddition, State};
use cordelia_storage::sync_state;

use crate::adding::within_its_hour;
use crate::leaving::{Among, among, left_name};
use crate::names;
use crate::person::{
    Counting, Held, NotCounted, PersonError, applied_name, applied_secret, followed_entry, held,
    in_one, reached_name, read_applied_word,
};
use crate::state::{
    AtRelays, CannotGoOn, Class, Holds, LacksFor, NoRoom, ReferenceBy, RefusedOf, Waits,
};

/// A device, as it is shown to a person: its key, the label it is known
/// by, and the first words of its key's fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Shown {
    /// The key, as a device's key is written.
    pub key: String,
    /// What the person calls it: the statement's label, or the label of
    /// the record that added it. Empty where the device knows none.
    pub label: String,
    /// The first four words of the key's fingerprint.
    pub words: String,
}

impl Shown {
    /// The key back, as it was written.
    fn key_of(shown: &Self) -> Result<[u8; 32], PersonError> {
        cordelia_crypto::bech32::decode_public_key(&shown.key)
            .map_err(|e| PersonError::Held(format!("a key shown: {e}")))
    }

    pub(crate) fn of(key: &[u8; 32], label: &str) -> Result<Self, PersonError> {
        Ok(Self {
            key: encode_public_key(key)?,
            label: label.to_string(),
            words: fingerprint::shown(key),
        })
    }

    /// The device in a sentence: its words and then its label, quoted, or
    /// its words alone where it has no label (decision 2026-10-04 §16).
    /// The label is whatever the device that added the key called it, and
    /// may hold brackets and words of the list: after the words, and in
    /// quotes, it cannot pass for the words of a fingerprint.
    pub fn named(&self) -> String {
        named_device(&self.label, &self.words)
    }
}

/// A device in a sentence, by the name you gave it, `label`, and the words
/// of its key's fingerprint, `words`, as [`Shown::named`] says it: a line
/// of the status names a device so wherever it names one (decision
/// 2026-11-11 (plain words), rule 4), whose name may be another's.
pub fn named_device(label: &str, words: &str) -> String {
    match label.is_empty() {
        true => format!("the device ({words})"),
        false => format!("({words}) {label:?}"),
    }
}

/// How many things a line names before it says how many more (decision
/// 2026-11-11 (plain words), rule 2).
pub const NAMED_IN_A_LINE: usize = 3;

/// Things that a line names, of `total`: the first few by name, then how
/// many more: "a", "a and b", "a, b and c", "a, b, c and 2 more". Where
/// it names none of them, `none` (one) or `several` (more).
pub fn named_few(names: &[String], total: usize, none: &str, several: &str) -> String {
    let total = total.max(names.len());
    let shown = &names[..names.len().min(NAMED_IN_A_LINE)];
    let more = total - shown.len();
    match (shown, more) {
        ([], 1) => none.to_string(),
        ([], _) => format!("{total} {several}"),
        (shown, 0) => joined(shown),
        (shown, more) => format!("{} and {more} more", shown.join(", ")),
    }
}

/// A device of the statement that this device has applied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Listed {
    #[serde(flatten)]
    pub device: Shown,
    pub this_device: bool,
    /// Whether the statement was made on it.
    pub maker: bool,
    /// The number of the statement that it says it has applied, in the
    /// personal channel of that statement's generation. `None` where this
    /// device holds no such word of it.
    pub applied: Option<u64>,
    /// Whether it says that it has sent what it carried when it applied
    /// the statement that this device has applied.
    pub sent: bool,
    /// Its carried word under that statement, where it is read (decision
    /// 2026-10-19 §4, rule 5): never beside `sent`.
    pub carried_word: Option<CarriedWordLook>,
    /// Whether it has said that it left.
    pub left: bool,
}

/// A device's carried word, as a look shows it (decision 2026-10-19 §4,
/// rules 4 to 6): what it carried is at the relays whose keys it names,
/// and more; it may still wait at `not_yet` other relays.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct CarriedWordLook {
    /// The relays' node keys, as a key is written, in the order of that
    /// device's configuration.
    pub keys: Vec<String>,
    /// How many more relays hold what it carried: 0 unless it names 8.
    pub more: u64,
    /// At how many relays that it is set up with what it carried may still
    /// wait.
    pub not_yet: u64,
}

impl CarriedWordLook {
    fn of(word: &CarriedWord) -> Result<Self, PersonError> {
        let keys = word.keys.iter().map(encode_public_key);
        Ok(Self {
            keys: keys.collect::<Result<_, _>>()?,
            more: word.more,
            not_yet: word.not_yet,
        })
    }
}

/// A device added since the statement, or a record that is not counted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AddedSince {
    #[serde(flatten)]
    pub device: Shown,
    pub this_device: bool,
    /// The device that added it.
    pub by: Shown,
    /// When its record says it was added, in seconds: the adder's word,
    /// which nothing checks.
    pub at: u64,
    /// When this device first saw that record, by its own clock (decision
    /// 2026-10-04 §6).
    pub first_seen: i64,
    /// Whether it counts.
    pub counted: bool,
    /// Why it does not, where it does not.
    pub why_not: Option<String>,
    pub applied: Option<u64>,
    /// As [`Listed::sent`].
    pub sent: bool,
    /// As [`Listed::carried_word`].
    pub carried_word: Option<CarriedWordLook>,
    pub left: bool,
}

/// A name that a device had listed in a generation this device left, and
/// that no device lists yet in the one it has applied (decision
/// 2026-10-04 §7.3, §8).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct NameNotListed {
    pub name: String,
    /// The devices that had listed it and that count now.
    pub by: Vec<Shown>,
    /// The keys that had listed it and that count no longer. A name that
    /// only such keys had listed is shown apart, as that.
    pub by_gone: Vec<Shown>,
    /// How many days it can still be brought in for: the secret of the
    /// generation that listed it is kept for 90 days from when the device
    /// left it.
    pub days_left: i64,
}

/// A file whose record in a folder was dropped when the device applied
/// the statement (decision 2026-10-04 §4.2): the name it syncs under, and
/// the file.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct NotCarried {
    pub name: String,
    pub file: String,
}

/// A key that the device counted before the statement and that is in
/// neither of its lists. It is shown by its label and the words of its
/// fingerprint: its key is asked for as that device prints it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LeftOutKey {
    pub label: String,
    pub words: String,
    /// The number of the statement that left it out.
    pub number: u64,
    /// Its key, as a key is written, where a recovery left it out
    /// without showing it (decision 2026-10-04 §9, step 3): a person was
    /// shown it nowhere else, and nothing was asked of it. `None` for a
    /// key that was shown.
    pub key: Option<String>,
}

/// A head that the device sets aside (decision 2026-10-24 (removal), rules
/// 1 and 11): its lists, when it was set aside, and, where it is not
/// clear, each removed key that it lists or hands its secret, with the
/// device on which a change that removed it was made, where the device
/// keeps one.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct SetAsideLook {
    #[serde(flatten)]
    pub lists: Lists,
    /// When it was set aside, in seconds, by this device's own clock.
    pub set_aside_at: i64,
    pub clear: bool,
    /// Each removed key that it lists.
    pub lists_removed: Vec<Shown>,
    /// What it is said with, in `cordelia devices` and a status.
    pub says: String,
}

/// A statement's two lists, as a device that can read it shows them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Lists {
    pub number: u64,
    /// The device it was made on.
    pub made_on: Shown,
    pub devices: Vec<Shown>,
    /// The keys it lists as removed: a statement lists them bare.
    pub removed: Vec<Shown>,
}

/// What a person is told until they clear it on this device.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Notice {
    /// What the notice is named by, in hex: what [`clear`] is given.
    pub id: String,
    /// `added`, `left`, `left_out` or `planted`.
    pub kind: &'static str,
    pub says: String,
    /// The device an `added` notice says was added, or a `planted` one is
    /// of: its key, the label it is known by here, and its words, for a line
    /// that names it (decision 2026-11-11 (plain words), rule 2). `None` for
    /// every other kind.
    pub device: Option<Shown>,
}

/// A key that a person typed at `cordelia accept`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Accepting {
    pub key: String,
    pub words: String,
    pub typed_at: i64,
    /// When its hour ends.
    pub until: i64,
    /// Whether a hand-over was taken with it.
    pub taken: bool,
    /// When it was taken, in seconds, by this device's clock: when this
    /// device joined, or was handed a change, by that key. A command
    /// says nothing against a device that it has not heard from for the
    /// first minutes after it (decision 2026-10-04 §8).
    pub taken_at: Option<i64>,
    /// Whether the node still asks for a hand-over with it.
    pub asking: bool,
    /// What became of the last hand-over that was read with it.
    pub said: Option<String>,
}

/// Where the device stands at one relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct AtRelayLook {
    pub relay: String,
    pub holds_latest: Option<bool>,
    pub heard_since_woke: bool,
    /// The relay's last refusal for room, in words.
    pub no_room: Option<String>,
    /// When that refusal was, in seconds, in UTC: a status counts it
    /// only while it is recent.
    pub no_room_at: Option<i64>,
    /// For how long the node has been connected to the relay, by its own
    /// clock, where it is: the node's route fills it in.
    pub connected_secs: Option<u64>,
    /// How many entries of this device's own the relay holds in another
    /// form.
    pub another_form: usize,
    /// Why this device refuses the change that the relay holds, where it
    /// does.
    pub refuses: Option<String>,
    /// Since when, in seconds, in UTC, this device has not read everything
    /// there to its end, though the relay is reached, once that has lasted
    /// fifteen minutes with nothing new from it (decision 2026-10-19 §4,
    /// rule 15).
    pub read_short_since: Option<i64>,
    /// The same, in words.
    pub read_short: Option<String>,
    /// Its node key, as a key is written, where the device knows one:
    /// what another device's carried word names it by (decision
    /// 2026-10-19, rule 6).
    pub key: Option<String>,
    /// Whether nothing that this device carried waits there, by its rows
    /// of what it sent, reached or not: given where its own carried word
    /// is read and the relay's key is known (decision 2026-10-19, rule 7).
    pub has_what_was_carried: Option<bool>,
    /// What the node knows of the relay's reach, and its class (decision
    /// 2026-10-19 §1): what the wait after a change reads, and never works
    /// out again.
    pub reach: ReachLook,
}

/// What the node knows of a relay's reach, as a look shows it (decision
/// 2026-10-19 §1): each relay's class, put by the node's own function,
/// and what the lines of the wait after a change say of it. Each time is
/// by the time of day, in seconds.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, serde::Deserialize)]
pub struct ReachLook {
    /// The change entry that the rest is about, by its ID in hex, as
    /// `Look::latest` names one: none before the node's pass has found the
    /// kept entry. The wait after a change reads nothing else of a relay
    /// whose reach is about another entry (decision 2026-10-19 §4, rule 8).
    pub about: Option<String>,
    /// Its class, where it is in one.
    pub class: Option<Class>,
    /// Whether it holds the change entry that the device keeps.
    pub holds: Holds,
    /// Whether it is reached.
    pub reached: bool,
    /// Since when it is out of reach, where it is.
    pub out_of_reach_since: Option<i64>,
    /// Its reference: the latest of the node's start, a sleep, the change
    /// of the kept entry, and the moment it was last reached.
    pub reference: i64,
    /// Which of those moments its reference is: what `<since>` says it is
    /// since (decision 2026-10-24, rule 6). Nothing decides by it.
    #[serde(default)]
    pub reference_by: ReferenceBy,
    /// When it was last reached, where it was since the node started.
    pub last_reached: Option<i64>,
    /// Since when it has lacked the change, with every show answered on it
    /// since saying so, where it is reached and lacks it: what the wait
    /// after a change counts the minutes of a refusal from (decision
    /// 2026-10-24, rule 4).
    #[serde(default)]
    pub refused_since: Option<i64>,
    /// What waits there, where it is reached.
    pub waits: Option<Waits>,
    /// Since when it has refused what waits there, where it does.
    pub refusing_waits_since: Option<i64>,
    /// Its last refusal for room, where it made one: of the change, or of
    /// a channel of the device's own.
    pub no_room: Option<NoRoom>,
    /// When it gave its latest answer about the kept entry, where it gave
    /// one: what `cordelia devices` says it said that it holds the change
    /// at (decision 2026-10-19 §5, D5).
    #[serde(default)]
    pub answered_at: Option<i64>,
    /// For how long it has lacked the change, in seconds, by the node's
    /// own clock, where it lacks it: what the status line counts
    /// (decision 2026-10-19, rule 11).
    #[serde(default)]
    pub lacking_secs: Option<u64>,
    /// Why it lacks the change, by its latest answer that said so (§5,
    /// S8).
    pub lacks_for: Option<LacksFor>,
}

/// Everything `cordelia devices` and `cordelia status` say of a device and
/// its person.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Look {
    /// This device's key.
    pub this_device: String,
    /// `no_phrase`, `applied`, `fork`, `removed`, `not_listed` or
    /// `not_opened`.
    pub state: &'static str,
    /// `no_phrase`, `alone`, `several` or `stopped`.
    pub among: &'static str,
    /// How many other devices it is with, where it is one of several.
    pub others: usize,
    /// Whether this device may add another.
    pub may_add: bool,
    /// The number of the statement applied.
    pub change: Option<u64>,
    /// When this device applied it, in seconds, by its own clock, where
    /// it left a generation for it and still keeps that generation's
    /// secret: when it left. `None` on a device that has left none.
    pub applied_at: Option<i64>,
    /// Whether that statement removed a key that the statement which
    /// this device held before it did not, as the device found it when
    /// it applied the statement (decision 2026-10-04 §10.1). A renewal
    /// removes nobody, though it lists every key removed so far.
    pub removed_a_key: bool,
    /// What the change entry of that statement is named by, in hex: the
    /// latest that the device keeps. A command that made a change, and
    /// lost the node's answer, learns by it whether the node made it
    /// (§16).
    pub latest: Option<String>,
    /// The moves this device made (decision 2026-10-24 (removal), rule
    /// 9), the latest last: each the change entry it left, as `latest`
    /// names one, and what a command that waits after that change says. A
    /// command that made a change learns by it that the device moved from
    /// it, whatever its number.
    pub moved: Vec<crate::person::MovedFrom>,
    /// The first words of the fingerprint of the key of the phrase that
    /// the device follows: what a person tells one phrase from another
    /// by.
    pub phrase_words: Option<String>,
    /// How many more statements the phrase can make, once fewer than 16
    /// are left.
    pub statements_left: Option<u64>,
    pub devices: Vec<Listed>,
    pub added: Vec<AddedSince>,
    pub removed: Vec<Shown>,
    /// Of `removed`, the keys that the statement applied removed and the
    /// one this device held before it did not: those `removed_a_key` says
    /// there are, for a line that names them (decision 2026-11-11 (plain
    /// words), rule 2). Empty where it removed none, or where this device
    /// applied it before it kept which (a value `1` of an earlier version).
    pub newly_removed: Vec<Shown>,
    pub left_out: Vec<LeftOutKey>,
    /// The first head the device sets aside, as `cordelia settle` joins
    /// it: the highest number (decision 2026-10-24 (removal), rule 1).
    pub apart: Option<Lists>,
    /// Each head the device sets aside, the highest number first (rules 1
    /// and 11).
    pub set_aside: Vec<SetAsideLook>,
    pub relays: Vec<AtRelayLook>,
    pub accepting: Vec<Accepting>,
    pub notices: Vec<Notice>,
    /// The names that no device lists yet in the generation applied, in
    /// order of name.
    pub names_not_listed: Vec<NameNotListed>,
    /// How many words of the personal channel, and names noted from a
    /// generation that was left, are no names as this version would map
    /// one (decision 2026-10-04 §16): they are counted, and never shown.
    pub names_not_shown: usize,
    /// The files whose record could not be carried when the device
    /// applied the statement, as it noted them then.
    pub not_carried: Vec<NotCarried>,
    /// How many edits a carry set aside (decision 2026-10-24 (removal),
    /// rule 7), said for seven days from the last: each is in local
    /// history alone, where it was on.
    pub edits_set_aside: u64,
    /// Why the device cannot go on, where it cannot.
    pub cannot_go_on: Option<String>,
    /// It cannot go on since a relay handed it a change that this version
    /// cannot read (decision 2026-12-24 (no clean break), rule 9).
    pub change_not_read: bool,
    /// It cannot go on since its store takes no write (the same rule).
    pub takes_no_write: bool,
    /// A few words for a line of status, where there is something to
    /// say.
    pub short: Option<String>,
    /// What a status says, a sentence each.
    pub says: Vec<String>,
    /// Whether the node's next whole pass would write that this device
    /// has sent what it carried, or its carried word, by their own
    /// conditions (decision 2026-10-19 §4, rule 8): the wait after a
    /// change reads it, and never works the conditions out itself.
    pub word_to_come: bool,
    /// When the device last woke, by the time of day, in seconds: where it
    /// reaches no relay, since when it has reached none (decision
    /// 2026-10-19 §5, D2 and T1).
    pub woke_at: Option<i64>,
    /// The later of when this device came to keep the change entry it
    /// keeps and when this version first started on its database, in
    /// seconds: a relay not known to hold the latest change is amber for
    /// seven days from it (decision 2026-10-19, rule 11).
    pub relays_known_since: Option<i64>,
    /// What the removal that this device applied last made anew of the
    /// shared channels, a line each (decision 2026-10-10 §3.5): what
    /// `remove-device` says among the lines of its end. The node's route
    /// fills it in: it knows what the relays refused.
    pub shared_made_anew: Vec<String>,
    /// Whether a relay that the node is connected to may still answer the
    /// first push of one of those resets: the node's route fills it in.
    pub shared_offers_wait: bool,
    /// The shared channels, by name, that wait for a reset here after a
    /// removal or a recovery.
    pub shared_not_reset: Vec<String>,
    /// Whether this device stands on a change of an old layout, as a
    /// device of the version before left it: it is red until the person
    /// renews (decision 2026-12-16 (post-quantum seals), rule 12).
    pub finish_update: bool,
    /// The person's other devices whose ML-KEM key this device does not
    /// hold: each has not updated yet, and nothing is sealed to it
    /// (decision 2026-12-16 (post-quantum seals), rule 9). Those of the
    /// statement, and those added since that count, but any that said it
    /// left.
    pub not_updated: Vec<Shown>,
}

impl Look {
    /// The keys of the devices that have said that they left (decision
    /// 2026-10-04 §5.2, §7.1): of the statement's, and of those added
    /// since. A command that makes a change asks about each.
    pub fn said_left(&self) -> Vec<&str> {
        let listed = self.devices.iter().filter(|device| device.left);
        let added = self.added.iter().filter(|device| device.left);
        listed
            .map(|device| device.device.key.as_str())
            .chain(added.map(|device| device.device.key.as_str()))
            .collect()
    }
}

/// The second and third ways on for a machine that follows no phrase
/// (decision 2026-10-04 §5.1, §9), each on a line of its own: it is
/// added from a machine that has the phrase; or, where every device that
/// has the phrase is lost, a person recovers here with it. **No new
/// phrase is made first there:** `cordelia recover` refuses a machine
/// that follows a phrase.
macro_rules! add_or_recover {
    () => {
        "  - If another machine is under the recovery phrase, add this machine from it. Run \
         `cordelia add-device` there. Then run `cordelia accept` here.\n  - If you lost every \
         device under the recovery phrase, recover here with it. Run `cordelia recover`. Do not \
         make a new recovery phrase first."
    };
}

/// The three ways on for a machine that follows no phrase, as a new
/// install says them ([`WAYS_ON`]).
macro_rules! ways_on {
    () => {
        concat!(
            "  - If this is your first machine, make a recovery phrase here. Run `cordelia \
             phrase`.\n",
            add_or_recover!()
        )
    };
}

/// The three ways on for a machine that follows no phrase, in the order
/// in which they are always said (decision 2026-10-04 §5.2, §5.1, §9),
/// each on a line of its own: a phrase is made here, on a person's first
/// machine; the machine is added from one that has the phrase; or a
/// person who has lost every device recovers here.
pub const WAYS_ON: &str = ways_on!();

/// What the statement of a device that follows no phrase says of itself
/// (decision 2026-10-04 §5.2): that it has none, and then the three ways
/// on ([`WAYS_ON`]).
pub const NO_PHRASE: &str = concat!(
    "no recovery phrase yet. Memory stays on this machine.\n",
    ways_on!()
);

/// What is said in a few words of a device that follows no phrase
/// (decision 2026-10-04 §5.2; decision 2026-11-10 (older kind), rule 9).
pub const NO_PHRASE_YET: &str = "no recovery phrase yet";

/// Look at what this device holds of its person, at `now` (see the
/// module's documentation). `at_relays` is where it stands at its relays,
/// as the node last said it.
pub fn look(
    conn: &Connection,
    identity: &NodeIdentity,
    at_relays: &AtRelays,
    now: i64,
) -> Result<Look, PersonError> {
    in_one(conn, || {
        let own = identity.public_key();
        let mut look = Look {
            this_device: encode_public_key(&own)?,
            state: "no_phrase",
            among: "no_phrase",
            others: 0,
            may_add: false,
            change: None,
            applied_at: None,
            removed_a_key: false,
            latest: None,
            moved: Vec::new(),
            phrase_words: None,
            statements_left: None,
            devices: Vec::new(),
            added: Vec::new(),
            removed: Vec::new(),
            newly_removed: Vec::new(),
            left_out: Vec::new(),
            apart: None,
            set_aside: Vec::new(),
            relays: relays(at_relays),
            accepting: accepting(conn, now)?,
            notices: Vec::new(),
            names_not_listed: Vec::new(),
            names_not_shown: 0,
            not_carried: Vec::new(),
            edits_set_aside: 0,
            cannot_go_on: None,
            change_not_read: false,
            takes_no_write: false,
            short: None,
            says: Vec::new(),
            word_to_come: at_relays.word_to_come,
            woke_at: at_relays.woke_at,
            relays_known_since: relays_known_since(conn, now)?,
            shared_made_anew: Vec::new(),
            shared_offers_wait: false,
            shared_not_reset: Vec::new(),
            finish_update: false,
            not_updated: Vec::new(),
        };
        match held(conn)? {
            None => {
                look.short = Some(NO_PHRASE_YET.into());
                // Where it stands, and then each way on, on a line of
                // its own: a status prints what is said a line each.
                look.says.extend(NO_PHRASE.lines().map(str::to_string));
            }
            Some(held) => {
                of_its_person(conn, identity, &held, at_relays, &mut look)?;
                of_its_names(conn, &held, now, &mut look)?;
                what_was_carried_at(conn, identity, at_relays, &mut look)?;
            }
        }
        for notice in &look.notices {
            look.says.push(notice.says.clone());
        }
        // A relay says nothing to a device that follows no phrase: it has
        // nothing to show one.
        if look.state != "no_phrase" {
            for relay in &look.relays {
                look.says
                    .extend(relay.says(look.woke_at, look.latest.as_deref(), now));
            }
        }
        // What became of a key that was taken is said only while it is
        // so (decision 2026-10-04 §5.1): a device that was removed since,
        // or is in no list of the last change, has joined nobody. The key
        // is kept, and is still listed with what became of it.
        let stopped = matches!(look.state, "removed" | "not_listed");
        for typed in &look.accepting {
            if !(typed.taken && stopped) {
                look.says.push(typed.says());
            }
        }
        Ok(look)
    })
}

/// What a device that follows a phrase holds of its person.
fn of_its_person(
    conn: &Connection,
    identity: &NodeIdentity,
    held: &Held,
    at_relays: &AtRelays,
    look: &mut Look,
) -> Result<(), PersonError> {
    let own = identity.public_key();
    let statement = &held.statement.statement;
    let kept = held_rows::additions(conn)?;
    let counting = crate::person::counting(conn, statement, &kept)?;
    let reader = Reader::of(conn, statement, &kept)?;
    // A device that stands applied under a change that is not clear is
    // closed (decision 2026-10-24 (removal), rules 3 and 10).
    let closed = held.state == State::Applied && !crate::person::follows_a_clear_change(conn)?;

    look.state = match held.state {
        State::Applied if closed => "closed",
        State::Applied => "applied",
        State::Fork => "fork",
        State::Removed => "removed",
        State::NotListed => "not_listed",
        State::NotOpened => "not_opened",
    };
    (look.among, look.others) = match among(conn, identity)? {
        Among::NoPhrase => ("no_phrase", 0),
        Among::Alone => ("alone", 0),
        Among::Several(others) => ("several", others),
        Among::Stopped(_) => ("stopped", 0),
    };
    look.may_add = held.state == State::Applied && !closed && counting.may_add(&own);
    look.change = Some(statement.number);
    // It left the generation before when it applied this one.
    let left = held_rows::secrets(conn)?;
    look.applied_at = left.iter().filter_map(|secret| secret.left_at).max();
    let removed_a_key = meta::get(conn, meta::PERSON_REMOVED_A_KEY)?;
    look.removed_a_key = removed_a_key.is_some();
    let newly: Vec<String> = removed_a_key
        .and_then(|keys| serde_json::from_str(&keys).ok())
        .unwrap_or_default();
    look.latest = Some(hex::encode(followed_entry(conn)?.id()));
    look.moved = crate::person::moves_made(conn)?;
    look.phrase_words = Some(fingerprint::shown(&held.following.phrase_key));
    look.statements_left = statements_left(statement.number);

    // A word "left" that was kept across a statement counts as the word
    // in this generation's personal channel does (§7.1).
    let kept_left: Vec<[u8; 32]> = acts::left_words(conn)?
        .iter()
        .map(|word| word.key)
        .collect();
    for device in &statement.devices {
        look.devices.push(Listed {
            device: Shown::of(&device.key, &device.label)?,
            this_device: device.key == own,
            maker: device.key == statement.maker,
            applied: reader.applied(conn, &device.key)?,
            sent: reader.sent(conn, &device.key)?,
            carried_word: reader.carried_word(conn, &device.key, &counting)?,
            left: reader.left(conn, &device.key)?.is_some() || kept_left.contains(&device.key),
        });
    }
    // A statement lists a removed key bare: it is shown by what this
    // device called it, where it knew it by a label.
    let labels = removed_labels(conn)?;
    for key in &statement.removed {
        let label = labels.iter().find(|(known, _)| known == key);
        let shown = Shown::of(key, label.map_or("", |(_, label)| label))?;
        if newly.contains(&hex::encode(key)) {
            look.newly_removed.push(shown.clone());
        }
        look.removed.push(shown);
    }

    // Those added since: for each key that the statement does not list,
    // the record it counts by, or the first that the device saw of it.
    let mut seen: Vec<[u8; 32]> = Vec::new();
    for record in &kept {
        if statement.lists(&record.key) || seen.contains(&record.key) {
            continue;
        }
        seen.push(record.key);
        let of_the_key = kept.iter().filter(|other| other.key == record.key);
        let shown = of_the_key
            .clone()
            .find(|other| other.counted)
            .unwrap_or(record);
        let read = SignedAddition::from_bytes(&shown.record)?.addition;
        let why_not = match shown.counted {
            true => None,
            false => counting
                .why_not(&shown.key, &shown.adder)
                .map(|why| not_counted(why).to_string()),
        };
        look.added.push(AddedSince {
            device: Shown::of(&shown.key, &read.device.label)?,
            this_device: shown.key == own,
            by: Shown::of(&shown.adder, &reader.label(&shown.adder))?,
            at: read.at,
            first_seen: shown.seen_at,
            counted: shown.counted,
            why_not,
            applied: reader.applied(conn, &shown.key)?,
            sent: reader.sent(conn, &shown.key)?,
            carried_word: reader.carried_word(conn, &shown.key, &counting)?,
            left: reader.left(conn, &shown.key)?.is_some(),
        });
    }

    // Where the update stands (decision 2026-12-16 (post-quantum seals),
    // rules 9 and 12): this device on a change of an old layout, and each
    // other device of the person's that has no new key here yet.
    look.finish_update =
        crate::person::stands_on(conn)? == cordelia_crypto::change_entry::StandsOn::Old;
    let listed = look
        .devices
        .iter()
        .filter(|device| !device.left)
        .map(|device| (&device.device, device.this_device));
    let added = look
        .added
        .iter()
        .filter(|device| device.counted && !device.left)
        .map(|device| (&device.device, device.this_device));
    let mut not_updated = Vec::new();
    for (device, this_device) in listed.chain(added) {
        if !this_device && crate::kem::held(conn, &Shown::key_of(device)?)?.is_none() {
            not_updated.push(device.clone());
        }
    }
    look.not_updated = not_updated;

    let never_shown = not_shown(conn)?;
    for shown in acts::left_out(conn)? {
        // One whose notice a person cleared is shown no more.
        if shown.cleared_at.is_some() {
            continue;
        }
        let key = match never_shown.contains(&shown.key) {
            true => Some(Shown::of(&shown.key, "")?.key),
            false => None,
        };
        look.left_out.push(LeftOutKey {
            label: shown.label,
            words: fingerprint::shown(&shown.key),
            number: shown.number,
            key,
        });
    }

    look.notices = notices(conn, identity, statement, &kept, &reader)?;
    look.shared_not_reset = crate::shared_anew::not_reset_yet(conn)?;

    // Why it cannot go on. A device whose own key is among those it knows
    // to be removed, applied or in a fork, was removed: no change that
    // lists it is clear, and its way on is a new key (decision 2026-10-24
    // (removal), rules 2 and 4), not a change made here.
    let removed_as_known = counting.is_removed(&own);
    // Each head set aside, with its lists, and what it is said with (rules
    // 1 and 11).
    look.set_aside = set_aside(conn, identity, held)?;
    look.apart = look.set_aside.first().map(|head| head.lists.clone());
    let no_write = match &at_relays.cannot_go_on {
        Some(CannotGoOn::TakesNoWrite { why }) => Some(why),
        _ => None,
    };
    let why = match held.state {
        State::Applied | State::Fork if removed_as_known => {
            look.short = Some(REMOVED_AS_KNOWN_SHORT.into());
            look.says.push(REMOVED_AS_KNOWN_WHY.into());
            look.cannot_go_on = Some(REMOVED_AS_KNOWN_WHY.into());
            return Ok(());
        }
        // A closed one too: what it would do next needs room as well (decision
        // 2026-12-25 (full disk), rule 3).
        State::Applied | State::Fork if no_write.is_some() => {
            look.takes_no_write = true;
            no_write.map(|why| {
                format!(
                    "this device cannot write to its disk ({why}). So it could not keep a change \
                     that removes a device, and it sends and receives nothing. Make room on the \
                     disk, and see that Cordelia can write there. It tries again at each pass"
                )
            })
        }
        State::Applied if closed => {
            look.short = Some(CLOSED_SHORT.into());
            look.says.push(CLOSED_WHY.into());
            look.cannot_go_on = Some(CLOSED_WHY.into());
            return Ok(());
        }
        State::Applied => match &at_relays.cannot_go_on {
            Some(CannotGoOn::NotApplied { relay, why }) => Some(format!(
                "this device cannot use a change to your devices that {relay} sent ({why}). \
                 Until it can, it sends and receives nothing. It tries again at each pass"
            )),
            Some(CannotGoOn::NotRead { relay }) => {
                look.change_not_read = true;
                Some(format!(
                    "this version cannot read a change to your devices that {relay} sent. A \
                     later version made that change, and it can remove a device. Until this \
                     device reads it, it sends and receives nothing. What it writes meanwhile \
                     is kept, and goes then. Update Cordelia on this device, to the version \
                     that your other devices run. If that does not change this, make a new \
                     recovery phrase on one device with `cordelia phrase`. Then add your other \
                     devices there"
                ))
            }
            // A device that follows a clear change goes on with any head
            // set aside, and says each (rule 11).
            _ => {
                for head in &look.set_aside {
                    look.says.push(head.says.clone());
                }
                if !look.set_aside.is_empty() {
                    look.short = Some(SET_ASIDE_SHORT.into());
                }
                None
            }
        },
        State::Removed => Some(
            "this device was removed from your devices. To use it again, run `cordelia init \
             --new-key`. Then add it as a new device"
                .into(),
        ),
        State::NotListed => Some(format!(
            "this device is not in a change made on {}. If it is yours, add it again from a \
             device that is in that change",
            made_on(conn, held)?
        )),
        State::NotOpened => Some(format!(
            "this device could not open a change made on {}. Add this device again from a device \
             that has that change",
            made_on(conn, held)?
        )),
        // Closed with no head set aside: what it knows of removals grew
        // with no change kept, and its way on is a change made here
        // (decision 2026-10-24 (removal), rule 10).
        State::Fork if look.set_aside.is_empty() => {
            look.short = Some(CLOSED_SHORT.into());
            look.says.push(CLOSED_WHY.into());
            look.cannot_go_on = Some(CLOSED_WHY.into());
            return Ok(());
        }
        State::Fork => {
            for head in &look.set_aside {
                look.says.push(head.says.clone());
            }
            Some(CLOSED_BY_HEADS_WHY.into())
        }
    };
    if let Some(why) = &why {
        let short = match (look.takes_no_write, look.change_not_read) {
            (true, _) => "this device cannot write to its disk",
            (_, true) => "this version cannot read a change to your devices",
            _ => short_why(held.state),
        };
        look.short = Some(short.into());
        look.says.push(why.clone());
    }
    look.cannot_go_on = why;
    Ok(())
}

/// Why a device closed among heads set aside cannot go on (decision
/// 2026-10-24 (removal), rule 10): said in red, with the lists of each
/// head.
pub const CLOSED_BY_HEADS_WHY: &str = "two changes to your devices were made separately, and \
                                       neither knew of the other. A device that you removed has \
                                       the secret of each change that includes this device. To \
                                       go on, run `cordelia settle` here. It asks for your \
                                       recovery phrase";

/// What a status says, in a few words, of a device that follows a clear
/// change and sets a head aside (decision 2026-10-24 (removal), rule 11).
pub const SET_ASIDE_SHORT: &str = "a change to your devices was made separately, and put aside";

/// Why a closed device cannot go on, in a few words (decision 2026-10-24
/// (removal), rule 10): what `cordelia devices` says first, and what a
/// command that a closed device refuses says.
pub const CLOSED_SHORT: &str = "a device you removed still has the secret this device uses";

/// Why a closed device that keeps no change made apart cannot go on, and
/// the way on (decision 2026-10-24 (removal), rules 3, 4 and 10): a change
/// made here with the phrase, which lists no removed device.
pub const CLOSED_WHY: &str = "a device that you removed still has the secret that this device \
                              uses. So this device sends and receives nothing, and keeps new \
                              edits in its folders. To go on, run `cordelia renew` here. It asks \
                              for your recovery phrase";

/// Why a device whose own key is among those it knows to be removed
/// cannot go on, in a few words (decision 2026-10-24 (removal), rule 2).
pub const REMOVED_AS_KNOWN_SHORT: &str = "this device was removed";

/// Why a device whose own key is among those it knows to be removed
/// cannot go on, and the way on: a change of the phrase that it has seen
/// removes it, on this branch or on one made apart, and no change that
/// lists it is clear. Its way on is a new key.
pub const REMOVED_AS_KNOWN_WHY: &str = "this device was removed from your devices, so it writes, \
                                        sends and receives nothing in your own channels. To use \
                                        it again, run `cordelia init --new-key`. Then add it as \
                                        a new device";

/// Why a device in `state` cannot go on, in a few words: what `cordelia
/// devices` says first, and what a command that the state refuses says.
pub fn short_why(state: State) -> &'static str {
    match state {
        State::Removed => "this device was removed",
        State::NotListed => "this device is not in the last change to your devices",
        State::NotOpened => "a change to your devices could not be opened here",
        State::Fork => {
            "two changes to your devices were made separately, and neither knew of the other"
        }
        State::Applied => "a change to your devices could not be used here",
    }
}

/// What is said of a relay that this device cannot use since the two speak no
/// version of the protocol that both know (decision 2026-12-24 (no clean
/// break), rule 8), called `relay`. It says no more of which is the older:
/// what a relay answers does not say so. `own` says that it is a relay of the
/// person's, or of someone they know, and not one that comes with Cordelia:
/// then the update can be the relay's.
pub fn versions_apart(relay: &str, own: bool) -> String {
    let or_there = if own { ", or on the relay" } else { "" };
    format!(
        "{relay} and this device run versions that do not work together. Update Cordelia on this \
         device{or_there}."
    )
}

/// Whether the relay dialled at `host`, whose key is `key` as a key is
/// written, is not one of those that come with Cordelia.
pub fn is_an_own_relay(host: &str, key: Option<&str>) -> bool {
    use cordelia_core::protocol::{FALLBACK_PEER_KEYS, FALLBACK_PEERS};
    !FALLBACK_PEERS.contains(&host) && !key.is_some_and(|key| FALLBACK_PEER_KEYS.contains(&key))
}

/// What is said of the things that a device lists as names and that are
/// no names as this version would map one (decision 2026-10-04 §16):
/// their number, and nothing of what they hold.
pub fn names_not_shown(how_many: usize) -> String {
    format!(
        "{} that cannot be shown {} listed by a device. What {} called is not a valid name for \
         this version",
        counted(how_many, "name"),
        if how_many == 1 { "is" } else { "are" },
        if how_many == 1 { "it is" } else { "they are" },
    )
}

/// What a device that follows a phrase holds of the names of its person
/// that are not all in the generation it has applied (decision 2026-10-04
/// §4.2, §7.3, §8): the names that no device lists there yet, and the
/// files whose record could not be carried. A device that has stopped
/// says nothing of either: it is in no generation to bring a name into.
fn of_its_names(
    conn: &Connection,
    held: &Held,
    now: i64,
    look: &mut Look,
) -> Result<(), PersonError> {
    if held.state != State::Applied {
        return Ok(());
    }
    let statement = &held.statement.statement;
    let kept = held_rows::additions(conn)?;
    let reader = Reader::of(conn, statement, &kept)?;
    let shown = |keys: &[[u8; 32]]| -> Result<Vec<Shown>, PersonError> {
        keys.iter()
            .map(|key| Shown::of(key, &reader.label(key)))
            .collect()
    };
    for name in names::not_listed_yet(conn)? {
        look.names_not_listed.push(NameNotListed {
            by: shown(&name.by)?,
            by_gone: shown(&name.by_gone)?,
            days_left: (name.until.saturating_sub(now) / (24 * 60 * 60)).max(0),
            name: name.name,
        });
    }
    look.not_carried = not_carried(conn)?;
    // What a device listed that is no name: said as a number, and not
    // shown.
    let not_names: usize = names::not_names(conn)?.iter().map(|(_, words)| words).sum();
    look.names_not_shown = not_names + names::not_names_before(conn)?;
    if look.names_not_shown > 0 {
        look.says.push(names_not_shown(look.names_not_shown));
    }

    let (ours, gone): (Vec<&NameNotListed>, Vec<&NameNotListed>) = look
        .names_not_listed
        .iter()
        .partition(|name| !name.by.is_empty());
    let named = |names: &[&NameNotListed]| {
        let each: Vec<&str> = names.iter().map(|name| name.name.as_str()).collect();
        each.join(", ")
    };
    let days = |names: &[&NameNotListed]| names.iter().map(|name| name.days_left).min();
    if let Some(days) = days(&ours) {
        look.says.push(format!(
            "{} that your devices synced before the last change to your devices {} synced by no \
             device yet: {}. {} back when a device that synced {} is up to date. If no device \
             will be, bring {} back from the relays within {days} more day{}. Run cordelia sync \
             carry <name>",
            counted(ours.len(), "name"),
            if ours.len() == 1 { "is" } else { "are" },
            named(&ours),
            if ours.len() == 1 {
                "It comes"
            } else {
                "They come"
            },
            if ours.len() == 1 { "it" } else { "them" },
            if ours.len() == 1 { "it" } else { "them" },
            if days == 1 { "" } else { "s" },
        ));
    }
    if let Some(days) = days(&gone) {
        look.says.push(format!(
            "{} that only a device which no longer counts had synced {} listed by no device: {}. \
             {} behind, and can still be copied in for {days} day{}",
            counted(gone.len(), "name"),
            if gone.len() == 1 { "is" } else { "are" },
            named(&gone),
            if gone.len() == 1 {
                "It stays"
            } else {
                "They stay"
            },
            if days == 1 { "" } else { "s" },
        ));
    }
    // What a carry left out of the folders (decision 2026-10-24 (removal),
    // rule 7): said for as long as a removal not yet applied is.
    // `cordelia restore` puts none of it back (the review of the whole
    // build, its H1).
    if let Some(noted) = edits_set_aside(conn)?
        && now.saturating_sub(noted.at) < i64::from(REMOVAL_NOT_APPLIED_SHOWN_DAYS) * 24 * 60 * 60
    {
        look.edits_set_aside = noted.edits;
        look.says.push(set_aside_line(&noted));
    }
    if !look.not_carried.is_empty() {
        let each: Vec<String> = look
            .not_carried
            .iter()
            .map(|file| format!("{} in {}", name_shown(&file.file), file.name))
            .collect();
        look.says.push(format!(
            "this device could not read what it knew of {} at the last change to your devices. \
             These files were not copied over: {}. Each will sync as a new file",
            counted(each.len(), "file"),
            each.join(", ")
        ));
    }
    Ok(())
}

/// A file's name as far as it is put in a line that is shown (decision
/// 2026-10-04 §16): its first characters, and a mark where it was cut.
/// Another device may have written the name, at any length. (What a
/// command prints of it, it prints with control characters shown as
/// escapes.)
pub fn name_shown(name: &str) -> String {
    use cordelia_core::protocol::FILE_NAME_SHOWN_CHARS;
    let mut shown: String = name.chars().take(FILE_NAME_SHOWN_CHARS).collect();
    if shown.len() < name.len() {
        shown.push_str("...");
    }
    shown
}

/// A count with its noun: `1 name`, `3 names`.
fn counted(n: usize, noun: &str) -> String {
    match n {
        1 => format!("1 {noun}"),
        n => format!("{n} {noun}s"),
    }
}

/// What is noted of the edits a carry set aside ([`note_set_aside`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SetAsideNoted {
    /// How many.
    edits: u64,
    /// When the last was, in seconds.
    at: i64,
    /// How many of them were not kept: local history was off.
    gone: u64,
}

/// How many edits a carry set aside, when the last was, and how many were
/// not kept ([`note_set_aside`]).
fn edits_set_aside(conn: &Connection) -> Result<Option<SetAsideNoted>, PersonError> {
    Ok(
        meta::get(conn, meta::PERSON_EDITS_SET_ASIDE)?.and_then(|noted| {
            let mut parts = noted.split(' ');
            let edits = parts.next()?.parse().ok()?;
            let at = parts.next()?.parse().ok()?;
            let gone = parts.next().and_then(|gone| gone.parse().ok()).unwrap_or(0);
            Some(SetAsideNoted { edits, at, gone })
        }),
    )
}

/// Count `edits` more that a carry set aside, the last at `now` (decision
/// 2026-10-24 (removal), rule 7): the sync adapter counts each file whose
/// text it put in local history alone. `kept` says whether local history
/// kept the text: where it is off, nothing is kept, and the status says so
/// (the review of the whole build, its L1).
pub fn note_set_aside(
    conn: &Connection,
    edits: u64,
    now: i64,
    kept: bool,
) -> Result<(), PersonError> {
    let had = edits_set_aside(conn)?.unwrap_or(SetAsideNoted {
        edits: 0,
        at: now,
        gone: 0,
    });
    let gone = match kept {
        true => had.gone,
        false => had.gone.saturating_add(edits),
    };
    meta::set(
        conn,
        meta::PERSON_EDITS_SET_ASIDE,
        &format!("{} {now} {gone}", had.edits.saturating_add(edits)),
    )?;
    Ok(())
}

/// What the status says of the edits a carry set aside (rule 7): what a
/// removed device wrote, what was written over it, and what no chain can
/// show was not (the review of the removal build into main, its M3 and
/// M4): another device's version of the index, a version of a busy file
/// whose chain is full, each taken in a removal's window, and every
/// version stored after one in that file, this device's own included. No
/// word says that `cordelia restore` puts one back: it does not (the
/// review of the whole build, its H1). An honest device's version comes
/// back from that device's own carry; any of them by hand, copied from
/// `cordelia history show`; and `--from` brings in what a removed device
/// wrote, at a terminal with the recovery phrase.
fn set_aside_line(noted: &SetAsideNoted) -> String {
    let one = noted.edits == 1;
    let them = if one { "it" } else { "them" };
    let edits_were = match noted.edits {
        1 => "1 edit was".to_string(),
        n => format!("{n} edits were"),
    };
    let what = format!(
        "{edits_were} put aside when you removed a device. A removed device wrote {them}, or {} \
         written over what a removed device wrote. Or {} received after you removed it, before \
         this device knew, and Cordelia cannot show who wrote {them}. Cordelia cannot show who \
         wrote another device's version of the index, or a busy file with a long history. The \
         same is true of each later edit of that file, by this device too",
        if one { "it was" } else { "they were" },
        if one { "it was" } else { "they were" },
    );
    let kept = noted.edits.saturating_sub(noted.gone);
    let history = match (kept, noted.gone) {
        (_, 0) => format!("`cordelia history` lists {them}"),
        (0, _) => "Local history was off, so none of the text was kept".to_string(),
        (kept, gone) => format!(
            "`cordelia history` lists {kept}. {gone} {} not kept, because local history was off",
            if gone == 1 { "was" } else { "were" }
        ),
    };
    format!(
        "{what}. {history}. An edit by another of your devices comes back when that device \
         copies its memory over. You can copy any edit back by hand from `cordelia history show \
         <id>`. To bring back what a removed device wrote, run `cordelia sync carry <name> \
         --from <device>` at a terminal, with your recovery phrase"
    )
}

/// The files whose record could not be carried when this device applied
/// its statement, as it noted them then ([`note_not_carried`]).
fn not_carried(conn: &Connection) -> Result<Vec<NotCarried>, PersonError> {
    Ok(meta::get(conn, meta::PERSON_NOT_CARRIED)?
        .and_then(|noted| serde_json::from_str(&noted).ok())
        .unwrap_or_default())
}

/// Note the files whose record could not be carried at the statement
/// that this device has just applied, for `cordelia devices` to say
/// (decision 2026-10-04 §4.2). What was noted at the statement before is
/// replaced. A file goes from the note once it has met its channel
/// ([`clear_not_carried_that_met`]).
pub(crate) fn note_not_carried(
    conn: &Connection,
    files: &[(String, String)],
) -> Result<(), PersonError> {
    if files.is_empty() {
        meta::remove(conn, meta::PERSON_NOT_CARRIED)?;
        return Ok(());
    }
    let noted: Vec<NotCarried> = files
        .iter()
        .map(|(name, file)| NotCarried {
            name: name.clone(),
            file: file.clone(),
        })
        .collect();
    let noted = serde_json::to_string(&noted)
        .map_err(|e| PersonError::Held(format!("the files that were not carried: {e}")))?;
    meta::set(conn, meta::PERSON_NOT_CARRIED, &noted)?;
    Ok(())
}

/// What this device called each key that a statement it applied
/// removed, where it knew the key by a label (decision 2026-10-04 §7.3,
/// §8): a statement lists removed keys bare.
pub fn removed_labels(conn: &Connection) -> Result<Vec<([u8; 32], String)>, PersonError> {
    let kept: std::collections::BTreeMap<String, String> =
        meta::get(conn, meta::PERSON_REMOVED_LABELS)?
            .and_then(|kept| serde_json::from_str(&kept).ok())
            .unwrap_or_default();
    Ok(kept
        .into_iter()
        .filter_map(|(key, label)| {
            let key: [u8; 32] = hex::decode(key).ok()?.try_into().ok()?;
            Some((key, label))
        })
        .collect())
}

/// The device whose key is `key`, as this one knows it: by the label of the
/// statement or of the record that added it, or by the one that it had before it
/// was removed.
pub(crate) fn device_shown(conn: &Connection, key: &[u8; 32]) -> Result<Shown, PersonError> {
    let mut label = String::new();
    if let Some(held) = crate::person::held(conn)? {
        let kept = held_rows::additions(conn)?;
        label = Reader::of(conn, &held.statement.statement, &kept)?.label(key);
    }
    if label.is_empty() {
        let mut removed = removed_labels(conn)?.into_iter();
        label = removed
            .find(|(known, _)| known == key)
            .map(|(_, label)| label)
            .unwrap_or_default();
    }
    Shown::of(key, &label)
}

/// Keep what this device called each of `removed`, keys that the
/// statement it has just applied removes, beside what it kept of those
/// removed before (decision 2026-10-04 §7.3). `statement` is that
/// statement: a label is kept only of a key that it lists as removed, and
/// what is kept of a key that it does not list so goes. An empty label is
/// none.
pub(crate) fn note_removed_labels(
    conn: &Connection,
    statement: &Statement,
    removed: &[([u8; 32], String)],
) -> Result<(), PersonError> {
    let mut kept = removed_labels(conn)?;
    for (key, label) in removed {
        if !label.is_empty() && !kept.iter().any(|(known, _)| known == key) {
            kept.push((*key, label.clone()));
        }
    }
    kept.retain(|(key, _)| statement.removes(key));
    if kept.is_empty() {
        meta::remove(conn, meta::PERSON_REMOVED_LABELS)?;
        return Ok(());
    }
    let as_kept: std::collections::BTreeMap<String, &String> = kept
        .iter()
        .map(|(key, label)| (hex::encode(key), label))
        .collect();
    let as_kept = serde_json::to_string(&as_kept)
        .map_err(|e| PersonError::Held(format!("the labels of the removed keys: {e}")))?;
    meta::set(conn, meta::PERSON_REMOVED_LABELS, &as_kept)?;
    Ok(())
}

/// The keys that a recovery made on this machine left out without
/// showing them (decision 2026-10-04 §9, step 3), as it noted them
/// ([`note_not_shown`]).
pub fn not_shown(conn: &Connection) -> Result<Vec<[u8; 32]>, PersonError> {
    let kept: Vec<String> = meta::get(conn, meta::PERSON_NOT_SHOWN)?
        .and_then(|kept| serde_json::from_str(&kept).ok())
        .unwrap_or_default();
    Ok(kept
        .iter()
        .filter_map(|key| hex::decode(key).ok()?.try_into().ok())
        .collect())
}

/// Note the keys that the recovery which was just made on this machine
/// left out without showing them (decision 2026-10-04 §9, step 3), so
/// that `cordelia devices` shows each with its key: a person was shown
/// it nowhere else. What was noted before is replaced.
pub(crate) fn note_not_shown(conn: &Connection, keys: &[[u8; 32]]) -> Result<(), PersonError> {
    if keys.is_empty() {
        meta::remove(conn, meta::PERSON_NOT_SHOWN)?;
        return Ok(());
    }
    let as_kept: Vec<String> = keys.iter().map(hex::encode).collect();
    let as_kept = serde_json::to_string(&as_kept)
        .map_err(|e| PersonError::Held(format!("the keys that were not shown: {e}")))?;
    meta::set(conn, meta::PERSON_NOT_SHOWN, &as_kept)?;
    Ok(())
}

/// Keep whether the statement that this device has just applied removes
/// a key that the statement before did not, for a status to go by
/// (decision 2026-10-04 §10.1): `removed`, those keys, kept in hex for a
/// line that names them (decision 2026-11-11 (plain words), rule 2). What
/// was kept at the statement before is replaced.
pub(crate) fn note_removed_a_key(
    conn: &Connection,
    removed: &[[u8; 32]],
) -> Result<(), PersonError> {
    if removed.is_empty() {
        meta::remove(conn, meta::PERSON_REMOVED_A_KEY)?;
        return Ok(());
    }
    let keys: Vec<String> = removed.iter().map(hex::encode).collect();
    let keys = serde_json::to_string(&keys)
        .map_err(|e| PersonError::Held(format!("the keys a change removed: {e}")))?;
    meta::set(conn, meta::PERSON_REMOVED_A_KEY, &keys)?;
    Ok(())
}

/// Drop from the note of the files that were not carried
/// ([`note_not_carried`]) each file that has met its channel since
/// (decision 2026-10-04 §4.2): a folder has a record of it in the channel
/// of the name it syncs under, so the file was published there as this
/// device's own, or took the version that the channel had. Returns how
/// many went.
///
/// **A file goes only where its name is held and the file has met its
/// channel.** A name that is not held at the end of a cycle may be one
/// that could not be held in that cycle, for an error: its files have
/// met nothing, and stay noted. A name that the device stops on purpose
/// takes its files out of the note there ([`forget_not_carried_of`]).
///
/// The sync adapter does so at the end of a cycle. Until then the file is
/// said in `cordelia devices` and in a status, and no longer than that:
/// not until the next change.
pub fn clear_not_carried_that_met(conn: &Connection) -> Result<usize, PersonError> {
    in_one(conn, || {
        let noted = not_carried(conn)?;
        if noted.is_empty() {
            return Ok(0);
        }
        let mut still: Vec<(String, String)> = Vec::new();
        for file in &noted {
            let met = match held_rows::channel_of_name(conn, &file.name)? {
                Some(channel) => {
                    let written = encode_channel_id(&channel)?;
                    let recorded = sync_state::files(conn, &written)?;
                    recorded.iter().any(|(_, key)| *key == file.file)
                }
                None => false,
            };
            if !met {
                still.push((file.name.clone(), file.file.clone()));
            }
        }
        if still.len() != noted.len() {
            note_not_carried(conn, &still)?;
        }
        Ok(noted.len() - still.len())
    })
}

/// Note no longer the files under `name` whose record could not be
/// carried ([`note_not_carried`]): the device has stopped the name, and
/// none of them has a channel to meet here. Returns how many went.
pub(crate) fn forget_not_carried_of(conn: &Connection, name: &str) -> Result<usize, PersonError> {
    let noted = not_carried(conn)?;
    let still: Vec<(String, String)> = noted
        .iter()
        .filter(|file| file.name != name)
        .map(|file| (file.name.clone(), file.file.clone()))
        .collect();
    if still.len() != noted.len() {
        note_not_carried(conn, &still)?;
    }
    Ok(noted.len() - still.len())
}

/// What the personal channel of the generation applied says of each
/// device, as this device's store holds it, and what each key is called.
struct Reader {
    /// The personal channel's secret, and the number of its statement.
    personal: [u8; 32],
    number: u64,
    /// Each key that a label is known for, with the label: the
    /// statement's devices, and then those that a record adds.
    labels: Vec<([u8; 32], String)>,
}

impl Reader {
    fn of(
        conn: &Connection,
        statement: &Statement,
        kept: &[KeptAddition],
    ) -> Result<Self, PersonError> {
        let mut labels: Vec<([u8; 32], String)> = statement
            .devices
            .iter()
            .map(|device| (device.key, device.label.clone()))
            .collect();
        for record in kept {
            if labels.iter().any(|(key, _)| *key == record.key) {
                continue;
            }
            let read = SignedAddition::from_bytes(&record.record)?.addition;
            labels.push((record.key, read.device.label));
        }
        Ok(Self {
            personal: derive::personal_secret(&applied_secret(conn, statement)?)?,
            number: statement.number,
            labels,
        })
    }

    /// The label that `key` is known by, or none.
    fn label(&self, key: &[u8; 32]) -> String {
        self.labels
            .iter()
            .find(|(known, _)| known == key)
            .map(|(_, label)| label.clone())
            .unwrap_or_default()
    }

    /// The word of the device whose key is `key`, under `name` in the
    /// personal channel: that device's own entry there, and no other
    /// key's. What it is named by comes with it.
    fn word(
        &self,
        conn: &Connection,
        key: &[u8; 32],
        name: &str,
    ) -> Result<Option<([u8; 32], Value)>, PersonError> {
        let channel = derive::channel_id(&self.personal)?;
        let slot = slot_id(&derive::slot_key(&self.personal)?, name);
        let held = entries::slot_entries(conn, &channel, &slot)?;
        let read = version::current(&held, &self.personal, self.number, |by| by == key)?;
        Ok(read.current.and_then(|version| {
            let id = version.entries.first()?.id;
            Some((id, version.value))
        }))
    }

    /// The number of the statement that the device says it has applied.
    fn applied(&self, conn: &Connection, key: &[u8; 32]) -> Result<Option<u64>, PersonError> {
        Ok(self.applied_word(conn, key)?.map(|(number, _)| number))
    }

    /// Whether the device says that it has sent what it carried when it
    /// applied the statement that this device has applied (decision
    /// 2026-10-04 §8). A word of another statement says nothing of this
    /// one.
    fn sent(&self, conn: &Connection, key: &[u8; 32]) -> Result<bool, PersonError> {
        Ok(self.applied_word(conn, key)? == Some((self.number, true)))
    }

    /// The device's carried word, where it is read (decision 2026-10-19 §4,
    /// rule 5): the current version of its slot among the entries that
    /// the key in the name signed, and no delete; signed by a key that
    /// counts; of the statement that this device has applied; beside a
    /// word under `applied/` of that number without ` sent`, since where a
    /// device has both, `sent` counts; and well formed. Any other word is
    /// no word.
    fn carried_word(
        &self,
        conn: &Connection,
        key: &[u8; 32],
        counting: &Counting,
    ) -> Result<Option<CarriedWordLook>, PersonError> {
        if !counting.counts(key) || self.applied_word(conn, key)? != Some((self.number, false)) {
            return Ok(None);
        }
        let Some((_, value)) = self.word(conn, key, &reached_name(key)?)? else {
            return Ok(None);
        };
        match CarriedWord::from_value(&value) {
            Ok(word) if word.number == self.number => Ok(Some(CarriedWordLook::of(&word)?)),
            _ => Ok(None),
        }
    }

    /// The device's word that it has applied a statement: the number, and
    /// whether it has sent what it carried.
    fn applied_word(
        &self,
        conn: &Connection,
        key: &[u8; 32],
    ) -> Result<Option<(u64, bool)>, PersonError> {
        Ok(match self.word(conn, key, &applied_name(key)?)? {
            Some((_, Value::Text(word))) => read_applied_word(&word),
            _ => None,
        })
    }

    /// What the device's word that it has left is named by, where it has
    /// said so.
    fn left(&self, conn: &Connection, key: &[u8; 32]) -> Result<Option<[u8; 32]>, PersonError> {
        Ok(match self.word(conn, key, &left_name(key)?)? {
            Some((id, Value::Text(_))) => Some(id),
            _ => None,
        })
    }
}

/// How many more statements a phrase can make after the one numbered
/// `number`, where that is to be said: once fewer than 16 are left
/// (decision 2026-10-04 §4.1).
pub fn statements_left(number: u64) -> Option<u64> {
    let left = MAX_STATEMENT_NUMBER.saturating_sub(number);
    (left < STATEMENTS_LEFT_SAID_BELOW).then_some(left)
}

/// Why a record does not count, in words.
fn not_counted(why: NotCounted) -> &'static str {
    match why {
        NotCounted::Removed => "it was removed, and a removed device cannot be added again",
        NotCounted::CountsAlready => "it counts already",
        NotCounted::MayNotAdd => {
            "the device that added it was itself added after the last change, by another device \
             added after it"
        }
        NotCounted::NoRoom => "32 devices count already. A change to your devices makes room",
    }
}

/// What a notice of an addition is named by: the hash of a word of its
/// own and the record. Another record for the same key is another notice.
fn added_notice(record: &[u8]) -> [u8; 32] {
    let mut named = b"cordelia notice added".to_vec();
    named.extend_from_slice(record);
    cordelia_crypto::sha256(&named)
}

/// What the notice of a key that is not in the last change is named by.
fn left_out_notice(key: &[u8; 32]) -> [u8; 32] {
    let mut named = b"cordelia notice left out".to_vec();
    named.extend_from_slice(key);
    cordelia_crypto::sha256(&named)
}

/// What the notice of a device whose key signed what no version of Cordelia
/// writes is named by ([`crate::planted`]).
fn planted_notice(key: &[u8; 32]) -> [u8; 32] {
    let mut named = b"cordelia notice planted".to_vec();
    named.extend_from_slice(key);
    cordelia_crypto::sha256(&named)
}

/// What is said of the device `by`, whose key signed `planted`, where it is
/// another of the person's, and where it is this one (`here`).
fn planted_says(by: &Shown, planted: &crate::planted::Planted, here: bool) -> String {
    let known = planted.over.values().flatten();
    let mut known: Vec<String> = known
        .map(|(file, name)| format!("{file:?} in {name}"))
        .collect();
    known.sort();
    let more = if planted.more { "at least " } else { "" };
    let files = match planted.over.len() {
        1 => "1 file".to_string(),
        n => format!("{more}{n} files"),
    };
    let named = match known.is_empty() {
        true => String::new(),
        false => format!(": {}", named_few(&known, planted.over.len(), "", "")),
    };
    match here {
        false => format!(
            "{} wrote what no version of Cordelia writes, for {files}{named}. Someone else may \
             use that device. Remove it: cordelia remove-device {}. If you know the reason, you \
             can clear this",
            by.named(),
            by.key
        ),
        true => format!(
            "something wrote as this device what no version of Cordelia writes, for \
             {files}{named}. Someone else may have a copy of this device. {}Remove this device on \
             another of your devices. Then run cordelia init --new-key here, and add it again. \
             If you know the reason, you can clear this",
            reaches_no_relay_says(planted)
        ),
    }
}

/// What is said where this device's own key signed entries that stand above all
/// that it can write there: a relay keeps the highest of one key's in a slot,
/// and tells the device that it has a later one. A new key's entries stand
/// beside them. (A change ends it too, since every channel is another one. But
/// it is sealed to the same key, so whoever has the copy can do it again.)
fn reaches_no_relay_says(planted: &crate::planted::Planted) -> String {
    let which = match (planted.refused_over(), planted.over.len()) {
        (0, _) => return String::new(),
        (1, 1) => "that file",
        (refused, told) if refused == told && !planted.more => "those files",
        _ => "some of those files",
    };
    format!("What this device writes in {which} reaches no relay. A new device ID ends that. ")
}

/// One notice, with what clearing it does.
struct Told {
    notice: Notice,
    id: [u8; 32],
    /// The key that is shown as left out no more, where the notice is of
    /// one.
    left_out: Option<[u8; 32]>,
    /// The key whose word "left" is kept no more, where the notice is of
    /// a word that was kept across a statement.
    kept_left: Option<[u8; 32]>,
    /// The key that is told of no more until it signs another entry that no
    /// version writes, where the notice is of one.
    planted: Option<[u8; 32]>,
}

/// What is said of a device that has said it left (decision 2026-10-04
/// §5.2).
fn left_says(device: &Shown) -> String {
    format!(
        "{} left, and started again under another recovery phrase. It still has the secret that \
         it had, and it is still on your list of devices. To cut it off, run `cordelia \
         remove-device` with your recovery phrase",
        device.named()
    )
}

/// Keep each device's word that it left across the statement that this
/// device applies at `now` (decision 2026-10-04 §7.1): the word is in the
/// personal channel of the generation that is left, which is read no
/// more. It is called in the transaction that applies `statement`, before
/// anything of the statement `leaving` is dropped.
///
/// A word is kept where the new statement still lists its device's key,
/// and nobody had cleared its notice here. A word that was kept at an
/// earlier statement stays for as long as each statement since lists the
/// key: it goes once one does not.
pub(crate) fn keep_left_words(
    conn: &Connection,
    identity: &NodeIdentity,
    leaving: &Statement,
    statement: &Statement,
    now: i64,
) -> Result<(), PersonError> {
    let own = identity.public_key();
    let kept = held_rows::additions(conn)?;
    let reader = Reader::of(conn, leaving, &kept)?;
    let mut keys: Vec<[u8; 32]> = leaving.devices.iter().map(|device| device.key).collect();
    for record in &kept {
        if !keys.contains(&record.key) {
            keys.push(record.key);
        }
    }
    for key in keys.iter().filter(|key| **key != own) {
        let Some(id) = reader.left(conn, key)? else {
            continue;
        };
        if statement.lists(key) && !acts::is_cleared(conn, &id)? {
            acts::note_left(conn, key, &id, leaving.number, now)?;
        }
    }
    for word in acts::left_words(conn)? {
        if !statement.lists(&word.key) {
            acts::clear_left(conn, &word.key)?;
        }
    }
    Ok(())
}

/// Every notice that the device has to show, cleared or not.
fn told(
    conn: &Connection,
    identity: &NodeIdentity,
    statement: &Statement,
    kept: &[KeptAddition],
    reader: &Reader,
) -> Result<Vec<Told>, PersonError> {
    let own = identity.public_key();
    let mut all = Vec::new();
    let tell = |id: [u8; 32], kind: &'static str, says: String, left_out| Told {
        notice: Notice {
            id: hex::encode(id),
            kind,
            says,
            device: None,
        },
        id,
        left_out,
        kept_left: None,
        planted: None,
    };
    // Each device whose key signed what no version of Cordelia writes:
    // first, since someone else may use it.
    for (key, planted) in crate::planted::all(conn)? {
        let by = Shown::of(&key, &reader.label(&key))?;
        let says = planted_says(&by, &planted, key == own);
        let mut told = tell(planted_notice(&key), "planted", says, None);
        told.notice.device = Some(by);
        told.planted = Some(key);
        all.push(told);
    }
    // Each record of an addition (§6). A record for a key that the
    // statement lists adds no device, and tells of none: a device that
    // is handed the change again is handed it with no record.
    for record in kept.iter().filter(|record| !statement.lists(&record.key)) {
        let read = SignedAddition::from_bytes(&record.record)?.addition;
        let by = Shown::of(&record.adder, &reader.label(&record.adder))?;
        let added = Shown::of(&record.key, &read.device.label)?;
        let says = match record.key == own {
            true => format!("this device was added from {}", by.named()),
            false => format!("new device: {}, added from {}", added.named(), by.named()),
        };
        let mut told = tell(added_notice(&record.record), "added", says, None);
        told.notice.device = Some(added);
        all.push(told);
    }
    // Each device that has said it left (§5.2): of the statement, or
    // added since.
    let mut keys: Vec<[u8; 32]> = statement.devices.iter().map(|device| device.key).collect();
    for record in kept {
        if !keys.contains(&record.key) {
            keys.push(record.key);
        }
    }
    for key in keys.iter().filter(|key| **key != own) {
        let Some(id) = reader.left(conn, key)? else {
            continue;
        };
        let says = left_says(&Shown::of(key, &reader.label(key))?);
        all.push(tell(id, "left", says, None));
    }
    // Each word "left" that was kept across a statement (§7.1): its
    // device is still listed, and nobody has cleared it here. A device
    // whose word in this generation is shown above is shown once.
    for word in acts::left_words(conn)? {
        let shown_above = reader.left(conn, &word.key)?.is_some();
        if word.key == own || shown_above || !statement.lists(&word.key) {
            continue;
        }
        let says = left_says(&Shown::of(&word.key, &reader.label(&word.key))?);
        let mut told = tell(word.notice, "left", says, None);
        told.kept_left = Some(word.key);
        all.push(told);
    }
    // Each key that is not in the last change (§8), but those whose
    // notice a person cleared.
    let shown_left_out = acts::left_out(conn)?
        .into_iter()
        .filter(|shown| shown.cleared_at.is_none());
    let never_shown = not_shown(conn)?;
    for shown in shown_left_out {
        let of_it = Shown::of(&shown.key, &shown.label)?;
        let says = match never_shown.contains(&shown.key) {
            false => format!(
                "{} is not in the last change. If you did not mean to remove it, add it again",
                of_it.named()
            ),
            // A row that the recovery could not show: its key is said,
            // since a person was shown it nowhere else (§9, step 3).
            true => format!(
                "{} is not in the last change to your devices. The recovery could not show it, \
                 or ask you about it. Its device ID is {}",
                of_it.named(),
                of_it.key
            ),
        };
        all.push(tell(
            left_out_notice(&shown.key),
            "left_out",
            says,
            Some(shown.key),
        ));
    }
    // Each shared channel not yet clean, and each act of a removed device
    // in force, until each is done or a person clears it (decision
    // 2026-10-10 §3.5; decision 2026-10-24, rule 25).
    for (id, kind, says) in crate::shared_anew::notices(conn)? {
        all.push(tell(id, kind, says, None));
    }
    Ok(all)
}

/// The notices that a person has not cleared on this device.
fn notices(
    conn: &Connection,
    identity: &NodeIdentity,
    statement: &Statement,
    kept: &[KeptAddition],
    reader: &Reader,
) -> Result<Vec<Notice>, PersonError> {
    let mut shown = Vec::new();
    for told in told(conn, identity, statement, kept, reader)? {
        if !acts::is_cleared(conn, &told.id)? {
            shown.push(told.notice);
        }
    }
    Ok(shown)
}

/// A person clears the notice named `id` on this device, at `now`: it is
/// shown here no more (decision 2026-10-04 §5.2, §6, §8). Returns the
/// notice that was cleared, or `None` where the device shows none that is
/// named so: nothing was cleared.
///
/// Clearing changes what this device shows, and nothing else: a device
/// that was added still counts, one that left is still listed, and a key
/// that is not in the last change still holds the secret before.
pub fn clear(
    conn: &Connection,
    identity: &NodeIdentity,
    id: &[u8; 32],
    now: i64,
) -> Result<Option<Notice>, PersonError> {
    in_one(conn, || {
        let Some(held) = held(conn)? else {
            return Ok(None);
        };
        let statement = &held.statement.statement;
        let kept = held_rows::additions(conn)?;
        let reader = Reader::of(conn, statement, &kept)?;
        let shown = told(conn, identity, statement, &kept, &reader)?;
        let Some(told) = shown.into_iter().find(|told| told.id == *id) else {
            return Ok(None);
        };
        if acts::is_cleared(conn, &told.id)? {
            return Ok(None);
        }
        match (told.left_out, told.kept_left, told.planted) {
            (Some(key), _, _) => {
                acts::clear_left_out(conn, &key, now)?;
            }
            (None, Some(key), _) => {
                acts::clear_left(conn, &key)?;
            }
            // Not kept as cleared: another such entry tells of it again.
            (None, None, Some(key)) => crate::planted::cleared(conn, &key)?,
            (None, None, None) => acts::clear_notice(conn, &told.id, now)?,
        }
        Ok(Some(told.notice))
    })
}

/// The device on which the statement was made that stopped this one, as a
/// person knows it: the statement is in the change entry that the device
/// keeps as the one it follows.
fn made_on(conn: &Connection, held: &Held) -> Result<String, PersonError> {
    let following = &held.following;
    let read = change_entry::open_statement(
        &followed_entry(conn)?,
        &following.phrase_key,
        &following.phrase_channel,
        &following.statement_key,
    );
    Ok(match read {
        Ok(read) => lists_of(&read.statement)?.made_on.named(),
        Err(_) => "another device".into(),
    })
}

/// Each head that the device sets aside, the highest number first, with
/// its lists and what it is said with (decision 2026-10-24 (removal),
/// rules 1 and 11). One that is not clear names the removed key it lists,
/// and the device on which a change that removed it was made, of the
/// changes the device keeps.
fn set_aside(
    conn: &Connection,
    identity: &NodeIdentity,
    held: &Held,
) -> Result<Vec<SetAsideLook>, PersonError> {
    let heads = crate::person::set_aside_heads(conn, identity, &held.following)?;
    let removed = held_rows::removed_keys(conn)?;
    let labels = removed_labels(conn)?;
    // The changes the device keeps, of which one may say who removed a key.
    let mut kept: Vec<&Statement> = vec![&held.statement.statement];
    kept.extend(heads.iter().map(|head| &head.statement.statement));
    let mut out = Vec::with_capacity(heads.len());
    for head in &heads {
        let statement = &head.statement.statement;
        let lists = lists_of(statement)?;
        let clear = crate::person::is_clear(conn, statement, false)?;
        let mut lists_removed = Vec::new();
        for device in statement
            .devices
            .iter()
            .filter(|d| removed.contains(&d.key))
        {
            let label = labels
                .iter()
                .find(|(key, _)| *key == device.key)
                .map_or(device.label.as_str(), |(_, label)| label.as_str());
            lists_removed.push(Shown::of(&device.key, label)?);
        }
        // Its number is in `cordelia devices`, above the line (decision
        // 2026-11-11 (plain words), rule 4).
        let made = format!("a change made separately on {}", lists.made_on.named());
        let says = match (clear, lists_removed.first()) {
            (true, _) => format!(
                "{made} was put aside. To settle it, run `cordelia settle` with your recovery \
                 phrase"
            ),
            (false, Some(first)) => {
                let key = Shown::key_of(first)?;
                let by = kept
                    .iter()
                    .find(|other| other.removes(&key))
                    .map(|other| lists_of(other).map(|lists| lists.made_on.named()))
                    .transpose()?;
                match by {
                    Some(by) => format!(
                        "{made} was put aside. It includes {}, which a change made on {by} \
                         removed",
                        first.named()
                    ),
                    None => format!(
                        "{made} was put aside. It includes {}, which another change removed",
                        first.named()
                    ),
                }
            }
            (false, None) => format!(
                "{made} was put aside, because a device that you removed \
                                      has its secret"
            ),
        };
        out.push(SetAsideLook {
            lists,
            set_aside_at: head.set_aside_at,
            clear,
            lists_removed,
            says,
        });
    }
    Ok(out)
}

/// A statement's two lists, each device with the words of its key.
pub fn lists_of(statement: &Statement) -> Result<Lists, PersonError> {
    let label_of = |key: &[u8; 32]| {
        statement
            .devices
            .iter()
            .find(|device| device.key == *key)
            .map(|device| device.label.clone())
            .unwrap_or_default()
    };
    Ok(Lists {
        number: statement.number,
        made_on: Shown::of(&statement.maker, &label_of(&statement.maker))?,
        devices: statement
            .devices
            .iter()
            .map(|device| Shown::of(&device.key, &device.label))
            .collect::<Result<_, _>>()?,
        removed: statement
            .removed
            .iter()
            .map(|key| Shown::of(key, ""))
            .collect::<Result<_, _>>()?,
    })
}

/// Where the device stands at each relay, as the node last said it.
pub fn relays(at_relays: &AtRelays) -> Vec<AtRelayLook> {
    at_relays
        .relays
        .iter()
        .map(|relay| AtRelayLook {
            relay: relay.relay.clone(),
            holds_latest: relay.holds_latest,
            heard_since_woke: relay.heard_since_woke,
            no_room: relay
                .no_room
                .as_ref()
                .map(|refused| no_room_says(&relay.relay, refused)),
            no_room_at: relay.no_room.as_ref().map(|refused| refused.at),
            connected_secs: None,
            another_form: relay.another_form,
            refuses: relay.refuses.clone(),
            read_short_since: relay.read_short_since,
            read_short: relay
                .read_short_since
                .map(|since| read_short_says(&relay.relay, since)),
            key: relay.key.and_then(|key| encode_public_key(&key).ok()),
            has_what_was_carried: None,
            reach: ReachLook {
                about: relay.reach.about.map(hex::encode),
                class: relay.reach.class,
                holds: relay.reach.holds,
                reached: relay.reach.reached,
                out_of_reach_since: relay.reach.out_of_reach_since,
                reference: relay.reach.reference,
                reference_by: relay.reach.reference_by,
                last_reached: relay.reach.last_reached,
                refused_since: relay.reach.refused_since,
                waits: relay.reach.waits,
                refusing_waits_since: relay.reach.refusing_waits_since,
                no_room: relay.no_room.clone(),
                answered_at: relay.reach.answered_at,
                lacking_secs: relay.reach.lacking_secs,
                lacks_for: relay.reach.lacks_for.clone(),
            },
        })
        .collect()
}

/// The later of when this device came to keep the change entry that it
/// keeps and when this version first started on its database (decision
/// 2026-10-19, rule 11): from it a relay not known to hold the latest change
/// is amber for seven days. An entry that the node has not yet noted it
/// keeps came to be kept at `now`.
fn relays_known_since(conn: &Connection, now: i64) -> Result<Option<i64>, PersonError> {
    let known = crate::at_relays::known::read(conn)?;
    let kept = crate::at_relays::kept_id(conn)?;
    let kept_since = match (kept, known.kept) {
        (None, _) => None,
        (Some(entry), Some(noted)) if noted.entry == entry => Some(noted.since),
        (Some(_), _) => Some(now),
    };
    Ok(kept_since.max(known.first_started))
}

/// Where this device's own carried word is read, whether nothing that it
/// carried waits at each relay whose key it knows (decision 2026-10-19,
/// rule 7): by its rows of what it sent, which are kept by key, whether
/// or not the relay is reached now. The relays that a line about its word
/// names as holding what it carried, and the others, never overlap.
fn what_was_carried_at(
    conn: &Connection,
    identity: &NodeIdentity,
    at_relays: &AtRelays,
    look: &mut Look,
) -> Result<(), PersonError> {
    let own = look
        .devices
        .iter()
        .map(|device| (device.this_device, &device.carried_word));
    let added = look
        .added
        .iter()
        .map(|device| (device.this_device, &device.carried_word));
    if !own.chain(added).any(|(this, word)| this && word.is_some()) {
        return Ok(());
    }
    for (relay, at) in look.relays.iter_mut().zip(&at_relays.relays) {
        if let Some(key) = at.key {
            let waits = crate::at_relays::carried_waits_at(conn, identity, &key)?;
            relay.has_what_was_carried = Some(!waits);
        }
    }
    Ok(())
}

/// A relay that another device's carried word names by its node key
/// `key`, as a key is written, as this device names it (decision
/// 2026-10-19, rule 6): by the name that its own configuration gives it,
/// where it knows that relay's key (`relays`: each relay that it is set up
/// with, by name, with its key where it knows one); else, for a default
/// relay, by its name in the program; else by its key, written whole.
pub fn relay_named(key: &str, relays: &[(&str, Option<&str>)]) -> String {
    if let Some((name, _)) = relays.iter().find(|(_, known)| *known == Some(key)) {
        return name.to_string();
    }
    match FALLBACK_PEER_KEYS
        .iter()
        .position(|default| *default == key)
    {
        Some(at) => FALLBACK_PEERS[at].to_string(),
        None => format!("the relay with key {key}"),
    }
}

/// Things in a sentence: "A", "A and B", "A, B and C".
pub fn joined(things: &[String]) -> String {
    match things {
        [] => String::new(),
        [one] => one.clone(),
        [first @ .., last] => format!("{} and {last}", first.join(", ")),
    }
}

/// The relays that a device's carried word names as holding what it
/// carried, in a sentence (decision 2026-10-19 §5, `<held>`): each named
/// as [`relay_named`] names it, and "and <m> more" where it counts more.
pub fn held_named(word: &CarriedWordLook, relays: &[(&str, Option<&str>)]) -> String {
    let named: Vec<String> = word
        .keys
        .iter()
        .map(|key| relay_named(key, relays))
        .collect();
    match word.more {
        0 => joined(&named),
        more => format!("{} and {more} more", named.join(", ")),
    }
}

/// A moment that the node noted by the wall clock, as a person reads it
/// (decision 2026-10-19 §1, `<when>`): as [`time_of_day`] writes it, the
/// hour and the minute in UTC, and then the date where it is not today,
/// `now`.
pub fn when(at: i64, now: i64) -> String {
    let day = |at: i64| chrono::DateTime::from_timestamp(at, 0).map(|at| at.date_naive());
    match chrono::DateTime::from_timestamp(at, 0) {
        Some(moment) if day(at) == day(now) => moment.format("%H:%M UTC").to_string(),
        Some(moment) => moment.format("%H:%M UTC on %Y-%m-%d").to_string(),
        None => format!("{at}"),
    }
}

/// `<since>` (decision 2026-10-19 §5; decision 2026-10-24, rule 6): it
/// says since what. "has not been reached since <when>", where the relay
/// was reached since its reference last moved by a start, a sleep or a
/// change of the kept entry, at the moment it was last reached. Where it
/// was not, "has not answered since" that moment, said as what it is:
/// this device applied the change, started, or woke from sleep, at its
/// reference; and where the relay was reached before it since the node
/// started, when that was.
pub fn since(reach: &ReachLook, now: i64) -> String {
    let what = match (reach.last_reached, reach.reference_by) {
        (Some(at), _) if at >= reach.reference => {
            return format!("has not been reached since {}", when(at, now));
        }
        (_, ReferenceBy::Reached) => {
            return format!("has not been reached since {}", when(reach.reference, now));
        }
        (_, ReferenceBy::Change) => "this device took in the latest change",
        (_, ReferenceBy::Start) => "this device started",
        (_, ReferenceBy::Sleep) => "this device woke from sleep",
    };
    let last = reach
        .last_reached
        .map(|at| format!(" (it was last reached at {})", when(at, now)))
        .unwrap_or_default();
    format!(
        "has not answered since {what} at {}{last}",
        when(reach.reference, now)
    )
}

/// What is said of a relay's last refusal (decision 2026-10-19 §2, rule
/// 6): a refusal of an entry of a channel of the device's own for room is
/// said as what it is, by which channel it was. The relay may be full, or
/// the channel as large as a relay keeps: one answer on the wire says
/// both. A refusal of the change entry, and one for the address's
/// allowance, are said as before.
fn no_room_says(relay: &str, refused: &NoRoom) -> String {
    let at = time_of_day(refused.at);
    let what_of = |what: &str| {
        let why = match refused.over_allowance {
            true => "this address is over its allowance of new channels there",
            false => "it is full",
        };
        format!("{relay} had no room for {what} at {at} ({why})")
    };
    let sent = |why: String| format!("{relay} had no room for what you sent at {at}: {why}");
    match &refused.of {
        RefusedOf::Change => what_of("the change"),
        _ if refused.over_allowance => what_of("a new channel"),
        RefusedOf::Personal => {
            sent("the relay is full, or what your devices keep there is.".into())
        }
        RefusedOf::Name(name) => sent(format!(
            "the relay is full, or your memory of {} there is as large as a relay keeps.",
            name_shown(name)
        )),
        RefusedOf::Pair => {
            sent("the relay is full, so no device can be added through it now.".into())
        }
    }
}

/// What is said of a relay at which no read of everything has ended since
/// `since`, in seconds, though it is reached (decision 2026-10-19 §4, rule
/// 15). The device cannot tell a slow relay from one at fault, and says
/// both.
pub fn read_short_says(relay: &str, since: i64) -> String {
    format!(
        "{relay} has not given this device everything since {}. It is slow, or something is \
         wrong with it. This device goes on with your other relays, if you have more than one. \
         If you run this relay, look at its log",
        time_of_day(since)
    )
}

impl AtRelayLook {
    /// Whether it is out of reach, as the node last said, by what is
    /// known of it about `latest`, the change entry that the device keeps
    /// (`Look::latest`): what is known of a relay about the entry before
    /// says nothing of whether it holds this one.
    pub fn out_of_reach(&self, latest: Option<&str>) -> bool {
        latest.is_some()
            && self.reach.about.as_deref() == latest
            && self.reach.out_of_reach_since.is_some()
    }

    /// What is said of the relay in a status, where there is something to
    /// say (decision 2026-10-04 §4.6, §8; decision 2026-10-19 §5, T1 to
    /// T3), at `now`. `woke_at` is when the device last woke, and `latest`
    /// the change entry it keeps.
    ///
    /// A relay out of reach is said to be so (T2, T3) before anything is
    /// said of the wake: what is known of it is kept across starts, and
    /// what it lacks matters more than that it has not answered since.
    pub fn says(&self, woke_at: Option<i64>, latest: Option<&str>, now: i64) -> Vec<String> {
        let mut says = Vec::new();
        let since = || since(&self.reach, now);
        let out = self.out_of_reach(latest);
        if out && self.reach.holds == Holds::Lacks {
            says.push(format!(
                "{} cannot be reached from here. It possibly does not have the latest change to \
                 your devices. It {}",
                self.relay,
                since()
            ));
        } else if out && self.reach.holds == Holds::Holds {
            says.push(format!(
                "{} cannot be reached from here. It {}. It has the latest change to your \
                 devices, and this device sends through your other relays",
                self.relay,
                since()
            ));
        } else if !self.heard_since_woke {
            let at = woke_at.map(|at| format!(" at {}", when(at, now)));
            says.push(format!(
                "has not heard from {} since it started or woke{}. A change made while this \
                 device was off is possibly there, and did not reach this device",
                self.relay,
                at.unwrap_or_default()
            ));
        } else if self.holds_latest == Some(false) {
            says.push(format!(
                "{} does not have the latest change to your devices yet",
                self.relay
            ));
        }
        says.extend(self.no_room.clone());
        says.extend(self.read_short.clone());
        if let Some(why) = &self.refuses {
            says.push(format!(
                "{} has a change to your devices that this device cannot use ({why}). While the \
                 relay has that change, this device does not send to it or receive from it",
                self.relay
            ));
        }
        match self.another_form {
            0 => {}
            1 => says.push(format!(
                "an entry of this device is at {} in another form. The next edit of the file \
                 replaces both",
                self.relay
            )),
            several => says.push(format!(
                "{several} entries of this device are at {} in another form. The next edit of \
                 each file replaces both forms",
                self.relay
            )),
        }
        says
    }
}

/// The keys that a person typed in the last day, and what became of
/// each.
fn accepting(conn: &Connection, now: i64) -> Result<Vec<Accepting>, PersonError> {
    let reads = crate::adding::key_that_reads(conn, now)?.map(|typed| typed.key);
    let mut all = Vec::new();
    for typed in acts::typed_keys(conn)? {
        // What became of a key typed more than a day ago is said no more.
        if now.saturating_sub(typed.typed_at) >= 24 * PAIR_KEY_TYPED_SECS {
            continue;
        }
        let taken = typed.taken_at.is_some();
        let asking = reads == Some(typed.key);
        // Within its hour, and yet it reads nothing: a key typed after it
        // took its place.
        if !taken && !asking && within_its_hour(typed.typed_at, now) {
            continue;
        }
        all.push(Accepting {
            key: encode_public_key(&typed.key)?,
            words: fingerprint::shown(&typed.key),
            typed_at: typed.typed_at,
            until: typed.typed_at.saturating_add(PAIR_KEY_TYPED_SECS),
            taken,
            taken_at: typed.taken_at,
            asking,
            said: typed.said.map(without_up_to_date),
        });
    }
    Ok(all)
}

/// What is kept of a key that was taken, `said`, without the last words that
/// 0.2.0-beta.2 and the versions before it kept with it. They sound as if
/// they were about memory, and what was kept is shown for a day, after an
/// upgrade too (#489).
fn without_up_to_date(said: String) -> String {
    let last = [". It is up to date", ", and it is up to date"];
    let without = last.iter().find_map(|last| said.strip_suffix(last));
    without.map(str::to_string).unwrap_or(said)
}

impl Accepting {
    /// What is said of a key that was typed, in a status (decision
    /// 2026-10-04 §5.1): the node asks for the hand-over until it is
    /// taken or the hour is gone, and says which.
    pub fn says(&self) -> String {
        let said = self.said.clone().unwrap_or_default();
        if self.taken {
            return format!("accepted the device ({}): {said}", self.words);
        }
        let so_far = match said.is_empty() {
            true => String::new(),
            false => format!(" So far: {said}."),
        };
        match self.asking {
            true => format!(
                "this device waits for the device ({}) to send what it needs, until {}.{so_far}",
                self.words,
                time_of_day(self.until)
            ),
            false => format!(
                "the hour for the device ({}) to send what this device needs is over, and \
                 nothing was received. Run `cordelia accept` again.{so_far}",
                self.words
            ),
        }
    }
}

/// A time in seconds as a person reads it: the hour and the minute, in
/// UTC, with the day where it is not today's.
fn time_of_day(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|at| at.format("%H:%M UTC on %Y-%m-%d").to_string())
        .unwrap_or_else(|| format!("{at}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::adding::Accepted;
    use crate::leaving::begin;
    use crate::several::Several;
    use crate::state::{AtRelay, NoRoom};
    use crate::take::take;
    use cordelia_crypto::addition::Addition;
    use cordelia_crypto::entry::CheckedEntry;
    use cordelia_crypto::statement::Device;

    fn seen(s: &Several, n: usize) -> Look {
        look(&s[n].conn, &s[n].identity, &AtRelays::default(), s.now).unwrap()
    }

    fn give(s: &mut Several, to: usize, entry: &CheckedEntry) {
        let now = s.tick();
        take(&s[to].conn, &s[to].identity, entry, now).unwrap();
    }

    fn kinds(look: &Look) -> Vec<&'static str> {
        look.notices.iter().map(|notice| notice.kind).collect()
    }

    /// What a carry set aside is said in its own words (the review of the
    /// whole build, its H1 and L1): it points to `--from`, it never says
    /// that `cordelia restore` puts one back, and where local history was
    /// off, it does not say that `cordelia history` lists what it never
    /// kept.
    ///
    /// Taken out: the count of what was not kept (the last fails).
    #[test]
    fn what_a_carry_set_aside_is_said() {
        let s = Several::of_one_person(1);
        let conn = &s[0].conn;
        note_set_aside(conn, 2, s.now, true).unwrap();
        let look = seen(&s, 0);
        assert_eq!(look.edits_set_aside, 2);
        let removed: Vec<&String> = look
            .says
            .iter()
            .filter(|said| said.contains("A removed device wrote them"))
            .collect();
        assert_eq!(removed.len(), 1, "{:?}", look.says);
        assert!(removed[0].contains("`cordelia history` lists them"));
        assert!(removed[0].contains("--from <device>` at a terminal, with your recovery phrase"));
        // An honest device's version of the index, and this device's own
        // edits after it, are named, with the ways back that work for
        // them (the review of the removal build into main, M3 and M4).
        assert!(removed[0].contains("another device's version of the index"));
        assert!(removed[0].contains("by this device too"));
        assert!(removed[0].contains("comes back when that device copies its memory over"));
        assert!(removed[0].contains("by hand from `cordelia history show <id>`"));
        assert!(
            look.says
                .iter()
                .all(|said| !said.contains("cordelia restore")),
            "{:?}",
            look.says
        );

        // With local history off, what was not kept is said so.
        note_set_aside(conn, 2, s.now, false).unwrap();
        note_set_aside(conn, 0, s.now, true).unwrap();
        let look = seen(&s, 0);
        let removed: Vec<&String> = look
            .says
            .iter()
            .filter(|said| said.contains("A removed device wrote them"))
            .collect();
        assert!(removed[0].contains(
            "`cordelia history` lists 2. 2 were not kept, because local history was off"
        ));
    }

    /// A device is named by the words of its key's fingerprint first, and
    /// its label after them, quoted (decision 2026-10-04 §16): a label
    /// that holds brackets and words puts none ahead of the real ones.
    #[test]
    fn test_a_device_is_named_by_its_words_first_and_its_label_quoted() {
        let key = crate::several::Machine::new(3).key();
        let words = fingerprint::shown(&key);
        let named = |label: &str| Shown::of(&key, label).unwrap().named();
        assert_eq!(named("laptop"), format!("({words}) \"laptop\""));
        assert_eq!(named(""), format!("the device ({words})"));
        assert_eq!(
            named("laptop (acid acid acid acid)\" (zoo"),
            format!("({words}) \"laptop (acid acid acid acid)\\\" (zoo\"")
        );
    }

    /// A device that follows no phrase says so, in the words of the
    /// decision, and in two words for a line.
    #[test]
    fn test_a_device_that_follows_no_phrase_says_so() {
        let s = Several::new(1);
        let look = seen(&s, 0);
        assert_eq!((&look.latest, &look.phrase_words), (&None, &None));
        assert_eq!(look.state, "no_phrase");
        assert_eq!(look.among, "no_phrase");
        assert_eq!(look.short.as_deref(), Some("no recovery phrase yet"));
        // Where it stands, and then the three ways on, each on a line of
        // its own and in this order: a phrase is made here; the machine
        // is added from one that has the phrase; or a person who has
        // lost every device recovers here, and makes no new phrase
        // first.
        let add = "  - If another machine is under the recovery phrase, add this machine from \
                   it. Run `cordelia add-device` there. Then run `cordelia accept` here.";
        let recover = "  - If you lost every device under the recovery phrase, recover here with \
                       it. Run `cordelia recover`. Do not make a new recovery phrase first.";
        assert_eq!(
            look.says,
            [
                "no recovery phrase yet. Memory stays on this machine.",
                "  - If this is your first machine, make a recovery phrase here. Run `cordelia \
                 phrase`.",
                add,
                recover,
            ]
        );
        assert_eq!(look.says.join("\n"), NO_PHRASE);
        assert_eq!(look.says[1..].join("\n"), WAYS_ON);
        assert!(look.devices.is_empty() && look.notices.is_empty());
        assert_eq!(look.cannot_go_on, None);
        assert!(!look.may_add);
    }

    /// The devices of the statement are listed with their labels, the
    /// words of their keys and whether each has written that it has
    /// applied the statement: its own word, and no other key's.
    #[test]
    fn test_the_devices_of_the_statement_and_whether_each_has_applied() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        // Device 0 has applied change 2, and nobody else has heard.
        let look = seen(&s, 0);
        assert_eq!(
            (look.state, look.among, look.others),
            ("applied", "several", 2)
        );
        assert_eq!(look.change, Some(2));
        assert_eq!(look.statements_left, None);
        // What the change entry of that statement is named by, and the
        // words that the phrase's key is told by.
        assert_eq!(look.latest, Some(hex::encode(s[0].latest().id())));
        assert_ne!(look.latest, seen(&s, 1).latest);
        assert_eq!(
            look.phrase_words,
            Some(fingerprint::shown(&s.phrase.public_key().unwrap()))
        );
        let said: Vec<(String, bool, bool, Option<u64>)> = look
            .devices
            .iter()
            .map(|d| (d.device.label.clone(), d.this_device, d.maker, d.applied))
            .collect();
        assert_eq!(
            said,
            [
                ("device 0".to_string(), true, true, Some(2)),
                ("device 1".to_string(), false, false, None),
                ("device 2".to_string(), false, false, None),
            ]
        );
        for (n, listed) in look.devices.iter().enumerate() {
            assert_eq!(listed.device.words, fingerprint::shown(&s.key(n)));
            assert_eq!(listed.device.key, encode_public_key(&s.key(n)).unwrap());
        }
        assert!(look.added.is_empty() && look.removed.is_empty());
        assert!(look.may_add);

        // Device 1 applies, and device 0 is given its word.
        s.meet(&[0, 1]);
        let look = seen(&s, 0);
        assert_eq!(look.devices[1].applied, Some(2));
        assert_eq!(look.devices[2].applied, None);
        assert_eq!(seen(&s, 1).devices[0].applied, Some(2));
    }

    /// The time in the record of an addition is the word of the device that
    /// made it. A device that is asked what it knows says that time, and
    /// when it first saw the record, by its own clock (decision 2026-10-04
    /// §6).
    #[test]
    fn test_an_addition_dated_back_is_shown_with_when_this_device_first_saw_it() {
        let s = Several::of_one_person(2);
        let key = crate::several::identity_of(9).public_key();
        let long_ago = (s.now - 200 * 86_400) as u64;
        let statement = s[0].held().statement.statement;
        let device = Device::new(key, "an old one").unwrap();
        let record = Addition::under(&statement, device, s.key(1), long_ago)
            .unwrap()
            .sign(&s[1].identity)
            .unwrap();
        crate::person::see_addition(&s[0].conn, &record, s.now + 5).unwrap();
        let written = encode_public_key(&key).unwrap();
        let look = seen(&s, 0);
        let shown = look.added.iter().find(|a| a.device.key == written);
        let shown = shown.expect("the device added is shown");
        assert!(shown.counted);
        assert_eq!((shown.at, shown.first_seen), (long_ago, s.now + 5));
    }

    /// A device added since the statement is listed with who added it,
    /// and every device that keeps its record shows the addition until a
    /// person clears it there: the device that added it, every other,
    /// and the new device itself.
    #[test]
    fn test_a_device_added_since_is_shown_on_every_device_until_cleared_there() {
        let mut s = Several::of_one_person(3);
        // Devices 1 and 2 were added by device 0 under statement 1.
        for n in 0..3 {
            let look = seen(&s, n);
            // Each device lists them in the order it saw their records.
            let mut added: Vec<(String, String, bool)> = look
                .added
                .iter()
                .map(|a| (a.device.label.clone(), a.by.label.clone(), a.counted))
                .collect();
            added.sort();
            assert_eq!(
                added,
                [
                    ("device 1".to_string(), "device 0".to_string(), true),
                    ("device 2".to_string(), "device 0".to_string(), true),
                ],
                "{n}"
            );
            assert_eq!(kinds(&look), ["added", "added"], "{n}");
        }
        let words = |n: usize| fingerprint::shown(&s.key(n));
        assert_eq!(
            seen(&s, 0).notices[0].says,
            format!(
                "new device: ({}) \"device 1\", added from ({}) \"device 0\"",
                words(1),
                words(0)
            )
        );
        // The new device says it of itself.
        assert_eq!(
            seen(&s, 1).notices[0].says,
            format!("this device was added from ({}) \"device 0\"", words(0))
        );
        assert!(seen(&s, 2).says.contains(&seen(&s, 2).notices[1].says));
        // Each notice gives the device it says was added, alone (decision
        // 2026-11-11 (plain words), slice 0): on the device that added it,
        // and on the new device, of itself.
        let device = |n: usize| Some(Shown::of(&s.key(n), &format!("device {n}")).unwrap());
        let devices: Vec<Option<Shown>> = seen(&s, 0)
            .notices
            .into_iter()
            .map(|notice| notice.device)
            .collect();
        assert_eq!(devices, [device(1), device(2)]);
        assert_eq!(seen(&s, 1).notices[0].device, device(1));

        // Cleared on device 0, it is shown there no more, and on every
        // other device still.
        let first = seen(&s, 0).notices[0].clone();
        let id: [u8; 32] = hex::decode(&first.id).unwrap().try_into().unwrap();
        let now = s.tick();
        let cleared = clear(&s[0].conn, &s[0].identity, &id, now).unwrap();
        assert_eq!(cleared, Some(first.clone()));
        assert_eq!(seen(&s, 0).notices.len(), 1);
        assert!(!seen(&s, 0).says.contains(&first.says));
        assert_eq!(seen(&s, 1).notices.len(), 2);
        assert_eq!(seen(&s, 2).notices.len(), 2);
        // Cleared twice, or a notice that is none: nothing.
        assert_eq!(clear(&s[0].conn, &s[0].identity, &id, now).unwrap(), None);
        assert_eq!(
            clear(&s[0].conn, &s[0].identity, &[9; 32], now).unwrap(),
            None
        );
        // The device still counts: clearing changes what is shown.
        assert!(s[0].counts(&s.key(1)));
        assert_eq!(seen(&s, 0).added.len(), 2);

        // A statement that lists them ends the notices everywhere, and
        // what a person cleared under the statement before is kept no
        // more.
        assert!(acts::is_cleared(&s[0].conn, &id).unwrap());
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        for n in 0..3 {
            assert!(seen(&s, n).notices.is_empty(), "{n}");
            assert!(seen(&s, n).added.is_empty(), "{n}");
        }
        assert!(!acts::is_cleared(&s[0].conn, &id).unwrap());
    }

    /// A record that is not counted is listed as that, with why.
    #[test]
    fn test_a_record_that_is_not_counted_is_listed_with_why() {
        let mut s = Several::of_one_person(4);
        // Device 1 was added by device 0, and adds device 9: device 9
        // may not add, so what it adds does not count.
        let now = s.tick();
        let nine = crate::several::Machine::new(9);
        let by_one =
            crate::adding::add_device(&s[1].conn, &s[1].identity, &nine.key(), "device 9", now)
                .unwrap();
        give(&mut s, 0, &by_one.record.clone().unwrap());
        assert!(s[0].counts(&nine.key()));
        let now = s.tick();
        // Device 9 joins, and adds a tenth.
        let accepted = crate::adding::accept(
            &nine.conn,
            &nine.identity,
            &s.key(1),
            now,
            false,
            &by_one.handed(),
            now,
        )
        .unwrap();
        assert!(matches!(accepted, Accepted::Joined(_)));
        let ten = crate::several::Machine::new(10);
        assert!(matches!(
            crate::adding::add_device(&nine.conn, &nine.identity, &ten.key(), "device 10", now),
            Err(PersonError::MayNotAdd)
        ));
        // A record by device 9 all the same, as a device that does not
        // ask would write it: it is kept as not counted.
        let statement = &s[0].held().statement.statement;
        let record = cordelia_crypto::addition::Addition::under(
            statement,
            cordelia_crypto::statement::Device::new(ten.key(), "device 10").unwrap(),
            nine.key(),
            now as u64,
        )
        .unwrap()
        .sign(&nine.identity)
        .unwrap();
        crate::person::see_addition(&s[0].conn, &record, now).unwrap();
        let look = seen(&s, 0);
        let last = look.added.last().unwrap();
        assert_eq!(last.device.label, "device 10");
        assert_eq!(last.by.label, "device 9");
        assert!(!last.counted);
        assert_eq!(
            last.why_not.as_deref(),
            Some(
                "the device that added it was itself added after the last change, by another \
                 device added after it"
            )
        );
        // It is told of as any addition is.
        assert!(
            look.notices
                .iter()
                .any(|n| n.says.starts_with("new device: (")
                    && n.says.contains(") \"device 10\", added from"))
        );
        // Device 9 counts, and may add nothing: its own look says so.
        // Device 0, which the statement lists, may.
        let nines = super::look(&nine.conn, &nine.identity, &AtRelays::default(), now).unwrap();
        assert_eq!((nines.state, nines.may_add), ("applied", false));
        assert!(seen(&s, 0).may_add);

        // A record for a key that the statement lists adds no device:
        // it is kept, is not listed as a device added since, and tells
        // of nothing.
        let told_before = seen(&s, 0).notices.len();
        let again = cordelia_crypto::addition::Addition::under(
            statement,
            cordelia_crypto::statement::Device::new(s.key(0), "the first again").unwrap(),
            s.key(1),
            now as u64,
        )
        .unwrap()
        .sign(&s[1].identity)
        .unwrap();
        let kept_before = held_rows::additions(&s[0].conn).unwrap().len();
        crate::person::see_addition(&s[0].conn, &again, now).unwrap();
        assert_eq!(
            held_rows::additions(&s[0].conn).unwrap().len(),
            kept_before + 1
        );
        let look = seen(&s, 0);
        assert!(
            look.added
                .iter()
                .all(|a| a.device.label != "the first again")
        );
        assert_eq!(look.notices.len(), told_before);
    }

    /// The keys that the statement removed are listed. A statement lists
    /// them bare: each is shown with the label that this device knew it
    /// by when it applied the statement that removed it (decision
    /// 2026-10-04 §7.3), and with none on a device that never knew it.
    #[test]
    fn test_the_keys_that_the_statement_removed_are_listed() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1], &[2]);
        let look = seen(&s, 0);
        assert_eq!(look.removed.len(), 1);
        assert_eq!(look.removed[0].key, encode_public_key(&s.key(2)).unwrap());
        assert_eq!(look.removed[0].words, fingerprint::shown(&s.key(2)));
        assert_eq!(look.removed[0].label, "device 2");
        assert_eq!(look.devices.len(), 2);
        assert_eq!(
            removed_labels(&s[0].conn).unwrap(),
            [(s.key(2), "device 2".to_string())]
        );
        // The label is kept across a later change, for as long as the
        // statement lists the key as removed.
        s.change(0, &[0, 1], &[]);
        assert_eq!(seen(&s, 0).removed[0].label, "device 2");
        // A device that leaves forgets them with everything else.
        let now = s.tick();
        crate::leaving::forget(&s[0].conn, &s[0].identity, false, now).unwrap();
        assert!(removed_labels(&s[0].conn).unwrap().is_empty());
    }

    /// A key that the device counted before a statement, and that is in
    /// neither of its lists, is shown as not in the last change, by its
    /// label and never by its key, until a person clears it or a later
    /// statement lists it.
    #[test]
    fn test_a_key_counted_before_and_in_neither_list_is_shown_until_cleared_or_listed() {
        let mut s = Several::of_one_person(3);
        // Statement 2 lists devices 0 and 1, and says nothing of device
        // 2, which was added since statement 1.
        let change = s.change(0, &[0, 1], &[]);
        let look = seen(&s, 0);
        assert_eq!(look.left_out.len(), 1);
        assert_eq!(look.left_out[0].label, "device 2");
        assert_eq!(look.left_out[0].words, fingerprint::shown(&s.key(2)));
        assert_eq!(look.left_out[0].number, 2);
        assert_eq!(kinds(&look), ["left_out"]);
        // Only an `added` notice gives a device.
        assert_eq!(look.notices[0].device, None);
        assert_eq!(
            look.notices[0].says,
            format!(
                "({}) \"device 2\" is not in the last change. If you did not mean to remove it, \
                 add it again",
                fingerprint::shown(&s.key(2))
            )
        );
        // Its key is not offered: not in the notice, and not in the list.
        let key = encode_public_key(&s.key(2)).unwrap();
        assert!(!serde_json::to_string(&look).unwrap().contains(&key));

        // Device 1 applies the statement, and shows the same.
        give(&mut s, 1, &change);
        assert_eq!(kinds(&seen(&s, 1)), ["left_out"]);
        // The device that is left out shows nothing of it: it has stopped.
        give(&mut s, 2, &change);
        let stopped = seen(&s, 2);
        assert_eq!(stopped.state, "not_listed");
        assert!(stopped.left_out.is_empty());

        // Cleared on device 1, it is shown there no more.
        let id: [u8; 32] = hex::decode(&seen(&s, 1).notices[0].id)
            .unwrap()
            .try_into()
            .unwrap();
        let now = s.tick();
        assert!(
            clear(&s[1].conn, &s[1].identity, &id, now)
                .unwrap()
                .is_some()
        );
        assert!(seen(&s, 1).left_out.is_empty() && seen(&s, 1).notices.is_empty());
        assert_eq!(seen(&s, 0).left_out.len(), 1);
        // It is kept, cleared (decision 2026-10-04 §16): adding that key
        // on device 1 still says that it was not in the last change, and
        // under which label this device knew it.
        let kept = acts::left_out(&s[1].conn).unwrap();
        assert_eq!(kept.len(), 1);
        assert_eq!((kept[0].key, kept[0].cleared_at), (s.key(2), Some(now)));
        let would =
            crate::adding::would_add(&s[1].conn, &s[1].identity, &s.key(2), "device 2").unwrap();
        assert_eq!(
            would,
            crate::adding::WouldAdd::Adds {
                counts_already: false,
                left_out_as: Some("device 2".into()),
            }
        );
        // Cleared once: there is no such notice to clear again.
        assert_eq!(clear(&s[1].conn, &s[1].identity, &id, now).unwrap(), None);

        // A later statement that lists it ends it on device 0: here, as
        // removed.
        let removal = s.change(0, &[0, 1], &[2]);
        let look = seen(&s, 0);
        assert!(look.left_out.is_empty() && look.notices.is_empty());
        assert_eq!(look.removed.len(), 1);
        // And on device 1, where it was kept cleared: nothing is kept of
        // a key that a statement lists.
        give(&mut s, 1, &removal);
        assert!(acts::left_out(&s[1].conn).unwrap().is_empty());
    }

    /// A device that has said it left is shown as that on each device it
    /// left, until a person clears it there. It is still listed.
    #[test]
    fn test_a_device_that_has_left_is_shown_until_cleared() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        let now = s.tick();
        let word = begin(&s[2].conn, &s[2].identity, now)
            .unwrap()
            .word
            .unwrap();
        // The device that left is told nothing of itself.
        assert!(seen(&s, 2).notices.is_empty());
        for n in [0, 1] {
            assert!(seen(&s, n).notices.is_empty());
            give(&mut s, n, &word);
            let look = seen(&s, n);
            assert_eq!(kinds(&look), ["left"], "{n}");
            assert_eq!(look.notices[0].device, None, "{n}");
            assert!(look.devices[2].left);
            assert!(!look.devices[1].left);
            assert_eq!(
                look.notices[0].says,
                format!(
                    "({}) \"device 2\" left, and started again under another recovery phrase. \
                     It still has the secret that it had, and it is still on your list of \
                     devices. To cut it off, run `cordelia remove-device` with your recovery \
                     phrase",
                    fingerprint::shown(&s.key(2))
                )
            );
            assert_eq!(look.devices.len(), 3);
        }
        // The word of another key in that place is not the device's word.
        let forged = crate::several::entry_by(
            &s[1].identity,
            &s[1].personal(),
            cordelia_core::revision::next_under(None, 2).unwrap(),
            &left_name(&s.key(0)).unwrap(),
            Value::Text("1".into()),
            &[],
        );
        give(&mut s, 1, &forged);
        assert!(!seen(&s, 1).devices[0].left);

        let id: [u8; 32] = hex::decode(&seen(&s, 0).notices[0].id)
            .unwrap()
            .try_into()
            .unwrap();
        let now = s.tick();
        assert!(
            clear(&s[0].conn, &s[0].identity, &id, now)
                .unwrap()
                .is_some()
        );
        assert!(seen(&s, 0).notices.is_empty());
        // It is still shown as having left, in the list.
        assert!(seen(&s, 0).devices[2].left);
        assert_eq!(kinds(&seen(&s, 1)), ["left"]);
    }

    /// A device's word that it left outlives the next change, for as long
    /// as its key is listed and nobody has cleared it (decision
    /// 2026-10-04 §7.1): on the device that makes the change, and on one
    /// that applies it later. The word itself is in the personal channel
    /// of the generation that was left, which nobody reads again.
    #[test]
    fn test_a_word_that_a_device_left_outlives_a_change_until_it_is_cleared() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        let now = s.tick();
        let word = begin(&s[2].conn, &s[2].identity, now)
            .unwrap()
            .word
            .unwrap();
        for n in [0, 1] {
            give(&mut s, n, &word);
            assert_eq!(kinds(&seen(&s, n)), ["left"]);
        }
        let told = seen(&s, 0).notices[0].clone();
        let key_of_2 = seen(&s, 0).devices[2].device.key.clone();
        assert_eq!(seen(&s, 0).said_left(), [key_of_2.as_str()]);

        // Device 1 makes a change that still lists device 2.
        let change = s.change(1, &[0, 1, 2], &[]);
        let after = seen(&s, 1);
        assert_eq!(after.change, Some(3));
        assert_eq!(after.notices, std::slice::from_ref(&told));
        assert!(after.devices[2].left);
        assert_eq!(after.said_left(), [key_of_2.as_str()]);
        // Device 0 applies it later: the word is still shown there.
        give(&mut s, 0, &change);
        assert_eq!(seen(&s, 0).change, Some(3));
        assert_eq!(seen(&s, 0).notices, std::slice::from_ref(&told));
        assert!(seen(&s, 0).devices[2].left);

        // A person clears it on device 0: it is shown there no more, and
        // is still shown on device 1.
        let id: [u8; 32] = hex::decode(&told.id).unwrap().try_into().unwrap();
        let now = s.tick();
        let cleared = clear(&s[0].conn, &s[0].identity, &id, now).unwrap();
        assert_eq!(cleared, Some(told.clone()));
        assert_eq!(clear(&s[0].conn, &s[0].identity, &id, now).unwrap(), None);
        assert!(seen(&s, 0).notices.is_empty());
        assert!(!seen(&s, 0).devices[2].left);
        assert!(seen(&s, 0).said_left().is_empty());
        assert_eq!(kinds(&seen(&s, 1)), ["left"]);

        // A change later that lists it still: kept where it was kept, and
        // not shown again where it was cleared.
        let change = s.change(1, &[0, 1, 2], &[]);
        give(&mut s, 0, &change);
        assert_eq!(seen(&s, 1).notices, std::slice::from_ref(&told));
        assert!(seen(&s, 0).notices.is_empty());
        // And one that lists it no more: the word goes with the device.
        s.change(1, &[0, 1], &[2]);
        assert!(seen(&s, 1).notices.is_empty());
        assert!(acts::left_words(&s[1].conn).unwrap().is_empty());

        // A word that a person had cleared before a change is not kept
        // across it.
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        let now = s.tick();
        let word = begin(&s[2].conn, &s[2].identity, now)
            .unwrap()
            .word
            .unwrap();
        give(&mut s, 0, &word);
        let id: [u8; 32] = hex::decode(&seen(&s, 0).notices[0].id)
            .unwrap()
            .try_into()
            .unwrap();
        clear(&s[0].conn, &s[0].identity, &id, now).unwrap();
        s.change(0, &[0, 1, 2], &[]);
        assert!(seen(&s, 0).notices.is_empty());
        assert!(!seen(&s, 0).devices[2].left);
        assert!(acts::left_words(&s[0].conn).unwrap().is_empty());
    }

    /// A device that cannot go on says why: it was removed, is in no
    /// list, or is closed, with the lists of each head set aside. A device
    /// that goes on with a head set aside names it (decision 2026-10-24
    /// (removal), rules 10 and 11).
    #[test]
    fn test_a_device_that_cannot_go_on_says_why() {
        let mut s = Several::of_one_person(3);
        s.change(0, &[0, 1, 2], &[]);
        s.meet(&[0, 1, 2]);
        // Device 0 removes device 2. Device 1, apart, makes a change of
        // its own.
        let removal = s.change(0, &[0, 1], &[2]);
        let apart = s.change(1, &[0, 1, 2], &[]);
        give(&mut s, 2, &removal);
        let removed = seen(&s, 2);
        assert_eq!(removed.state, "removed");
        assert_eq!(removed.among, "stopped");
        assert_eq!(removed.short.as_deref(), Some("this device was removed"));
        assert_eq!(
            removed.cannot_go_on.as_deref(),
            Some(
                "this device was removed from your devices. To use it again, run `cordelia init \
                 --new-key`. Then add it as a new device"
            )
        );
        assert_eq!(removed.says[0], removed.cannot_go_on.clone().unwrap());
        assert!(!removed.may_add);

        give(&mut s, 0, &apart);
        // The change made apart lists device 2, which device 0 removed: it
        // is set aside, and device 0 goes on.
        let fork = seen(&s, 0);
        assert_eq!(fork.state, "applied");
        assert_eq!(fork.cannot_go_on, None);
        assert_eq!(fork.short.as_deref(), Some(SET_ASIDE_SHORT));
        let says = &fork.set_aside[0].says;
        assert!(
            says.starts_with("a change made separately on ")
                && says.contains("\"device 1\" was put aside. It includes ")
                && says.contains("\"device 2\", which a change made on ")
                && says.ends_with("\"device 0\" removed"),
            "{says}"
        );
        // Its number is in `cordelia devices` alone (decision 2026-11-11
        // (plain words), rule 4).
        assert!(!says.contains("change 3"), "{says}");
        // Both lists: its own, and the other's.
        assert_eq!(fork.change, Some(3));
        assert_eq!(fork.devices.len(), 2);
        assert_eq!(fork.removed.len(), 1);
        let other = fork.apart.unwrap();
        assert_eq!(other.number, 3);
        assert_eq!(other.made_on.label, "device 1");
        assert_eq!(other.devices.len(), 3);
        assert!(other.removed.is_empty());
        // A device that is in no fork shows no other statement.
        assert_eq!(seen(&s, 2).apart, None);
        // Closed, it says the words of rule 10.
        held_rows::set_state(&s[0].conn, State::Fork).unwrap();
        let closed = seen(&s, 0);
        assert_eq!(closed.state, "fork");
        assert_eq!(closed.cannot_go_on.as_deref(), Some(CLOSED_BY_HEADS_WHY));
        assert!(closed.says.contains(&closed.set_aside[0].says));

        // In no list: it says on which device the change was made.
        let mut s = Several::of_one_person(3);
        let change = s.change(0, &[0, 1], &[]);
        give(&mut s, 2, &change);
        let left_out = seen(&s, 2);
        assert_eq!(left_out.state, "not_listed");
        assert_eq!(
            left_out.cannot_go_on,
            Some(format!(
                "this device is not in a change made on ({}) \"device 0\". If it is yours, add \
                 it again from a device that is in that change",
                fingerprint::shown(&s.key(0))
            ))
        );
    }

    /// The look carries what the node knows of each relay's reach, its
    /// class among it, and the node's `word_to_come`, as the node gives
    /// them (decision 2026-10-19 §4, rule 8): the wait after a change reads
    /// both from it, and works neither out again. It does so whether or
    /// not the device follows a phrase.
    #[test]
    fn the_look_carries_word_to_come_and_each_relays_reach() {
        use crate::state::{Class, Holds, Reach, Waits};
        let mut s = Several::new(1);
        let refused = NoRoom {
            at: 1_800_000_100,
            over_allowance: false,
            of: crate::state::RefusedOf::Change,
        };
        let stuck = Reach {
            key: Some([7; 32]),
            about: Some([3; 32]),
            lacks_for: None,
            holds: Holds::Holds,
            reached: true,
            out_of_reach_since: None,
            reference: 1_800_000_000,
            reference_by: ReferenceBy::Reached,
            last_reached: Some(1_800_000_050),
            refused_since: None,
            waits: Some(Waits::Refused),
            refusing_waits_since: Some(1_800_000_060),
            answered_at: Some(1_800_000_050),
            lacking_secs: None,
            class: Some(Class::Stuck),
        };
        let out = Reach {
            holds: Holds::Lacks,
            reached: false,
            out_of_reach_since: Some(1_800_000_300),
            reference_by: ReferenceBy::Change,
            last_reached: None,
            refused_since: Some(1_800_000_200),
            waits: None,
            refusing_waits_since: None,
            lacking_secs: Some(400),
            class: Some(Class::OutLacking),
            lacks_for: Some(crate::state::LacksFor::Room(refused.clone())),
            ..stuck.clone()
        };
        let relay = |name: &str, reach: Reach, no_room| AtRelay {
            relay: name.to_string(),
            holds_latest: None,
            heard_since_woke: true,
            no_room,
            another_form: 0,
            refuses: None,
            read_short_since: None,
            reach,
            key: None,
        };
        let mut at = AtRelays {
            relays: vec![
                relay("one.example:1", stuck, None),
                relay("two.example:1", out, Some(refused)),
            ],
            cannot_go_on: None,
            word_to_come: true,
            woke_at: None,
        };
        for phrase in [false, true] {
            if phrase {
                s.make_phrase(0);
            }
            for to_come in [true, false] {
                at.word_to_come = to_come;
                let seen = look(&s[0].conn, &s[0].identity, &at, s.now).unwrap();
                assert_eq!(seen.word_to_come, to_come);
                let json = serde_json::to_value(&seen).unwrap();
                assert_eq!(json["word_to_come"], to_come);
                // Where an entry is kept and not yet noted, it came to be
                // kept now (decision 2026-10-19, rule 11).
                assert_eq!(json["relays_known_since"].as_i64(), phrase.then_some(s.now));
                assert_eq!(
                    json["relays"][0]["reach"],
                    serde_json::json!({
                        "about": hex::encode([3; 32]), "lacks_for": null,
                        "class": "stuck", "holds": "holds", "reached": true,
                        "out_of_reach_since": null, "reference": 1_800_000_000,
                        "reference_by": "reached", "refused_since": null,
                        "last_reached": 1_800_000_050, "waits": "refused",
                        "refusing_waits_since": 1_800_000_060, "no_room": null,
                        "answered_at": 1_800_000_050, "lacking_secs": null,
                    })
                );
                assert_eq!(
                    json["relays"][1]["reach"],
                    serde_json::json!({
                        "about": hex::encode([3; 32]),
                        "lacks_for": { "room": { "at": 1_800_000_100, "over_allowance": false,
                                                 "of": "change" } },
                        "class": "out_lacking", "holds": "lacks", "reached": false,
                        "out_of_reach_since": 1_800_000_300, "reference": 1_800_000_000,
                        "reference_by": "change", "refused_since": 1_800_000_200,
                        "last_reached": null, "waits": null, "refusing_waits_since": null,
                        "no_room": { "at": 1_800_000_100, "over_allowance": false,
                                     "of": "change" },
                        "answered_at": 1_800_000_050, "lacking_secs": 400,
                    })
                );
                // What the command reads back is what the node gave.
                let back: ReachLook =
                    serde_json::from_value(json["relays"][1]["reach"].clone()).unwrap();
                assert_eq!(back, seen.relays[1].reach);
            }
        }
    }

    /// What a relay refused for room is said as what it is (decision
    /// 2026-10-19 §2, rule 6): by which channel of the device's own it
    /// was, and never as a new channel at a full relay. A refusal of the
    /// change entry, and one for the address's allowance, are said as
    /// before. Of a refusal of the personal channel and of a name's in one
    /// pass, the personal channel's is kept; in another pass, the latest.
    #[test]
    fn a_refusal_for_room_says_which_channel() {
        let mut s = Several::new(1);
        s.make_phrase(0);
        let refused = |of: RefusedOf, over_allowance: bool| NoRoom {
            at: 1_800_000_000,
            over_allowance,
            of,
        };
        let said_of = |s: &Several, no_room: NoRoom| -> String {
            let at = AtRelays {
                relays: vec![AtRelay {
                    relay: "one.example:1".into(),
                    holds_latest: Some(true),
                    heard_since_woke: true,
                    no_room: Some(no_room),
                    another_form: 0,
                    refuses: None,
                    read_short_since: None,
                    reach: Default::default(),
                    key: None,
                }],
                cannot_go_on: None,
                word_to_come: false,
                woke_at: None,
            };
            let look = look(&s[0].conn, &s[0].identity, &at, s.now).unwrap();
            let [said] = look.says.as_slice() else {
                panic!("{:?}", look.says);
            };
            assert_eq!(look.relays[0].no_room.as_ref(), Some(said));
            said.clone()
        };
        let cases = [
            (
                refused(RefusedOf::Personal, false),
                "one.example:1 had no room for what you sent at 08:00 UTC on 2027-01-15: the \
                 relay is full, or what your devices keep there is.",
            ),
            (
                refused(RefusedOf::Name("lab".into()), false),
                "one.example:1 had no room for what you sent at 08:00 UTC on 2027-01-15: the \
                 relay is full, or your memory of lab there is as large as a relay keeps.",
            ),
            (
                refused(RefusedOf::Pair, false),
                "one.example:1 had no room for what you sent at 08:00 UTC on 2027-01-15: the \
                 relay is full, so no device can be added through it now.",
            ),
            (
                refused(RefusedOf::Change, false),
                "one.example:1 had no room for the change at 08:00 UTC on 2027-01-15 (it is \
                 full)",
            ),
            (
                refused(RefusedOf::Change, true),
                "one.example:1 had no room for the change at 08:00 UTC on 2027-01-15 (this \
                 address is over its allowance of new channels there)",
            ),
            (
                refused(RefusedOf::Personal, true),
                "one.example:1 had no room for a new channel at 08:00 UTC on 2027-01-15 (this \
                 address is over its allowance of new channels there)",
            ),
            (
                refused(RefusedOf::Name("lab".into()), true),
                "one.example:1 had no room for a new channel at 08:00 UTC on 2027-01-15 (this \
                 address is over its allowance of new channels there)",
            ),
        ];
        for (no_room, says) in cases {
            let said = said_of(&s, no_room.clone());
            assert_eq!(said, says, "{no_room:?}");
            if !no_room.over_allowance {
                assert!(!said.contains("a new channel"), "{said}");
            }
        }

        // One pass refuses the personal channel and then a name's: the
        // personal channel's is kept. A pair channel's before it in the
        // pass gives way to it.
        let mut kept = None;
        assert!(NoRoom::keep(&mut kept, refused(RefusedOf::Pair, false), 1));
        assert!(NoRoom::keep(
            &mut kept,
            refused(RefusedOf::Personal, false),
            1
        ));
        assert!(!NoRoom::keep(
            &mut kept,
            refused(RefusedOf::Name("lab".into()), false),
            1
        ));
        assert!(!NoRoom::keep(
            &mut kept,
            refused(RefusedOf::Change, false),
            1
        ));
        assert_eq!(kept, Some((refused(RefusedOf::Personal, false), 1)));
        // The personal channel again in that pass: the later is kept.
        let later = NoRoom {
            at: 1_800_000_060,
            ..refused(RefusedOf::Personal, false)
        };
        assert!(NoRoom::keep(&mut kept, later.clone(), 1));
        assert_eq!(kept, Some((later, 1)));
        // In the next pass, the latest.
        assert!(NoRoom::keep(
            &mut kept,
            refused(RefusedOf::Name("lab".into()), false),
            2
        ));
        assert_eq!(
            kept,
            Some((refused(RefusedOf::Name("lab".into()), false), 2))
        );
    }

    /// What the node says of each relay is said: one that the device has
    /// not heard from since it woke, one that does not hold the latest
    /// change, and one that had no room. And a change that could not be
    /// applied. A device that follows no phrase says nothing of a relay.
    #[test]
    fn test_what_the_node_says_of_its_relays_is_said() {
        let mut s = Several::new(1);
        let relay = |name: &str, holds, heard, no_room| AtRelay {
            relay: name.to_string(),
            holds_latest: holds,
            heard_since_woke: heard,
            no_room,
            another_form: 0,
            refuses: None,
            read_short_since: None,
            reach: Default::default(),
            key: None,
        };
        let full = NoRoom {
            at: 1_800_000_000,
            over_allowance: true,
            of: RefusedOf::Personal,
        };
        let woke = s.now - 60;
        let mut at = AtRelays {
            relays: vec![
                relay("one.example:1", Some(true), true, None),
                relay("two.example:1", None, false, None),
                relay("three.example:1", Some(false), true, Some(full)),
            ],
            cannot_go_on: None,
            word_to_come: false,
            woke_at: Some(woke),
        };
        let seen_at =
            |s: &Several, at: &AtRelays| look(&s[0].conn, &s[0].identity, at, s.now).unwrap();
        let none = seen_at(&s, &at);
        assert_eq!(none.relays.len(), 3);
        assert_eq!(none.says.join("\n"), NO_PHRASE);

        s.make_phrase(0);
        let look = seen_at(&s, &at);
        assert_eq!(look.woke_at, Some(woke));
        assert_eq!(
            look.says,
            [
                format!(
                    "has not heard from two.example:1 since it started or woke at {}. A change \
                     made while this device was off is possibly there, and did not reach this \
                     device",
                    when(woke, s.now)
                )
                .as_str(),
                "three.example:1 does not have the latest change to your devices yet",
                "three.example:1 had no room for a new channel at 08:00 UTC on 2027-01-15 \
                 (this address is over its allowance of new channels there)",
            ]
        );
        assert_eq!(look.cannot_go_on, None);
        assert_eq!(look.relays[0].holds_latest, Some(true));
        assert!(!look.relays[1].heard_since_woke);

        // An entry of the device's own that a relay holds in another
        // form is said in a line, for that relay.
        at.relays[0].another_form = 1;
        at.relays[1].another_form = 3;
        let look = seen_at(&s, &at);
        assert!(
            look.says.contains(
                &"an entry of this device is at one.example:1 in another form. The next edit of \
              the file replaces both"
                    .to_string()
            )
        );
        assert!(
            look.says.contains(
                &"3 entries of this device are at two.example:1 in another form. The next edit \
              of each file replaces both forms"
                    .to_string()
            )
        );
        assert_eq!(look.relays[1].another_form, 3);
        at.relays[0].another_form = 0;
        at.relays[1].another_form = 0;
        // And a relay that holds a change which the device refuses.
        at.relays[0].refuses = Some("the statement undoes a removal".into());
        let look = seen_at(&s, &at);
        assert!(
            look.says.contains(
                &"one.example:1 has a change to your devices that this device cannot use (the \
                  statement undoes a removal). While the relay has that change, this device does \
                  not send to it or receive from it"
                    .to_string()
            )
        );
        at.relays[0].refuses = None;

        at.cannot_go_on = Some(CannotGoOn::NotApplied {
            relay: "one.example:1".into(),
            why: "the disk is full".into(),
        });
        let look = seen_at(&s, &at);
        assert_eq!(
            look.cannot_go_on.as_deref(),
            Some(
                "this device cannot use a change to your devices that one.example:1 sent (the \
                 disk is full). Until it can, it sends and receives nothing. It tries again at \
                 each pass"
            )
        );
        assert_eq!(
            look.short.as_deref(),
            Some("a change to your devices could not be used here")
        );
        assert!(!look.change_not_read);

        // And one that this version cannot read: an update reads it.
        at.cannot_go_on = Some(CannotGoOn::NotRead {
            relay: "one.example:1".into(),
        });
        let look = seen_at(&s, &at);
        assert!(look.change_not_read);
        assert_eq!(
            look.short.as_deref(),
            Some("this version cannot read a change to your devices")
        );
        assert_eq!(
            look.cannot_go_on.as_deref(),
            Some(
                "this version cannot read a change to your devices that one.example:1 sent. A \
                 later version made that change, and it can remove a device. Until this device \
                 reads it, it sends and receives nothing. What it writes meanwhile is kept, and \
                 goes then. Update Cordelia on this device, to the version that your other \
                 devices run. If that does not change this, make a new recovery phrase on one \
                 device with `cordelia phrase`. Then add your other devices there"
            )
        );

        // And a store that takes no write, though no change came.
        at.cannot_go_on = Some(CannotGoOn::TakesNoWrite {
            why: "database or disk is full".into(),
        });
        let look = seen_at(&s, &at);
        assert!(look.takes_no_write && !look.change_not_read);
        assert_eq!(
            look.short.as_deref(),
            Some("this device cannot write to its disk")
        );
        assert_eq!(
            look.cannot_go_on.as_deref(),
            Some(
                "this device cannot write to its disk (database or disk is full). So it could not \
                 keep a change that removes a device, and it sends and receives nothing. Make \
                 room on the disk, and see that Cordelia can write there. It tries again at \
                 each pass"
            )
        );
    }

    /// A key that a person typed is shown with what became of it: the
    /// node asks until its hour ends, says when it was taken, and says
    /// when the hour has gone.
    #[test]
    fn test_a_typed_key_is_shown_with_what_became_of_it() {
        let s = Several::new(1);
        let (conn, key) = (&s[0].conn, [4u8; 32]);
        let seen_at = |now: i64| {
            look(conn, &s[0].identity, &AtRelays::default(), now)
                .unwrap()
                .accepting
        };
        acts::type_key(conn, &key, "no_phrase", s.now).unwrap();
        let asking = seen_at(s.now + 10);
        assert_eq!(asking.len(), 1);
        assert!(asking[0].asking && !asking[0].taken);
        assert_eq!(asking[0].taken_at, None);
        assert_eq!(asking[0].until, s.now + 3600);
        assert!(asking[0].says().starts_with(&format!(
            "this device waits for the device ({}) to send what it needs, until ",
            fingerprint::shown(&key)
        )));
        // The hour has gone.
        let gone = seen_at(s.now + 3600);
        assert!(!gone[0].asking && !gone[0].taken);
        assert!(gone[0].says().contains("is over, and nothing was received"));
        // Taken within it.
        acts::spend_typed_key(conn, &key, s.now, s.now + 20, "this device has joined").unwrap();
        let taken = seen_at(s.now + 30);
        assert!(taken[0].taken && !taken[0].asking);
        // When it was taken is said with it.
        assert_eq!(taken[0].taken_at, Some(s.now + 20));
        assert_eq!(
            taken[0].says(),
            format!(
                "accepted the device ({}): this device has joined",
                fingerprint::shown(&key)
            )
        );
        // A day on, it is said no more.
        assert!(seen_at(s.now + 24 * 3600).is_empty());
    }

    /// What a version before kept of a joining, or of a change received, is
    /// said without "up to date": a person reads that as said of their
    /// memory, which can still be on its way (#489). So it is on the day of an
    /// upgrade too. Anything else that is kept is said as it is.
    #[test]
    fn what_was_kept_of_a_joining_is_said_without_up_to_date() {
        for (kept, says) in [
            ("this device joined. It is up to date", "this device joined"),
            (
                "this device left the recovery phrase that it was alone under, and joined. It is \
                 up to date",
                "this device left the recovery phrase that it was alone under, and joined",
            ),
            (
                "this device received a change, and it is up to date",
                "this device received a change",
            ),
            ("this device joined", "this device joined"),
        ] {
            let mut s = Several::of_one_person(2);
            let now = s.tick();
            let from = s.key(0);
            acts::type_key(&s[1].conn, &from, "no_phrase", now).unwrap();
            acts::spend_typed_key(&s[1].conn, &from, now, now, kept).unwrap();
            let look = seen(&s, 1);
            assert_eq!(look.accepting[0].said.as_deref(), Some(says));
            let line = format!(
                "accepted the device ({}): {says}",
                fingerprint::shown(&from)
            );
            assert!(look.says.contains(&line), "{:?}", look.says);
        }
    }

    /// What became of a typed key that was taken ("this device has
    /// joined") is said in a status only while it is so (decision
    /// 2026-10-04 §5.1): a device that was removed since, or is in no
    /// list of the last change, has joined nobody. The key is kept, and
    /// is still listed with what became of it.
    #[test]
    fn test_a_joining_is_not_said_once_the_device_has_stopped() {
        for removed in [true, false] {
            let mut s = Several::of_one_person(3);
            let now = s.tick();
            let from = s.key(0);
            acts::type_key(&s[2].conn, &from, "no_phrase", now).unwrap();
            acts::spend_typed_key(&s[2].conn, &from, now, now, "this device has joined").unwrap();
            let joined = format!(
                "accepted the device ({}): this device has joined",
                fingerprint::shown(&from)
            );
            let before = seen(&s, 2);
            assert_eq!(before.state, "applied");
            assert!(before.says.contains(&joined), "{:?}", before.says);

            // It is removed, or left out of the next change.
            let change = match removed {
                true => s.change(0, &[0, 1], &[2]),
                false => s.change(0, &[0, 1], &[]),
            };
            give(&mut s, 2, &change);
            let after = seen(&s, 2);
            let stands = if removed { "removed" } else { "not_listed" };
            assert_eq!(after.state, stands);
            assert!(
                after.says.iter().all(|line| !line.contains("has joined")),
                "{stands}: {:?}",
                after.says
            );
            assert_eq!(after.says[0], after.cannot_go_on.clone().unwrap());
            // Nothing was deleted: the key is listed as it was.
            assert_eq!(after.accepting.len(), 1, "{stands}");
            assert!(after.accepting[0].taken, "{stands}");
            assert_eq!(after.accepting[0].says(), joined);
        }
        // A key that is still asked for is said, wherever the device
        // stands: that is so now.
        let mut s = Several::of_one_person(3);
        let now = s.tick();
        acts::type_key(&s[2].conn, &s.key(0), "no_phrase", now).unwrap();
        let change = s.change(0, &[0, 1], &[2]);
        give(&mut s, 2, &change);
        let asking = seen(&s, 2);
        assert_eq!(asking.state, "removed");
        assert!(
            asking
                .says
                .iter()
                .any(|line| line.starts_with("this device waits for the device (")),
            "{:?}",
            asking.says
        );
    }

    /// Once fewer than sixteen statements are left to a phrase, a look
    /// says how many: after statement 241, and not after statement 240.
    #[test]
    fn test_a_look_says_how_many_statements_are_left_once_fewer_than_sixteen_are() {
        assert_eq!(statements_left(1), None);
        assert_eq!(statements_left(240), None);
        assert_eq!(statements_left(241), Some(15));
        assert_eq!(statements_left(255), Some(1));
        assert_eq!(statements_left(256), Some(0));
        // A look says it of the statement applied.
        let mut s = Several::of_one_person(1);
        s.change(0, &[0], &[]);
        let look = seen(&s, 0);
        assert_eq!((look.change, look.statements_left), (Some(2), None));
    }

    /// A file's name is put in a line of the status only as far as its
    /// first characters, with a mark where it was cut (decision
    /// 2026-10-04 §16): another device may have written it, at any
    /// length.
    #[test]
    fn test_a_files_name_is_cut_where_it_is_put_in_a_line() {
        use cordelia_core::protocol::FILE_NAME_SHOWN_CHARS;
        assert_eq!(FILE_NAME_SHOWN_CHARS, 120);
        assert_eq!(name_shown("notes.md"), "notes.md");
        // Characters are counted, and not bytes.
        let just = "\u{e9}".repeat(FILE_NAME_SHOWN_CHARS);
        assert_eq!(name_shown(&just), just);
        let long = format!("{just}x.md");
        assert_eq!(name_shown(&long), format!("{just}..."));

        let mut s = Several::new(1);
        s.make_phrase(0);
        note_not_carried(&s[0].conn, &[("lab".into(), long.clone())]).unwrap();
        let look = seen(&s, 0);
        assert_eq!(look.not_carried[0].file, long);
        let line = look
            .says
            .iter()
            .find(|line| line.contains("were not copied over"))
            .expect("the look says what was not carried");
        assert!(line.contains(&format!("{just}... in lab")), "{line}");
        assert!(!line.contains("x.md"), "{line}");
    }

    // ── The carried word (decision 2026-10-19 §4, rules 5 and 6) ────

    /// Device 1's look at device 0, after a change under which both
    /// applied statement 2, once device 1 is given what device 0 holds.
    fn after_a_change() -> Several {
        let mut s = Several::of_one_person(2);
        s.hold(&[0, 1], "lab");
        s.write(0, "lab", "notes.md", "one");
        s.meet(&[0, 1]);
        let change = s.change(0, &[0, 1], &[]);
        let now = s.tick();
        take(&s[1].conn, &s[1].identity, &change, now).unwrap();
        s.pass(0, 1);
        s
    }

    /// Device `signer` writes `value` under `name` in the personal channel
    /// at `rev`, and device 1 takes it through the one door.
    fn written(s: &mut Several, signer: usize, rev: u64, name: &str, value: Value) {
        let personal = s[1].personal();
        let entry = crate::several::entry_by(&s[signer].identity, &personal, rev, name, value, &[]);
        let now = s.tick();
        take(&s[1].conn, &s[1].identity, &entry, now).unwrap();
    }

    /// What device 1's look reads of device 0's carried word.
    fn read_of_0(s: &Several) -> Option<CarriedWordLook> {
        let seen = look(
            &s[1].conn,
            &s[1].identity,
            &AtRelays::default(),
            crate::several::START,
        )
        .unwrap();
        let key = encode_public_key(&s.key(0)).unwrap();
        let device = seen.devices.iter().find(|device| device.device.key == key);
        device.unwrap().carried_word.clone()
    }

    /// The bytes of a word, put together by hand: the number, the count of
    /// keys and the keys, and the two counts.
    fn bytes_of(number: u64, keys: &[[u8; 32]], more: u16, not_yet: u16) -> Value {
        let mut bytes = number.to_be_bytes().to_vec();
        bytes.push(keys.len() as u8);
        for key in keys {
            bytes.extend_from_slice(key);
        }
        bytes.extend_from_slice(&more.to_be_bytes());
        bytes.extend_from_slice(&not_yet.to_be_bytes());
        Value::Other(bytes)
    }

    /// A device reads a carried word only from the key in its slot's
    /// name, signed by a key that counts, under the statement it has
    /// applied, beside that device's word under `applied/` of that number
    /// without ` sent`, and well formed (decision 2026-10-19 §4, rule 5).
    /// Where `sent` is there too, `sent` is what is read.
    #[test]
    fn the_carried_word_is_read_only_from_its_own_key_under_the_applied_number() {
        let mut s = after_a_change();
        let reached = reached_name(&s.key(0)).unwrap();
        let (a, b) = ([0xa1; 32], [0xa2; 32]);
        let looked = |keys: &[[u8; 32]], more: u64, not_yet: u64| CarriedWordLook {
            keys: keys
                .iter()
                .map(|key| encode_public_key(key).unwrap())
                .collect(),
            more,
            not_yet,
        };
        assert_eq!(read_of_0(&s), None);
        // Another device signed the slot: not read.
        written(&mut s, 1, 10, &reached, bytes_of(2, &[a], 0, 1));
        assert_eq!(read_of_0(&s), None);
        // Its own, well formed: read, a fourth field of 0 among them.
        written(&mut s, 0, 11, &reached, bytes_of(2, &[a, b], 0, 0));
        assert_eq!(read_of_0(&s), Some(looked(&[a, b], 0, 0)));
        // Each malformed word is no word, and the next good one is read.
        let nine: Vec<[u8; 32]> = (1..=9).map(|n| [n; 32]).collect();
        let eight = &nine[..8];
        let mut rev = 12;
        for (bad, why) in [
            (bytes_of(3, &[a], 0, 1), "of another number"),
            (bytes_of(2, &nine, 0, 0), "nine keys"),
            (bytes_of(2, &[], 0, 2), "no key"),
            (bytes_of(2, &[a, a], 0, 0), "a key twice"),
            (
                bytes_of(2, &[a], 1, 0),
                "a third field with fewer than eight keys",
            ),
            (bytes_of(2, eight, 257, 0), "a count over 256"),
            (bytes_of(2, &[a], 0, 257), "a count over 256"),
            (Value::Other(vec![0; 3]), "malformed"),
            (Value::Text("2".into()), "a text"),
            (Value::Delete, "a delete"),
        ] {
            written(&mut s, 0, rev, &reached, bad);
            assert_eq!(read_of_0(&s), None, "{why}");
            written(&mut s, 0, rev + 1, &reached, bytes_of(2, &[a], 0, 1));
            assert_eq!(read_of_0(&s), Some(looked(&[a], 0, 1)), "after {why}");
            rev += 2;
        }
        // Eight keys, and more counted, at the bounds.
        written(&mut s, 0, rev, &reached, bytes_of(2, eight, 256, 256));
        assert_eq!(read_of_0(&s), Some(looked(eight, 256, 256)));
        rev += 1;
        written(&mut s, 0, rev, &reached, bytes_of(2, &[a], 0, 1));

        // The key does not count: by a counting in which it is not.
        let held = held(&s[1].conn).unwrap().unwrap();
        let statement = &held.statement.statement;
        let kept = held_rows::additions(&s[1].conn).unwrap();
        let reader = Reader::of(&s[1].conn, statement, &kept).unwrap();
        let counts = Counting::of(statement, &kept, &[]);
        let key = s.key(0);
        let word = reader.carried_word(&s[1].conn, &key, &counts).unwrap();
        assert_eq!(word, Some(looked(&[a], 0, 1)));
        let mut alone = statement.clone();
        alone.devices.retain(|device| device.key != key);
        let not = Counting::of(&alone, &[], &[]);
        assert!(!not.counts(&key));
        let word = reader.carried_word(&s[1].conn, &key, &not).unwrap();
        assert_eq!(word, None);

        // Its word under `applied/` is of another number.
        let applied = applied_name(&s.key(0)).unwrap();
        written(&mut s, 0, 50, &applied, Value::Text("3".into()));
        assert_eq!(read_of_0(&s), None);
        // Of this number, and sent: `sent` is read, and not this.
        written(&mut s, 0, 51, &applied, Value::Text("2 sent".into()));
        assert_eq!(read_of_0(&s), None);
        let seen = look(
            &s[1].conn,
            &s[1].identity,
            &AtRelays::default(),
            crate::several::START,
        )
        .unwrap();
        assert!(
            seen.devices
                .iter()
                .any(|device| !device.this_device && device.sent)
        );
        // Of this number alone: read again.
        written(&mut s, 0, 52, &applied, Value::Text("2".into()));
        assert_eq!(read_of_0(&s), Some(looked(&[a], 0, 1)));
    }

    /// A relay that another device's carried word names is shown three
    /// ways (decision 2026-10-19, rule 6): by the name that this device's
    /// configuration gives it, where it knows its key; else, for a default
    /// relay, by its name in the program; else by its key, written whole.
    #[test]
    fn a_relay_is_named_three_ways() {
        let laptop_relay = encode_public_key(&[0xa1; 32]).unwrap();
        let unknown = encode_public_key(&[0xa3; 32]).unwrap();
        let relays = [
            ("relay-a.example:9474", Some(laptop_relay.as_str())),
            ("relay-b.example:9474", None),
        ];
        assert_eq!(relay_named(&laptop_relay, &relays), "relay-a.example:9474");
        assert_eq!(
            relay_named(FALLBACK_PEER_KEYS[1], &relays),
            FALLBACK_PEERS[1]
        );
        assert_eq!(
            relay_named(&unknown, &relays),
            format!("the relay with key {unknown}")
        );
        // A default relay set up under a name of this device's own goes by
        // that name.
        let renamed = [("my-relay:9474", Some(FALLBACK_PEER_KEYS[0]))];
        assert_eq!(
            relay_named(FALLBACK_PEER_KEYS[0], &renamed),
            "my-relay:9474"
        );
        // With more counted.
        let word = CarriedWordLook {
            keys: vec![laptop_relay.clone(), unknown.clone()],
            more: 0,
            not_yet: 1,
        };
        assert_eq!(
            held_named(&word, &relays),
            format!("relay-a.example:9474 and the relay with key {unknown}")
        );
        let more = CarriedWordLook { more: 3, ..word };
        assert_eq!(
            held_named(&more, &relays),
            format!("relay-a.example:9474, the relay with key {unknown} and 3 more")
        );
        assert_eq!(joined(&["a".into(), "b".into(), "c".into()]), "a, b and c");
        assert_eq!(joined(&["a".into()]), "a");
    }

    /// What a status says of a relay (decision 2026-10-19 §5, T1 to T3),
    /// word for word: T1 for one not heard since the device started or
    /// woke, with `<when>` with and without its date; T2 for one out of
    /// reach that lacks the change, and T3 for one that holds it, each
    /// with `<since>` in both forms, whether or not it has answered since
    /// the device woke; and the line of before for one that is reached.
    #[test]
    fn each_line_word_for_word() {
        // Noon, 2026-10-21, in UTC.
        let now = 1_792_584_000;
        let relay = |heard: bool, holds_latest: Option<bool>, reach: ReachLook| AtRelayLook {
            relay: "b.example:9474".into(),
            holds_latest,
            heard_since_woke: heard,
            no_room: None,
            no_room_at: None,
            connected_secs: None,
            another_form: 0,
            refuses: None,
            read_short_since: None,
            read_short: None,
            key: None,
            has_what_was_carried: None,
            reach,
        };
        // The change entry that the device keeps, as the look names it.
        let latest = Some("0101");
        let reach = |holds: Holds, out: Option<i64>, last_reached: Option<i64>| ReachLook {
            about: latest.map(str::to_string),
            lacks_for: None,
            class: None,
            holds,
            reached: false,
            out_of_reach_since: out,
            reference: now - 900,
            reference_by: ReferenceBy::Change,
            last_reached,
            refused_since: None,
            waits: None,
            refusing_waits_since: None,
            no_room: None,
            answered_at: None,
            lacking_secs: None,
        };
        let t1 = relay(false, None, reach(Holds::Neither, None, None));
        assert_eq!(
            t1.says(Some(now - 600), latest, now),
            [
                "has not heard from b.example:9474 since it started or woke at 11:50 UTC. A change \
              made while this device was off is possibly there, and did not reach this device"
            ]
        );
        assert_eq!(
            t1.says(Some(now - 86_400 - 600), latest, now),
            [
                "has not heard from b.example:9474 since it started or woke at 11:50 UTC on \
              2026-10-20. A change made while this device was off is possibly there, and did not \
              reach this device"
            ]
        );
        // A relay in the third state out of reach is still T1.
        let third_out = relay(false, None, reach(Holds::Neither, Some(now - 60), None));
        assert_eq!(
            third_out.says(Some(now - 600), latest, now),
            t1.says(Some(now - 600), latest, now)
        );
        for heard in [false, true] {
            let t2 = relay(
                heard,
                Some(false),
                reach(Holds::Lacks, Some(now - 60), None),
            );
            assert_eq!(
                t2.says(Some(now - 600), latest, now),
                [
                    "b.example:9474 cannot be reached from here. It possibly does not have the \
                     latest change to your devices. It has not answered since this device took \
                     in the latest change at 11:45 UTC"
                ]
            );
            let t3 = relay(
                heard,
                None,
                reach(Holds::Holds, Some(now - 60), Some(now - 300)),
            );
            assert_eq!(
                t3.says(Some(now - 600), latest, now),
                [
                    "b.example:9474 cannot be reached from here. It has not been reached since \
                     11:55 UTC. It has the latest change to your devices, and this device sends \
                     through your other relays"
                ]
            );
        }
        // What is known of a relay about the entry before says nothing of
        // this one: the lines of before.
        let mut before = relay(true, Some(false), reach(Holds::Lacks, Some(now - 60), None));
        before.reach.about = Some("0202".into());
        assert_eq!(
            before.says(Some(now - 600), latest, now),
            ["b.example:9474 does not have the latest change to your devices yet"]
        );
        let reached = relay(true, Some(false), reach(Holds::Lacks, None, Some(now - 10)));
        assert_eq!(
            reached.says(Some(now - 600), latest, now),
            ["b.example:9474 does not have the latest change to your devices yet"]
        );
    }

    /// What a status, and `cordelia devices`, say of a relay that is well
    /// but for its reads, which never end (decision 2026-10-19 §4, rule
    /// 15): since when, from what the node says; and nothing where the node
    /// says nothing.
    #[test]
    fn a_relay_whose_reads_never_end_is_said_since_when() {
        // Noon, 2026-10-21, in UTC.
        let now = 1_792_584_000;
        let at = |read_short_since| AtRelays {
            relays: vec![AtRelay {
                relay: "b.example:9474".into(),
                holds_latest: Some(true),
                heard_since_woke: true,
                no_room: None,
                another_form: 0,
                refuses: None,
                read_short_since,
                reach: Default::default(),
                key: None,
            }],
            ..Default::default()
        };
        let says = |at: &AtRelays| {
            let look = relays(at).remove(0);
            (look.read_short_since, look.says(None, None, now))
        };
        assert_eq!(says(&at(None)), (None, Vec::new()));
        let since = now - 700;
        let said = "b.example:9474 has not given this device everything since 11:48 UTC on \
                    2026-10-21. It is slow, or something is wrong with it. This device goes on \
                    with your other relays, if you have more than one. If you run this relay, \
                    look at its log";
        assert_eq!(
            says(&at(Some(since))),
            (Some(since), vec![said.to_string()])
        );
    }

    /// **"Since" says since what** (decision 2026-10-24, rule 6): one
    /// case for each moment a reference can be, with and without when the
    /// relay was last reached. A relay reached since its reference has not
    /// been reached since then; one reached only before it says when that
    /// was. The case that was seen: a relay last reached at 10:48, the
    /// change applied here at 10:53.
    #[test]
    fn since_says_since_what() {
        // 11:00, 2026-10-21, in UTC.
        let now = 1_792_580_400;
        let (at_10_48, at_10_53) = (now - 12 * 60, now - 7 * 60);
        let reach = |by: ReferenceBy, last_reached: Option<i64>| ReachLook {
            about: None,
            class: None,
            holds: Holds::Lacks,
            reached: false,
            out_of_reach_since: Some(now - 60),
            reference: at_10_53,
            reference_by: by,
            last_reached,
            refused_since: None,
            waits: None,
            refusing_waits_since: None,
            no_room: None,
            answered_at: None,
            lacking_secs: None,
            lacks_for: None,
        };
        let cases = [
            (
                ReferenceBy::Change,
                "has not answered since this device took in the latest change at 10:53 UTC",
            ),
            (
                ReferenceBy::Start,
                "has not answered since this device started at 10:53 UTC",
            ),
            (
                ReferenceBy::Sleep,
                "has not answered since this device woke from sleep at 10:53 UTC",
            ),
            (ReferenceBy::Reached, "has not been reached since 10:53 UTC"),
        ];
        for (by, says) in cases {
            assert_eq!(since(&reach(by, None), now), says, "{by:?}");
            // Last reached at the reference, or after it: since then.
            assert_eq!(
                since(&reach(by, Some(at_10_53)), now),
                "has not been reached since 10:53 UTC",
                "{by:?}"
            );
        }
        assert_eq!(
            since(&reach(ReferenceBy::Change, Some(at_10_48)), now),
            "has not answered since this device took in the latest change at 10:53 UTC (it was \
             last reached at 10:48 UTC)"
        );
        assert_eq!(
            since(&reach(ReferenceBy::Sleep, Some(at_10_48)), now),
            "has not answered since this device woke from sleep at 10:53 UTC (it was last \
             reached at 10:48 UTC)"
        );
        assert_eq!(
            since(&reach(ReferenceBy::Change, Some(at_10_48 - 86_400)), now),
            "has not answered since this device took in the latest change at 10:53 UTC (it was \
             last reached at 10:48 UTC on 2026-10-20)"
        );
    }

    /// The seven days of the amber of a relay not known to hold the latest
    /// change run from the later of when this device came to keep the
    /// change entry and when this version first started on its database
    /// (decision 2026-10-19, rule 11). An entry that the node has not yet
    /// noted came to be kept now; with no entry kept, only the start is
    /// known.
    #[test]
    fn the_seven_days_run_from_the_later_of_the_two_times() {
        use crate::at_relays::known;
        let now = 1_900_000_000;
        let mut s = Several::of_one_person(2);
        let since = |s: &Several| relays_known_since(&s[0].conn, now).unwrap();
        // Not yet noted: now.
        assert_eq!(since(&s), Some(now));
        known::started(&s[0].conn, &[], 1_000).unwrap();
        assert_eq!(since(&s), Some(1_000));
        // A later entry, not yet noted, and then noted.
        s.change(0, &[0, 1], &[]);
        assert_eq!(since(&s), Some(now));
        known::note_kept(&s[0].conn, 3_000).unwrap();
        assert_eq!(since(&s), Some(3_000));
        // This version first started after the entry came to be kept.
        let mut read = known::read(&s[0].conn).unwrap();
        read.first_started = Some(5_000);
        meta::set(
            &s[0].conn,
            meta::PERSON_RELAYS_KNOWN,
            &serde_json::to_string(&read).unwrap(),
        )
        .unwrap();
        assert_eq!(since(&s), Some(5_000));
    }
}
