//! Making, sharing and taking a shared channel (decision 2026-10-10 §3.1,
//! §3.2, §3.4, §5.1 to §5.5, §8.1, §8.2): what `cordelia shared new`,
//! `share`, `accept --channel`, `label`, `shared rename`, `shared drop` and
//! `shared list` do on the node, behind the routes of
//! [`crate::sharing_routes`].
//!
//! - **Every check is made here, on the node, and every text a person reads
//!   before a yes is made here too** ([`Plan::asks`]): a command shows the
//!   text the node gives, and hands it back with its yes; the node makes the
//!   plan again, and refuses where its text is now another (5.6).
//! - **A relay is the configuration's, by key** (§8.1, §8.2): a card's relay
//!   is one of the device's own where the configuration knows a relay by
//!   that key ([`OwnRelay`]), and is shown by the configuration's address
//!   and the four words of its key. A card holds no text another chose.
//! - **A share** (§3.1) is one entry in the share pair channel of this
//!   device and the taker's key, kept for two hours ([`drop_old_shares`]),
//!   one waiting for a key at a time, eight at most. The node's own, made
//!   from a repository's list, are counted apart (`may_share`; decision
//!   2026-11-06 (joining), rule 4.2).
//! - **A key typed for a channel** (§3.2) is kept an hour with the name it
//!   files under; the pass reads its share pair channel at each of the
//!   device's own relays, gives each entry to the judge
//!   ([`crate::shared::accept_typed`]), and the one share it finds to
//!   [`take_share`], which takes it only where rules 9 to 11 hold.
//! - **The empty anew record** (§6.1, §7): each device writes it when it
//!   comes to hold a channel ([`write_empty_anew_records`]).

use rusqlite::Connection;

use cordelia_core::CordeliaError;
use cordelia_core::protocol::{
    ENTRY_CHANNEL_UNUSED_DAYS, HAND_OVER_KEPT_SECS, MAX_TYPED_KEYS, PAIR_KEY_TYPED_SECS,
    SHARED_KEY_WORDS_SHOWN, SHARED_LABEL_MAX_BYTES, SHARED_MAX_CHANNELS, SHARED_MAX_KEYS,
    SHARED_MAX_LABELS, SHARED_MAX_RELAYS, TYPED_KEY_KEPT_SECS,
};
use cordelia_crypto::acts::{Came, Filing, Label};
use cordelia_crypto::bech32::{decode_public_key, encode_public_key};
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::fingerprint;
use cordelia_crypto::identity::{Holder, NodeIdentity, is_usable_public_key};
use cordelia_crypto::share::{Card, Relays, Share, share_name};
use cordelia_crypto::shared::{Anew, anew_name};
use cordelia_crypto::slots::slot_id;
use cordelia_storage::db::one_read;
use cordelia_storage::entries;
use cordelia_storage::shared as kept;
use cordelia_storage::shared_sharing::{self as rows, ShareRow, TypedForChannel};

use crate::lists::{self, Do, Done, Part, Refused};
use crate::members::Members;
use crate::person::{Held, PersonError, held, in_one};
use crate::shared_pass::{NotUsable, may_open, share_pair};

// ── Relays ───────────────────────────────────────────────────────────

/// A relay of the device's configuration that it knows by its key: the
/// configuration's address for it (`host:port`), and the key (§8.2). Only
/// such a relay is one of a card's, or one a card may name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OwnRelay {
    pub name: String,
    pub key: [u8; 32],
}

/// The relays the node is set up with that it knows by their keys, in the
/// order of the configuration, each key once: configured with its key, or a
/// default relay whose key is compiled in (`bootstrap::default_relay_key`).
///
/// What the node last said it is set up with is read first, and the relays
/// the dial loop last listed after it: either may not have been said yet
/// just after a start.
pub fn own_relays(state: &crate::state::AppState) -> Vec<OwnRelay> {
    let mut own: Vec<OwnRelay> = Vec::new();
    let mut keep = |name: &str, key: [u8; 32]| {
        if !own.iter().any(|one| one.key == key) {
            own.push(OwnRelay {
                name: name.to_string(),
                key,
            });
        }
    };
    for relay in state.own_channels.relays_set_up_as() {
        if let Some(key) = relay.key {
            keep(&relay.name, key);
        }
    }
    let known = state.relays.read().unwrap_or_else(|e| e.into_inner());
    for relay in known.iter() {
        if let Some(key) = relay
            .key
            .as_deref()
            .and_then(|key| decode_public_key(key).ok())
        {
            keep(&relay.host, key);
        }
    }
    own
}

/// The keys of the relays that the node is connected to now, of those it is
/// set up with by their keys, as the dial loop last said.
pub(crate) fn connected_relays(state: &crate::state::AppState) -> Vec<[u8; 32]> {
    let known = state.relays.read().unwrap_or_else(|e| e.into_inner());
    known
        .iter()
        .filter(|relay| relay.state == "connected")
        .filter_map(|relay| decode_public_key(relay.key.as_deref()?).ok())
        .collect()
}

/// A relay of a card, as a person reads it (§5.2): `<host>:<port> (<four
/// words>)`, the address that the configuration gives the relay of that
/// key; or its words alone, where the configuration knows no relay by it.
pub fn relay_shown(relays: &[OwnRelay], key: &[u8; 32]) -> String {
    match relays.iter().find(|relay| relay.key == *key) {
        Some(relay) => format!("{} ({})", relay.name, fingerprint::shown(key)),
        None => format!("({})", fingerprint::shown(key)),
    }
}

/// The relays of `relays`, each as [`relay_shown`] says it among `own`:
/// `a`, or `a and b`.
pub(crate) fn relays_said(own: &[OwnRelay], relays: &[OwnRelay]) -> String {
    let shown: Vec<String> = relays
        .iter()
        .map(|relay| relay_shown(own, &relay.key))
        .collect();
    and(&shown)
}

/// `a`, or `a and b`.
fn and(things: &[String]) -> String {
    match things {
        [one] => one.clone(),
        [first, rest @ ..] => format!("{first} and {}", rest.join(" and ")),
        [] => String::new(),
    }
}

/// Whether every relay of `card` is, by key, one of `relays` (§3.2, rule
/// 11; §8.2).
fn all_own(relays: &[OwnRelay], card: &Card) -> bool {
    card.relays()
        .keys()
        .iter()
        .all(|key| relays.iter().any(|relay| relay.key == *key))
}

/// Whether any relay of `card` is, by key, one of `relays`: the channel is
/// reached from this device (§8.3).
pub(crate) fn any_own(relays: &[OwnRelay], card: &Card) -> bool {
    card.relays()
        .keys()
        .iter()
        .any(|key| relays.iter().any(|relay| relay.key == *key))
}

// ── Refusals ─────────────────────────────────────────────────────────

/// A refusal of §5.5: its word (empty where the table gives none) and its
/// line, filled in.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub word: &'static str,
    pub line: String,
}

/// The word of a refusal for a device that has no ML-KEM key at the relays
/// (decision 2026-12-16 (post-quantum seals), rule 9): nothing is sealed to
/// it.
pub const NO_NEW_KEY: &str = "no_new_key";

/// Why nothing was done: a refusal of a person's, or the node's own
/// failure.
#[derive(Debug)]
pub enum Failed {
    Refused(Refusal),
    Error(PersonError),
}

impl From<PersonError> for Failed {
    fn from(e: PersonError) -> Self {
        Failed::Error(e)
    }
}

impl From<CordeliaError> for Failed {
    fn from(e: CordeliaError) -> Self {
        Failed::Error(PersonError::Storage(e))
    }
}

impl From<cordelia_crypto::CryptoError> for Failed {
    fn from(e: cordelia_crypto::CryptoError) -> Self {
        Failed::Error(PersonError::from(e))
    }
}

/// What a step gives, or why nothing was done.
pub type Out<T> = Result<T, Failed>;

pub(crate) fn refused<T>(word: &'static str, line: String) -> Out<T> {
    Err(Failed::Refused(Refusal { word, line }))
}

/// What `shared anew` says where the keys it would ask about are not those
/// it listed (decision 2026-10-10 §7, property 7).
pub const CHANGED_KEYS: &str = "The devices in this channel changed while you answered. \
                                Nothing was done. Run the command again to see each device.";

/// The line of `too_many_channels` (§5.5).
pub const TOO_MANY_CHANNELS: &str = "Your devices have 16 shared channels, which is the most. \
                                     Drop one first with cordelia shared drop <name>.";

/// The line of `no_keyed_relay` (§5.5).
pub const NO_KEYED_RELAY: &str = "A shared channel lives only at your relays with a key. None of \
                                  your relays has one. Add a relay's key to your configuration.";

/// The line of a `shared new` given more than two relays, or one twice.
pub const ONE_OR_TWO_RELAYS: &str =
    "A shared channel lives at one or two of your relays. Name each relay only once.";

/// The line of `bad_label`.
pub const BAD_LABEL: &str = "A name for a device is 1 to 64 bytes of text.";

/// The line of `finish_update` ([`standing_to_file`]; decision 2026-12-16
/// (post-quantum seals), rule 12).
pub const FINISH_UPDATE_FIRST: &str = "Finish the update first. Run cordelia renew. Nothing was \
                                       done.";

/// What the device is now, as `cordelia devices` says it first, for the
/// line of `not_applied`.
fn why_not_applied(conn: &Connection) -> Result<&'static str, PersonError> {
    use crate::at_relays::{Stands, stands};
    Ok(match stands(conn)? {
        Stands::NoPhrase => "this device is not under a recovery phrase yet",
        Stands::Stopped(state) => crate::look::short_why(state),
        Stands::Closed => crate::look::CLOSED_SHORT,
        Stands::Applied => crate::look::short_why(cordelia_storage::person::State::Applied),
    })
}

/// The device stands applied under the latest statement it has seen, with
/// sync on (§5.5, the second row): the messages record's lines, said of a
/// shared channel. What it holds of its person, where it does.
pub(crate) fn standing(conn: &Connection) -> Out<Held> {
    match may_open(conn)? {
        Ok(()) => {}
        Err(NotUsable::SyncOff) => {
            return refused(
                "sync_off",
                "Sync is off on this device, so shared channels are off too. Nothing was done. \
                 Turn sync on with cordelia sync claude."
                    .into(),
            );
        }
        Err(_) => {
            return refused(
                "not_applied",
                format!(
                    "This device is not one of your devices now ({}). It does nothing with a \
                     shared channel.",
                    why_not_applied(conn)?
                ),
            );
        }
    }
    held(conn)?.ok_or(Failed::Error(PersonError::FollowsNoPhrase))
}

/// [`standing`], for a command that files a shared channel's card, and so
/// its seed, in the person's lists: `shared new`, `accept --channel` and
/// a share or hand taken, `shared reset`, `shared move`, and `subscribe
/// --new` (decision 2026-12-16 (post-quantum seals), rule 12). A device
/// still on a change of an old layout refuses: its personal channel's
/// secret was sealed with X25519 alone, which a harvest opens, and so
/// would the card. A share or hand waits, and is taken once the person has
/// renewed. Every reset of a removal or a recovery, and the reset after
/// the switch, comes here too, through the makers of a channel anew.
pub(crate) fn standing_to_file(conn: &Connection) -> Out<Held> {
    let held = standing(conn)?;
    if crate::person::stands_on(conn)? == cordelia_crypto::change_entry::StandsOn::Old {
        return refused("finish_update", FINISH_UPDATE_FIRST.into());
    }
    Ok(held)
}

// ── Keys, and how a key is shown ─────────────────────────────────────

/// The six words of a key's fingerprint (§3.2, §5.3).
pub fn six_words(key: &[u8; 32]) -> String {
    fingerprint::words(key, SHARED_KEY_WORDS_SHOWN)
}

/// A whole key, as a person typed it: refused where it is not a device's
/// usable key (§5.5).
fn key_typed(typed: &str) -> Out<[u8; 32]> {
    match decode_public_key(typed.trim()) {
        Ok(key) if is_usable_public_key(&key) => Ok(key),
        _ => refused(
            "",
            format!(
                "{} is not a device ID. Give the whole device ID, as cordelia id prints it.",
                crate::messages::cleaned(typed)
            ),
        ),
    }
}

/// The label the person gave `key` in shared channels, where it has one
/// in force (§3.4).
pub(crate) fn label_given(
    conn: &Connection,
    key: &[u8; 32],
) -> Result<Option<String>, PersonError> {
    Ok(lists::holds(conn)?
        .labels
        .into_iter()
        .find(|(act, _)| act.item.key == *key)
        .and_then(|(act, _)| act.item.label))
}

/// The label the person gave `key`, in force or past a bound: what
/// `label --none` may take away (§3.4, "an item in force past a bound can
/// be undone").
fn label_to_undo(
    conn: &Connection,
    own: &[u8; 32],
    key: &[u8; 32],
    now: i64,
) -> Result<Option<String>, PersonError> {
    if let Some(label) = label_given(conn, key)? {
        return Ok(Some(label));
    }
    Ok(lists::holds_worked_out(conn, own, now)?
        .left_out
        .into_iter()
        .find_map(|(act, _)| match act {
            lists::AnyAct::Label(act) if act.item.key == *key => act.item.label,
            _ => None,
        }))
}

/// A label as it is shown: cleaned, and quoted.
pub(crate) fn quoted(label: &str) -> String {
    format!("{:?}", crate::messages::cleaned(label))
}

/// After the six words of another person's key: the name `given`, which the
/// person gave it, quoted, or "with no name from you" (§5.2, §5.3; decision
/// 2026-11-11 (plain words), §2). In the second case the name `listed`, which
/// the repository's list gives it, comes after, where there is one. **Whoever
/// can change that list chooses that name, and an agent reads it:** so it
/// never stands without whose word it is (§5.3, amended 30 December 2026).
pub(crate) fn name_part(given: Option<&str>, listed: Option<&str>) -> String {
    match (given, listed) {
        (Some(label), _) => quoted(label),
        (None, Some(label)) => format!(
            "with no name from you, {} in the repository's list",
            quoted(label)
        ),
        (None, None) => "with no name from you".into(),
    }
}

/// [`name_part`], where a device that still counts gave the name
/// ([`lists::anothers`]), and with nothing of a repository's list: where a
/// command or a line asks whom to let into a channel, a name that a removed
/// device gave says nothing of whose the key is (decision 2026-10-24
/// (removal), rule 24).
pub(crate) fn name_that_counts(conn: &Connection, key: &[u8; 32]) -> Result<String, PersonError> {
    Ok(name_part(name_given(conn, key)?.as_deref(), None))
}

/// The name that a device of the person's that still counts gave the other
/// person's device `key`, where one did.
pub(crate) fn name_given(conn: &Connection, key: &[u8; 32]) -> Result<Option<String>, PersonError> {
    let named = lists::anothers(conn)?.into_iter();
    Ok(named
        .filter(|one| one.key == *key)
        .map(|one| one.label)
        .next())
}

/// The one fixed form of a sender (§5.3): another person's device, by its
/// six words and the label the person gave it or none; a device of this
/// person's that counts, as its own; or this device. It is for what is read:
/// where a person decides something by who a device is, [`form_to_decide`].
pub fn sender_form(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    key: &[u8; 32],
) -> Result<String, PersonError> {
    writer_form(conn, held, own, None, key)
}

/// [`sender_form`] of a key that wrote in a shared channel, where `list` is
/// that channel's own list, as this device last read it
/// ([`crate::following::list_of`]). Another person's device that the person
/// gave no name has the name that the list gives it (§5.3, amended 30
/// December 2026; cordelia-node#461). Another repository's list says nothing
/// here.
pub(crate) fn writer_form(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    list: Option<&Members>,
    key: &[u8; 32],
) -> Result<String, PersonError> {
    form_of(conn, held, own, key, |conn, key| {
        let listed = list.and_then(|list| list.label_of(key));
        Ok(name_part(label_given(conn, key)?.as_deref(), listed))
    })
}

/// [`sender_form`], where a person decides something by who a device is: whom
/// a reset keeps, whose reset they follow, who came to a channel. Only a name
/// counts there that a device which still counts gave
/// ([`name_that_counts`]): a removed device can have given its own key a
/// person's name.
pub(crate) fn form_to_decide(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    key: &[u8; 32],
) -> Result<String, PersonError> {
    form_of(conn, held, own, key, name_that_counts)
}

fn form_of(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    key: &[u8; 32],
    name: impl Fn(&Connection, &[u8; 32]) -> Result<String, PersonError>,
) -> Result<String, PersonError> {
    if key == own {
        return Ok("this device".into());
    }
    let counting = crate::person::counting(
        conn,
        &held.statement.statement,
        &cordelia_storage::person::additions(conn)?,
    )?;
    if counting.counts(key) {
        let label = crate::reader::label_of(conn, &held.statement.statement, key)?;
        return Ok(format!(
            "your own device ({}) {}",
            six_words(key),
            quoted(&label)
        ));
    }
    Ok(format!("({}) {}", six_words(key), name(conn, key)?))
}

/// The name that [`writer_form`] quotes, by itself, and whose word it is.
/// A display titles a message by it (decision 2026-12-26 (a display), section
/// 2). It says less than the form: two devices can have one name.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct WriterName {
    /// What the person called the device.
    pub given: Option<String>,
    /// What the channel's own list calls another person's device that the
    /// person gave no name. So there is never one of each.
    pub listed: Option<String>,
}

/// The [`WriterName`] of `key`, where `list` is the channel's own list: of
/// neither kind for this device, and where the form quotes no name.
pub(crate) fn writer_name(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    list: Option<&Members>,
    key: &[u8; 32],
) -> Result<WriterName, PersonError> {
    if key == own {
        return Ok(WriterName::default());
    }
    let statement = &held.statement.statement;
    let additions = cordelia_storage::person::additions(conn)?;
    let counts = crate::person::counting(conn, statement, &additions)?.counts(key);
    let given = match counts {
        true => Some(crate::reader::label_of(conn, statement, key)?),
        false => label_given(conn, key)?,
    };
    let listed = match given {
        Some(_) => None,
        None => list.and_then(|list| list.label_of(key)).map(str::to_string),
    };
    Ok(WriterName { given, listed })
}

/// The key is another person's device: not this device or one of the
/// person's, and not one this device knows to be removed, on any branch
/// (§5.5; decision 2026-10-24, rules 2 and 6), each asked as a holder: the
/// twin of any of them is that key ([`Holder`]), and never another
/// person's. `what` is the command, for its line. `label` takes one more:
/// a device that another of the person's added since the last change
/// ([`added_elsewhere`]).
fn another_persons(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    key: &[u8; 32],
    what: &str,
) -> Out<()> {
    let statement = &held.statement.statement;
    if crate::person::removed_known(conn, statement)?.holds(key) {
        return refused(
            "removed_key",
            format!(
                "({}) is a device you removed. You cannot share with it, receive from it or \
                 name it.",
                six_words(key)
            ),
        );
    }
    let counting =
        crate::person::counting(conn, statement, &cordelia_storage::person::additions(conn)?)?;
    let may_name = what == "label" && added_elsewhere(conn, held, own, key)?.is_some();
    if Holder::of(key) == Holder::of(own) || (counting.devices_held().holds(key) && !may_name) {
        let form = sender_form(conn, held, own, key)?;
        let line = match what {
            "share" => format!(
                "{form} is one of your devices. It has each of your shared channels already."
            ),
            "label" => format!(
                "{form} is one of your devices. It has the name you gave it as a device. You \
                 cannot name it here."
            ),
            _ => format!(
                "{form} is one of your devices. Only another person's device can share a \
                 channel with you."
            ),
        };
        return refused("own_device", line);
    }
    Ok(())
}

/// The device of the person's that added `key`, and the name it gave the
/// key, where the key counts by a record alone and this device signed none: the last change does not list
/// it, so no phrase made it a device, and nobody added it here. `cordelia
/// label` may say of such a key that it is another person's, before a
/// removal of the device that added it takes it along (decision 2026-10-24
/// (removal), rule 6). `None` for any other key.
fn added_elsewhere(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    key: &[u8; 32],
) -> Result<Option<([u8; 32], String)>, PersonError> {
    let is_it = |one: &[u8; 32]| Holder::of(one) == Holder::of(key);
    if held
        .statement
        .statement
        .devices
        .iter()
        .any(|one| is_it(&one.key))
    {
        return Ok(None);
    }
    let kept = cordelia_storage::person::additions(conn)?;
    let of_the_key = kept.iter().filter(|one| is_it(&one.key));
    let mut counts = None;
    for record in of_the_key {
        if record.adder == *own {
            return Ok(None);
        }
        if record.counted {
            let read = cordelia_crypto::addition::SignedAddition::from_bytes(&record.record)?;
            counts = Some((record.adder, read.addition.device.label));
        }
    }
    Ok(counts)
}

// ── Names ────────────────────────────────────────────────────────────

/// The shared channels the person files, in force, as this device holds
/// them (§3.4): the filings of the list it last wrote.
pub fn filed(conn: &Connection) -> Result<Vec<Filing>, PersonError> {
    Ok(lists::holds(conn)?
        .filings
        .into_iter()
        .map(|(act, _)| act.item)
        .collect())
}

/// The filings that a bound leaves out, worked out at `now` (§3.4): not
/// in force, and still acted on by a rename or a drop.
fn filed_past_a_bound(
    conn: &Connection,
    own: &[u8; 32],
    now: i64,
) -> Result<Vec<Filing>, PersonError> {
    Ok(lists::holds_worked_out(conn, own, now)?
        .left_out
        .into_iter()
        .filter_map(|(act, _)| match act {
            lists::AnyAct::Filing(filing) => Some(filing.item),
            _ => None,
        })
        .collect())
}

/// The channel's words: the first four of its ID's fingerprint (§3.2).
pub fn channel_words(channel: &[u8; 32]) -> String {
    fingerprint::shown(channel)
}

/// The shared channel filed as `name`, and given by its words where
/// `words` names them (§3.4, "two filings in force under one name").
/// With `past`, this device's key and the time, a filing that a bound
/// leaves out is found too: a rename and a drop act on it (§3.4), and
/// `share` does not, since its channel is not held. So is a channel that
/// waits here for a reset and that no list files any more
/// ([`crate::shared_anew::filed_by_no_list`]).
pub(crate) fn find(
    conn: &Connection,
    name: &str,
    words: Option<&str>,
    past: Option<(&[u8; 32], i64)>,
) -> Out<Filing> {
    let mut all = filed(conn)?;
    if let Some((own, now)) = past {
        // And one that this device holds and no list files any more.
        let past = filed_past_a_bound(conn, own, now)?;
        let held = crate::shared_anew::filed_by_no_list(conn, own, now)?;
        for filing in past.into_iter().chain(held) {
            if !all.iter().any(|one| one.channel == filing.channel) {
                all.push(filing);
            }
        }
    }
    let of_name: Vec<Filing> = all
        .into_iter()
        .filter(|filing| filing.name == name)
        .collect();
    let shown = crate::messages::cleaned(name);
    if let Some(words) = words {
        let words = words.split_whitespace().collect::<Vec<_>>().join(" ");
        return match of_name
            .into_iter()
            .find(|filing| channel_words(&filing.channel) == words)
        {
            Some(filing) => Ok(filing),
            None => refused(
                "no_such_channel",
                format!(
                    "No shared channel of yours named \"{shown}\" has the words {}.",
                    crate::messages::cleaned(&words)
                ),
            ),
        };
    }
    match of_name.len() {
        0 => refused(
            "no_such_channel",
            format!("No shared channel of yours is named \"{shown}\"."),
        ),
        1 => Ok(of_name.into_iter().next().expect("one")),
        _ => refused(
            "two_channels",
            format!(
                "\"{shown}\" names two shared channels: channel {} and channel {}. Give one with \
                 --words <four words>. Or rename one with cordelia shared rename {shown} <new \
                 name> --words <four words>.",
                channel_words(&of_name[0].channel),
                channel_words(&of_name[1].channel)
            ),
        ),
    }
}

/// `name` may name a shared channel: it has a name's spelling, and is no
/// name of the person's own or of another shared channel (§2.2, §5.5).
fn name_free(conn: &Connection, name: &str) -> Out<()> {
    if !crate::names::is_a_name(name) {
        return refused(
            "not_a_name",
            format!(
                "\"{}\" is not a name. Use only letters, digits and the characters / . _ -",
                crate::messages::cleaned(name)
            ),
        );
    }
    let own = crate::names::listed(conn)?
        .iter()
        .any(|listed| listed.name == name);
    let of_a_channel = filed(conn)?.into_iter().find(|filing| filing.name == name);
    // One that waits for a reset after a removal can be in the way of the
    // channel that a member made in its place, and shared.
    if let Some(filing) = &of_a_channel
        && crate::shared_anew::is_not_clean(conn, &filing.channel)?
    {
        return refused(
            "name_taken",
            format!(
                "\"{name}\" is a shared channel of yours that waits for a reset. If a member \
                 shared a new channel with you in its place, drop this one first. Run cordelia \
                 shared drop {}. Or give the shared channel another name.",
                crate::shared_routes::shell_word(name)
            ),
        );
    }
    if own || of_a_channel.is_some() {
        return refused(
            "name_taken",
            format!("\"{name}\" is already a name of yours. Give the shared channel another name."),
        );
    }
    Ok(())
}

/// What an act of the person's list was refused for, as a refusal of §5.5.
fn act_refused(conn: &Connection, held: &Held, own: &[u8; 32], why: Refused) -> Out<()> {
    let devices = |devices: &[[u8; 32]]| -> Result<String, PersonError> {
        let mut named = Vec::new();
        for device in devices {
            named.push(crate::messages::cleaned(&crate::reader::label_of(
                conn,
                &held.statement.statement,
                device,
            )?));
        }
        Ok(named.join(", "))
    };
    // Nothing that was undone is counted where no device still needs it.
    let included = |what: &str, of: &[[u8; 32]]| -> Result<String, PersonError> {
        Ok(match of.is_empty() {
            true => String::new(),
            false => format!(
                " This count includes {what} that {} still need.",
                devices(of)?
            ),
        })
    };
    let or_start = |of: &[[u8; 32]]| match of.is_empty() {
        true => "",
        false => " Or start those devices, so that they write their lists.",
    };
    match why {
        Refused::Full {
            part: Part::Channel,
            ..
        } => refused("too_many_channels", TOO_MANY_CHANNELS.into()),
        Refused::Full {
            part: Part::Label,
            devices: of,
        } => refused(
            "too_many_labels",
            format!(
                "Your devices have {SHARED_MAX_LABELS} names for devices, which is the most.{} \
                 Remove a name with cordelia label <device ID> --none.{}",
                included("removed names", &of)?,
                or_start(&of)
            ),
        ),
        Refused::Full {
            part: Part::Subscription,
            devices: of,
        } => refused(
            "too_many_subscriptions",
            format!(
                "Your agents have 32 subscriptions, which is the most.{} Unsubscribe one agent.{}",
                included("ended subscriptions", &of)?,
                or_start(&of)
            ),
        ),
        Refused::HeldAtBound(device) => refused(
            "held_at_bound",
            format!(
                "{} wrote this at the latest time that a change can have. So nothing that you do \
                 here can replace it. Remove that device with cordelia remove-device. Then do \
                 this again.",
                sender_form(conn, held, own, &device)?
            ),
        ),
        Refused::NotFiled => refused("no_such_channel", "No such shared channel of yours.".into()),
        Refused::Filed => refused(
            "already_held",
            "Your devices have this channel already. Nothing was received.".into(),
        ),
        Refused::NothingToUndo => refused("", "There is nothing to undo.".into()),
        Refused::NotWritten(e) => {
            refused("", format!("This device cannot write that in a list: {e}."))
        }
    }
}

/// Do `what` in the person's list, or refuse as §5.5 says.
pub(crate) fn act(
    conn: &Connection,
    identity: &NodeIdentity,
    held: &Held,
    what: Do,
    now: i64,
) -> Out<()> {
    match lists::act(conn, identity, what, now)? {
        Done::Made(_) => Ok(()),
        Done::Refused(why) => act_refused(conn, held, &identity.public_key(), why),
    }
}

// ── What a command that writes says of who wrote there (§5.4) ────────

/// A time as `YYYY-MM-DD`, by this device's clock (§5.4).
pub fn date_of(at: i64) -> String {
    chrono::DateTime::from_timestamp(at, 0)
        .map(|at| at.format("%Y-%m-%d").to_string())
        .unwrap_or_else(|| at.to_string())
}

/// A count and its noun, as every line of the shared commands says one
/// (the record's `<n keys>`): `1 key`, `2 keys`, `0 keys`.
pub fn counted(n: u64, noun: &str) -> String {
    match n {
        1 => format!("1 {noun}"),
        n => format!("{n} {noun}s"),
    }
}

/// The lines of §5.4 for the shared channel `channel`, filed as `name`:
/// which keys came to write there since this device last wrote there, or
/// for `send`, since the folder whose agent is `agent` last wrote there, by
/// what it saw itself; nothing where none came, or where that last write
/// is not known. Never who reads it, and never a device of the person's.
pub fn who_wrote(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    channel: &[u8; 32],
    name: &str,
    agent: Option<&str>,
) -> Result<Vec<String>, PersonError> {
    let Some(row) = kept::channel(conn, channel)? else {
        return Ok(Vec::new());
    };
    let last = match agent {
        // The folder's last message there, on any device of the person's,
        // by its sent mark: when this device first held it.
        Some(agent) => {
            let marks = crate::shared_messages::marks_now(conn, &crate::person::who_counts(conn)?)?;
            let mut last = None;
            for (id, first_held) in kept::index_first_held(conn, row.id)? {
                let Ok(id) = crate::shared_messages::id_of(&id) else {
                    continue;
                };
                if marks.sent_by(channel, &id, agent) {
                    last = last.max(Some(first_held));
                }
            }
            last
        }
        None => entries::author_entries(conn, channel, own)?
            .iter()
            .map(|stored| stored.stored_at)
            .max(),
    };
    let mut lines = Vec::new();
    // Where the last write is not known, every key held since this device
    // first held the channel would be said as new: nothing is said.
    if let Some(since) = last {
        let own_devices = crate::person::who_counts(conn)?.devices_held();
        let mut changes = Vec::new();
        for key in kept::keys(conn, row.id)? {
            if key.key == *own || own_devices.holds(&key.key) {
                continue;
            }
            if let Some(first) = key.first_held.filter(|first| *first > since) {
                changes.push(format!(
                    "  new: {}, first on this device on {}",
                    form_to_decide(conn, held, own, &key.key)?,
                    date_of(first)
                ));
            }
            if let Some(first) = key.first_refused.filter(|first| *first > since) {
                changes.push(format!(
                    "  no room on this device for {}, since {}, device ID {}",
                    form_to_decide(conn, held, own, &key.key)?,
                    date_of(first),
                    encode_public_key(&key.key)?
                ));
            }
        }
        if !changes.is_empty() {
            lines.push(format!(
                "New in \"{}\" since {}:",
                crate::messages::cleaned(name),
                date_of(since)
            ));
            lines.extend(changes);
        }
    }
    lines.extend(crate::shared_anew::after_who_wrote(
        conn, held, own, channel, name,
    )?);
    Ok(lines)
}

// ── A plan, and its yes ──────────────────────────────────────────────

/// What a command will do, once a person says yes to what it asks: the
/// text of its yes, worked out on the node from what the device holds now
/// (§5.2, §5.6).
#[derive(Debug, Clone)]
pub struct Plan<T> {
    pub asks: String,
    pub what: T,
}

/// The one card that `shared new` makes, and where.
#[derive(Debug, Clone)]
pub struct New {
    pub name: String,
    pub relays: Vec<OwnRelay>,
}

/// The relays a `shared new` names (§5.1, §5.5): each by the address that
/// the configuration gives a relay it knows by its key, one or two, each
/// once; or, with none named, the device's own relays that have a key, at
/// most two.
pub(crate) fn relays_named(own: &[OwnRelay], named: &[String]) -> Out<Vec<OwnRelay>> {
    if named.is_empty() {
        let taken: Vec<OwnRelay> = own.iter().take(SHARED_MAX_RELAYS).cloned().collect();
        if taken.is_empty() {
            return refused("no_keyed_relay", NO_KEYED_RELAY.into());
        }
        return Ok(taken);
    }
    if named.len() > SHARED_MAX_RELAYS {
        return refused("", ONE_OR_TWO_RELAYS.into());
    }
    let mut found: Vec<OwnRelay> = Vec::new();
    for name in named {
        let Some(relay) = own.iter().find(|relay| relay.name == *name) else {
            return refused(
                "not_own_relay",
                format!(
                    "{} is not one of your relays with a key. A shared channel lives only at \
                     those. Nothing was done.",
                    crate::messages::cleaned(name)
                ),
            );
        };
        if found.iter().any(|one| one.key == relay.key) {
            return refused("", ONE_OR_TWO_RELAYS.into());
        }
        found.push(relay.clone());
    }
    Ok(found)
}

/// `cordelia shared new <name> [--relay <relay>]...` (§5.1, §5.2): what it
/// would make, and its yes, or why it is refused.
pub fn new_plan(
    conn: &Connection,
    own: &[OwnRelay],
    name: &str,
    named: &[String],
) -> Out<Plan<New>> {
    standing_to_file(conn)?;
    name_free(conn, name)?;
    let relays = relays_named(own, named)?;
    if filed(conn)?.len() >= SHARED_MAX_CHANNELS {
        return refused("too_many_channels", TOO_MANY_CHANNELS.into());
    }
    // Two lines (made terser on 11 November 2026, issue #338): what is
    // made, and who reads it.
    let asks = format!(
        "This makes the shared channel \"{name}\" at {}. It carries messages between your agents \
         and the agents of other people. It never carries memory.\nWho reads it: anyone you \
         share it with, and anyone they share it with. Only a reset takes anyone out.",
        relays_said(own, &relays)
    );
    Ok(Plan {
        asks,
        what: New {
            name: name.into(),
            relays,
        },
    })
}

/// Make the shared channel of `new` (§2.1, §3.4): a card of a new seed at
/// its relays, filed in the person's list as made here, held, and its
/// empty anew record written. Returns the line said after the yes.
pub fn make_new(conn: &Connection, identity: &NodeIdentity, new: &New, now: i64) -> Out<String> {
    let held = standing_to_file(conn)?;
    let keys: Vec<[u8; 32]> = new.relays.iter().map(|relay| relay.key).collect();
    let relays = Relays::new(&keys).map_err(|_| {
        Failed::Refused(Refusal {
            word: "",
            line: ONE_OR_TWO_RELAYS.into(),
        })
    })?;
    let card = Card::make(relays).map_err(|e| PersonError::Held(e.to_string()))?;
    let channel = card.channel_id()?;
    let filing = Filing {
        channel,
        card,
        name: new.name.clone(),
        came: Came::Made,
    };
    in_one(conn, || -> Result<Out<()>, PersonError> {
        if let Err(failed) = act(conn, identity, &held, Do::File(filing.clone()), now) {
            return Ok(Err(failed));
        }
        // A seed made here is clean here, whatever removal this device
        // knows (decision 2026-10-24, rule 23). Where it knows of one, it
        // writes beside the filing, in the personal channel of the change
        // it follows, that it made the channel under that change: so the
        // person's other devices on that change hold it clean too (decision
        // 2026-10-24 (removal), rule 25, amended 13 November).
        cordelia_storage::shared_anew::clean(conn, &channel)?;
        crate::shared::write_made(conn, identity, &channel, now)?;
        write_empty_anew_records(conn, identity, now)?;
        Ok(Ok(()))
    })??;
    Ok(format!(
        "Made \"{}\". It is channel {}. No agent subscribes to it yet. To subscribe the agent \
         of a folder, run cordelia subscribe {} in that folder.",
        new.name,
        channel_words(&channel),
        crate::shared_routes::shell_word(&new.name)
    ))
}

/// The shares this device keeps waiting at `now`: each not written over,
/// within its two hours (§3.1), the person's and the node's.
pub(crate) fn waiting(conn: &Connection, now: i64) -> Result<Vec<ShareRow>, PersonError> {
    Ok(rows::shares(conn)?
        .into_iter()
        .filter(|share| !share.gone && (now - share.made).abs() < HAND_OVER_KEPT_SECS)
        .collect())
}

/// The shares a person made by hand that this device keeps waiting at
/// `now`: the node's are counted apart (decision 2026-11-06 (joining),
/// rule 4.2), so that a person's `share` keeps its eight places.
pub(crate) fn waiting_by_hand(conn: &Connection, now: i64) -> Result<Vec<ShareRow>, PersonError> {
    Ok(waiting(conn, now)?
        .into_iter()
        .filter(|share| !share.by_node)
        .collect())
}

/// What `share` hands, and to whom.
#[derive(Debug, Clone)]
pub struct ShareTo {
    pub filing: Filing,
    pub key: [u8; 32],
}

/// `cordelia share <name> <key>` (§3.1, §5.2, §5.5): what it would hand,
/// and its yes, or why it is refused.
pub fn share_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    name: &str,
    typed: &str,
    words: Option<&str>,
    now: i64,
) -> Out<Plan<ShareTo>> {
    let held = standing(conn)?;
    let filing = match find(conn, name, words, None) {
        Err(Failed::Refused(refusal)) if refusal.word == "no_such_channel" && words.is_none() => {
            let own_name = crate::names::listed(conn)?
                .iter()
                .any(|listed| listed.name == name);
            if own_name {
                return refused(
                    "own_name",
                    format!(
                        "\"{name}\" is a name of your own. Nothing of your own is ever shared. \
                         You can share only a channel from cordelia shared new or cordelia \
                         accept --channel."
                    ),
                );
            }
            return Err(Failed::Refused(refusal));
        }
        found => found?,
    };
    let key = key_typed(typed)?;
    may_share(conn, &held, identity, own_relays, &filing, &key)?;
    let mut keys_waiting: Vec<[u8; 32]> = waiting_by_hand(conn, now)?
        .iter()
        .map(|share| share.key)
        .collect();
    keys_waiting.dedup();
    keys_waiting.sort();
    keys_waiting.dedup();
    if keys_waiting.len() >= MAX_TYPED_KEYS && !keys_waiting.contains(&key) {
        return refused(
            "too_many_shares",
            "This device has 8 shares that wait for the other device, which is the most. Wait \
             until one is received, or until its two hours end."
                .into(),
        );
    }
    let six = six_words(&key);
    // Two lines (made terser on 11 November 2026, on the person's ruling,
    // issue #338): what it hands, to whom, and who reads it then, with the
    // channel's words said once, here, as a name that proves nothing
    // (§3.2); and the check of the six words, which the person must make.
    let mut asks = format!(
        "This shares \"{name}\" (channel {}, a name that proves nothing) with the device \
         ({six}) {}. From now on, whoever has that device reads and writes there. They can share \
         it on. Only a reset that leaves that device out stops this.\n{}",
        channel_words(&filing.channel),
        name_that_counts(conn, &key)?,
        check_line(&six)
    );
    let own = identity.public_key();
    let ways = crate::shared_anew::ways_to(conn, &filing.channel)?;
    if let Some(said) = crate::shared_anew::said_of_letting_in(conn, &own, &ways, &key)? {
        asks.push('\n');
        asks.push_str(said);
    }
    Ok(Plan {
        asks,
        what: ShareTo { filing, key },
    })
}

/// The refusal of `share` where this device found no ML-KEM key of the
/// device of `to` at the relays of the channel, the only ones it asks
/// (decision 2026-12-16 (post-quantum seals), rules 7 and 9): that device is
/// not updated, or never started, or does not use those relays. Nothing is
/// sealed to it.
pub(crate) fn not_found_there(own_relays: &[OwnRelay], to: &ShareTo) -> Refusal {
    let relays = to.filing.card.relays().keys();
    let at: Vec<String> = relays
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let those = match relays.len() {
        1 => "that relay",
        _ => "those relays",
    };
    Refusal {
        word: NO_NEW_KEY,
        line: format!(
            "This device did not find the device ({}) at {}. \"{}\" lives only there. Nothing was \
             done. Update that device. Make sure that its configuration has {those}, and start it. \
             Then try again.",
            six_words(&to.key),
            and(&at),
            crate::messages::cleaned(&to.filing.name)
        ),
    }
}

/// [`not_found_there`], where this device is connected to none of those
/// relays: it could ask nothing there, and says nothing of the other device.
pub(crate) fn not_connected_there(own_relays: &[OwnRelay], to: &ShareTo) -> Refusal {
    let at: Vec<String> = to
        .filing
        .card
        .relays()
        .keys()
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    Refusal {
        word: "not_connected",
        line: format!(
            "\"{}\" lives only at {}. This device is not connected there now, so it cannot look \
             for the device ({}). Nothing was done. Try again later.",
            crate::messages::cleaned(&to.filing.name),
            and(&at),
            six_words(&to.key)
        ),
    }
}

/// The second line of the yes of `share` and of `accept --channel` (§3.2,
/// §5.2): the check of the other key, by its six words, read back by its
/// person by another way than the one the key came by.
fn check_line(six: &str) -> String {
    format!(
        "Check first. Ask its person to read you the fingerprint words that cordelia id --words \
         prints on that device. Use another way than the one the device ID came by, such as a \
         call. The words must be: {six}. If they are not, stop here. Someone put their own device \
         ID in its place."
    )
}

/// Whether this device may hand the channel of `filing` to `key`, as
/// `share` checks it and the node's hand-overs do (§5.5; decision
/// 2026-11-06 (joining), rule 4.2): the key is another person's device,
/// the channel is reached from here, this device writes there now, and it
/// shows fewer than 64 keys or shows this one. The person's eight places
/// (`too_many_shares`) are not among these: the node's shares are counted
/// apart.
pub(crate) fn may_share(
    conn: &Connection,
    held: &Held,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    filing: &Filing,
    key: &[u8; 32],
) -> Out<()> {
    let name = &filing.name;
    another_persons(conn, held, &identity.public_key(), key, "share")?;
    if !any_own(own_relays, &filing.card) {
        return refused(
            "not_reached",
            format!(
                "This device has \"{name}\", but it cannot reach its relays. Do this on a device \
                 of yours that reaches them."
            ),
        );
    }
    if let Some(refusal) = not_written_there(conn, identity, &filing.channel, name)? {
        return Err(Failed::Refused(refusal));
    }
    let shown = crate::shared::shown_keys(conn, &filing.channel)?;
    if shown.len() >= SHARED_MAX_KEYS && !shown.contains(key) {
        return refused(
            "channel_full",
            format!(
                "This device shows {SHARED_MAX_KEYS} devices in \"{name}\", which is the most. \
                 Leave some out with cordelia shared reset."
            ),
        );
    }
    Ok(())
}

/// Why `share` hands nothing of the channel `channel`, named `name`: this
/// device does not write there now ([`writes_there_now`]), so it hands it
/// to no one (§5.5; decision 2026-10-24, rules 23, 25 and 26). Paused by
/// an offer is said so; anything else, not yet clean, and with it a
/// channel this device holds no row of (the read of #281 for the shared
/// gate, low 1: a missing check is not clean). A removed key may read it,
/// and a person who took it would write there without knowing of the
/// removal.
fn not_written_there(
    conn: &Connection,
    identity: &NodeIdentity,
    channel: &[u8; 32],
    name: &str,
) -> Result<Option<Refusal>, PersonError> {
    if writes_there_now(conn, identity, channel)? {
        return Ok(None);
    }
    if !crate::shared_anew::is_not_clean(conn, channel)?
        && let Some(row) = kept::channel(conn, channel).map_err(PersonError::Storage)?
        && let Some(pause) = crate::shared_anew::pause_of(conn, identity, &row)?
        && let Some(held) = held(conn)?
    {
        let own = identity.public_key();
        return Ok(Some(Refusal {
            word: "paused",
            line: format!(
                "{} Nothing was shared.",
                crate::shared_anew::paused_line(conn, &held, &own, &pause, name)?
            ),
        }));
    }
    Ok(Some(Refusal {
        word: "not_clean",
        line: crate::shared_anew::not_clean_line(name),
    }))
}

/// The revision of an entry this device writes in `slot` of the share pair
/// channel `pair`: as a hand-over's (`adding::hand_over_written`), its
/// clock in seconds, or one above the last it holds or noted there.
fn share_rev(
    conn: &Connection,
    own: &[u8; 32],
    pair: &[u8; 32],
    slot: &[u8; 32],
    noted: Option<u64>,
    now: i64,
) -> Result<u64, PersonError> {
    let held = entries::author_entry(conn, pair, slot, own)?.map(|held| held.entry.rev);
    let before = held.max(noted);
    let at = u64::try_from(now).unwrap_or(0);
    Ok(match before {
        Some(before) if before >= at => before + 1,
        _ => at,
    })
}

/// Write a delete over the share of `row`, one revision above it, in its
/// share pair channel (§3.1): it waits in the store to be sent to each
/// relay of the card it handed.
pub(crate) fn write_over(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &ShareRow,
    now: i64,
) -> Result<(), PersonError> {
    let Some((pair, secret)) = share_pair(identity, &row.key) else {
        return Ok(());
    };
    let name = share_name(&row.channel);
    let slot = slot_id(&derive::slot_key(&secret)?, &name);
    let rev = share_rev(
        conn,
        &identity.public_key(),
        &pair,
        &slot,
        Some(row.rev),
        now,
    )?;
    let inside = Inside {
        name,
        value: Value::Delete,
        chain: Some(Vec::new()),
    };
    let entry = Entry::seal(&secret, identity, rev, &inside)?.check()?;
    entries::store(conn, &entry, now)?;
    rows::share_gone(conn, &row.key, &row.channel, rev)?;
    Ok(())
}

/// Hand the channel of `to` (§3.1): a delete over every other share this
/// device has waiting for that key, and one entry in the share pair channel
/// of this device and the key, `share/<the channel's ID>`, holding the
/// form, the time, the key and the card. `by_node` where the node hands it
/// from a repository's list, not a person (decision 2026-11-06 (joining),
/// rule 4.2): the share is kept as the node's, and nothing is said.
/// Returns the lines said after the yes.
pub fn make_share(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    to: &ShareTo,
    by_node: bool,
    now: i64,
) -> Out<Vec<String>> {
    let held = standing(conn)?;
    let own = identity.public_key();
    let (pair, secret) =
        share_pair(identity, &to.key).ok_or_else(|| PersonError::Held("no share pair".into()))?;
    let channel = to.filing.channel;
    // The card is sealed to the taker's ML-KEM key, and to nothing less
    // (decision 2026-12-16 (post-quantum seals), rule 9).
    let Some(kem) = crate::kem::key_of(conn, identity, &to.key)? else {
        return Err(Failed::Refused(not_found_there(own_relays, to)));
    };
    let refusal = in_one(conn, || {
        // Checked again where it is written: a removal or an offer may
        // have come since the plan.
        if let Some(refusal) = not_written_there(conn, identity, &channel, &to.filing.name)? {
            return Ok(Some(refusal));
        }
        for other in rows::shares(conn)? {
            if other.key == to.key && other.channel != channel && !other.gone {
                write_over(conn, identity, &other, now)?;
            }
        }
        let noted = rows::shares(conn)?
            .into_iter()
            .find(|row| row.key == to.key && row.channel == channel)
            .map(|row| row.rev);
        let name = share_name(&channel);
        let slot = slot_id(&derive::slot_key(&secret)?, &name);
        let rev = share_rev(conn, &own, &pair, &slot, noted, now)?;
        let share = Share {
            made: u64::try_from(now).unwrap_or(0),
            for_key: to.key,
            card: to.filing.card.clone(),
        };
        let value = share
            .to_value(&own, &kem)
            .map_err(|e| PersonError::Held(format!("a share: {e}")))?;
        let inside = Inside {
            name,
            value: Value::Other(value),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&secret, identity, rev, &inside)?.check()?;
        entries::store(conn, &entry, now)?;
        rows::note_share(
            conn,
            &ShareRow {
                key: to.key,
                channel,
                pair,
                relays: to.filing.card.relays().to_bytes(),
                rev,
                made: now,
                gone: false,
                by_node,
            },
        )?;
        Ok(None)
    })?;
    if let Some(refusal) = refusal {
        return Err(Failed::Refused(refusal));
    }
    if by_node {
        return Ok(Vec::new());
    }
    let at: Vec<String> = to
        .filing
        .card
        .relays()
        .keys()
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let which = match at.len() {
        1 => "its configuration has that relay's key",
        _ => "its configuration has those relays' keys",
    };
    let mut lines = vec![
        "Shared. On the other device, run this within the hour:".to_string(),
        format!(
            "  cordelia accept {} --channel <a name they choose>",
            encode_public_key(&own)?
        ),
        format!(
            "It lives at {}. The other device receives it only if {which}.",
            and(&at)
        ),
        // The yes said, once, that the channel's words prove nothing
        // (issue #338).
        format!(
            "When it receives the channel, it prints these words for it: {}.",
            channel_words(&channel)
        ),
    ];
    lines.extend(who_wrote(
        conn,
        &held,
        &own,
        &channel,
        &to.filing.name,
        None,
    )?);
    Ok(lines)
}

/// Whether the share of `row`, written over, goes from the relays of its
/// card with nothing more from this device: one of them answered a push of
/// the delete, or it was made `apart` seconds from now, so long that a relay
/// drops a channel which nobody used since. A device that slept since it
/// shared writes the delete when it wakes, and has still to send it.
fn goes_from_the_relays(
    conn: &Connection,
    row: &ShareRow,
    apart: i64,
) -> Result<bool, PersonError> {
    if apart >= i64::from(ENTRY_CHANNEL_UNUSED_DAYS) * 24 * 60 * 60 {
        return Ok(true);
    }
    let Ok(relays) = Relays::from_bytes(&row.relays) else {
        return Ok(true);
    };
    for relay in relays.keys() {
        let answered = rows::share_answer(conn, &row.key, &row.channel, relay)?;
        if answered.is_some_and(|rev| rev >= row.rev) {
            return Ok(true);
        }
    }
    Ok(false)
}

/// Each share this device made that is not within two hours of `now`, by
/// the time it says, or of a channel it does not write in now (not held,
/// not yet clean, or paused: a share made before a removal or an offer),
/// is written over with a delete (§3.1, as `adding::drop_old_hand_overs`
/// keeps a hand-over; the review of #282, low 2); and what is kept of a
/// share made more than a day ago goes once it is written over and a relay
/// has the delete, or the share there is too old to be kept
/// ([`goes_from_the_relays`]). Returns how many were written over.
pub fn drop_old_shares(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
) -> Result<usize, PersonError> {
    in_one(conn, || {
        let mut written = 0;
        for row in rows::shares(conn)? {
            let apart = (now - row.made).abs();
            if !row.gone
                && (apart >= HAND_OVER_KEPT_SECS
                    || !writes_there_now(conn, identity, &row.channel)?)
            {
                write_over(conn, identity, &row, now)?;
                written += 1;
            } else if row.gone
                && apart >= TYPED_KEY_KEPT_SECS
                && goes_from_the_relays(conn, &row, apart)?
            {
                // The delete goes from the store with what is kept of it.
                if let Some((_, secret)) = share_pair(identity, &row.key) {
                    let slot = slot_id(&derive::slot_key(&secret)?, &share_name(&row.channel));
                    entries::remove_slot(conn, &row.pair, &slot)?;
                }
                rows::forget_share(conn, &row.key, &row.channel)?;
            }
        }
        Ok(written)
    })
}

/// What `accept --channel` types.
#[derive(Debug, Clone)]
pub struct TypeFor {
    pub key: [u8; 32],
    pub name: String,
}

/// `cordelia accept <key> --channel <name>` (§3.2, §5.2, §5.5): what it
/// would type, and its yes, or why it is refused.
pub fn accept_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    typed: &str,
    name: &str,
    now: i64,
) -> Out<Plan<TypeFor>> {
    let held = standing_to_file(conn)?;
    let own = identity.public_key();
    let key = key_typed(typed)?;
    another_persons(conn, &held, &own, &key, "accept")?;
    name_free(conn, name)?;
    if own_relays.is_empty() {
        return refused("no_keyed_relay", NO_KEYED_RELAY.into());
    }
    if filed(conn)?.len() >= SHARED_MAX_CHANNELS {
        return refused("too_many_channels", TOO_MANY_CHANNELS.into());
    }
    let reading: Vec<[u8; 32]> = rows::typed_keys(conn)?
        .into_iter()
        .filter(|row| row.taken.is_none() && crate::adding::within_its_hour(row.typed_at, now))
        .map(|row| row.key)
        .collect();
    if reading.len() >= MAX_TYPED_KEYS && !reading.contains(&key) {
        return refused(
            "too_many_typed",
            "This device asks for 8 shared channels already, which is the most. Wait until one \
             arrives, or until its hour ends."
                .into(),
        );
    }
    let six = six_words(&key);
    // Three lines (made terser on 11 November 2026, issue #338, and plainer
    // on 23 December): what it takes and from whom, where from, and the
    // check of the six words. That the channel's own words prove nothing is
    // said to the one who shares it, who can act on it. That no agent is
    // shown it until a folder subscribes is said once it is taken.
    let (whose, named) = match name_given(conn, &key)? {
        Some(label) => (format!(" {}", quoted(&label)), ""),
        None => (String::new(), "You gave that device no name. "),
    };
    let mut asks = format!(
        "This device receives the shared channel that the device ({six}){whose} shares with \
         it. {named}The channel is called \"{name}\" on each of your devices.\nThis device asks \
         for it within the hour, at your relays with a key: {}. It receives the channel only if it \
         lives there.\n{}",
        relays_said(own_relays, own_relays),
        check_line(&six)
    );
    // Whichever channel it was left out of: it can offer one of its own to a
    // person who was told to ask for the new one.
    let mut held_here = Vec::new();
    for row in kept::channels(conn).map_err(PersonError::Storage)? {
        held_here.push(row.channel);
    }
    if let Some(said) = crate::shared_anew::said_of_letting_in(conn, &own, &held_here, &key)? {
        asks.push('\n');
        asks.push_str(said);
    }
    Ok(Plan {
        asks,
        what: TypeFor {
            key,
            name: name.into(),
        },
    })
}

/// Keep the key of `typed` for an hour, with its name (§3.2): what a
/// person typed at `accept --channel` and said yes to. What was typed more
/// than a day ago is forgotten. Returns when it stops being asked for.
pub fn type_for_a_channel(conn: &Connection, typed: &TypeFor, now: i64) -> Out<i64> {
    standing_to_file(conn)?;
    in_one(conn, || {
        rows::forget_typed_keys(conn, now - TYPED_KEY_KEPT_SECS)?;
        rows::type_key(conn, &typed.key, &typed.name, now)?;
        Ok(())
    })?;
    Ok(now + PAIR_KEY_TYPED_SECS)
}

/// The keys typed for a channel that still read their share pair channels
/// at `now`: each typed within the last hour, with no share taken under it
/// (§3.2, rule 1).
pub fn keys_that_read(conn: &Connection, now: i64) -> Result<Vec<TypedForChannel>, PersonError> {
    Ok(rows::typed_keys(conn)?
        .into_iter()
        .filter(|row| row.taken.is_none() && crate::adding::within_its_hour(row.typed_at, now))
        .collect())
}

/// What became of the shares found for a key typed for a channel
/// ([`take_share`]), or for a key the node typed (decision 2026-11-06
/// (joining), rule 4.4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Became {
    /// The key reads nothing now: typed again, spent, or its hour gone.
    NotNow,
    /// No share was found.
    Nothing,
    /// The one share was taken: the channel is filed and held.
    Taken([u8; 32]),
    /// Nothing was taken, for the reason of this word; its line is kept.
    Refused(&'static str),
}

/// What [`take_one`] came to: [`Became`], with the line of a refusal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Took {
    NotNow,
    Nothing,
    Taken([u8; 32]),
    Refused(Refusal),
}

/// Take, for the key `typed`, the one share among `found`, each an entry
/// that the judge passed by rules 1 to 8 (`crate::shared::accept_typed`),
/// at every relay that was read (§3.2), as [`take_one`] does. The typing
/// must read now: typed at that time, within its hour, with no share taken
/// under it. Where nothing is taken for a reason, the reason is kept with
/// the typing; where it is taken, the typing is spent.
pub fn take_share(
    conn: &Connection,
    identity: &NodeIdentity,
    typed: &TypedForChannel,
    found: &[CheckedEntry],
    own_relays: &[OwnRelay],
    now: i64,
) -> Result<Became, PersonError> {
    in_one(conn, || {
        let reads = rows::typed_key(conn, &typed.key)?.filter(|row| {
            row.typed_at == typed.typed_at
                && row.taken.is_none()
                && crate::adding::within_its_hour(row.typed_at, now)
        });
        let Some(row) = reads else {
            return Ok(Became::NotNow);
        };
        let taker = Taker {
            key: row.key,
            name: &row.name,
            only: None,
        };
        Ok(
            match take_one(conn, identity, &taker, found, own_relays, now)? {
                Took::NotNow => Became::NotNow,
                Took::Nothing => Became::Nothing,
                Took::Refused(refusal) => {
                    rows::became(
                        conn,
                        &row.key,
                        row.typed_at,
                        refusal.word,
                        Some(&refusal.line),
                    )?;
                    Became::Refused(refusal.word)
                }
                Took::Taken(channel) => {
                    rows::taken(conn, &row.key, row.typed_at, &channel, now)?;
                    Became::Taken(channel)
                }
            },
        )
    })
}

/// Who takes a share: the key whose share it is, the name the channel is
/// filed under, and, for the node's take of a repository's channel, the one
/// channel it may take (decision 2026-11-06 (joining), rule 4.4).
#[derive(Debug, Clone)]
pub(crate) struct Taker<'a> {
    pub key: [u8; 32],
    pub name: &'a str,
    pub only: Option<[u8; 32]>,
}

/// Take, for `taker`, the one share among `found`, each an entry that the
/// judge passed by rules 2 to 8 (§3.2), at every relay that was read, in
/// the caller's transaction. A share of another channel than `taker.only`
/// names, where it names one, is no share to take. Where they hold more
/// than one share, of more than one channel, none is taken. Where the one
/// share is of a channel the person holds, dropped or moved from, the
/// person holds 16, the device does not stand applied with sync on, a
/// relay of its card is not, by key, one of the device's own, or the name
/// is taken, nothing is taken, and why is said. Where all hold: the channel
/// is filed on every device of the person's as taken from the key, and the
/// empty anew record is written.
pub(crate) fn take_one(
    conn: &Connection,
    identity: &NodeIdentity,
    taker: &Taker<'_>,
    found: &[CheckedEntry],
    own_relays: &[OwnRelay],
    now: i64,
) -> Result<Took, PersonError> {
    let own = identity.public_key();
    let Some((_, secret)) = share_pair(identity, &taker.key) else {
        return Ok(Took::NotNow);
    };
    let mut shares: Vec<Share> = Vec::new();
    for entry in found {
        let Ok(inside) = entry.open(&secret) else {
            continue;
        };
        let Some(named) = Share::channel_named(&inside.name) else {
            continue;
        };
        let Ok(share) = Share::from_value(&inside.value, &named, &taker.key, identity) else {
            continue;
        };
        let id = share.card.channel_id()?;
        if taker.only.is_some_and(|only| only != id) {
            continue;
        }
        if !shares
            .iter()
            .any(|one| one.card.channel_id().ok() == Some(id))
        {
            shares.push(share);
        }
    }
    let keep = |word: &'static str, line: String| Ok(Took::Refused(Refusal { word, line }));
    let Some(held) = held(conn)? else {
        return Ok(Took::NotNow);
    };
    match shares.len() {
        0 => return Ok(Took::Nothing),
        1 => {}
        n => {
            let line = format!(
                "{} has {n} shares that wait for this device. Nothing was received. Ask them to \
                 share the one channel again. That takes back the others. Then run cordelia \
                 accept again.",
                form_to_decide(conn, &held, &own, &taker.key)?
            );
            return keep("more_than_one_share", line);
        }
    }
    let share = shares.remove(0);
    let channel = share.card.channel_id()?;
    // Rule 9: a channel the person holds, and the 16.
    let filings = filed(conn)?;
    if let Some(filing) = filings.iter().find(|filing| filing.channel == channel) {
        let line = format!(
            "Your devices have this channel already, as \"{}\". Nothing was received.",
            crate::messages::cleaned(&filing.name)
        );
        return keep("already_held", line);
    }
    // A channel the person dropped or moved from, while the lists keep
    // its drop, is not taken back, as `shared move` refuses it (the
    // review of #281, low 2): a key left out of it could share it again.
    if crate::shared_anew::held_or_dropped(conn, None)?.contains(&channel) {
        let line = "Your devices dropped this channel, or moved from it. Nothing was received."
            .to_string();
        return keep("already_held", line);
    }
    if filings.len() >= SHARED_MAX_CHANNELS {
        return keep("too_many_channels", TOO_MANY_CHANNELS.into());
    }
    // Rule 10, and a device on an old change takes nothing yet (decision
    // 2026-12-16 (post-quantum seals), rule 12).
    match standing_to_file(conn) {
        Ok(_) => {}
        Err(Failed::Refused(refusal)) => return keep(refusal.word, refusal.line),
        Err(Failed::Error(e)) => return Err(e),
    }
    // Rule 11: every relay of the card is, by key, one of the device's
    // own.
    if !all_own(own_relays, &share.card) {
        let other = share
            .card
            .relays()
            .keys()
            .iter()
            .find(|key| !own_relays.iter().any(|relay| relay.key == **key))
            .copied()
            .unwrap_or_default();
        let line = format!(
            "{} is not one of your relays. A shared channel lives only at your own relays. \
             Nothing was done.",
            relay_shown(own_relays, &other)
        );
        return keep("not_own_relay", line);
    }
    // The name may have been taken since it was typed.
    if let Err(Failed::Refused(refusal)) = name_free(conn, taker.name) {
        return keep(refusal.word, refusal.line);
    }
    let filing = Filing {
        channel,
        card: share.card,
        name: taker.name.to_string(),
        came: Came::Taken(taker.key),
    };
    match lists::act(conn, identity, Do::File(filing), now)? {
        Done::Made(_) => {}
        Done::Refused(_) => return keep("too_many_channels", TOO_MANY_CHANNELS.into()),
    }
    write_empty_anew_records(conn, identity, now)?;
    Ok(Took::Taken(channel))
}

/// A share, or the delete over it, to push: the key it is for, the
/// channel it hands, and the entry.
pub type ShareToPush = ([u8; 32], [u8; 32], CheckedEntry);

/// What waits to be pushed to the relay whose key is `relay` of the shares
/// this device wrote (§3.1, §8.4): each share, or the delete written over
/// it, whose card names that relay, at a revision the relay has not
/// answered. A share is left at its card's relays and nowhere else. A
/// share of a channel this device does not write in (not held, not yet
/// clean, or paused: decision 2026-10-24, rules 23, 25 and 26) waits and
/// is not sent; the delete written over a share always is.
pub fn shares_to_push(
    conn: &Connection,
    identity: &NodeIdentity,
    relay: &[u8; 32],
) -> Result<Vec<ShareToPush>, PersonError> {
    let _one = one_read(conn);
    let own = identity.public_key();
    let mut waiting = Vec::new();
    for row in rows::shares(conn)? {
        let at_relay =
            Relays::from_bytes(&row.relays).is_ok_and(|relays| relays.keys().contains(relay));
        if !at_relay {
            continue;
        }
        // One that the relay answered at the highest revision written in its
        // channel waits no more, and is told by that alone: its secret takes
        // a key agreement, and an old share is asked of at every pass.
        let answered = rows::share_answer(conn, &row.key, &row.channel, relay)?;
        if let Some(answered) = answered {
            let written = entries::author_entries(conn, &row.pair, &own)?;
            if written.iter().all(|held| held.entry.rev <= answered) {
                continue;
            }
        }
        let Some((pair, secret)) = share_pair(identity, &row.key) else {
            continue;
        };
        if !row.gone && !writes_there_now(conn, identity, &row.channel)? {
            continue;
        }
        let slot = slot_id(&derive::slot_key(&secret)?, &share_name(&row.channel));
        let Some(held) = entries::author_entry(conn, &pair, &slot, &own)? else {
            continue;
        };
        if answered.is_some_and(|rev| rev >= held.entry.rev) {
            continue;
        }
        if let Ok(entry) = Entry::check(held.entry) {
            waiting.push((row.key, row.channel, entry));
        }
    }
    Ok(waiting)
}

/// Whether this device writes in the shared channel `channel` now
/// ([`crate::shared_anew::writes_there`]): held, clean and not paused. Not
/// where it holds no row of it: a missing row is not clean. The one check
/// of a share's plan, its write and its push (§5.5, §8.4).
pub fn writes_there_now(
    conn: &Connection,
    identity: &NodeIdentity,
    channel: &[u8; 32],
) -> Result<bool, PersonError> {
    match kept::channel(conn, channel).map_err(PersonError::Storage)? {
        Some(row) => crate::shared_anew::writes_there(conn, identity, &row),
        None => Ok(false),
    }
}

/// Whether `entry`, which the shared pass is to push to a relay, is still
/// one to push (§3.1, §8.4): the device stands applied with sync on; it is
/// the share, or the delete over it, that this device wrote in its share
/// pair channel with `key` for the channel `channel`, and that its store
/// holds at that revision; and, but for a delete, this device writes in
/// that channel now ([`writes_there_now`]). Checked under the lock before
/// the push, and again once its stream is open: a share picked before a
/// removal is not pushed after it (the read of #281 for the shared gate,
/// medium).
pub fn may_push_share(
    conn: &Connection,
    identity: &NodeIdentity,
    key: &[u8; 32],
    channel: &[u8; 32],
    entry: &CheckedEntry,
) -> Result<bool, PersonError> {
    if crate::shared_pass::may_open(conn)?.is_err() {
        return Ok(false);
    }
    let Some((_, secret)) = share_pair(identity, key) else {
        return Ok(false);
    };
    if entry.slot != slot_id(&derive::slot_key(&secret)?, &share_name(channel)) {
        return Ok(false);
    }
    if !crate::shared_pass::is_own_share(conn, identity, key, entry)? {
        return Ok(false);
    }
    Ok(entry.delete || writes_there_now(conn, identity, channel)?)
}

/// The relay whose key is `relay` answered a push of the share of `key` and
/// `channel` at `rev` so that it is not sent there again: it holds it, a
/// later one, another at that revision, or refused it as not signed.
pub fn share_pushed(
    conn: &Connection,
    key: &[u8; 32],
    channel: &[u8; 32],
    relay: &[u8; 32],
    rev: u64,
) -> Result<(), PersonError> {
    rows::share_answered(conn, key, channel, relay, rev)?;
    Ok(())
}

// ── Labels, renames and drops ────────────────────────────────────────

/// `cordelia label <key> <label>` or `--none` (§3.4, §5.2, §5.5).
#[derive(Debug, Clone)]
pub struct Labelling {
    pub key: [u8; 32],
    pub label: Option<String>,
}

/// What `label` would do, and its yes; or why it is refused; or, for
/// `--none` of a key with no label, the line said with nothing done
/// (`Ok(Err(line))`).
pub fn label_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    typed: &str,
    label: Option<&str>,
    now: i64,
) -> Out<Result<Plan<Labelling>, String>> {
    let held = standing(conn)?;
    let own = identity.public_key();
    let key = key_typed(typed)?;
    another_persons(conn, &held, &own, &key, "label")?;
    let six = six_words(&key);
    let Some(label) = label else {
        if label_to_undo(conn, &own, &key, now)?.is_none() {
            return Ok(Err(format!("({six}) has no name from you.")));
        }
        let asks = format!(
            "Your devices will show the device ({six}) with no name from you in each shared \
             channel. It will come after the devices that you named. Your devices will no longer \
             keep room for it."
        );
        return Ok(Ok(Plan {
            asks,
            what: Labelling { key, label: None },
        }));
    };
    let cleaned = crate::messages::cleaned(label);
    if cleaned.is_empty() || cleaned.len() > SHARED_LABEL_MAX_BYTES {
        return refused("bad_label", BAD_LABEL.into());
    }
    let added_by = match added_elsewhere(conn, &held, &own, &key)? {
        Some((adder, name)) => {
            let label = crate::reader::label_of(conn, &held.statement.statement, &adder)?;
            format!(
                "Your device ({}) {} added this device ID as one of yours, and gave it the name \
                 {}. That name can be false. Compare the device ID with the one that the person \
                 reads to you. If you name it here, you say that it is another person's device.\n",
                six_words(&adder),
                quoted(&label),
                quoted(&name)
            )
        }
        None => String::new(),
    };
    let asks = format!(
        "{added_by}Your devices will show the device ({six}) as {} in each shared channel. They will show \
         its messages before those of devices that you did not name, and keep room for them.\n\
         Name a device only after its person reads you these fingerprint words. They must use \
         another way than the one the device ID came by.",
        quoted(&cleaned)
    );
    Ok(Ok(Plan {
        asks,
        what: Labelling {
            key,
            label: Some(cleaned),
        },
    }))
}

/// Label the key of `labelling`, or take its label away, on every device
/// of the person's (§3.4). Returns the line said after the yes.
pub fn make_label(
    conn: &Connection,
    identity: &NodeIdentity,
    labelling: &Labelling,
    now: i64,
) -> Out<String> {
    let held = standing(conn)?;
    let what = Do::Label(Label {
        key: labelling.key,
        label: labelling.label.clone(),
    });
    act(conn, identity, &held, what, now)?;
    let six = six_words(&labelling.key);
    Ok(match &labelling.label {
        Some(label) => format!(
            "The device ({six}) is now {} on each of your devices.",
            quoted(label)
        ),
        None => format!("({six}) now has no name from you, on each of your devices."),
    })
}

/// `cordelia shared rename <name> <new name> [--words]` (§3.4, §5.5): no yes.
/// Returns the line said.
pub fn rename(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &str,
    new: &str,
    words: Option<&str>,
    now: i64,
) -> Out<String> {
    let held = standing(conn)?;
    let filing = find(conn, name, words, Some((&identity.public_key(), now)))?;
    // A channel not clean here is renamed nowhere: the act would take the
    // place of the one in force, and an entry `made/` that this device
    // wrote before it marked the channel would vouch for it on the
    // person's other devices (decision 2026-12-19 (one reset), rule 2).
    // Reset it instead.
    if crate::shared_anew::is_not_clean(conn, &filing.channel)? {
        return refused("not_clean", crate::shared_anew::not_clean_line(name));
    }
    name_free(conn, new)?;
    let renamed = Filing {
        name: new.into(),
        ..filing.clone()
    };
    // The act in force is this device's then, and it holds the channel
    // clean: it writes so under the change it follows, before the act that
    // its read of the lists asks it of, so that the person's devices still
    // hold it clean (decision 2026-12-19 (one reset), rule 2). A refusal
    // undoes both.
    let mut refusal = None;
    let done = in_one(conn, || -> Result<(), PersonError> {
        crate::shared::write_made(conn, identity, &filing.channel, now)?;
        match act(conn, identity, &held, Do::File(renamed.clone()), now) {
            Ok(()) => Ok(()),
            Err(Failed::Error(e)) => Err(e),
            Err(Failed::Refused(refused)) => {
                refusal = Some(refused);
                Err(PersonError::Held("refused, and undone".into()))
            }
        }
    });
    if let Some(refused) = refusal {
        return Err(Failed::Refused(refused));
    }
    done?;
    Ok(format!(
        "Renamed \"{name}\" (channel {}) to \"{new}\" on every device of yours.",
        channel_words(&filing.channel)
    ))
}

/// `cordelia shared drop <name> [--words]` (§3.4, §5.2): what it would drop,
/// and its yes.
pub fn drop_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &str,
    words: Option<&str>,
    now: i64,
) -> Out<Plan<[u8; 32]>> {
    standing(conn)?;
    let filing = find(conn, name, words, Some((&identity.public_key(), now)))?;
    let asks = format!(
        "This drops the shared channel \"{name}\" from each of your devices. Its other members \
         are not told, and they keep it. Your devices remove what they have of it."
    );
    Ok(Plan {
        asks,
        what: filing.channel,
    })
}

/// Drop the channel `channel` on every device of the person's (§3.4).
/// Returns the line said after the yes.
pub fn make_drop(
    conn: &Connection,
    identity: &NodeIdentity,
    channel: &[u8; 32],
    name: &str,
    now: i64,
) -> Out<String> {
    let held = standing(conn)?;
    if let Some(row) = kept::channel(conn, channel).map_err(PersonError::Storage)?
        && let Some(again) =
            crate::shared_anew::filed_again(conn, &identity.public_key(), &row, now)?
    {
        act(conn, identity, &held, again, now)?;
    }
    act(conn, identity, &held, Do::Drop(*channel), now)?;
    Ok(format!(
        "Dropped \"{name}\" (channel {}). Your devices no longer have it.",
        channel_words(channel)
    ))
}

// ── The empty anew record ────────────────────────────────────────────

/// Write this device's empty anew record (form 5, at its full size) in
/// each shared channel it holds and has written none in (§6.1, §7): what
/// each device writes when it comes to hold a channel. Its revision is one
/// above the highest of that slot the device holds, and 1 where it holds
/// none; it goes through the one door. Nothing where the device does not
/// stand applied with sync on. Returns how many were written.
pub fn write_empty_anew_records(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
) -> Result<usize, PersonError> {
    if may_open(conn)?.is_err() {
        return Ok(0);
    }
    let own = identity.public_key();
    let mut written = 0;
    for row in kept::channels(conn)? {
        // Nothing is written in a channel not yet clean, or paused, but the
        // offer that makes it anew (decision 2026-10-24, rules 23 to 26).
        if !crate::shared_anew::writes_there(conn, identity, &row)? {
            continue;
        }
        let card = Card::from_bytes(&row.card)
            .map_err(|e| PersonError::Held(format!("the card of a shared channel: {e}")))?;
        let secret = card.secret()?;
        let name = anew_name(&own)?;
        let slot = slot_id(&derive::slot_key(&secret)?, &name);
        if entries::author_entry(conn, &row.channel, &slot, &own)?.is_some() {
            continue;
        }
        let value = Anew::Empty
            .to_value()
            .map_err(|e| PersonError::Held(e.to_string()))?;
        let inside = Inside {
            name,
            value: Value::Other(value),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&secret, identity, 1, &inside)?.check()?;
        crate::take::take(conn, identity, &entry, now)?;
        written += 1;
    }
    Ok(written)
}

// ── What `add-device` names ──────────────────────────────────────────

/// Each shared channel the person holds, with how many keys wrote there as
/// this device holds it (§5.2, `add-device`): this device, whose key is
/// `own`, not among them, as `shared list` counts them.
pub fn held_with_keys(
    conn: &Connection,
    own: &[u8; 32],
) -> Result<Vec<(String, usize)>, PersonError> {
    let mut held = Vec::new();
    for filing in filed(conn)? {
        let keys = match kept::channel(conn, &filing.channel)? {
            Some(row) => kept::keys(conn, row.id)?
                .iter()
                .filter(|key| key.first_held.is_some() && key.key != *own)
                .count(),
            None => 0,
        };
        held.push((filing.name, keys));
    }
    Ok(held)
}

// ── The list ─────────────────────────────────────────────────────────

/// What `cordelia shared list` shows (§5.1), as JSON: the channels held,
/// each with its words, its relays by the configuration's addresses, its
/// keys and whether it is reached; the keys typed for a channel and what
/// became of each; and the shares waiting. With `keys`, each channel's
/// table of keys, those refused for room among them.
pub fn list(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    with_keys: bool,
    now: i64,
) -> Result<serde_json::Value, PersonError> {
    use serde_json::json;
    let own = identity.public_key();
    let Some(held) = held(conn)? else {
        return Ok(json!({ "channels": [], "typed": [], "shares": [] }));
    };
    let names: Vec<String> = crate::names::listed(conn)?
        .into_iter()
        .map(|listed| listed.name)
        .collect();
    let labels: Vec<[u8; 32]> = lists::holds(conn)?
        .labels
        .iter()
        .filter(|(act, _)| act.item.label.is_some())
        .map(|(act, _)| act.item.key)
        .collect();
    let filings = filed(conn)?;
    let mut channels = Vec::new();
    for filing in &filings {
        let row = kept::channel(conn, &filing.channel)?;
        let keys = match &row {
            Some(row) => kept::keys(conn, row.id)?,
            None => Vec::new(),
        };
        let wrote: Vec<&kept::Key> = keys
            .iter()
            .filter(|key| key.first_held.is_some() && key.key != own)
            .collect();
        let relays: Vec<serde_json::Value> = filing
            .card
            .relays()
            .keys()
            .iter()
            .map(|key| {
                let named = own_relays.iter().find(|relay| relay.key == *key);
                json!({
                    "relay": named.map(|relay| relay.name.clone()),
                    "words": fingerprint::shown(key),
                    "shown": relay_shown(own_relays, key),
                })
            })
            .collect();
        let came = match filing.came {
            Came::Made => json!({ "made": true }),
            Came::Taken(key) => json!({ "taken_from": form_to_decide(conn, &held, &own, &key)? }),
            Came::Moved(from) => json!({ "moved_from": channel_words(&from) }),
        };
        let mut channel = json!({
            "id": hex::encode(filing.channel),
            "name": filing.name,
            "words": channel_words(&filing.channel),
            "came": came,
            "keys": wrote.len(),
            "labelled": wrote.iter().filter(|key| labels.contains(&key.key)).count(),
            "reached": any_own(own_relays, &filing.card),
            "relays": relays,
            "also_a_name": names.contains(&filing.name),
            "rows_let_go": row.as_ref().map_or(0, |row| row.let_go),
            "wrote": who_wrote(conn, &held, &own, &filing.channel, &filing.name, None)?,
        });
        if with_keys {
            let mut shown = Vec::new();
            for key in &keys {
                if key.key == own {
                    continue;
                }
                shown.push(json!({
                    "key": encode_public_key(&key.key)?,
                    "form": form_to_decide(conn, &held, &own, &key.key)?,
                    "first_held": key.first_held.map(date_of),
                    "first_refused": key.first_refused.map(date_of),
                    "bytes_refused": key.bytes_refused,
                    "stored": key.bytes_stored > 0,
                }));
            }
            channel["table"] = serde_json::Value::Array(shown);
        }
        channels.push(channel);
    }
    let mut typed = Vec::new();
    for row in rows::typed_keys(conn)? {
        let reading = row.taken.is_none() && crate::adding::within_its_hour(row.typed_at, now);
        typed.push(json!({
            "key": encode_public_key(&row.key)?,
            "form": form_to_decide(conn, &held, &own, &row.key)?,
            "name": row.name,
            "typed_at": row.typed_at,
            "until": row.typed_at + PAIR_KEY_TYPED_SECS,
            "asking": reading,
            "taken": row.taken.map(|(_, channel)| channel_words(&channel)),
            "became": row.became,
            "says": row.detail,
        }));
    }
    let mut shares = Vec::new();
    for row in rows::shares(conn)? {
        let filing = filings.iter().find(|filing| filing.channel == row.channel);
        // A share is taken where its key came to write in the channel since
        // it was made: the taker writes its empty anew record there. Both
        // times are this device's clock's.
        let taken = match kept::channel(conn, &row.channel)? {
            Some(channel) => kept::key(conn, channel.id, &row.key)?
                .and_then(|key| key.first_held)
                .is_some_and(|first| first >= row.made),
            None => false,
        };
        shares.push(json!({
            "key": encode_public_key(&row.key)?,
            "form": form_to_decide(conn, &held, &own, &row.key)?,
            "channel": filing.map(|filing| filing.name.clone()),
            "words": channel_words(&row.channel),
            "made": row.made,
            "until": row.made + HAND_OVER_KEPT_SECS,
            "waiting": !row.gone && (now - row.made).abs() < HAND_OVER_KEPT_SECS,
            "taken": taken,
        }));
    }
    let past: Vec<String> = filed_past_a_bound(conn, &own, now)?
        .into_iter()
        .map(|filing| filing.name)
        .collect();
    // Each subscription in force, by its agent and the channel's name, for
    // `cordelia sync status` (§5.1).
    let subscriptions: Vec<serde_json::Value> = crate::shared_messages::in_force(conn)?
        .into_iter()
        .filter_map(|(channel, agent)| {
            let filing = filings.iter().find(|filing| filing.channel == channel)?;
            Some(json!({ "agent": agent, "channel": filing.name }))
        })
        .collect();
    Ok(json!({
        "channels": channels,
        "typed": typed,
        "shares": shares,
        "past_a_bound": past,
        "subscriptions": subscriptions,
    }))
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod words;
