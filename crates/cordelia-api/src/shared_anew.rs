//! Making a shared channel anew, moving to a channel made anew, and what a
//! removal and a recovery do to the shared channels (decision 2026-10-10
//! §3.5, §5.1 to §5.5, §7; decision 2026-10-24, rules 23 to 26).
//!
//! - **An offer** is an anew record that is not empty, in the slot of a key
//!   this device shows. The reader keeps what each says once for each
//!   revision of it ([`read`]), apart from the store (schema step 32), and
//!   each is judged where it is shown or acted on ([`judged`]): a fault
//!   (of a channel the person holds or held, by a key the person's
//!   statement removed, or whose seal for this device does not open),
//!   "without you", sealed to another device of the person's, or an offer
//!   this device may move to. Who an offer leaves out is worked out by the
//!   reader: the keys it shows that the offer does not seal to, less its own
//!   devices, which follow their person.
//! - **`shared anew`** ([`anew_plan`], [`make_anew`]): every key of the
//!   device's table of the channel, and every key not moved yet
//!   ([`not_moved_yet`]), is listed before anything is asked; the
//!   person answers each with `keep` or `out`, or `out for the rest`; the
//!   maker's own devices stay and a removed key never does. The new seed is
//!   sealed to each key that stays in the old channel, and the new channel
//!   is filed in the old one's place.
//! - **`shared move`** ([`move_plan`], [`make_move`]) files the channel of an
//!   offer this device's seal opens to in the old one's place, with each
//!   subscription of the old one.
//! - **`shared stay`** ([`stay_plan`], [`make_stay`]): a person goes on
//!   writing in a channel an offer paused (rule 26).
//! - **A removal** marks every shared channel this device holds as not yet
//!   clean ([`removal_applied`], rule 23); the device that makes it makes
//!   each anew in the same act ([`anew_at_removal`], rule 24); a device
//!   that finds one not made anew sends nothing there (rule 25).
//! - **The old channel's offer is delivered:** a channel moved from keeps
//!   its entries in the store until its offer is at each relay of its card,
//!   or for 30 days at most ([`deliveries`]), and then they are taken out.
//! - **Every making anew prints its new channel line** (decision 2026-11-06
//!   (joining), rule 5): `shared anew`, a removal, a recovery and a channel
//!   past its bound, each naming after `without` who it left out
//!   ([`new_line_of`]); and keeps it, for the status ([`keep_line`]).

use rusqlite::Connection;

use cordelia_core::protocol::{
    MEMBERS_FILE_MAX_BYTES, SEALED_SECRET_BYTES, SHARED_MAX_CHANNELS, SHARED_MAX_DROPPED,
    SHARED_MAX_KEYS, SHARED_OFFER_DELIVERED_SECS,
};
use cordelia_crypto::acts::{Came, Filing};
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{Entry, Inside, Value};
use cordelia_crypto::identity::{Holder, Holders, NodeIdentity};
use cordelia_crypto::share::{Card, Relays};
use cordelia_crypto::shared::{Anew, Offer, Seal, anew_name};
use cordelia_crypto::slots::slot_id;
use cordelia_storage::entries;
use cordelia_storage::follows;
use cordelia_storage::meta;
use cordelia_storage::shared::{self as kept, Channel, State};
use cordelia_storage::shared_anew::{self as rows, MadeRow, OfferRow};
use cordelia_storage::shared_pass::{self as pass_rows, Answer, ChannelOut};

use crate::lists::{self, AnyAct, Do, Maker};
use crate::members::ChannelLine;
use crate::person::{Counting, Held, PersonError, held, in_one};
use crate::sharing::{
    self, Failed, Out, OwnRelay, Plan, channel_words, date_of, refused, relay_shown, sender_form,
    six_words, standing,
};

/// How long the entries of a channel moved from wait in the store for its
/// offer to be at each relay of its card (§7, `SHARED_OFFER_DELIVERED_SECS`).
const DELIVERING_SECS: i64 = SHARED_OFFER_DELIVERED_SECS as i64;

/// The first bytes of the name of every notice of this record that
/// `cordelia devices` shows: a statement forgets the notices a person
/// cleared, and not these (§3.5: clearing ends the naming).
pub const SHARED_NOTICE: &[u8; 4] = b"shrd";

fn st<T>(answer: Result<T, cordelia_core::CordeliaError>) -> Result<T, PersonError> {
    answer.map_err(PersonError::Storage)
}

fn card_of(row: &Channel) -> Result<Card, PersonError> {
    Card::from_bytes(&row.card)
        .map_err(|e| PersonError::Held(format!("the card of a shared channel: {e}")))
}

// ── Reading an offer ─────────────────────────────────────────────────

/// The reader read `record`, the anew record of `signer` at revision `rev`
/// in the shared channel of `row`, at `now` (§2.3, rule 6; §7): an offer is
/// kept as it says, with the seal for this device's key `own` where it
/// seals to it; an empty record at a later revision ends what was kept of
/// that key's offer. In the door's write.
pub(crate) fn read(
    conn: &Connection,
    own: &[u8; 32],
    row: &Channel,
    signer: &[u8; 32],
    rev: u64,
    record: &Anew,
    now: i64,
) -> Result<(), PersonError> {
    match record {
        Anew::Empty => {
            let kept = st(rows::offer_from(conn, &row.channel, signer))?;
            if kept.is_some_and(|kept| kept.rev < rev) {
                st(rows::forget_offer(conn, &row.channel, signer))?;
            }
        }
        Anew::Offer(offer) => {
            let kept = st(rows::offer_from(conn, &row.channel, signer))?;
            if kept.as_ref().is_some_and(|kept| kept.rev > rev) {
                return Ok(());
            }
            let own_seal = offer
                .seals
                .iter()
                .find(|seal| seal.key == *own)
                .map(|seal| seal.sealed.to_vec());
            st(rows::keep_offer(
                conn,
                &OfferRow {
                    channel: row.channel,
                    maker: *signer,
                    rev,
                    made: offer.made,
                    new_channel: offer.new_channel,
                    relays: offer.relays.to_bytes(),
                    sealed_to: offer.seals.iter().map(|seal| seal.key).collect(),
                    own_seal,
                    first_held: now,
                    stayed: false,
                },
            ))?;
        }
    }
    Ok(())
}

// ── Judging an offer ─────────────────────────────────────────────────

/// Why an offer is a fault (§7): never offered as a move, and shown so
/// with its maker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Of a channel the person holds, or held and dropped while the drop
    /// is kept, the old channel itself among them (`held`).
    Held,
    /// Its maker is a key this person's statement lists as removed.
    MakerRemoved,
    /// It seals to a key this person's statement lists as removed: a move
    /// to it would take the person into a channel that a removed device
    /// reads (decision 2026-10-24, rules 4 and 23).
    SealsRemoved,
    /// Its seal for this device does not open, or opens to a seed whose
    /// card does not give the offer's new ID.
    DidNotOpen,
}

impl Fault {
    /// The word of `offers[].fault` (§9).
    pub fn word(self) -> &'static str {
        match self {
            Fault::Held => "held",
            Fault::MakerRemoved => "maker_removed",
            Fault::SealsRemoved => "seals_removed",
            Fault::DidNotOpen => "did_not_open",
        }
    }
}

/// What an offer is to this device (§7), decided in that order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum OfferIs {
    Fault(Fault),
    /// It seals to no device of this person's: it leaves this person out.
    WithoutYou,
    /// It seals to another device of this person's and not to this one:
    /// it is moved to there.
    SealedElsewhere([u8; 32]),
    /// It seals to this device, and the seal opens to the new card.
    ForThisDevice(Card),
}

/// An offer, judged.
#[derive(Debug, Clone)]
pub struct Judged {
    pub offer: OfferRow,
    pub is: OfferIs,
    /// The keys it leaves out: the keys this device shows in the old
    /// channel that it does not seal to, less the person's own devices.
    pub left_out: Vec<[u8; 32]>,
}

impl Judged {
    /// Whether it made the old channel anew for this person: it seals to
    /// them and leaves out a key, and is no fault, whether they then moved,
    /// stayed or are still paused. The node hands nothing over in such a
    /// channel, nor in one where it read any other offer that is no fault,
    /// one "without you" among them (decision 2026-11-06 (joining), rule
    /// 4.1).
    pub fn made_anew_for_you(&self) -> bool {
        matches!(
            self.is,
            OfferIs::ForThisDevice(_) | OfferIs::SealedElsewhere(_)
        ) && !self.left_out.is_empty()
    }

    /// Whether it pauses this device's sending in the old channel
    /// (decision 2026-10-24, rule 26): it made it anew for this person,
    /// and no person here stayed after it.
    pub fn pauses(&self) -> bool {
        self.made_anew_for_you() && !self.offer.stayed
    }
}

/// The channels the person holds, or held and dropped while the drop is
/// kept, as the list this device last wrote says (§3.4), with those a
/// bound left out where `worked_out` gives them.
pub(crate) fn held_or_dropped(
    conn: &Connection,
    worked_out: Option<(&[u8; 32], i64)>,
) -> Result<Vec<[u8; 32]>, PersonError> {
    let holds = match worked_out {
        Some((own, now)) => lists::holds_worked_out(conn, own, now)?,
        None => lists::holds(conn)?,
    };
    let mut channels: Vec<[u8; 32]> = holds
        .filings
        .iter()
        .map(|(act, _)| act.item.channel)
        .chain(holds.drops.iter().map(|(act, _)| act.item.channel))
        .collect();
    for (act, _) in &holds.left_out {
        match act {
            AnyAct::Filing(filing) => channels.push(filing.item.channel),
            AnyAct::Drop(drop) => channels.push(drop.item.channel),
            _ => {}
        }
    }
    Ok(channels)
}

/// What became of a channel the person holds no more, as the list this
/// device last wrote says (§3.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Gone {
    /// Dropped, while its drop is kept.
    Dropped,
    /// Moved from, to a channel made anew: a move is kept as a drop.
    Moved,
}

/// Whether the person dropped the channel `channel`, or moved from it,
/// while its drop is kept: what `subscribe` in a clone refuses, and what
/// stops the node's follow of a list that names it, but for a move
/// (decision 2026-11-06 (joining), rules 2.3, 2.5 and 6). None where its
/// drop is not kept. A move is a channel filed now that came from it, by
/// its filing, or back along the moves this device keeps: one moved from
/// twice, as after two makings anew before a list names either, is moved
/// from, and not dropped. So is a channel past its bound that a removal
/// made anew on this device, whose drop is the removal's (§3.5): the
/// follow goes on, and says to put the new line in the list (decision
/// 2026-11-06 (joining), rule 5). The person's other devices see a drop.
pub(crate) fn dropped_or_moved(
    conn: &Connection,
    channel: &[u8; 32],
) -> Result<Option<Gone>, PersonError> {
    let holds = lists::holds(conn)?;
    if !holds
        .drops
        .iter()
        .any(|(act, _)| act.item.channel == *channel)
    {
        return Ok(None);
    }
    let mut moved = st(rows::made_of_channel(conn, channel))?
        .is_some_and(|made| made.at_removal && made.past_bound);
    for (act, _) in &holds.filings {
        if moved {
            break;
        }
        let filed = &act.item;
        moved = filed.came == Came::Moved(*channel)
            || crate::following::back_along_moves(conn, &filed.channel)?[1..].contains(channel);
    }
    Ok(Some(match moved {
        true => Gone::Moved,
        false => Gone::Dropped,
    }))
}

/// Judge `offer`, read in the channel of `row`, on the device of
/// `identity` (§7). `held_channels` are the channels the person holds or
/// held ([`held_or_dropped`]); `shown` the keys this device shows in the
/// old channel; `removed` every key it knows to be removed
/// ([`crate::person::removed_known`]).
fn judge(
    identity: &NodeIdentity,
    removed: &Holders,
    counting: &Counting,
    row: &Channel,
    offer: &OfferRow,
    held_channels: &[[u8; 32]],
    shown: &[[u8; 32]],
) -> Judged {
    let own = identity.public_key();
    let persons = the_persons(counting, &own);
    let sealed: Holders = offer.sealed_to.iter().collect();
    let left_out: Vec<[u8; 32]> = shown
        .iter()
        .filter(|key| !sealed.holds(key) && !persons.holds(key))
        .copied()
        .collect();
    let is = if offer.new_channel == row.channel || held_channels.contains(&offer.new_channel) {
        OfferIs::Fault(Fault::Held)
    } else if removed.holds(&offer.maker) {
        OfferIs::Fault(Fault::MakerRemoved)
    } else if seals_removed(removed, offer) {
        OfferIs::Fault(Fault::SealsRemoved)
    } else if offer.sealed_to.contains(&own) {
        // The seal this device opens is the one under its own key, as the
        // reader found it (`own_seal`): byte for byte.
        match opened(identity, row, offer) {
            Some(card) => OfferIs::ForThisDevice(card),
            None => OfferIs::Fault(Fault::DidNotOpen),
        }
    } else if let Some(other) = offer
        .sealed_to
        .iter()
        .find(|key| persons.holds(key) && Holder::of(key) != Holder::of(&own))
    {
        OfferIs::SealedElsewhere(*other)
    } else {
        OfferIs::WithoutYou
    };
    Judged {
        offer: offer.clone(),
        is,
        left_out,
    }
}

/// Whether `offer` seals to a key of `removed`, every key this device
/// knows to be removed, or to the twin of one (decision 2026-10-24, rules
/// 2, 4 and 23): a fault, whatever else it is.
fn seals_removed(removed: &Holders, offer: &OfferRow) -> bool {
    offer.sealed_to.iter().any(|key| removed.holds(key))
}

/// This device and the person's devices that count, each as a holder: the
/// person's own, as a shared channel asks who an offer seals to or leaves
/// out, a twin among them.
fn the_persons(counting: &Counting, own: &[u8; 32]) -> Holders {
    let mut persons = counting.devices_held();
    persons.add(own);
    persons
}

/// The card this device's seal in `offer` opens to: `None` where it does
/// not open, or opens to a seed whose card does not give the new ID.
fn opened(identity: &NodeIdentity, row: &Channel, offer: &OfferRow) -> Option<Card> {
    let sealed: [u8; SEALED_SECRET_BYTES] = offer.own_seal.as_deref()?.try_into().ok()?;
    let relays = Relays::from_bytes(&offer.relays).ok()?;
    let one = Offer {
        made: offer.made,
        new_channel: offer.new_channel,
        relays,
        seals: vec![Seal {
            key: identity.public_key(),
            sealed,
        }],
    };
    one.open(identity, &row.channel).ok()
}

/// Every offer read in the channel of `row` from a key this device shows,
/// judged (§7), oldest first. With `worked_out`, a channel a bound left out
/// counts among those the person holds.
pub fn judged(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    worked_out: Option<i64>,
) -> Result<Vec<Judged>, PersonError> {
    let Some(held) = held(conn)? else {
        return Ok(Vec::new());
    };
    let own = identity.public_key();
    let counting = crate::person::who_counts(conn)?;
    let held_channels = held_or_dropped(conn, worked_out.map(|now| (&own, now)))?;
    let shown = crate::shared::shown_keys(conn, &row.channel)?;
    let offers = st(rows::offers_in(conn, &row.channel))?;
    // An offer read while its maker was shown, and whose maker this
    // person's statement removed since, or that this device knows to be
    // removed on any branch, is judged too: it is a fault, and named so
    // with its maker (§7).
    let removed = crate::person::removed_known(conn, &held.statement.statement)?;
    Ok(offers
        .iter()
        .filter(|offer| shown.contains(&offer.maker) || removed.holds(&offer.maker))
        .map(|offer| {
            judge(
                identity,
                &removed,
                &counting,
                row,
                offer,
                &held_channels,
                &shown,
            )
        })
        .collect())
}

/// The offer that pauses this device's sending in the channel of `row`,
/// where one does (decision 2026-10-24, rule 26): the first. None in a
/// channel that is not held.
pub fn pause_of(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<Option<Judged>, PersonError> {
    if row.state != State::Held {
        return Ok(None);
    }
    Ok(judged(conn, identity, row, None)?
        .into_iter()
        .find(|judged| judged.offer.maker != identity.public_key() && judged.pauses()))
}

/// The keys whose messages this device shows nothing of in the channel of
/// `row`, though it shows the keys (the review of #281, medium 1): while
/// offers pause it there, the keys any of them leaves out (two removals
/// by two people leave out two devices: the review of #282, medium 2); in a channel
/// it moved from, each key that wrote there that the offer it moved to
/// does not seal to, but the person's own devices. What such a key sent
/// before the offer is hidden too: the store does not say which of its
/// messages came after it. `shared stay` ends a pause, and brings them
/// back.
pub fn hidden_by_an_offer(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<Vec<[u8; 32]>, PersonError> {
    match row.state {
        State::Held => {
            let own = identity.public_key();
            let mut hidden: Vec<[u8; 32]> = Vec::new();
            for judged in judged(conn, identity, row, None)? {
                if judged.offer.maker != own && judged.pauses() {
                    for key in judged.left_out {
                        if !hidden.contains(&key) {
                            hidden.push(key);
                        }
                    }
                }
            }
            Ok(hidden)
        }
        State::Moved => {
            let own = identity.public_key();
            let persons = the_persons(&crate::person::who_counts(conn)?, &own);
            for offer in st(rows::offers_in(conn, &row.channel))? {
                let moved_there = st(kept::channel(conn, &offer.new_channel))?
                    .is_some_and(|new| new.came == kept::Came::Moved(row.channel));
                if moved_there {
                    let sealed: Holders = offer.sealed_to.iter().collect();
                    return Ok(st(kept::index_signers(conn, row.id))?
                        .into_iter()
                        .filter(|key| !sealed.holds(key) && !persons.holds(key))
                        .collect());
                }
            }
            Ok(Vec::new())
        }
        _ => Ok(Vec::new()),
    }
}

/// Whether the shared channel `channel` is not yet clean (decision
/// 2026-10-24, rules 23 and 25): this device held it when it applied a
/// statement that removed a key, or came to hold it after one and did not
/// make it anew itself, and still holds it, not made anew and moved from,
/// or dropped.
pub fn is_not_clean(conn: &Connection, channel: &[u8; 32]) -> Result<bool, PersonError> {
    if st(rows::not_clean_of(conn, channel))?.is_none() {
        return Ok(false);
    }
    Ok(st(kept::channel(conn, channel))?
        .is_some_and(|row| matches!(row.state, State::Held | State::NotInForce)))
}

/// Whether this device writes its own entries in the channel of `row`:
/// held, clean, and not paused (decision 2026-10-24, rules 23, 25, 26).
/// The offer a device writes when it makes a channel anew is the one entry
/// it writes in one that is not.
pub fn writes_there(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<bool, PersonError> {
    Ok(row.state == State::Held
        && !is_not_clean(conn, &row.channel)?
        && pause_of(conn, identity, row)?.is_none())
}

/// What this device sends of its own in the channel of `row`, as the
/// pass pushes it: everything, where it writes there; only its offer,
/// where it made the channel anew and the offer waits to be at each relay;
/// and nothing else.
pub fn sends_only_its_offer(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<Option<bool>, PersonError> {
    if writes_there(conn, identity, row)? {
        return Ok(Some(false));
    }
    let made = st(rows::made_of_channel(conn, &row.channel))?;
    Ok(made.is_some_and(|made| made.delivering).then_some(true))
}

/// Whether the channel of `row` was moved from and its offer still waits
/// to be at each relay: the pass pushes it there, and nothing else.
pub fn delivering(conn: &Connection, row: &Channel) -> Result<bool, PersonError> {
    Ok(row.state == State::Moved
        && st(rows::made_of_channel(conn, &row.channel))?.is_some_and(|made| made.delivering))
}

// ── A removal ────────────────────────────────────────────────────────

/// This device applied, at `now`, a statement that removes `removed`, the
/// keys that the one before did not (decision 2026-10-24, rule 23): every
/// shared channel it holds is not yet clean, since every device of the
/// person held every one. In the transaction that applies it.
pub(crate) fn removal_applied(
    conn: &Connection,
    removed: &[[u8; 32]],
    now: i64,
) -> Result<(), PersonError> {
    for row in st(kept::channels(conn))? {
        if matches!(row.state, State::Held | State::NotInForce) {
            st(rows::not_clean(conn, &row.channel, now, false))?;
        }
    }
    // What it kept of the channels it first held goes: the test of a
    // channel made clears no mark set now (decision 2026-10-24 (removal),
    // rule 25, amended 13 November).
    crate::shared::forget_first_held(conn)?;
    note_removal(conn, removed, now)
}

/// This device's change stops being clear, at `now`, where it moves or
/// closes because a key it knows to be removed holds its secret (decision
/// 2026-10-24 (removal), rules 3 and 25, amended 13 November): every shared
/// channel it holds is not clean, as at a removal, since that key reads the
/// lists of the change. A mark kept already stays as it is.
pub(crate) fn change_not_clear(conn: &Connection, now: i64) -> Result<(), PersonError> {
    for row in st(kept::channels(conn))? {
        if matches!(row.state, State::Held | State::NotInForce) {
            st(rows::not_clean_where_clean(conn, &row.channel, now))?;
        }
    }
    Ok(())
}

/// The latest removal or recovery that marked channels not clean: when,
/// and the keys it removed that the statement before it did not.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct Removal {
    at: i64,
    keys: Vec<String>,
}

/// Keep `removed` as the keys of the removal at `at` (decision 2026-10-10
/// §9): a mark set then names them. Each mark takes the time of the latest
/// removal ([`rows::not_clean`]), so the latest is all that is kept; two at
/// the same second are one.
fn note_removal(conn: &Connection, removed: &[[u8; 32]], at: i64) -> Result<(), PersonError> {
    let mut keys: Vec<String> = match removal_kept(conn)? {
        Some(kept) if kept.at == at => kept.keys,
        _ => Vec::new(),
    };
    for key in removed {
        let key = hex::encode(key);
        if !keys.contains(&key) {
            keys.push(key);
        }
    }
    let kept = serde_json::to_string(&Removal { at, keys })
        .map_err(|e| PersonError::Held(format!("the keys of a removal: {e}")))?;
    cordelia_storage::meta::set(conn, cordelia_storage::meta::PERSON_REMOVAL_KEYS, &kept)?;
    Ok(())
}

fn removal_kept(conn: &Connection) -> Result<Option<Removal>, PersonError> {
    Ok(
        cordelia_storage::meta::get(conn, cordelia_storage::meta::PERSON_REMOVAL_KEYS)?
            .and_then(|kept| serde_json::from_str(&kept).ok()),
    )
}

/// The keys that the removal or recovery whose marks are of `since`
/// removed, and the statement before it did not; `None` where none kept is
/// of that time.
pub fn removed_at(conn: &Connection, since: i64) -> Result<Option<Vec<[u8; 32]>>, PersonError> {
    Ok(removal_kept(conn)?
        .filter(|kept| kept.at == since)
        .map(|kept| {
            kept.keys
                .iter()
                .filter_map(|key| hex::decode(key).ok()?.try_into().ok())
                .collect()
        }))
}

/// What a removal or a recovery left out of a channel it made anew, beside
/// the removed keys (decision 2026-10-10, property 7): the keys of the
/// table past the 64 that stay, and the rows the table had let go.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LeftOut {
    pub past_64: u64,
    pub let_go: u64,
}

/// The keys that stay at a removal or at a recovery, with no question
/// (decision 2026-10-24, rule 24, as the person ruled on 7 November): only
/// what the removed device could not write, never who wrote in the
/// channel. A thief with a stolen device can write there under any key it
/// makes, until the removal is known, so the table of keys keeps no one.
///
/// - **The person's own devices that count,** where `own_devices` says so.
/// - **A channel that follows a repository,** where this device follows
///   one whose list names the channel, or one it was made anew or moved
///   from ([`followed`]): each key the list names, but those its channel
///   line or this device's own makings anew left out before.
/// - **Any other channel,** shared by hand or of a repository this device
///   does not follow: each key of the listing that a label in force names,
///   where the label's maker, which every act records, is a device that
///   counts. A label made by a removed device keeps nothing. Every other
///   key is left out, and is shared the new channel again.
///
/// Never a removed key or its twin, nor this device or another of the
/// person's but as its own device; 48 at most, in the order of the list or
/// of the listing; and never a key whose ML-KEM key this device does not
/// hold, which is left out and named (decision 2026-12-16 (post-quantum
/// seals), rule 9): nothing is sealed to it. Returns them, what it left out
/// besides, who its new channel line names as left out (decision
/// 2026-11-06 (joining), rule 5), and each key left out for want of an
/// ML-KEM key.
///
/// A channel past its bound that a removal makes anew is sealed to none of
/// the person's own devices (§3.5): none of them holds the new channel, so
/// none reads it, and a later removal of one would find nothing to make
/// anew while that device opened the seed and read the new channel. They
/// are not left out by its line either: one that someone in it shares the
/// new channel with again is let in.
/// What [`staying_with_no_question`] finds: the keys that stay, what was
/// left out besides, the new channel line, and each key left out for want
/// of an ML-KEM key.
type Staying = (Vec<[u8; 32]>, LeftOut, NewLine, Vec<[u8; 32]>);

fn staying_with_no_question(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    row: &Channel,
    own_devices: bool,
) -> Result<Staying, PersonError> {
    let listed = listing_of(conn, held, own, row)?;
    let followed = followed(conn, row)?;
    // The keys of the removal or recovery that left the channel not clean
    // are named whatever a list says (rule 5).
    let removing = match st(rows::not_clean_of(conn, &row.channel))? {
        Some(mark) => removed_at(conn, mark.since)?.unwrap_or_default(),
        None => Vec::new(),
    };
    let mut never: Holders = removing.iter().collect();
    for key in crate::person::removed_known(conn, &held.statement.statement)?.keys() {
        never.add(key);
    }
    let staying: Vec<[u8; 32]> = match &followed.list {
        Some(list) => {
            let carried: Holders = followed.carried.iter().collect();
            list.devices
                .iter()
                .map(|device| device.key)
                .filter(|key| !carried.holds(key))
                .collect()
        }
        None => {
            let labelled: Holders = lists::holds(conn)?
                .labels
                .iter()
                .filter(|(act, maker)| *maker == Maker::Counts && act.item.label.is_some())
                .map(|(act, _)| act.item.key)
                .collect();
            listed
                .asked
                .iter()
                .filter(|key| labelled.holds(key))
                .copied()
                .collect()
        }
    };
    // A key whose ML-KEM key this device does not hold is left out, and
    // named, before the 48 that stay are counted, so that it takes no place
    // among them (decision 2026-12-16 (post-quantum seals), rules 9 and 15).
    let has_a_key =
        |key: &[u8; 32]| Ok::<_, PersonError>(key == own || crate::kem::held(conn, key)?.is_some());
    let (mut stay, mut no_new_key) = (Holders::new(), Holders::new());
    if own_devices {
        for key in listed.own_devices.keys() {
            match has_a_key(key)? {
                true => stay.add(key),
                false => no_new_key.add(key),
            };
        }
    }
    let mut past_64 = 0;
    for key in &staying {
        if never.holds(key)
            || listed.own_devices.holds(key)
            || Holder::of(key) == Holder::of(own)
            || stay.holds(key)
            || no_new_key.holds(key)
        {
            continue;
        }
        if !has_a_key(key)? {
            no_new_key.add(key);
            continue;
        }
        if stay.len() >= SHARED_MAX_KEYS {
            past_64 += 1;
            continue;
        }
        stay.add(key);
    }
    let stay: Vec<[u8; 32]> = stay.keys().copied().collect();
    let no_new_key: Vec<[u8; 32]> = no_new_key.keys().copied().collect();
    let line = new_line_of(conn, held, &followed, &removing, &[], &stay)?;
    Ok((
        stay,
        LeftOut {
            past_64,
            let_go: listed.let_go,
        },
        line,
        no_new_key,
    ))
}

/// The line said of the keys that a removal's making anew of the channel
/// `name` left out, each with no ML-KEM key at the relays (decision
/// 2026-12-16 (post-quantum seals), rule 9): nothing is sealed to them.
pub fn left_out_with_no_new_key_line(name: &str, keys: &[[u8; 32]]) -> String {
    let devices: Vec<String> = keys
        .iter()
        .map(|key| format!("the device ({})", six_words(key)))
        .collect();
    let (is, it) = match keys.len() {
        1 => ("is", "it"),
        _ => ("are", "each"),
    };
    format!(
        "\"{}\": {} {is} not updated, so the new channel is not for {it}. When {it} is updated, \
         share the new channel with {it} again.",
        crate::messages::cleaned(name),
        crate::kem::and(&devices)
    )
}

/// The line said of a channel a removal made anew (decision 2026-10-10
/// §3.5), with how many keys it left out besides the removed ones
/// (property 7).
fn made_anew_line(name: &str, new: &[u8; 32], left: LeftOut) -> String {
    let mut line = format!(
        "\"{}\" is reset without the device that you removed. It is channel {} now. The other \
         people in it move only when they say yes.",
        crate::messages::cleaned(name),
        channel_words(new)
    );
    let mut besides = Vec::new();
    if left.past_64 > 0 {
        besides.push(format!(
            "{} past the {SHARED_MAX_KEYS} that stay",
            sharing::counted(left.past_64, "device")
        ));
    }
    if left.let_go > 0 {
        besides.push(format!(
            "up to {} no longer known on this device",
            sharing::counted(left.let_go, "device")
        ));
    }
    if !besides.is_empty() {
        line.push_str(&format!(" Also left out: {}.", besides.join(", and ")));
    }
    line
}

/// The line of a channel that a removal left not clean, since this device
/// does not reach its relays (decision 2026-10-24, rules 24 and 25).
pub fn unreached_line(name: &str) -> String {
    unreached_named_line(name, &[])
}

/// [`unreached_line`], naming `devices`, the removed devices that still
/// have the channel, each as [`crate::look::named_device`] names one
/// (decision 2026-11-11 (plain words), rule 2).
pub fn unreached_named_line(name: &str, devices: &[String]) -> String {
    let word = crate::shared_routes::shell_word(name);
    let shown = crate::messages::cleaned(name);
    match devices.is_empty() {
        true => format!(
            "\"{shown}\" was not reset after you removed a device. This device cannot reach its \
             relays. Run cordelia shared reset {word} on a device of yours that reaches them"
        ),
        false => format!(
            "\"{shown}\": {}, which you removed, can still read new messages there. This device \
             cannot reach its relays. To stop that, run cordelia shared reset {word} on a device \
             of yours that reaches them",
            crate::look::named_few(devices, devices.len(), "", "devices")
        ),
    }
}

/// Make each shared channel the person holds anew, as `shared anew` does,
/// with no key asked about and only the keys that stay by rule 24
/// ([`staying_with_no_question`]; decision 2026-10-24): on the device
/// that makes a removal, after the transaction that applies it; and on the
/// machine of a recovery, each once it has read it ([`make_owed`]). Each
/// keeps its relays. A channel none of whose relays is one of `own_relays`
/// is left not clean, and named so: its offer would wait in this device's
/// store, read by none of the others in it, while the person's devices
/// followed the filing out of it. Returns the lines said of each, each
/// with its new channel line (decision 2026-11-06 (joining), rule 5), and
/// the names of those that could not be made anew, with why.
///
/// A channel past its bound (§3.5) is taken under the lists of the
/// generation before: its row is past the bound when this device applies
/// the removal. Every such channel is read, and its keys that stay worked
/// out, before anything is made anew, and all are made anew first, in one
/// act ([`make_anew_past_bound`]); each channel held follows. So the order
/// of the channels decides nothing.
pub fn anew_at_removal(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    now: i64,
) -> Result<Vec<String>, PersonError> {
    let mut said = Vec::new();
    let mut held_rows = Vec::new();
    let mut past: Vec<PastBound> = Vec::new();
    for channel in st(rows::not_clean_all(conn))? {
        let Some(row) = st(kept::channel(conn, &channel.channel))? else {
            continue;
        };
        if !matches!(row.state, State::Held | State::NotInForce) || channel.owed {
            continue;
        }
        let past_bound = row.state == State::NotInForce;
        if !sharing::any_own(own_relays, &card_of(&row)?) {
            st(rows::unreached(conn, &row.channel))?;
            said.push(match past_bound {
                true => unreached_past_a_bound_line(&row.name),
                false => unreached_line(&row.name),
            });
            continue;
        }
        if past_bound {
            let Some(held) = held(conn)? else {
                return Err(PersonError::FollowsNoPhrase);
            };
            let (stay, left, line, no_new_key) =
                staying_with_no_question(conn, &held, &identity.public_key(), &row, false)?;
            if !no_new_key.is_empty() {
                said.push(left_out_with_no_new_key_line(&row.name, &no_new_key));
            }
            // An offer seals to one key at least, and none of the person's
            // devices stays in a channel past a bound: where no other key
            // stays either, it is not made anew, and stays not clean and
            // named, as one whose making anew is refused (§3.5).
            if stay.is_empty() {
                said.push(not_made_anew_past_a_bound_line(&row.name));
                continue;
            }
            past.push((row, stay, left, line));
        } else {
            held_rows.push(row);
        }
    }
    if !past.is_empty() {
        match make_anew_past_bound(conn, identity, &past, now) {
            Ok(made) => {
                for ((row, _, left, _), (new, line)) in past.iter().zip(made) {
                    said.push(made_anew_past_a_bound_line(&row.name, &new, *left));
                    said.extend(line);
                }
            }
            Err(Failed::Refused(refusal)) => {
                for (row, _, _, _) in &past {
                    said.push(could_not_be_made_anew(&row.name, &refusal.line));
                }
            }
            Err(Failed::Error(e)) => return Err(e),
        }
    }
    for row in held_rows {
        said.extend(anew_one_at_removal(conn, identity, &row, now)?);
    }
    Ok(said)
}

fn could_not_be_made_anew(name: &str, why: &str) -> String {
    format!(
        "This device could not reset \"{}\": {why}",
        crate::messages::cleaned(name)
    )
}

/// The line said of a channel past its bound that a removal made anew
/// (§3.5): the new channel takes the old one's place past the bound, so the
/// person's devices hold neither, and the person asks someone in it for
/// the new one; how many keys past the 64 it left out; and how many it
/// could not list, who are let in only by someone in it, since the person
/// holds no card of the new channel to share.
pub fn made_anew_past_a_bound_line(name: &str, new: &[u8; 32], left: LeftOut) -> String {
    let mut line = format!(
        "\"{}\" is reset without the device that you removed. It is channel {} now. It was pushed \
         off your list of {SHARED_MAX_CHANNELS} shared channels. So your devices have neither it nor \
         the new channel. Ask someone in it to share the new channel with you.",
        crate::messages::cleaned(name),
        channel_words(new)
    );
    if left.past_64 > 0 {
        line.push_str(&format!(
            " Also left out: {} past the {SHARED_MAX_KEYS} that stay.",
            sharing::counted(left.past_64, "device")
        ));
    }
    line.push_str(&format!(
        " This device cannot list everyone in it. {}. Ask someone in it to share the new channel \
         with them too.",
        not_listed(left.let_go)
    ));
    line
}

/// The line of a channel past its bound that a removal does not make anew,
/// since this device does not reach its relays (§3.5): no device of the
/// person's holds it to make it anew.
pub fn unreached_past_a_bound_line(name: &str) -> String {
    format!(
        "\"{}\" was pushed off your list of {SHARED_MAX_CHANNELS} shared channels, and this device \
         cannot reach it. So it is not reset. Ask someone in it to reset it without the device \
         that you removed.",
        crate::messages::cleaned(name)
    )
}

/// The line of a channel past its bound that a removal did not make anew,
/// where its making anew was refused (§3.5): no device of the person's
/// holds it to make it anew, and no list carries it, so `shared anew`
/// cannot reach it.
pub fn not_made_anew_past_a_bound_line(name: &str) -> String {
    format!(
        "\"{}\" was pushed off your list of {SHARED_MAX_CHANNELS} shared channels, so it is not \
         reset. Ask someone in it to reset it without the device that you removed.",
        crate::messages::cleaned(name)
    )
}

/// Make the channel of `row`, held, anew at a removal or after a recovery,
/// with no key asked about (rule 24). Returns the lines said of it: that it
/// was made anew, with its new channel line, or that it could not be.
fn anew_one_at_removal(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    now: i64,
) -> Result<Vec<String>, PersonError> {
    let Some(held) = held(conn)? else {
        return Err(PersonError::FollowsNoPhrase);
    };
    let own = identity.public_key();
    let (stay, left, line, no_new_key) = staying_with_no_question(conn, &held, &own, row, true)?;
    let card = card_of(row)?;
    let filing = Filing {
        channel: row.channel,
        card: card.clone(),
        name: row.name.clone(),
        came: Came::Made,
    };
    let made = make_anew_of(
        conn,
        identity,
        &filing,
        row,
        card.relays().clone(),
        &stay,
        Some(left),
        &line,
        now,
    );
    match made {
        Ok((new, line)) => {
            let mut said = vec![made_anew_line(&row.name, &new, left)];
            if !no_new_key.is_empty() {
                said.push(left_out_with_no_new_key_line(&row.name, &no_new_key));
            }
            said.extend(line);
            Ok(said)
        }
        Err(Failed::Refused(refusal)) => Ok(vec![could_not_be_made_anew(&row.name, &refusal.line)]),
        Err(Failed::Error(e)) => Err(e),
    }
}

/// On the machine of a recovery, each channel it owes its making anew
/// (decision 2026-10-10 §3.5) is made anew once `fetched` says it has been
/// read since the node started, so that its table of keys is whole.
/// Returns how many were made. No terminal hears it: the new channel line
/// of each is kept, for the status to show (decision 2026-11-06 (joining),
/// rule 5).
pub fn make_owed(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
    fetched: &dyn Fn(&Channel) -> bool,
) -> Result<usize, PersonError> {
    let mut made = 0;
    for channel in st(rows::not_clean_all(conn))? {
        if !channel.owed {
            continue;
        }
        let Some(row) = st(kept::channel(conn, &channel.channel))? else {
            continue;
        };
        if row.state != State::Held || !fetched(&row) {
            continue;
        }
        in_one(conn, || anew_one_at_removal(conn, identity, &row, now))?;
        made += 1;
    }
    Ok(made)
}

// ── After the switch ─────────────────────────────────────────────────

/// Where a shared channel owed a reset after the switch stands on this
/// device (decision 2026-12-16 (post-quantum seals), rule 13).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AfterTheSwitch {
    /// The person made it, or made it anew, and every key that stays has
    /// an ML-KEM key: this device resets it.
    Resets(Channel),
    /// The person made it, or made it anew, and these keys that stay have
    /// no ML-KEM key yet: it waits for them, and the status names them.
    Waits(Channel, Vec<[u8; 32]>),
    /// Someone else made it, or made it anew: its maker resets it, and
    /// this device moves when the offer reaches it. Not once an offer it
    /// may move to is read there.
    ForItsMaker(Channel),
}

/// Each shared channel owed a reset after the switch (rule 13), as this
/// device stands: on a device of the version before still on a change of
/// an old layout, none, since a new card would be filed under the old
/// secret (it is red until the person renews: rule 12). A channel no
/// longer held, or not yet clean after a removal, whose reset that removal
/// makes, is not among them.
pub fn after_the_switch(
    conn: &Connection,
    identity: &NodeIdentity,
) -> Result<Vec<AfterTheSwitch>, PersonError> {
    if crate::person::stands_on(conn)? != cordelia_crypto::change_entry::StandsOn::Hybrid {
        return Ok(Vec::new());
    }
    let Some(held) = held(conn)? else {
        return Ok(Vec::new());
    };
    let own = identity.public_key();
    let mut owed = Vec::new();
    for channel in st(rows::switch_owed(conn))? {
        let Some(row) = st(kept::channel(conn, &channel))? else {
            continue;
        };
        if row.state != State::Held || st(rows::not_clean_of(conn, &channel))?.is_some() {
            continue;
        }
        if !made_by_the_person(conn, &held, &own, &row)? {
            // Once an offer this device may move to is read there, the
            // reset is made: what is said of it is said of the offer.
            let offered = judged(conn, identity, &row, None)?
                .iter()
                .any(|judged| matches!(judged.is, OfferIs::ForThisDevice(_)));
            if !offered {
                owed.push(AfterTheSwitch::ForItsMaker(row));
            }
            continue;
        }
        let (_, _, _, no_new_key) = staying_with_no_question(conn, &held, &own, &row, true)?;
        owed.push(match no_new_key.is_empty() {
            true => AfterTheSwitch::Resets(row),
            false => AfterTheSwitch::Waits(row, no_new_key),
        });
    }
    Ok(owed)
}

/// Whether the person made the channel of `row` (rule 13, as built): with
/// `shared new` on a device of theirs, filed as made; or anew, at a
/// removal or with `shared reset`, by a device of theirs, which files it as
/// moved to, on every device of the person's, the one that made it among
/// them. This device made it anew where it keeps what it made; another
/// device of the person's did where the offer that made it, read in the
/// channel it was moved from, is by that device's key. An offer is in its
/// maker's own slot, which no other key writes: a channel another person
/// made, or made anew, is never the person's. The lists cannot say more: a
/// move to another person's offer is the same act, by a device of the
/// person's, as a making anew. So a device that moved by the lists before
/// it read the offer says that the maker resets it; the device that made
/// it anew does, a removal of that device makes every channel anew, and
/// otherwise the line says to reset it by hand.
fn made_by_the_person(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    row: &Channel,
) -> Result<bool, PersonError> {
    let kept::Came::Moved(from) = row.came else {
        return Ok(row.came == kept::Came::Made);
    };
    if st(rows::made_of_channel(conn, &from))?.is_some_and(|made| made.new_channel == row.channel) {
        return Ok(true);
    }
    let devices = own_devices(conn, held)?;
    Ok(st(rows::offers_into(conn, &row.channel))?
        .iter()
        .any(|offer| offer.channel == from && (offer.maker == *own || devices.holds(&offer.maker))))
}

/// After the switch, the person who made a shared channel, or made it
/// anew, resets it once (decision 2026-12-16 (post-quantum seals), rule
/// 13): on any device of theirs on a hybrid change, as a removal does,
/// with no key asked about and only the keys that stay by rule 24, each
/// once it has been read since the node started (`fetched`), so that its
/// table of keys is whole, and once every key that stays has an ML-KEM
/// key. Every other member resets nothing: it moves when the offer reaches
/// it. A row of a channel dropped, moved from or forgotten goes. Returns
/// how many were reset. No terminal hears it: the new channel line of each
/// is kept, for the status to show.
///
/// Where it waits for a key's ML-KEM key, the first time this device finds
/// it so, it asks for each such key as a command asks (rule 9): read at
/// each pass for an hour, then every ten minutes. The person waits from
/// `renew`, and a read made just before that key's device first wrote it
/// would otherwise hold the reset back ten minutes, while the amber said
/// the device had not updated.
pub fn reset_after_the_switch(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
    fetched: &dyn Fn(&Channel) -> bool,
) -> Result<usize, PersonError> {
    // One past a bound is owed still: it may come back into force.
    for channel in st(rows::switch_owed(conn))? {
        let owed = st(kept::channel(conn, &channel))?
            .is_some_and(|row| matches!(row.state, State::Held | State::NotInForce));
        if !owed {
            st(rows::switch_done(conn, &channel))?;
        }
    }
    let mut made = 0;
    for owed in after_the_switch(conn, identity)? {
        let row = match owed {
            AfterTheSwitch::Resets(row) => row,
            AfterTheSwitch::Waits(row, keys) => {
                in_one(conn, || {
                    if st(rows::switch_waits(conn, &row.channel, now))? {
                        for key in &keys {
                            crate::kem::ask(conn, key, now)?;
                        }
                    }
                    Ok(())
                })?;
                continue;
            }
            AfterTheSwitch::ForItsMaker(_) => continue,
        };
        if !fetched(&row) {
            continue;
        }
        let reset = in_one(conn, || {
            reset_one_after_the_switch(conn, identity, &row, now)
        })?;
        made += usize::from(reset);
    }
    Ok(made)
}

/// Reset the channel of `row`, which the person made, after the switch
/// (rule 13): its new seed sealed hybrid to each key that stays, as a
/// removal's reset seals it, and none left out for want of an ML-KEM key.
/// Says whether it was reset; one that is refused is owed still.
fn reset_one_after_the_switch(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    now: i64,
) -> Result<bool, PersonError> {
    let Some(held) = held(conn)? else {
        return Err(PersonError::FollowsNoPhrase);
    };
    let own = identity.public_key();
    let (stay, _, line, no_new_key) = staying_with_no_question(conn, &held, &own, row, true)?;
    if !no_new_key.is_empty() {
        return Ok(false);
    }
    let card = card_of(row)?;
    let filing = Filing {
        channel: row.channel,
        card: card.clone(),
        name: row.name.clone(),
        came: Came::Made,
    };
    let relays = card.relays().clone();
    match make_anew_of(
        conn, identity, &filing, row, relays, &stay, None, &line, now,
    ) {
        Ok(_) => {
            st(rows::switch_done(conn, &row.channel))?;
            Ok(true)
        }
        Err(Failed::Refused(refusal)) => {
            tracing::debug!(
                why = %refusal.line,
                "a shared channel owed a reset after the switch was not reset"
            );
            Ok(false)
        }
        Err(Failed::Error(e)) => Err(e),
    }
}

/// What the maker's devices say of a shared channel the person made that
/// waits for its reset after the switch (decision 2026-12-16 (post-quantum
/// seals), rule 13), naming each key that stays and has no ML-KEM key yet,
/// as a sender is named, a few and then how many more: an amber line.
pub fn reset_waits_line(name: &str, devices: &[String]) -> String {
    let is = match devices.len() {
        1 => "is",
        _ => "are",
    };
    format!(
        "\"{}\" is not reset yet: {} {is} not updated",
        crate::messages::cleaned(name),
        crate::look::named_few(devices, devices.len(), "a device", "devices")
    )
}

/// What a member's devices say of a shared channel owed a reset after the
/// switch that someone else made (rule 13): no level. Its maker resets it,
/// and this device moves when the offer reaches it; where the maker has
/// left it, a member resets it by hand.
pub fn reset_by_its_maker_line(name: &str) -> String {
    format!(
        "\"{}\" waits for the person who made it. They must reset it after the update. If they \
         left it, run cordelia shared reset {}",
        crate::messages::cleaned(name),
        crate::shared_routes::shell_word(name)
    )
}

/// The machine of a recovery that removed a key holds each channel it
/// brought back not yet clean, and owes each its making anew once read
/// (decision 2026-10-10 §3.5; decision 2026-10-24, rule 24).
/// `gone` is the keys the recovery removed.
pub(crate) fn recovered(conn: &Connection, gone: &[[u8; 32]], now: i64) -> Result<(), PersonError> {
    for row in st(kept::channels(conn))? {
        if matches!(row.state, State::Held | State::NotInForce) {
            st(rows::not_clean(conn, &row.channel, now, true))?;
        }
    }
    // What it kept of the channels it first held goes: the test of a
    // channel made clears no mark set now (decision 2026-10-24 (removal),
    // rule 25, amended 13 November).
    crate::shared::forget_first_held(conn)?;
    note_removal(conn, gone, now)
}

// ── Once, after the upgrade (decision 2026-12-19 (one reset)) ────────

/// The steps of decision 2026-12-19 (one reset), rules 3 and 4, once: at
/// the first whole pass at which the device stands applied under a clear
/// change, in one transaction. Returns how many entries `made/` it wrote.
///
/// - **Rule 3: a reset made before gets its entry `made/` late.** One for
///   each reset this device made (`shared_anew_made`) whose new channel it
///   holds, and holds clean, where it knows of a removal; where it was not
///   made at a removal or after a recovery; and where the offer it keeps
///   of it, of the row's revision and new channel, seals to no key it knows
///   is removed. `shared reset`, and the reset after the switch, seal to
///   every device of the person, or refuse. And each removal that a device
///   comes to know marks every channel it holds: so one held clean now was
///   made anew after every removal it knows, and its card went only into
///   the lists of a change that no removed key reads. A reset at a removal
///   may leave out a device that has no ML-KEM key, and gets no entry.
/// - **Rule 4: asked again** ([`crate::shared::ask_again_after_the_upgrade`]).
///
/// No clock is read. Where the device does not stand applied under a clear
/// change, it does nothing, and asks again at the next whole pass. A device
/// that follows no phrase has nothing to do, and the steps are done.
pub fn once_after_the_upgrade(
    conn: &Connection,
    identity: &NodeIdentity,
    now: i64,
) -> Result<usize, PersonError> {
    in_one(conn, || {
        if meta::get(conn, meta::SHARED_ONE_RESET)?.is_some() {
            return Ok(0);
        }
        let standing = match crate::publish::Standing::to_write(conn) {
            Ok(standing) => standing,
            // A device that follows no phrase made no reset, and holds no
            // shared channel: there is nothing to do, now or later.
            Err(PersonError::FollowsNoPhrase) => {
                meta::set(conn, meta::SHARED_ONE_RESET, "done")?;
                return Ok(0);
            }
            Err(PersonError::Stopped(_) | PersonError::NotClear) => return Ok(0),
            Err(e) => return Err(e),
        };
        let removed = crate::person::removed_known(conn, &standing.held.statement.statement)?;
        let own = identity.public_key();
        let mut wrote = 0;
        if !removed.is_empty() {
            for made in st(rows::made_all(conn))? {
                let held_clean = st(kept::channel(conn, &made.new_channel))?
                    .is_some_and(|row| matches!(row.state, State::Held | State::NotInForce))
                    && st(rows::not_clean_of(conn, &made.new_channel))?.is_none();
                if made.at_removal || !held_clean {
                    continue;
                }
                let Some(offer) = st(rows::offer_from(conn, &made.channel, &own))? else {
                    continue;
                };
                if offer.rev != made.rev
                    || offer.new_channel != made.new_channel
                    || seals_removed(&removed, &offer)
                {
                    continue;
                }
                crate::shared::write_made(conn, identity, &made.new_channel, now)?;
                wrote += 1;
            }
        }
        crate::shared::ask_again_after_the_upgrade(conn, &own, now)?;
        meta::set(conn, meta::SHARED_ONE_RESET, "done")?;
        Ok(wrote)
    })
}

/// Whether [`once_after_the_upgrade`] has run on this database.
pub fn once_after_the_upgrade_done(conn: &Connection) -> bool {
    meta::get(conn, meta::SHARED_ONE_RESET).is_ok_and(|done| done.is_some())
}

// ── Making anew ──────────────────────────────────────────────────────

/// Make the channel of `filing`, whose row is `row`, anew at `relays`, with
/// the new seed sealed to each of `stay` (§7, steps 1 to 3), in one
/// transaction: a new card; the offer written in the old channel over this
/// device's anew record; the new channel filed under the same name in the
/// old one's place, with each subscription of the old one; this device's
/// empty anew record in the new one; and the new channel line, its keys
/// after `without` those of `line`, kept (decision 2026-11-06 (joining),
/// rule 5). Returns the new channel, and what it says of its line.
#[allow(clippy::too_many_arguments)]
fn make_anew_of(
    conn: &Connection,
    identity: &NodeIdentity,
    filing: &Filing,
    row: &Channel,
    relays: Relays,
    stay: &[[u8; 32]],
    at_removal: Option<LeftOut>,
    line: &NewLine,
    now: i64,
) -> Out<([u8; 32], Vec<String>)> {
    // On a change of an old layout the new card would be filed under a
    // secret sealed with X25519 alone (decision 2026-12-16 (post-quantum
    // seals), rule 12).
    let held = sharing::standing_to_file(conn)?;
    let agents: Vec<String> = crate::shared_messages::in_force(conn)?
        .into_iter()
        .filter(|(channel, _)| *channel == row.channel)
        .map(|(_, agent)| agent)
        .collect();
    // A refusal of the act undoes the whole transaction, the offer and the
    // row of what was made among it: a refused `shared anew` writes and
    // sends nothing.
    let mut refusal = None;
    let mut new_channel = None;
    let done = in_one(conn, || -> Result<(), PersonError> {
        let card = write_offer(conn, identity, row, relays.clone(), stay, at_removal, now)?;
        let new = card.channel_id()?;
        new_channel = Some((new, keep_line(conn, &row.channel, &card, line)?));
        let to = Filing {
            channel: new,
            card,
            name: filing.name.clone(),
            came: Came::Moved(row.channel),
        };
        let what = Do::MoveWith {
            from: row.channel,
            to: to.clone(),
            agents: agents.clone(),
        };
        match sharing::act(conn, identity, &held, what, now) {
            Ok(()) => {}
            Err(Failed::Error(e)) => return Err(e),
            Err(Failed::Refused(refused)) => {
                refusal = Some(refused);
                return Err(PersonError::Held("refused, and undone".into()));
            }
        }
        st(rows::clean(conn, &row.channel))?;
        // Made anew here, by a device that knows of every removal it
        // knows: the new seed is sealed to none of its removed keys, and
        // its card is in a list none of them reads (rule 23). It writes so
        // beside the act, in the personal channel of the change it follows,
        // as `shared new` does: so the person's other devices on that
        // change hold it clean too, with no reset of their own (decision
        // 2026-12-19 (one reset), rule 1).
        st(rows::clean(conn, &new))?;
        crate::shared::write_made(conn, identity, &new, now)?;
        sharing::write_empty_anew_records(conn, identity, now)?;
        Ok(())
    });
    if let Some(refused) = refusal {
        return Err(Failed::Refused(refused));
    }
    done?;
    new_channel.ok_or_else(|| Failed::Error(PersonError::Held("no channel was made".into())))
}

/// What making the channel of `row` anew writes before its act (§7, steps
/// 1 and 2): a new card at `relays`, and the offer, its seed sealed to each
/// of `stay`, written in the old channel over this device's anew record,
/// with the row of what was made. In the caller's transaction. Returns the
/// new card.
fn write_offer(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    relays: Relays,
    stay: &[[u8; 32]],
    at_removal: Option<LeftOut>,
    now: i64,
) -> Result<Card, PersonError> {
    let card = Card::make(relays).map_err(|e| PersonError::Held(e.to_string()))?;
    let new_channel = card.channel_id()?;
    // Each key that stays has its ML-KEM key, or nothing is made: the
    // caller left out or refused, and named, each that has none (decision
    // 2026-12-16 (post-quantum seals), rule 9).
    let (kem, lacking) = crate::kem::keys_of(conn, identity, stay)?;
    if !lacking.is_empty() {
        return Err(PersonError::NoKemKey(lacking));
    }
    let offer = Offer::make(
        u64::try_from(now).unwrap_or(0),
        &row.channel,
        &card,
        stay,
        &kem,
    )
    .map_err(|e| PersonError::Held(format!("an offer: {e}")))?;
    let value = Anew::Offer(offer)
        .to_value()
        .map_err(|e| PersonError::Held(e.to_string()))?;
    let own = identity.public_key();
    let old_card = card_of(row)?;
    let secret = old_card.secret()?;
    let name = anew_name(&own)?;
    let slot = slot_id(&derive::slot_key(&secret)?, &name);
    let rev = offer_rev(conn, row, &old_card, &slot, &own)?;
    let inside = Inside {
        name,
        value: Value::Other(value),
        chain: Some(Vec::new()),
    };
    let entry = Entry::seal(&secret, identity, rev, &inside)?.check()?;
    match row.state {
        State::Held => {
            crate::take::take(conn, identity, &entry, now)?;
        }
        _ => {
            // A take-out that the bound began and that has not ended ends
            // here: it would take the offer out with the rest, and end as a
            // drop's. What is left of the channel's entries goes once the
            // offer is at each relay (§3.5, §7).
            if row.state == State::NotInForce
                && st(pass_rows::channel_out(conn, row.id))? == Some(ChannelOut::Dropped)
            {
                st(pass_rows::channel_ended(conn, row.id))?;
                st(pass_rows::forget_places(conn, row.id))?;
            }
            entries::store(conn, &entry, now)?;
        }
    }
    st(rows::made(
        conn,
        &MadeRow {
            channel: row.channel,
            new_channel,
            rev,
            made_at: now,
            at_removal: at_removal.is_some(),
            delivering: true,
            past_64: at_removal.unwrap_or_default().past_64,
            let_go: at_removal.unwrap_or_default().let_go,
            // At a removal the new channel of one past its bound is not
            // filed (§3.5); `shared anew` past a bound files it.
            past_bound: at_removal.is_some() && row.state == State::NotInForce,
        },
    ))?;
    Ok(card)
}

/// The revision of the offer this device writes in the channel of `row`
/// over its anew record in `slot` (§3.5, §7): one above the higher of the
/// record its store holds and the highest revision any relay of `card`
/// answered of that slot. Past a bound the store holds no entry of the
/// channel, while what each relay answered stays: an offer at a revision
/// a relay answered already would never be pushed there, and would be
/// counted as at that relay.
fn offer_rev(
    conn: &Connection,
    row: &Channel,
    card: &Card,
    slot: &[u8; 32],
    own: &[u8; 32],
) -> Result<u64, PersonError> {
    let stored = entries::author_entry(conn, &row.channel, slot, own)?.map(|held| held.entry.rev);
    let mut highest = stored.unwrap_or(0);
    for relay in card.relays().keys() {
        if let Some((rev, _)) = st(pass_rows::answer(conn, row.id, relay, slot))? {
            highest = highest.max(rev);
        }
    }
    Ok(highest + 1)
}

/// A channel past its bound that a removal makes anew: its row, the keys
/// that stay, what it left out besides the removed keys, and who its new
/// channel line names as left out.
type PastBound = (Channel, Vec<[u8; 32]>, LeftOut, NewLine);

/// Make each channel of `past`, each past its bound, anew at a removal
/// (§3.5), in one transaction: for each, a new card at its relays and its
/// offer in the old channel; then one act of the person's list, a drop of
/// each old channel and no filing of a new one, which takes the old one's
/// place past the bound, so that no other channel goes past it. One act
/// for all: an act writes a list of the new generation, in which a channel
/// past a bound that it does not drop is carried by no list, and is
/// forgotten. Each new channel line is kept (decision 2026-11-06
/// (joining), rule 5). Returns the new channels, each with what it says of
/// its line, in the order of `past`.
fn make_anew_past_bound(
    conn: &Connection,
    identity: &NodeIdentity,
    past: &[PastBound],
    now: i64,
) -> Out<Vec<([u8; 32], Vec<String>)>> {
    let held = sharing::standing_to_file(conn)?;
    let mut refusal = None;
    let mut made = Vec::new();
    let done = in_one(conn, || -> Result<(), PersonError> {
        made.clear();
        for (row, stay, left, line) in past {
            let relays = card_of(row)?.relays().clone();
            let card = write_offer(conn, identity, row, relays, stay, Some(*left), now)?;
            made.push((
                card.channel_id()?,
                keep_line(conn, &row.channel, &card, line)?,
            ));
        }
        let what = Do::DropPastBound(past.iter().map(|(row, ..)| row.channel).collect());
        match sharing::act(conn, identity, &held, what, now) {
            Ok(()) => {}
            Err(Failed::Error(e)) => return Err(e),
            Err(Failed::Refused(refused)) => {
                refusal = Some(refused);
                return Err(PersonError::Held("refused, and undone".into()));
            }
        }
        for (row, ..) in past {
            st(rows::clean(conn, &row.channel))?;
        }
        Ok(())
    });
    if let Some(refused) = refusal {
        return Err(Failed::Refused(refused));
    }
    done?;
    Ok(made)
}

// ── The new channel line ─────────────────────────────────────────────

/// What every making anew says before its new channel line (decision
/// 2026-11-06 (joining), rule 5).
pub const PUT_THE_LINE: &str = "If a repository's list names this channel, put this line in \
                                place of its channel line, in a pull request:";

/// Who a making anew leaves out, for its new channel line (decision
/// 2026-11-06 (joining), rule 5), worked out before it is made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewLine {
    /// Every key it leaves out that it names, each once: the keys the person
    /// removed first, then those a person left out, in the order listed.
    pub left_out: Vec<[u8; 32]>,
    /// The keys its line names after `without`, each once.
    pub without: Vec<[u8; 32]>,
}

/// The list that the channel of `row` follows, as this device holds it
/// (decision 2026-11-06 (joining), rules 2.5 and 5): that of the repository
/// this device follows whose channel line names the channel, or a channel
/// it was made anew or moved from, back along the moves this device keeps,
/// since a line not merged yet leaves the list naming an earlier channel.
/// `None` where it follows none here.
struct Followed {
    list: Option<crate::members::Members>,
    /// The keys left out before, which a later making anew never frees:
    /// the `without` keys of the list's channel line, then those this
    /// device's own makings anew left out back along the moves.
    carried: Vec<[u8; 32]>,
}

/// The list the channel of `row` follows ([`Followed`]).
fn followed(conn: &Connection, row: &Channel) -> Result<Followed, PersonError> {
    // Back along the moves, to the channel the list names: what this
    // device's makings anew left out on the way is carried over.
    let made = st(follows::made_lines(conn))?;
    let lists = crate::following::lists_followed(conn)?;
    let naming = |channel: &[u8; 32]| {
        lists.iter().find(|list| {
            list.channel
                .as_ref()
                .is_some_and(|line| line.channel == *channel)
        })
    };
    let mut carried: Vec<[u8; 32]> = Vec::new();
    let mut list = None;
    let mut channel = row.channel;
    for _ in 0..=SHARED_MAX_DROPPED {
        list = naming(&channel);
        if list.is_some() {
            break;
        }
        if let Some(made) = made.iter().find(|made| made.new_channel == channel) {
            carried.extend(&made.left_out);
        }
        match st(kept::channel(conn, &channel))?.map(|row| row.came) {
            Some(kept::Came::Moved(from)) => channel = from,
            _ => break,
        }
    }
    if let Some(list) = list {
        let current = list.channel.iter().flat_map(|line| &line.without);
        carried.splice(0..0, current.copied());
    }
    Ok(Followed {
        list: list.cloned(),
        carried,
    })
}

/// Who the making anew of a channel leaves out, with the keys of `stay`
/// staying, at a removal of the keys of `removing`, where a person left out
/// each key of `chosen` that does not stay, and the channel follows the
/// list of `followed` (decision 2026-11-06 (joining), rule 5). It decides
/// nothing of who stays.
///
/// - **Left out,** and named after `without`: first each key of `removing`,
///   whatever the list says, so that a removal names the device it removes
///   and a line that later lists it again does not let it in. Then each
///   other key the person removed, as this device knows them
///   (`removed_known`), that the list names, or each, where no list does; a
///   removed device held every seed of the person's, whether or not it
///   wrote there. Then each key of `chosen` that the list names, or each,
///   where no list does.
/// - **Carried over,** and named after `without` too: the keys of
///   [`Followed::carried`] that the list still names, or each, where no
///   list does, so that a later making anew never frees a key left out
///   before. What another device's making anew left out cannot be known
///   here (§10, the known limit).
/// - **A twin counts as its key.** A key that stays is neither named nor
///   kept, but a key the person removed is named though its twin stays.
///   The rows the table let go, and anyone who wrote there past a bound,
///   are in no listing and cannot be named: where one is listed, it is
///   handed the new channel, which errs toward the list.
///
/// A removal and a recovery pass no `chosen`: the keys they leave out only
/// for room, or because no list or label of the person's keeps them, are
/// not named, and the list decides for them.
fn new_line_of(
    conn: &Connection,
    held: &Held,
    followed: &Followed,
    removing: &[[u8; 32]],
    chosen: &[[u8; 32]],
    stay: &[[u8; 32]],
) -> Result<NewLine, PersonError> {
    let (list, carried) = (&followed.list, &followed.carried);
    let named = |key: &[u8; 32]| list.as_ref().is_none_or(|list| list.lists(key));
    let removed = crate::person::removed_known(conn, &held.statement.statement)?;
    let stay: Holders = stay.iter().collect();
    let mut left_out = Holders::new();
    for key in removing {
        left_out.add(key);
    }
    for key in removed.keys().filter(|key| named(key)) {
        left_out.add(key);
    }
    let mut without = left_out.clone();
    for key in carried.iter().filter(|key| named(key) && !stay.holds(key)) {
        without.add(key);
    }
    // Every key a person left out is kept, whether or not the list names
    // it: the status compares it with the list as it comes to be.
    for key in chosen.iter().filter(|key| !stay.holds(key)) {
        left_out.add(key);
        if named(key) {
            without.add(key);
        }
    }
    Ok(NewLine {
        left_out: left_out.keys().copied().collect(),
        without: without.keys().copied().collect(),
    })
}

/// The new channel line of a making anew of the channel `old` into `card`,
/// its keys after `without` those of `line` (decision 2026-11-06 (joining),
/// rule 5), kept with the keys it left out, for the status to show: in the
/// write that made it, after its row ([`rows::made`]). A line longer than
/// a list holds could never be put in one, so the keys past that are not
/// named, as keys that cannot be named are not, and it says so. A line that
/// would not read back, as of a card whose relays a list cannot name, is
/// not said, and nothing is kept: no list could name its channel. Returns
/// the lines it says.
fn keep_line(
    conn: &Connection,
    old: &[u8; 32],
    card: &Card,
    line: &NewLine,
) -> Result<Vec<String>, PersonError> {
    let mut named = ChannelLine {
        channel: card.channel_id()?,
        relays: card.relays().keys().to_vec(),
        without: Vec::new(),
    };
    let Ok(bare) = named.to_line() else {
        return Ok(Vec::new());
    };
    // The line's length without its count, which is 0 in the bare line;
    // each key adds itself and a space, and the count its digits.
    let mut length = bare.len() - 1;
    for key in &line.without {
        let word = encode_public_key(key)?.len() + 1;
        let count = (named.without.len() + 1).to_string().len();
        if length + word + count > MEMBERS_FILE_MAX_BYTES {
            break;
        }
        length += word;
        named.without.push(*key);
    }
    let Ok(said) = named.to_line() else {
        return Ok(Vec::new());
    };
    let cut = (line.without.len() - named.without.len()) as u64;
    st(follows::made_line(conn, old, &line.left_out, &said, cut))?;
    Ok(line_said(Some(said), cut))
}

/// The lines a making anew says of its new channel line, where it has one,
/// and of the keys left out that a cut line does not name.
fn line_said(line: Option<String>, cut: u64) -> Vec<String> {
    let Some(line) = line else {
        return Vec::new();
    };
    let mut said = vec![PUT_THE_LINE.to_string(), line];
    if cut > 0 {
        said.push(format!(
            "The line is cut. It does not name {} that the reset leaves out.",
            sharing::counted(cut, "device")
        ));
    }
    said
}

/// What `shared anew` lists of a channel's table of keys before it asks
/// anything (§7).
#[derive(Debug, Clone, Default)]
pub struct Listing {
    /// The lines that list every key, in order.
    pub lines: Vec<String>,
    /// The person's own devices, which stay and are not asked about, each
    /// as a holder: a twin of one is that device, and is not asked about.
    pub own_devices: Holders,
    /// The keys asked about, in the order listed.
    pub asked: Vec<[u8; 32]>,
    /// Of `asked`, the keys not moved yet, asked about like any other.
    pub not_moved: Vec<[u8; 32]>,
    /// The keys listed as left out because the person removed them.
    pub removed: usize,
    /// How many rows the table let go, left out and counted.
    pub let_go: u64,
}

/// What `shared anew` says once it has listed every key (§7).
pub const LABEL_FIRST: &str = "The devices that you named come first. Name the devices that you \
                               know with cordelia label before you go on. Then out for the rest \
                               leaves out only devices that you do not know.";

/// What `shared anew` says of a person's devices (§7), in one fixed
/// sentence.
pub const A_PERSONS_DEVICES: &str = "You cannot leave out one device of a member who stays. \
                                     That member must remove the device from their own devices.";

/// The person's own devices that count, each as a holder: those of the
/// statement applied, in its order, and then those added. The status
/// names by them the devices a reset after the switch waits for that are
/// the person's own (decision 2026-12-19 (one model), rule 2).
pub(crate) fn own_devices(conn: &Connection, held: &Held) -> Result<Holders, PersonError> {
    let counting = crate::person::who_counts(conn)?;
    let additions = cordelia_storage::person::additions(conn)?;
    let mut devices = Holders::new();
    for key in held
        .statement
        .statement
        .devices
        .iter()
        .map(|device| device.key)
        .chain(additions.iter().map(|record| record.key))
    {
        if counting.counts(&key) {
            devices.add(&key);
        }
    }
    Ok(devices)
}

/// The listing of the channel of `row` (§7): the keys it shows, in the
/// order of §2.4, then the keys beyond the 64, then the keys refused for
/// room, each with when this device first held or first refused it, when
/// it last wrote there, and whether its entries are stored or refused; then
/// the keys not moved yet ([`not_moved_yet`]), but in a channel past a
/// bound; the maker's own devices as staying; a key the statement removed
/// as left out, in either part, counted; and the rows the table let go,
/// counted.
fn listing_of(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    row: &Channel,
) -> Result<Listing, PersonError> {
    let statement = &held.statement.statement;
    // Every key this device knows to be removed is left out, on any branch
    // (decision 2026-10-24, rules 2 and 24), and not only those the
    // statement applied lists.
    let removed = crate::person::removed_known(conn, statement)?;
    let mut listing = Listing {
        own_devices: own_devices(conn, held)?,
        ..Listing::default()
    };
    let table = st(kept::keys(conn, row.id))?;
    let shown = crate::shared::shown_keys(conn, &row.channel)?;
    let mut ordered: Vec<&kept::Key> = Vec::new();
    for key in &shown {
        if let Some(row) = table.iter().find(|row| row.key == *key) {
            ordered.push(row);
        }
    }
    let mut beyond: Vec<&kept::Key> = table
        .iter()
        .filter(|key| !shown.contains(&key.key) && key.first_held.is_some())
        .collect();
    beyond.sort_by_key(|key| (key.held_order, key.key));
    ordered.extend(beyond);
    let mut refused: Vec<&kept::Key> = table
        .iter()
        .filter(|key| !shown.contains(&key.key) && key.first_held.is_none())
        .collect();
    refused.sort_by_key(|key| (key.first_refused, key.key));
    ordered.extend(refused);

    let shown_name = crate::messages::cleaned(&row.name);
    listing.lines.push(format!(
        "Each device that this device knows in \"{shown_name}\":"
    ));
    for key in listing.own_devices.keys() {
        listing.lines.push(format!(
            "  {}: stays, because it is your own device",
            sender_form(conn, held, own, key)?
        ));
    }
    for key in ordered {
        if listing.own_devices.holds(&key.key) {
            continue;
        }
        let form = sender_form(conn, held, own, &key.key)?;
        if removed.holds(&key.key) {
            listing
                .lines
                .push(format!("  {form}: left out, because you removed it"));
            listing.removed += 1;
            continue;
        }
        let first = match (key.first_held, key.first_refused) {
            (Some(first), _) => format!("first on this device on {}", date_of(first)),
            (None, Some(first)) => {
                format!("no room for it on this device since {}", date_of(first))
            }
            (None, None) => "nothing of it on this device".to_string(),
        };
        let last = key
            .last_held
            .or(key.last_refused)
            .map(|at| format!(", last wrote there on {}", date_of(at)))
            .unwrap_or_default();
        let entries = match key.bytes_stored > 0 {
            true => "what it wrote is stored",
            false if key.bytes_refused > 0 => "no room for what it wrote",
            false => "nothing that it wrote is stored",
        };
        listing
            .lines
            .push(format!("  {form}: {first}{last}, {entries}"));
        listing.asked.push(key.key);
    }
    // The keys the offer that made this channel sealed to and that have
    // not written here yet (§7, "not moved yet"): no table row holds them,
    // so without this a making anew before they moved left them out
    // unasked (#291). Each is asked about like any other key.
    // A channel past its bound lists its table alone (§7).
    let not_moved = match row.state {
        State::NotInForce => Vec::new(),
        _ => not_moved_yet(conn, own, &row.channel)?,
    };
    let not_moved: Vec<[u8; 32]> = not_moved
        .into_iter()
        .filter(|key| !listing.own_devices.holds(key) && !table.iter().any(|row| row.key == *key))
        .collect();
    if !not_moved.is_empty() {
        listing.lines.push(format!(
            "The last reset of \"{shown_name}\" was for these devices. They did not move here yet:"
        ));
        for key in not_moved {
            let form = sender_form(conn, held, own, &key)?;
            if removed.holds(&key) {
                listing
                    .lines
                    .push(format!("  {form}: left out, because you removed it"));
                listing.removed += 1;
                continue;
            }
            listing.lines.push(format!("  {form}"));
            listing.asked.push(key);
            listing.not_moved.push(key);
        }
    }
    listing.let_go = row.let_go;
    if row.state == State::NotInForce {
        listing.lines.push(past_a_bound_line(&row.name, row.let_go));
    } else if row.let_go > 0 {
        listing.lines.push(format!(
            "  no longer known on this device, so left out: up to {}",
            sharing::counted(row.let_go, "device")
        ));
    }
    listing.lines.push(LABEL_FIRST.into());
    Ok(listing)
}

/// What `shared anew` says of a channel past a bound (§3.4, the person's
/// ruling for R1): this device has not read it since its filing went
/// past the bound, so it lists only the keys of its table of keys. `let_go`
/// counts the rows the table let go, and is an upper bound on the keys of
/// them it could not list: a key whose row went and that wrote again since
/// is in the table, listed, and still counted, since the table keeps no
/// record of which keys it let go (§6.3). A key that first wrote there
/// since the bound is not in the table and cannot be counted. None of them
/// is asked about, and the offer seals to none of them: they need the new
/// channel shared with them again. Reading the channel again first waits
/// for after R1. At 0 rows let go the count is not said.
pub fn past_a_bound_line(name: &str, let_go: u64) -> String {
    format!(
        "This device cannot list everyone in \"{}\". It was pushed off your list of \
         {SHARED_MAX_CHANNELS} shared channels. {}. Share the new channel with them again.",
        crate::messages::cleaned(name),
        not_listed(let_go)
    )
}

/// Who a device could not list in a channel past its bound (§7): the rows
/// its table let go, counted, and anyone who wrote there since.
fn not_listed(let_go: u64) -> String {
    let let_go = match let_go {
        0 => String::new(),
        n => format!(
            "up to {} that you no longer have, and ",
            sharing::counted(n, "device")
        ),
    };
    format!("Not listed: {let_go}anyone who wrote there since then")
}

/// What `shared anew` makes.
#[derive(Debug, Clone)]
pub struct AnewOf {
    pub filing: Filing,
    pub relays: Vec<[u8; 32]>,
    /// The keys the new seed is sealed to: the maker's own devices, and
    /// each key answered `keep`.
    pub stay: Vec<[u8; 32]>,
    pub left_out: usize,
    /// Who its new channel line names as left out (decision 2026-11-06
    /// (joining), rule 5).
    pub line: NewLine,
}

/// `cordelia shared anew <name> [--relay <relay>]... [--words]` (§5.1, §7):
/// the listing of every key, which is said before anything is asked; and,
/// once the person has answered each (`keep`, the keys answered `keep`,
/// each as `cordelia id` writes it), what it makes and its yes.
#[allow(clippy::too_many_arguments)]
pub fn anew_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    name: &str,
    words: Option<&str>,
    named: &[String],
    keep: Option<(&[String], &[String])>,
    now: i64,
) -> Out<(Listing, Option<Plan<AnewOf>>)> {
    let held = sharing::standing_to_file(conn)?;
    let own = identity.public_key();
    // A channel a bound left out is made anew too (§3.4): a person can take
    // someone out of any channel the lists carry.
    let filing = sharing::find(conn, name, words, Some((&own, now)))?;
    let Some(row) = st(kept::channel(conn, &filing.channel))? else {
        return refused(
            "no_such_channel",
            format!(
                "No shared channel of yours is named \"{}\".",
                crate::messages::cleaned(name)
            ),
        );
    };
    let relays: Vec<[u8; 32]> = match named.is_empty() {
        true => filing.card.relays().keys().to_vec(),
        false => sharing::relays_named(own_relays, named)?
            .iter()
            .map(|relay| relay.key)
            .collect(),
    };
    if !sharing::any_own(own_relays, &filing.card) {
        return refused(
            "not_reached",
            format!(
                "This device has \"{}\", but it cannot reach its relays. Do this on a device \
                 of yours that reaches them.",
                crate::messages::cleaned(name)
            ),
        );
    }
    let listing = listing_of(conn, &held, &own, &row)?;
    let Some((keep, asked)) = keep else {
        return Ok((listing, None));
    };
    // The keys asked about must be those listed to the person: a key that
    // came to the table since it was listed would be left out unasked
    // (property 7).
    let asked: Option<Vec<[u8; 32]>> = asked
        .iter()
        .map(|typed| cordelia_crypto::bech32::decode_public_key(typed.trim()).ok())
        .collect();
    if asked.as_deref() != Some(&listing.asked[..]) {
        return refused("", sharing::CHANGED_KEYS.into());
    }
    let mut stay = listing.own_devices.clone();
    for typed in keep {
        let key = cordelia_crypto::bech32::decode_public_key(typed.trim())
            .ok()
            .filter(|key| listing.asked.contains(key));
        let Some(key) = key else {
            return refused(
                "",
                format!(
                    "This reset does not ask about {}. Nothing was done.",
                    crate::messages::cleaned(typed)
                ),
            );
        };
        stay.add(&key);
    }
    let stay: Vec<[u8; 32]> = stay.keys().copied().collect();
    if stay.len() > SHARED_MAX_KEYS {
        return refused("", STAY_PAST_64.into());
    }
    let left_out = listing.asked.len() - (stay.len() - listing.own_devices.len());
    let line = new_line_of(
        conn,
        &held,
        &followed(conn, &row)?,
        &[],
        &listing.asked,
        &stay,
    )?;
    let at: Vec<String> = relays
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let shown = crate::messages::cleaned(name);
    let asks = format!(
        "{A_PERSONS_DEVICES}\nEach member who stays runs cordelia shared move {} on one of their \
         devices. Until they do, the devices that you leave out can read what they write in the \
         old channel.\nThis resets \"{shown}\" at {}. Devices that stay: {}, your own devices \
         among them. Devices left out: {}{}.",
        crate::shared_routes::shell_word(name),
        at.join(" and "),
        stay.len(),
        // The rows the table let go are an upper bound (`past_a_bound_line`).
        if listing.let_go > 0 { "up to " } else { "" },
        (left_out + listing.removed) as u64 + listing.let_go
    );
    Ok((
        listing,
        Some(Plan {
            asks,
            what: AnewOf {
                filing,
                relays,
                stay,
                left_out,
                line,
            },
        }),
    ))
}

/// What `shared anew` says where a `keep` would make more than 48 stay
/// (decision 2026-12-16 (post-quantum seals), rule 15).
pub const STAY_PAST_64: &str = "48 devices stay already, which is the most. Type out, or out \
                                for the rest.";

// The words spell the number out.
const _: () = assert!(SHARED_MAX_KEYS == 48);

/// Make the channel of `of` anew (§7). Returns the lines said after the
/// yes: the new channel, its new channel line (decision 2026-11-06
/// (joining), rule 5), and those of §5.4.
pub fn make_anew(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    of: &AnewOf,
    now: i64,
) -> Out<Vec<String>> {
    let held = sharing::standing_to_file(conn)?;
    let Some(row) = st(kept::channel(conn, &of.filing.channel))? else {
        return refused("no_such_channel", "No such shared channel of yours.".into());
    };
    let relays = Relays::new(&of.relays).map_err(|_| {
        Failed::Refused(sharing::Refusal {
            word: "",
            line: sharing::ONE_OR_TWO_RELAYS.into(),
        })
    })?;
    // Each key that stays has its ML-KEM key, or nothing is made, and each
    // that has none is named (decision 2026-12-16 (post-quantum seals),
    // rule 9).
    let (_, lacking) = crate::kem::keys_of(conn, identity, &of.stay)?;
    if !lacking.is_empty() {
        let own = identity.public_key();
        let mut devices = Vec::new();
        for key in &lacking {
            devices.push(sender_form(conn, &held, &own, key)?);
        }
        return refused(sharing::NO_NEW_KEY, crate::kem::no_new_keys(&devices));
    }
    let (new, line) = make_anew_of(
        conn, identity, &of.filing, &row, relays, &of.stay, None, &of.line, now,
    )?;
    let at: Vec<String> = of
        .relays
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let mut lines = vec![format!(
        "Reset \"{}\". It is channel {} now, at {}. The offer to move is in the old channel, for \
         the devices that stay.",
        crate::messages::cleaned(&of.filing.name),
        channel_words(&new),
        at.join(" and ")
    )];
    lines.extend(line);
    lines.extend(sharing::who_wrote(
        conn,
        &held,
        &identity.public_key(),
        &new,
        &of.filing.name,
        None,
    )?);
    Ok(lines)
}

// ── Moving ───────────────────────────────────────────────────────────

/// What an offer is, on a line of the list of offers (§7).
fn offer_line(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    judged: &Judged,
) -> Result<String, PersonError> {
    let by = sender_form(conn, held, own, &judged.offer.maker)?;
    let on = date_of(i64::try_from(judged.offer.made).unwrap_or(i64::MAX));
    let new = channel_words(&judged.offer.new_channel);
    Ok(match &judged.is {
        OfferIs::Fault(Fault::Held) => format!(
            "reset by {by} on {on} into a channel that you have or had: a fault, not a move"
        ),
        OfferIs::Fault(Fault::MakerRemoved) => {
            format!("reset by {by} on {on}, a device that you removed: a fault, not a move")
        }
        OfferIs::Fault(Fault::SealsRemoved) => format!(
            "reset by {by} on {on} into channel {new}, for a device that you removed: a fault, \
             not a move"
        ),
        OfferIs::Fault(Fault::DidNotOpen) => format!(
            "reset by {by} on {on} into channel {new}, but this device cannot open its part: a \
             fault, not a move"
        ),
        OfferIs::WithoutYou => format!("reset by {by} on {on} without you"),
        OfferIs::SealedElsewhere(other) => format!(
            "reset by {by} on {on} into channel {new}, for {} and not for this device",
            sender_form(conn, held, own, other)?
        ),
        OfferIs::ForThisDevice(_) => format!(
            "reset by {by} on {on} into channel {new}, without {}",
            sharing::counted(judged.left_out.len() as u64, "device")
        ),
    })
}

/// The lines of the offers read in a channel, and of the faults among
/// them, each with its maker (§7): what `shared move` lists above a
/// refusal, and `log` lists.
pub fn offer_lines(
    conn: &Connection,
    identity: &NodeIdentity,
    judged: &[Judged],
) -> Result<Vec<String>, PersonError> {
    let Some(held) = held(conn)? else {
        return Ok(Vec::new());
    };
    let own = identity.public_key();
    judged
        .iter()
        .map(|one| Ok(format!("  {}", offer_line(conn, &held, &own, one)?)))
        .collect()
}

/// What `shared move` moves to.
#[derive(Debug, Clone)]
pub struct MoveTo {
    pub from: [u8; 32],
    pub to: Filing,
    pub agents: Vec<String>,
}

/// `cordelia shared move <name> [--to <channel words>] [--words]` (§5.1,
/// §5.5, §7): what it moves to, and its yes, or why it is refused.
pub fn move_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    name: &str,
    words: Option<&str>,
    to_words: Option<&str>,
    now: i64,
) -> Out<Plan<MoveTo>> {
    let held = sharing::standing_to_file(conn)?;
    let own = identity.public_key();
    let filing = sharing::find(conn, name, words, Some((&own, now)))?;
    let shown_name = crate::messages::cleaned(name);
    let Some(row) = st(kept::channel(conn, &filing.channel))? else {
        return refused(
            "no_such_channel",
            format!("No shared channel of yours is named \"{shown_name}\"."),
        );
    };
    let all = judged(conn, identity, &row, Some(now))?;
    let listed = offer_lines(conn, identity, &all)?;
    let above = |line: String| {
        let mut lines = listed.clone();
        lines.push(line);
        lines.join("\n")
    };
    // A channel not yet clean is made anew by the person, and not moved
    // from to an offer (decision 2026-10-24, rule 25): its seed a removed
    // device holds, and an offer read there may have been made by a member
    // who did not know of the removal. The offers read there are listed
    // above the refusal, each fault with its maker.
    if is_not_clean(conn, &row.channel)? {
        return refused("not_clean", above(not_clean_line(&row.name)));
    }
    let mut open: Vec<(&Judged, &Card)> = all
        .iter()
        .filter_map(|one| match &one.is {
            OfferIs::ForThisDevice(card) => Some((one, card)),
            _ => None,
        })
        .collect();
    if let Some(to_words) = to_words {
        let to_words = to_words.split_whitespace().collect::<Vec<_>>().join(" ");
        open.retain(|(one, _)| channel_words(&one.offer.new_channel) == to_words);
    }
    let (judged_one, card) = match open.len() {
        1 => open[0],
        0 => {
            let elsewhere = all.iter().find_map(|one| match one.is {
                OfferIs::SealedElsewhere(other) => Some(other),
                _ => None,
            });
            return match elsewhere {
                Some(other) if to_words.is_none() => refused(
                    "sealed_elsewhere",
                    above(format!(
                        "The new channel is for {} and not for this device. Run cordelia shared \
                         move {} on that device.",
                        sender_form(conn, &held, &own, &other)?,
                        crate::shared_routes::shell_word(name)
                    )),
                ),
                _ => refused(
                    "no_offer",
                    above(format!(
                        "No device that this device shows reset \"{shown_name}\"."
                    )),
                ),
            };
        }
        _ => {
            return refused(
                "two_offers",
                above(format!(
                    "\"{shown_name}\" was reset twice. Give the words of the new channel with \
                     --to <four words>."
                )),
            );
        }
    };
    let offer = &judged_one.offer;
    // A move to an offer whose relays are not all, by key, the device's own
    // is refused (§8.2).
    if let Some(other) = card
        .relays()
        .keys()
        .iter()
        .find(|key| !own_relays.iter().any(|relay| relay.key == **key))
    {
        return refused(
            "not_own_relay",
            above(format!(
                "{} is not one of your relays. A shared channel lives only at your own relays. \
                 Nothing was done.",
                relay_shown(own_relays, other)
            )),
        );
    }
    let persons = the_persons(&crate::person::who_counts(conn)?, &own);
    let by = sender_form(conn, &held, &own, &offer.maker)?;
    let on = date_of(i64::try_from(offer.made).unwrap_or(i64::MAX));
    let at: Vec<String> = card
        .relays()
        .keys()
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let mut stays = Vec::new();
    for key in &offer.sealed_to {
        if !persons.holds(key) {
            stays.push(format!("  {}", sender_form(conn, &held, &own, key)?));
        }
    }
    let mut follow = Vec::new();
    for key in listing_of(conn, &held, &own, &row)?.own_devices.keys() {
        if *key != own {
            follow.push(sender_form(conn, &held, &own, key)?);
        }
    }
    let mut left = Vec::new();
    for key in &judged_one.left_out {
        left.push(sender_form(conn, &held, &own, key)?);
    }
    let agents: Vec<String> = crate::shared_messages::in_force(conn)?
        .into_iter()
        .filter(|(channel, _)| *channel == row.channel)
        .map(|(_, agent)| agent)
        .collect();
    let faults: Vec<&Judged> = all
        .iter()
        .filter(|one| matches!(one.is, OfferIs::Fault(_)))
        .collect();
    let mut lines = vec![format!(
        "{by} reset \"{shown_name}\" on {on}. The new channel is {}, at {}.",
        channel_words(&offer.new_channel),
        at.join(" and ")
    )];
    lines.push(
        "These devices stay if they can open their part. This device cannot check that:".into(),
    );
    match stays.is_empty() {
        true => lines.push("  only your own devices".into()),
        false => lines.extend(stays),
    }
    if !follow.is_empty() {
        lines.push(format!(
            "Your own devices follow your move: {}",
            follow.join(", ")
        ));
    }
    lines.push(match left.is_empty() {
        true => "No device is left out.".to_string(),
        false => format!("These devices are left out: {}", left.join(", ")),
    });
    lines.push(match agents.is_empty() {
        true => "No agent of yours subscribes to it.".to_string(),
        false => format!(
            "These subscriptions of yours move with it: {}.",
            agents
                .iter()
                .map(|agent| crate::messages::cleaned(agent))
                .collect::<Vec<_>>()
                .join(", ")
        ),
    });
    let why: Vec<&str> = faults
        .iter()
        .map(|one| match one.is {
            OfferIs::Fault(fault) => fault.word(),
            _ => "",
        })
        .collect();
    lines.push(match why.is_empty() {
        true => format!(
            "Offers from devices that this device shows: {}. Faults among them: 0.",
            all.len()
        ),
        false => format!(
            "Offers from devices that this device shows: {}. Faults among them: {} ({}).",
            all.len(),
            faults.len(),
            why.join(", ")
        ),
    });
    Ok(Plan {
        asks: lines.join("\n"),
        what: MoveTo {
            from: row.channel,
            to: Filing {
                channel: offer.new_channel,
                card: card.clone(),
                name: filing.name.clone(),
                came: Came::Moved(row.channel),
            },
            agents,
        },
    })
}

/// Move to the channel of `to` (§7): it is filed under the same name in
/// the old channel's place, with a drop of the old one, kept apart, and
/// each subscription of the old one moved; this device writes its empty
/// anew record there. Returns the lines said after the yes.
pub fn make_move(
    conn: &Connection,
    identity: &NodeIdentity,
    to: &MoveTo,
    now: i64,
) -> Out<Vec<String>> {
    let held = sharing::standing_to_file(conn)?;
    let what = Do::MoveWith {
        from: to.from,
        to: to.to.clone(),
        agents: to.agents.clone(),
    };
    in_one(conn, || -> Result<Out<()>, PersonError> {
        // Checked again where the move is made: a removal may have come
        // since the plan, and made the channel not clean or the offer a
        // fault (the review of #281, low 3).
        if is_not_clean(conn, &to.from)? {
            return Ok(refused("not_clean", not_clean_line(&to.to.name)));
        }
        let still = match st(kept::channel(conn, &to.from))? {
            Some(row) => judged(conn, identity, &row, Some(now))?.iter().any(|one| {
                one.offer.new_channel == to.to.channel
                    && matches!(one.is, OfferIs::ForThisDevice(_))
            }),
            None => false,
        };
        if !still {
            return Ok(refused(
                "no_offer",
                format!(
                    "No device that this device shows reset \"{}\".",
                    crate::messages::cleaned(&to.to.name)
                ),
            ));
        }
        if let Err(failed) = sharing::act(conn, identity, &held, what, now) {
            return Ok(Err(failed));
        }
        sharing::write_empty_anew_records(conn, identity, now)?;
        Ok(Ok(()))
    })??;
    let mut lines = vec![format!(
        "Moved \"{}\" to channel {}. From now on, your devices write there, and nothing more in \
         the old channel.",
        crate::messages::cleaned(&to.to.name),
        channel_words(&to.to.channel)
    )];
    lines.extend(sharing::who_wrote(
        conn,
        &held,
        &identity.public_key(),
        &to.to.channel,
        &to.to.name,
        None,
    )?);
    Ok(lines)
}

/// The keys that the offer which made the channel `channel` sealed to,
/// but this device: those that move there with it (§7), whether or not
/// they have written there yet. An offer counts only where this device
/// made it, or its maker has written in this channel and is not a key the
/// person removed: only a holder of this channel's seed can write there. A
/// key left out still holds the old channel, and can write an offer there
/// that names this one, even with a seal of this device's copied from
/// another; its keys are not taken (#291's reviews).
pub fn moved_with(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let Some(row) = st(kept::channel(conn, channel))? else {
        return Ok(Vec::new());
    };
    let Came::Moved(from) = (match row.came {
        cordelia_storage::shared::Came::Moved(from) => Came::Moved(from),
        _ => return Ok(Vec::new()),
    }) else {
        return Ok(Vec::new());
    };
    let wrote = wrote_in(conn, &row)?;
    // A maker the person removed counts for nothing, though it wrote here.
    let removed = match held(conn)? {
        Some(held) => crate::person::removed_known(conn, &held.statement.statement)?,
        None => Holders::new(),
    };
    // Each key as the offers wrote it: a key and its twin sealed to are
    // each asked about (rule 5 of decision 2026-11-06 (joining) keeps them
    // once), but this device's own is its own.
    let mut keys = Vec::new();
    for offer in st(rows::offers_into(conn, channel))? {
        if offer.channel != from {
            continue;
        }
        if offer.maker != *own && (!wrote.contains(&offer.maker) || removed.holds(&offer.maker)) {
            continue;
        }
        for key in offer.sealed_to {
            if Holder::of(&key) != Holder::of(own) && !keys.contains(&key) {
                keys.push(key);
            }
        }
    }
    Ok(keys)
}

/// The keys of [`moved_with`] that have not written in the channel
/// `channel` yet: "not moved yet" (§7).
pub fn not_moved_yet(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let Some(row) = st(kept::channel(conn, channel))? else {
        return Ok(Vec::new());
    };
    let wrote = wrote_in(conn, &row)?;
    Ok(moved_with(conn, own, channel)?
        .into_iter()
        .filter(|key| !wrote.contains(key))
        .collect())
}

/// The keys that wrote in the channel of `row`, as this device holds it.
fn wrote_in(conn: &Connection, row: &Channel) -> Result<Vec<[u8; 32]>, PersonError> {
    Ok(st(kept::keys(conn, row.id))?
        .into_iter()
        .filter(|key| key.first_held.is_some())
        .map(|key| key.key)
        .collect())
}

// ── What a command that writes says (§5.4) ───────────────────────────

/// What §5.4 adds after the lines of who wrote in the channel `channel`,
/// filed as `name`: where an offer that seals to this person and leaves out
/// a key was read there and the person has not moved, that it was made anew
/// and by whom; and, in a channel moved to, each key that the offer sealed
/// to and that has not written there yet. No seal is opened here.
pub(crate) fn after_who_wrote(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    channel: &[u8; 32],
    name: &str,
) -> Result<Vec<String>, PersonError> {
    let mut lines = Vec::new();
    let Some(row) = st(kept::channel(conn, channel))? else {
        return Ok(lines);
    };
    if row.state == State::Held {
        let persons = the_persons(&crate::person::who_counts(conn)?, own);
        let removed = crate::person::removed_known(conn, &held.statement.statement)?;
        let shown = crate::shared::shown_keys(conn, channel)?;
        let held_channels = held_or_dropped(conn, None)?;
        for offer in st(rows::offers_in(conn, channel))? {
            if offer.maker == *own || !shown.contains(&offer.maker) {
                continue;
            }
            let sealed: Holders = offer.sealed_to.iter().collect();
            let for_this_person = offer.sealed_to.iter().any(|key| persons.holds(key));
            let fault = offer.new_channel == *channel
                || held_channels.contains(&offer.new_channel)
                || removed.holds(&offer.maker)
                || seals_removed(&removed, &offer);
            let left_out = shown
                .iter()
                .filter(|key| !sealed.holds(key) && !persons.holds(key))
                .count();
            if !for_this_person || fault || left_out == 0 {
                continue;
            }
            lines.push(format!(
                "{} reset this channel on {}, without {}. You did not move. Those devices can \
                 also read what you write here. Move with cordelia shared move {}",
                sender_form(conn, held, own, &offer.maker)?,
                date_of(i64::try_from(offer.made).unwrap_or(i64::MAX)),
                sharing::counted(left_out as u64, "device"),
                crate::shared_routes::shell_word(name)
            ));
        }
    }
    for key in not_moved_yet(conn, own, channel)? {
        lines.push(format!(
            "not moved yet: {}",
            sender_form(conn, held, own, &key)?
        ));
    }
    Ok(lines)
}

/// What `log` says at a terminal of making anew in the channel of `row`
/// (§2.4, §5.1, §7; decision 2026-10-24, rule 25), a line each: whether
/// it is not yet clean; each offer read there from a key this device
/// shows, and each fault, with its maker; how many anew records of keys it
/// does not show wait unread; in a channel moved to, each key the offer
/// sealed to that has not written there yet; and each key shown before
/// that is no longer shown, since 64 keys come before it.
pub fn log_lines(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    now: i64,
) -> Result<Vec<String>, PersonError> {
    let Some(held) = held(conn)? else {
        return Ok(Vec::new());
    };
    let own = identity.public_key();
    let removed = crate::person::removed_known(conn, &held.statement.statement)?;
    let mut lines = Vec::new();
    if is_not_clean(conn, &row.channel)? {
        lines.push(format!("  {}", not_clean_line(&row.name)));
    }
    let offers = judged(conn, identity, row, Some(now))?;
    lines.extend(offer_lines(conn, identity, &offers)?);
    let shown = crate::shared::shown_keys(conn, &row.channel)?;
    let mut unread_records = 0;
    for (key, _) in st(kept::waiting_to_open(conn, row.id))? {
        if shown.contains(&key) {
            continue;
        }
        let slot = slot_id(
            &derive::slot_key(&card_of(row)?.secret()?)?,
            &anew_name(&key)?,
        );
        if st(kept::to_open(conn, row.id, &key))?.contains(&slot) {
            unread_records += 1;
        }
    }
    if unread_records > 0 {
        lines.push(format!(
            "  unread reset records of devices that this device does not show: {unread_records}"
        ));
    }
    for key in not_moved_yet(conn, &own, &row.channel)? {
        lines.push(format!(
            "  not moved yet: {}",
            sender_form(conn, &held, &own, &key)?
        ));
    }
    for signer in st(kept::index_signers(conn, row.id))? {
        if !shown.contains(&signer)
            && Holder::of(&signer) != Holder::of(&own)
            && !removed.holds(&signer)
        {
            lines.push(format!(
                "  {} is no longer shown here, because {SHARED_MAX_KEYS} devices come before it",
                sender_form(conn, &held, &own, &signer)?
            ));
        }
    }
    Ok(lines)
}

// ── Staying ──────────────────────────────────────────────────────────

/// `cordelia shared stay <name> [--words]` (§5.1; decision 2026-10-24, rule
/// 26): what it would do, and its yes; or, where nothing pauses the
/// channel, the line said with nothing done (`Ok(Err(line))`).
pub fn stay_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    name: &str,
    words: Option<&str>,
) -> Out<Result<Plan<[u8; 32]>, String>> {
    let held = standing(conn)?;
    let own = identity.public_key();
    let filing = sharing::find(conn, name, words, None)?;
    let shown_name = crate::messages::cleaned(name);
    let row = st(kept::channel(conn, &filing.channel))?;
    let pause = match &row {
        Some(row) => pause_of(conn, identity, row)?,
        None => None,
    };
    let Some(pause) = pause else {
        return Ok(Err(format!(
            "Nothing pauses \"{shown_name}\". Your devices write there already."
        )));
    };
    let by = sender_form(conn, &held, &own, &pause.offer.maker)?;
    let on = date_of(i64::try_from(pause.offer.made).unwrap_or(i64::MAX));
    let mut left = Vec::new();
    for key in &pause.left_out {
        left.push(sender_form(conn, &held, &own, key)?);
    }
    let asks = format!(
        "{by} reset \"{shown_name}\" on {on}, without {}. Your devices send nothing more in the \
         old channel until you move or stay. To move, run cordelia shared move {}. If you stay, \
         the devices left out can read what your agents write there: {}",
        sharing::counted(pause.left_out.len() as u64, "device"),
        crate::shared_routes::shell_word(name),
        left.join(", ")
    );
    Ok(Ok(Plan {
        asks,
        what: filing.channel,
    }))
}

/// Stay in the channel `channel` (rule 26): every offer read there so far
/// is stayed after, on this device. Returns the line said after the yes.
pub fn make_stay(conn: &Connection, channel: &[u8; 32], name: &str) -> Out<String> {
    standing(conn)?;
    st(rows::stay(conn, channel))?;
    Ok(format!(
        "Your devices write in \"{}\" again. The devices left out can read it.",
        crate::messages::cleaned(name)
    ))
}

// ── Delivering the old channel's offer ───────────────────────────────

/// Each channel this device made anew whose offer is now at each relay of
/// the old card, or has waited 30 days: its entries are taken out of the
/// store, as of any channel moved from (§6.3). Run where a relay answered
/// a push, and where the table of shared channels is kept.
pub(crate) fn deliveries(conn: &Connection, own: &[u8; 32], now: i64) -> Result<(), PersonError> {
    for made in st(rows::made_all(conn))? {
        if !made.delivering {
            continue;
        }
        let Some(row) = st(kept::channel(conn, &made.channel))? else {
            st(rows::delivered(conn, &made.channel))?;
            continue;
        };
        if row.state == State::Held || row.state == State::NotInForce {
            continue;
        }
        let card = card_of(&row)?;
        let slot = slot_id(&derive::slot_key(&card.secret()?)?, &anew_name(own)?);
        let mut at_each = true;
        for relay in card.relays().keys() {
            // Only a relay that holds this record, or the offer written
            // again above it, holds the offer: one that holds another entry
            // at its revision, or a later one of this device's, may hold
            // something else there, and the offer is written again above
            // it (`shared_pass::pushed`).
            let answered = st(pass_rows::answer(conn, row.id, relay, &slot))?;
            if !answered.is_some_and(|(rev, answer)| rev >= made.rev && answer == Answer::Holds) {
                at_each = false;
            }
        }
        if at_each || now - made.made_at >= DELIVERING_SECS {
            st(rows::delivered(conn, &made.channel))?;
            if row.state == State::Moved && st(pass_rows::channel_out(conn, row.id))?.is_none() {
                st(pass_rows::begin_channel(conn, row.id, ChannelOut::Moved))?;
            }
        }
    }
    Ok(())
}

// ── What a removal, `devices` and a recovery name ────────────────────

/// An act in force, named with what undoes it (§3.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Named {
    /// Its maker.
    pub maker: [u8; 32],
    /// `filing`, `drop`, `subscription`, `unsubscription`, `label` or
    /// `label_removed`.
    pub act: &'static str,
    /// What it is, in words.
    pub item: String,
    /// The command that undoes it.
    pub undo: String,
    /// What a notice of it is named by.
    pub id: [u8; 32],
}

impl Named {
    /// The line said of it, after its device.
    pub fn line(&self) -> String {
        format!("{}: undo it with {}", self.item, self.undo)
    }
}

/// The name of a channel by its ID, as the person files it, or its words.
fn channel_named(filings: &[Filing], channel: &[u8; 32]) -> String {
    match filings.iter().find(|filing| filing.channel == *channel) {
        Some(filing) => format!("\"{}\"", crate::messages::cleaned(&filing.name)),
        None => format!("channel {}", channel_words(channel)),
    }
}

fn name_word(filings: &[Filing], channel: &[u8; 32]) -> String {
    match filings.iter().find(|filing| filing.channel == *channel) {
        Some(filing) => crate::shared_routes::shell_word(&filing.name),
        None => "<name>".into(),
    }
}

/// What a notice of an act is named by.
fn notice_of(act: &AnyAct) -> [u8; 32] {
    let mut named = b"cordelia shared act named".to_vec();
    named.extend_from_slice(&act.signature());
    let mut id = cordelia_crypto::sha256(&named);
    id[..4].copy_from_slice(SHARED_NOTICE);
    id
}

/// What a notice of a channel not yet clean is named by: the channel, and
/// how many keys the person's statement removes, which grows at each
/// removal and at no other statement (a removed key is never taken out of a
/// statement). So a notice cleared is named again at a later removal.
pub(crate) fn notice_of_channel(channel: &[u8; 32], removed: usize) -> [u8; 32] {
    let mut named = b"cordelia shared channel not clean".to_vec();
    named.extend_from_slice(channel);
    named.extend_from_slice(&(removed as u64).to_be_bytes());
    let mut id = cordelia_crypto::sha256(&named);
    id[..4].copy_from_slice(SHARED_NOTICE);
    id
}

/// What `act` is, in words, and the command that undoes it (§3.5, the
/// table of what undoes each act in force): its kind, the item, the undo.
/// `filings` name the channels.
pub(crate) fn described(
    act: &AnyAct,
    filings: &[Filing],
) -> Result<(&'static str, String, String), PersonError> {
    Ok(match act {
        AnyAct::Filing(act) => {
            let item = &act.item;
            let word = crate::shared_routes::shell_word(&item.name);
            (
                "filing",
                format!(
                    "\"{}\" filed (channel {})",
                    crate::messages::cleaned(&item.name),
                    channel_words(&item.channel)
                ),
                format!("cordelia shared drop {word}, or cordelia shared rename {word} <new name>"),
            )
        }
        AnyAct::Drop(act) => (
            "drop",
            format!("channel {} dropped", channel_words(&act.item.channel)),
            "a new share from a member".into(),
        ),
        AnyAct::Subscription(act) => {
            let item = &act.item;
            let channel = channel_named(filings, &item.channel);
            let word = name_word(filings, &item.channel);
            let agent = crate::messages::cleaned(&item.agent);
            match item.subscribed {
                true => (
                    "subscription",
                    format!("{agent} subscribed to {channel}"),
                    format!("cordelia unsubscribe {word} --agent {agent}"),
                ),
                false => (
                    "unsubscription",
                    format!("{agent} unsubscribed from {channel}"),
                    format!("cordelia subscribe {word}, in a folder of that agent"),
                ),
            }
        }
        AnyAct::Label(act) => {
            let key = encode_public_key(&act.item.key)?;
            let six = six_words(&act.item.key);
            match &act.item.label {
                Some(label) => (
                    "label",
                    format!("({six}) named {}", sharing::quoted(label)),
                    format!("cordelia label {key} --none, or cordelia label {key} <name>"),
                ),
                None => (
                    "label_removed",
                    format!("the name of ({six}) removed"),
                    format!("cordelia label {key} <name>"),
                ),
            }
        }
    })
}

/// Each act in force or undo in the lists this device writes, whose maker
/// is one of `of` (§3.5), each named with what undoes it: what a removal
/// names before its yes, of the device it removes, and `cordelia devices`,
/// of the removed keys.
pub fn acts_named(
    conn: &Connection,
    of: impl Fn(&[u8; 32], Maker) -> bool,
) -> Result<Vec<Named>, PersonError> {
    let holds = lists::holds(conn)?;
    let filings: Vec<Filing> = holds
        .filings
        .iter()
        .map(|(act, _)| act.item.clone())
        .collect();
    let mut all: Vec<(AnyAct, Maker)> = Vec::new();
    all.extend(
        holds
            .filings
            .iter()
            .map(|(a, m)| (AnyAct::Filing(a.clone()), *m)),
    );
    all.extend(
        holds
            .drops
            .iter()
            .map(|(a, m)| (AnyAct::Drop(a.clone()), *m)),
    );
    all.extend(
        holds
            .subscriptions
            .iter()
            .map(|(a, m)| (AnyAct::Subscription(a.clone()), *m)),
    );
    all.extend(
        holds
            .labels
            .iter()
            .map(|(a, m)| (AnyAct::Label(a.clone()), *m)),
    );
    let mut named = Vec::new();
    for (act, maker) in all {
        if !of(&act.maker(), maker) {
            continue;
        }
        // A subscription of a channel that is filed no more (moved from,
        // or dropped) shows nothing, and has no name to be undone by: it
        // is not named.
        if let AnyAct::Subscription(subscription) = &act
            && !filings
                .iter()
                .any(|filing| filing.channel == subscription.item.channel)
        {
            continue;
        }
        let (kind, item, undo) = described(&act, &filings)?;
        named.push(Named {
            maker: act.maker(),
            act: kind,
            item,
            undo,
            id: notice_of(&act),
        });
    }
    Ok(named)
}

/// What a recovery says of the person's shared channels (decision
/// 2026-10-10 §3.5), before its yes and at the end of its look: of the
/// lists `lists` of the devices it shows, what it takes by the rules of
/// §3.4, with the devices of `gone` (answered lost or in someone else's
/// hands) as removed keys and those of `have` in no list: each channel,
/// subscription and label it brings back, with the device that made it;
/// each act of a device of `gone`, with what undoes it; and each act of a
/// device of `have`, as passed over until that device is added again.
pub fn recovery_lines(
    lists: &[([u8; 32], cordelia_crypto::acts::SharedList)],
    gone: &[([u8; 32], String)],
    have: &[([u8; 32], String)],
) -> Result<Vec<String>, PersonError> {
    let named = |key: &[u8; 32]| -> String {
        let label = gone
            .iter()
            .chain(have)
            .find(|(of, _)| of == key)
            .map(|(_, label)| label.as_str())
            .unwrap_or("");
        match label.is_empty() {
            true => format!("({})", cordelia_crypto::fingerprint::shown(key)),
            false => format!(
                "\"{}\" ({})",
                crate::messages::cleaned(label),
                cordelia_crypto::fingerprint::shown(key)
            ),
        }
    };
    let (written, past_bound) = lists::recovered(lists, |key| {
        gone.iter()
            .any(|(of, _)| of == key)
            .then_some(Maker::Removed)
    });
    let acts = lists::acts_of(&written);
    let past: Vec<String> = lists::acts_of(&past_bound)
        .iter()
        .filter_map(|act| match act {
            AnyAct::Filing(act) => {
                Some(format!("\"{}\"", crate::messages::cleaned(&act.item.name)))
            }
            _ => None,
        })
        .collect();
    let filings: Vec<Filing> = acts
        .iter()
        .filter_map(|act| match act {
            AnyAct::Filing(act) => Some(act.item.clone()),
            _ => None,
        })
        .collect();
    let mut lines = Vec::new();
    let mut brought = Vec::new();
    let mut of_gone = Vec::new();
    for act in &acts {
        let (kind, item, undo) = described(act, &filings)?;
        if matches!(kind, "filing" | "subscription" | "label") {
            brought.push(format!("  {item}, by {}", named(&act.maker())));
        }
        of_gone.push(format!(
            "  {item}, by {}: undo it with {undo}",
            named(&act.maker())
        ));
    }
    if !brought.is_empty() {
        lines.push("\nOf your shared channels, this recovery brings back:".to_string());
        lines.extend(brought);
    }
    // Every act it takes is of a device it removes: the new machine is in
    // no list it reads.
    if !of_gone.is_empty() {
        lines.push(
            "\nThe devices that you said are gone, or that someone else may have, did these \
             things in your shared channels. They still count. Each line says what undoes it:"
                .to_string(),
        );
        lines.extend(of_gone);
    }
    let mut passed = Vec::new();
    for (key, list) in lists {
        if !have.iter().any(|(of, _)| of == key) {
            continue;
        }
        for act in lists::acts_of(list) {
            if act.maker() != *key {
                continue;
            }
            let (_, item, _) = described(&act, &filings)?;
            passed.push(format!("  {item}, by {}", named(key)));
        }
    }
    if !passed.is_empty() {
        lines.push(
            "\nThe devices that you still have did these things in your shared channels. Each \
             thing counts again when you add its device again:"
                .to_string(),
        );
        lines.extend(passed);
    }
    if !filings.is_empty() && !gone.is_empty() {
        lines.push(
            "This machine resets each shared channel that it brings back, without the removed \
             devices, after it reads that channel. The other people in each move only when they \
             say yes."
                .to_string(),
        );
    }
    // A channel past a bound is not made anew: this machine never read it,
    // and holds no table of its keys to seal to (§3.5).
    if !past.is_empty() && !gone.is_empty() {
        lines.push(past_a_bound_at_a_recovery(&past));
    }
    Ok(lines)
}

/// What a recovery says of the channels its lists leave past a bound, each
/// quoted (§3.5).
fn past_a_bound_at_a_recovery(names: &[String]) -> String {
    format!(
        "Not brought back or reset: {}. They were pushed off your list of {SHARED_MAX_CHANNELS} \
         shared channels. A device that you said is gone can still read what people write in \
         each. Ask someone in each to reset it without your old devices. Then ask them to share \
         it with you again.",
        names.join(", ")
    )
}

/// The acts of the removed keys that are in force (§3.5): what `cordelia
/// devices` names, until each is undone or a person clears it.
pub fn acts_of_removed(conn: &Connection) -> Result<Vec<Named>, PersonError> {
    acts_named(conn, |_, maker| maker == Maker::Removed)
}

/// A notice: what it is named by, its kind, and what it says.
pub(crate) type Told = ([u8; 32], &'static str, String);

/// What a notice of `cordelia devices` says of each channel not yet clean,
/// and of each act of a removed key in force, each with what it is named
/// by (§3.5): `(id, kind, says)`.
pub(crate) fn notices(conn: &Connection) -> Result<Vec<Told>, PersonError> {
    let mut told = Vec::new();
    let removed = held(conn)?.map_or(0, |held| held.statement.statement.removed.len());
    for channel in st(rows::not_clean_all(conn))? {
        if !is_not_clean(conn, &channel.channel)? {
            continue;
        }
        let Some(row) = st(kept::channel(conn, &channel.channel))? else {
            continue;
        };
        // Each names the removed devices that still have the channel, as
        // the status's line of it does (decision 2026-11-11 (plain words),
        // rule 2).
        let devices = removed_at_named(conn, channel.since)?;
        told.push((
            notice_of_channel(&channel.channel, removed),
            "not_clean",
            match (row.state == State::NotInForce, channel.unreached) {
                (true, true) => unreached_past_a_bound_line(&row.name),
                (true, false) => not_made_anew_past_a_bound_line(&row.name),
                (false, true) => unreached_named_line(&row.name, &devices),
                (false, false) => not_clean_named_line(&row.name, &devices),
            },
        ));
    }
    let removed = crate::look::removed_labels(conn)?;
    for named in acts_of_removed(conn)? {
        let label = removed
            .iter()
            .find(|(key, _)| *key == named.maker)
            .map_or(String::new(), |(_, label)| crate::messages::cleaned(label));
        let device =
            crate::look::named_device(&label, &cordelia_crypto::fingerprint::shown(&named.maker));
        told.push((named.id, "removed_act", removed_act_line(&device, &named)));
    }
    Ok(told)
}

/// The notice of an act of a removed device in force (§3.5): the device,
/// named as [`crate::look::named_device`] names one, what it did, and what
/// undoes it (decision 2026-11-11 (plain words), rule 2).
pub fn removed_act_line(device: &str, named: &Named) -> String {
    format!(
        "{device}, which you removed, did this, and it still counts: {}",
        named.line()
    )
}

/// What this device made anew at the removal it applied at `applied_at`,
/// or after it, a line each (decision 2026-10-10 §3.5), each with the new
/// channel line it kept (decision 2026-11-06 (joining), rule 5): what the
/// removal says at its end.
pub(crate) fn made_at_the_last_removal(
    conn: &Connection,
    applied_at: Option<i64>,
) -> Result<Vec<String>, PersonError> {
    let Some(applied_at) = applied_at else {
        return Ok(Vec::new());
    };
    let kept_lines = st(follows::made_lines(conn))?;
    let mut lines = Vec::new();
    for made in st(rows::made_all(conn))? {
        if !made.at_removal || made.made_at < applied_at {
            continue;
        }
        let left = LeftOut {
            past_64: made.past_64,
            let_go: made.let_go,
        };
        let Some(name) = made_name(conn, &made)? else {
            continue;
        };
        lines.push(match made.past_bound {
            true => made_anew_past_a_bound_line(&name, &made.new_channel, left),
            false => made_anew_line(&name, &made.new_channel, left),
        });
        if let Some(kept) = kept_lines.iter().find(|kept| kept.channel == made.channel) {
            lines.extend(line_said(kept.line.clone(), kept.cut));
        }
    }
    Ok(lines)
}

/// The name of the channel that `made` made anew: of the new channel's row
/// where it is held, and else of the old one's; `None` where neither row
/// is kept. Whether it was past a bound is what `made` records, not
/// whether a row of the new channel is held: a new channel filed at a
/// removal can be dropped and forgotten within the days it is shown.
fn made_name(conn: &Connection, made: &MadeRow) -> Result<Option<String>, PersonError> {
    if !made.past_bound
        && let Some(row) = st(kept::channel(conn, &made.new_channel))?
    {
        return Ok(Some(row.name));
    }
    Ok(st(kept::channel(conn, &made.channel))?.map(|row| row.name))
}

/// Each channel past its bound that a removal on this device made anew at
/// `since` or after it (§3.5, §9): the old channel's name, what was made,
/// and the line said of it, by what was recorded when it was made. The new
/// channel is not filed.
pub(crate) fn made_anew_past_a_bound(
    conn: &Connection,
    since: i64,
) -> Result<Vec<(String, MadeRow, String)>, PersonError> {
    let mut found = Vec::new();
    for made in st(rows::made_all(conn))? {
        if !made.at_removal || !made.past_bound || made.made_at < since {
            continue;
        }
        let Some(name) = made_name(conn, &made)? else {
            continue;
        };
        let left = LeftOut {
            past_64: made.past_64,
            let_go: made.let_go,
        };
        let line = made_anew_past_a_bound_line(&name, &made.new_channel, left);
        found.push((name, made, line));
    }
    Ok(found)
}

/// The line of a channel not yet clean (decision 2026-10-24, rules 23 and
/// 25): true of every such channel, whether a removed device held it or
/// it came to be held after the removal. This device sends nothing there
/// until it is reset here.
pub fn not_clean_line(name: &str) -> String {
    format!(
        "\"{}\" was not reset on this device after you removed a device. This device sends \
         nothing there until you reset it. To reset it, run cordelia shared reset {}",
        crate::messages::cleaned(name),
        crate::shared_routes::shell_word(name)
    )
}

/// [`not_clean_line`], naming `devices`, the removed devices that still
/// have the channel, each as [`crate::look::named_device`] names one: who
/// can still read there, and the one command (decision 2026-11-11 (plain
/// words), rules 2 and 3). The status says it so too, word for word. Then
/// both ways out where a device there is not updated ([`NOT_UPDATED_WAYS`]).
pub fn not_clean_named_line(name: &str, devices: &[String]) -> String {
    let word = crate::shared_routes::shell_word(name);
    let shown = crate::messages::cleaned(name);
    let line = match devices.is_empty() {
        true => not_clean_line(name),
        false => format!(
            "\"{shown}\": {}, which you removed, can still read new messages there. This device \
             sends nothing there until you reset it. To stop that, run cordelia shared reset \
             {word}",
            crate::look::named_few(devices, devices.len(), "", "devices")
        ),
    };
    format!("{line}. {A_RESET_ELSEWHERE} {NOT_UPDATED_WAYS}")
}

/// What the line of a channel not yet clean says next (decision 2026-12-19
/// (one reset), rule 5): one reset on any device of the person's is
/// enough, as this device takes that reset in its lists.
pub const A_RESET_ELSEWHERE: &str =
    "If you reset it on another of your devices, that reset is enough for this device.";

/// What the line of a channel not yet clean says last (decision 2026-12-19
/// (one model), rule 2): the reset goes on where a device there is not
/// updated, and leaves it out, or the person waits. The hold keeps its
/// level: the person can end it now.
pub const NOT_UPDATED_WAYS: &str = "If a device there is not updated, type out for it at the reset. Or wait until it is updated \
     before you reset.";

/// The removed devices that still have `channel`, not yet clean on this
/// device, by its mark ([`removed_at_named`]); none where it is clean.
pub fn not_clean_named(conn: &Connection, channel: &[u8; 32]) -> Result<Vec<String>, PersonError> {
    match st(rows::not_clean_of(conn, channel))? {
        Some(mark) => removed_at_named(conn, mark.since),
        None => Ok(Vec::new()),
    }
}

/// The removed devices that a mark of a channel not yet clean, made at
/// `since`, names: those the removal of that time removed, each by the
/// name this device knew it by and its words
/// ([`crate::look::named_device`]). None for a mark of no removal's time:
/// a channel first held after it (issue #279).
pub fn removed_at_named(conn: &Connection, since: i64) -> Result<Vec<String>, PersonError> {
    let labels = crate::look::removed_labels(conn)?;
    Ok(removed_at(conn, since)?
        .unwrap_or_default()
        .iter()
        .map(|key| {
            let label = labels
                .iter()
                .find(|(of, _)| of == key)
                .map_or(String::new(), |(_, label)| crate::messages::cleaned(label));
            crate::look::named_device(&label, &cordelia_crypto::fingerprint::shown(key))
        })
        .collect())
}

/// What a removal names of the shared channels before its yes: the names
/// of those it makes anew, of those it leaves not clean, of those past a
/// bound, and the acts.
pub type AtARemoval = (Vec<String>, Vec<String>, Vec<String>, Vec<Named>);

/// What the device of `identity` names of its shared channels at a removal,
/// before its yes (§3.5): each shared channel the person holds that one of
/// `own_relays` reaches, by name, which the removal makes anew; each that
/// none does, which it leaves not clean (decision 2026-10-24, rules 24 and
/// 25); each channel past a bound, which it makes anew where it reaches
/// it, and which the person's devices hold neither before nor after; and
/// each act in force of any device of the person's that counts, each with
/// its maker and what undoes it, for the command to name those of the
/// device it removes.
pub fn at_a_removal(conn: &Connection, own_relays: &[OwnRelay]) -> Result<AtARemoval, PersonError> {
    let (reached, unreached): (Vec<Filing>, Vec<Filing>) = sharing::filed(conn)?
        .into_iter()
        .partition(|filing| sharing::any_own(own_relays, &filing.card));
    let names = |filings: Vec<Filing>| filings.into_iter().map(|filing| filing.name).collect();
    let past: Vec<String> = st(kept::channels(conn))?
        .into_iter()
        .filter(|row| row.state == State::NotInForce)
        .map(|row| row.name)
        .collect();
    let acts = acts_named(conn, |_, maker| maker == Maker::Counts)?;
    Ok((names(reached), names(unreached), past, acts))
}

#[cfg(test)]
pub(crate) mod tests;
