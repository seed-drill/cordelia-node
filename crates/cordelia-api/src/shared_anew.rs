//! Making a shared channel anew, moving to a channel made anew, and what a
//! removal and a recovery do to the shared channels (decision 2026-10-10
//! §3.5, §5.1 to §5.5, §7; decision 2026-10-24, rules 23 to 26).
//!
//! - **An offer** is an anew record that is not empty, in the slot of the
//!   key that wrote it. The reader keeps what each says ([`read`]), whoever
//!   wrote it, apart from the store, until the person moves from the channel
//!   or drops it: nothing that its maker writes later changes it. **So the
//!   row of an offer is the fact that this device read a reset, which pauses
//!   the channel** ([`pause_of`], rule 26). Each is judged where it is shown
//!   or acted on ([`judged`]): a fault (of a channel the person holds or
//!   held, by a key the person's statement removed, or whose seal for this
//!   device does not open), "without you", sealed to another device of the
//!   person's, or an offer this device may move to. A fault is no way on,
//!   and it can pause all the same. Who an offer leaves out is worked out by
//!   the reader: the keys it shows that the offer does not seal to, less its
//!   own devices, which follow their person.
//!   A record there that this version cannot read is a reset that it cannot
//!   read, and pauses the channel too ([`unread`]; decision 2026-12-24 (no
//!   clean break), rule 6).
//! - **`shared anew`** ([`anew_plan`], [`make_anew`]): every key of the
//!   device's table of the channel, and every key not moved yet
//!   ([`not_moved_yet`]), is listed before anything is asked; the
//!   person answers each with `keep` or `out`, or `out for the rest`; the
//!   maker's own devices stay and a removed key never does. The new seed is
//!   sealed to each key that stays in the old channel, and the new channel
//!   is filed in the old one's place.
//! - **`shared move`** ([`move_plan`], [`make_move`]) files the channel of an
//!   offer this device's seal opens to in the old one's place, with each
//!   subscription of the old one. A move is to a channel, and not to an
//!   offer: offers into one channel are one move (§7, amended 23 December).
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
    MEMBERS_LINE_MAX_BYTES, SEALED_SECRET_BYTES, SHARED_MAX_CHANNELS, SHARED_MAX_DROPPED,
    SHARED_MAX_KEYS, SHARED_OFFER_ANSWER_WAIT_SECS, SHARED_OFFER_DELIVERED_SECS,
};
use cordelia_crypto::acts::{Came, Filing};
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::derive;
use cordelia_crypto::entry::{CheckedEntry, Entry, Inside, Value};
use cordelia_crypto::identity::{Holder, Holders, NodeIdentity};
use cordelia_crypto::share::{Card, Relays};
use cordelia_crypto::shared::{Anew, Offer, Seal, anew_name};
use cordelia_crypto::slots::slot_id;
use cordelia_storage::db::one_read;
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
    self, Failed, Out, OwnRelay, Plan, channel_words, date_of, form_to_decide, refused,
    relay_shown, six_words, standing,
};

pub(crate) mod unread;

use unread::UnreadResets;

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

pub(crate) fn card_of(row: &Channel) -> Result<Card, PersonError> {
    Card::from_bytes(&row.card)
        .map_err(|e| PersonError::Held(format!("the card of a shared channel: {e}")))
}

// ── Reading an offer ─────────────────────────────────────────────────

/// The reader read `record`, the anew record in `entry` in the shared
/// channel of `row`, at `now` (§2.3, rule 6; §7): an offer is kept as it
/// says, with the seal for this device's key `own` where it seals to it, and
/// what is kept of the channel is bounded ([`keep_offers_within`]). An empty
/// record says nothing: it takes no offer back (decision 2026-10-24, rule
/// 26). In the door's write.
///
/// One that an earlier version on this device could not read is noted as
/// that no longer, whatever it turned out to be. Where the person stayed after
/// it then, they stayed after this very reset (decision 2026-12-24 (no clean
/// break), rule 6).
pub(crate) fn read(
    conn: &Connection,
    own: &[u8; 32],
    row: &Channel,
    entry: &CheckedEntry,
    record: &Anew,
    now: i64,
) -> Result<(), PersonError> {
    let stayed = unread::was_read(conn, entry, record)?;
    let Anew::Offer(offer) = record else {
        return Ok(());
    };
    let own_seal = offer
        .seals
        .iter()
        .find(|seal| seal.key == *own)
        .map(|seal| seal.sealed.to_vec());
    let new = st(rows::keep_offer(
        conn,
        &OfferRow {
            channel: row.channel,
            maker: entry.author,
            made: offer.made,
            new_channel: offer.new_channel,
            relays: offer.relays.to_bytes(),
            sealed_to: offer.seals.iter().map(|seal| seal.key).collect(),
            own_seal,
            first_held: now,
            stayed,
        },
    ))?;
    if new {
        keep_offers_within(conn, own, &row.channel)?;
    }
    Ok(())
}

/// The anew record in `entry`, in its signer's own slot of a shared channel,
/// could not be read: a later version wrote it, as a reset or not, and it
/// pauses the channel as a reset does (decision 2026-12-24 (no clean break),
/// rule 6). `value` is what the entry holds, where it opens. Never one of this
/// device's own.
pub(crate) fn not_read(
    conn: &Connection,
    own: &[u8; 32],
    entry: &CheckedEntry,
    value: Option<&Value>,
) -> Result<(), PersonError> {
    match entry.author == *own {
        true => Ok(()),
        false => unread::note(conn, own, entry, value),
    }
}

/// A device keeps [`SHARED_MAX_KEYS`] offers of a channel, and its own: any
/// key that holds the channel can write them without end. Past that, those
/// go first that pause nothing, then those of makers whom the person did not
/// name, then a maker's own past its first, the latest of the maker with the
/// most of them, and then the last read. **So the bound ends no pause:** where
/// one that pauses goes, 48 others that do are left. And no maker takes the
/// place of another that the person named: each writes over its one slot as
/// often as it likes. No seal is opened for it.
fn keep_offers_within(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
) -> Result<(), PersonError> {
    let mut offers = st(rows::offers_in(conn, channel))?;
    offers.retain(|offer| offer.maker != *own);
    if offers.len() <= SHARED_MAX_KEYS {
        return Ok(());
    }
    let Some(judging) = Judging::of(conn, own, None)? else {
        return Ok(());
    };
    let named = lists::anothers(conn)?;
    // In the order that they were read, which the sort keeps.
    let mut of_each: std::collections::HashMap<[u8; 32], usize> = Default::default();
    let mut ranked: Vec<_> = offers
        .iter()
        .map(|offer| {
            let pauses = judging.is_a_reset(offer) && !offer.stayed;
            let known = judging.persons.holds(&offer.maker)
                || named.iter().any(|one| one.key == offer.maker);
            let before = of_each.entry(offer.maker).or_default();
            *before += 1;
            ((!pauses, !known, *before), offer)
        })
        .collect();
    ranked.sort_by_key(|(rank, _)| *rank);
    for (_, offer) in ranked.iter().skip(SHARED_MAX_KEYS) {
        st(rows::forget_offer(conn, offer))?;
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
    /// Whether it is a reset of the old channel ([`Judging::is_a_reset`]), a
    /// fault or not: it pauses the channel, but where the person stayed after
    /// it.
    pub resets: bool,
}

/// What this device goes by where it judges an offer (§7).
struct Judging {
    own: [u8; 32],
    /// This device and the person's devices that count.
    persons: Holders,
    /// Every key that this device knows to be removed.
    removed: Holders,
    /// The channels the person holds, or held and dropped
    /// ([`held_or_dropped`]).
    holds: Vec<[u8; 32]>,
}

impl Judging {
    /// `None` on a device that follows no phrase. With `worked_out`, a
    /// channel a bound left out counts among those the person holds.
    fn of(
        conn: &Connection,
        own: &[u8; 32],
        worked_out: Option<i64>,
    ) -> Result<Option<Self>, PersonError> {
        let Some(held) = held(conn)? else {
            return Ok(None);
        };
        Ok(Some(Self {
            own: *own,
            persons: the_persons(&crate::person::who_counts(conn)?, own),
            removed: crate::person::removed_known(conn, &held.statement.statement)?,
            holds: held_or_dropped(conn, worked_out.map(|now| (own, now)))?,
        }))
    }

    /// Whether `offer` is a reset of the channel that it was read in
    /// (decision 2026-10-24, rule 26, amended 23 December). **That is the
    /// whole test of a pause,** with whether they stayed after it: not whom it
    /// is for, whom it leaves out, whether its maker is shown, or whether this
    /// device can open it or move by it. Never one by this device itself, by a
    /// key that the person removed, or into the channel that it is in.
    fn is_a_reset(&self, offer: &OfferRow) -> bool {
        self.by_another(&offer.maker) && offer.new_channel != offer.channel
    }

    /// Whether a reset by `maker` pauses this device: not one by this device
    /// itself, nor by a key that the person removed. It is all that can be
    /// asked of a reset that could not be read ([`unread`]).
    fn by_another(&self, maker: &[u8; 32]) -> bool {
        *maker != self.own && !self.removed.holds(maker)
    }

    fn seals_to_the_person(&self, offer: &OfferRow) -> bool {
        offer.sealed_to.iter().any(|key| self.persons.holds(key))
    }

    /// Of `shown`, the keys that this device shows in the old channel, those
    /// that `offer` leaves out: it does not seal to them, and they are none
    /// of the person's own devices.
    fn left_out(&self, offer: &OfferRow, shown: &[[u8; 32]]) -> Vec<[u8; 32]> {
        let sealed: Holders = offer.sealed_to.iter().collect();
        shown
            .iter()
            .filter(|key| !sealed.holds(key) && !self.persons.holds(key))
            .copied()
            .collect()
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
/// `identity` (§7), by `judging`. `shown` are the keys this device shows in
/// the old channel.
fn judge(
    identity: &NodeIdentity,
    judging: &Judging,
    row: &Channel,
    offer: &OfferRow,
    shown: &[[u8; 32]],
) -> Judged {
    let (own, persons, removed) = (judging.own, &judging.persons, &judging.removed);
    let is = if offer.new_channel == row.channel || judging.holds.contains(&offer.new_channel) {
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
        left_out: judging.left_out(offer, shown),
        resets: judging.is_a_reset(offer),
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

/// Every offer read in the channel of `row`, judged (§7), oldest first. With
/// `worked_out`, a channel a bound left out counts among those the person
/// holds. It opens the seal of each that is for this device: what only asks
/// whether the channel is paused goes by [`pause_of`], which opens none.
pub fn judged(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    worked_out: Option<i64>,
) -> Result<Vec<Judged>, PersonError> {
    // Most channels have none, and what they are judged by is the person's
    // lists, worked out: a status asks this of each channel.
    let offers = st(rows::offers_in(conn, &row.channel))?;
    if offers.is_empty() {
        return Ok(Vec::new());
    }
    let Some(judging) = Judging::of(conn, &identity.public_key(), worked_out)? else {
        return Ok(Vec::new());
    };
    let shown = crate::shared::shown_keys(conn, &row.channel)?;
    Ok(offers
        .iter()
        .map(|offer| judge(identity, &judging, row, offer, &shown))
        .collect())
}

/// Of `known`, the keys that the resets of `offers` leave out, each once and in
/// its order: one that any of them does not seal to, but its maker, and none of
/// the person's own devices.
fn left_out_of(judging: &Judging, offers: &[OfferRow], known: &[[u8; 32]]) -> Vec<[u8; 32]> {
    let mut out = Holders::new();
    for offer in offers.iter().filter(|offer| judging.is_a_reset(offer)) {
        for key in judging.left_out(offer, known) {
            if Holder::of(&key) != Holder::of(&offer.maker) {
                out.add(&key);
            }
        }
    }
    let known = known.iter().filter(|key| out.holds(key));
    each_once(known)
}

/// Of `known`, the keys that a reset read in the channel `channel` leaves out,
/// where the person did not stay after it (decision 2026-10-24, rule 26). **A
/// reset that a device makes by itself keeps none of them,** and one by hand
/// says of each that a reset left it out: whoever reset the channel can have
/// removed that device, and this device cannot know. It is asked of the offers
/// kept, and not of a pause, so that a channel past the person's bound has it
/// too.
fn left_out_by_a_reset(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let Some(judging) = Judging::of(conn, own, None)? else {
        return Ok(Vec::new());
    };
    let mut offers = st(rows::offers_in(conn, channel))?;
    offers.retain(|offer| !offer.stayed);
    Ok(left_out_of(&judging, &offers, known))
}

/// Of `known`, the keys that a reset which this device could not read in the
/// channel `channel` can have left out, where the person did not stay after it:
/// each but its maker and the person's own devices, since nothing says which
/// (decision 2026-12-24 (no clean break), rule 6). A reset with no question
/// keeps none of them, as it keeps none that a reset it read left out
/// ([`left_out_by_a_reset`]).
fn left_out_perhaps(
    conn: &Connection,
    own: &[u8; 32],
    channel: &[u8; 32],
    known: &[[u8; 32]],
) -> Result<Vec<[u8; 32]>, PersonError> {
    let Some(judging) = Judging::of(conn, own, None)? else {
        return Ok(Vec::new());
    };
    let by = unread::that_pause(conn, &judging, channel)?.by;
    let can_be = |key: &&[u8; 32]| {
        !judging.persons.holds(key) && by.iter().any(|maker| Holder::of(maker) != Holder::of(key))
    };
    Ok(each_once(known.iter().filter(can_be)))
}

/// Said last before a yes that lets in a device which a reset that this device
/// read left out (decision 2026-10-24 (removal), rule 26): a share with it, or
/// an accept from it. Neither is refused, as the person typed that device's ID,
/// and can have a reason.
pub(crate) const LEFT_OUT_THIS_DEVICE: &str = "A reset that you read left out this device. Ask \
                                               who made that reset before you type yes.";

/// And before one that lets in a device which a reset that this version could
/// not read can have left out (decision 2026-12-24 (no clean break), rule 6).
pub(crate) const LEFT_OUT_PERHAPS: &str = "A reset that this version cannot read may have left \
                                           out this device. Ask who made that reset before you \
                                           type yes.";

/// What is said last before a yes that lets the device `key` in, of a reset in
/// one of `channels` that left it out ([`a_reset_left_out`]), or that this
/// device could not read, in one where it knew that device.
pub(crate) fn said_of_letting_in(
    conn: &Connection,
    own: &[u8; 32],
    channels: &[[u8; 32]],
    key: &[u8; 32],
) -> Result<Option<&'static str>, PersonError> {
    if a_reset_left_out(conn, own, channels, key)? {
        return Ok(Some(LEFT_OUT_THIS_DEVICE));
    }
    for at in channels {
        let by = unread::seen_by(conn, own, at)?.by;
        let by_another = by.iter().any(|maker| Holder::of(maker) != Holder::of(key));
        if by_another && was_there(conn, own, at, key)? {
            return Ok(Some(LEFT_OUT_PERHAPS));
        }
    }
    Ok(None)
}

/// Whether this device knows `key` from the channel `at`: it wrote there, or
/// moved there by a reset that this device read.
fn was_there(
    conn: &Connection,
    own: &[u8; 32],
    at: &[u8; 32],
    key: &[u8; 32],
) -> Result<bool, PersonError> {
    let Some(row) = st(kept::channel(conn, at))? else {
        return Ok(false);
    };
    let table = st(kept::keys(conn, row.id))?.into_iter().map(|one| one.key);
    let mut there = table.chain(moved_with(conn, own, at)?);
    Ok(there.any(|one| Holder::of(&one) == Holder::of(key)))
}

/// The channels whose resets say whom to let into `channel`: itself, each that
/// the person moved from on the way to it, and each that a reset read there led
/// out of into one of those, as where they took it by an accept.
pub(crate) fn ways_to(conn: &Connection, channel: &[u8; 32]) -> Result<Vec<[u8; 32]>, PersonError> {
    let mut ways = crate::following::back_along_moves(conn, channel)?;
    for at in ways.clone() {
        let led_here = st(rows::offers_into(conn, &at))?;
        ways.extend(led_here.iter().map(|offer| offer.channel));
    }
    Ok(each_once(ways.iter()))
}

/// Whether a reset that this device read in one of `channels` left out `key`,
/// whether or not the person stayed after it. Only of a key that this device
/// knows from that channel: one that was never there was not left out, though
/// no reset names it.
pub(crate) fn a_reset_left_out(
    conn: &Connection,
    own: &[u8; 32],
    channels: &[[u8; 32]],
    key: &[u8; 32],
) -> Result<bool, PersonError> {
    let Some(judging) = Judging::of(conn, own, None)? else {
        return Ok(false);
    };
    for at in channels {
        let offers = st(rows::offers_in(conn, at))?;
        if was_there(conn, own, at, key)? && !left_out_of(&judging, &offers, &[*key]).is_empty() {
            return Ok(true);
        }
    }
    Ok(false)
}

/// What stands last before the yes of a move, where `others`, the resets read
/// into other channels, leave out a device that made the one the person would
/// move by, of `makers`, or that stays by it, of `stays`: that device can be
/// one that its own person removed, and this device cannot know. Who made each
/// is said, and to ask those whom the person knows there: anyone can make up a
/// key that resets the channel. Nothing where they leave out none.
fn another_left_out(
    conn: &Connection,
    held: &Held,
    judging: &Judging,
    others: &[OfferRow],
    makers: &[SaysReset],
    stays: &[[u8; 32]],
) -> Result<Option<String>, PersonError> {
    let made: Vec<[u8; 32]> = makers.iter().map(|(maker, _)| *maker).collect();
    let left = left_out_of(judging, others, &[&made[..], stays].concat());
    if left.is_empty() {
        return Ok(None);
    }
    let mut by = Vec::new();
    for offer in others {
        if !left_out_of(judging, std::slice::from_ref(offer), &left).is_empty() {
            by.push(offer.maker);
        }
    }
    let forms = |keys: &[[u8; 32]]| -> Result<String, PersonError> {
        let form = |key| form_to_decide(conn, held, &judging.own, key);
        Ok(a_few(
            &keys.iter().map(form).collect::<Result<Vec<_>, _>>()?,
        ))
    };
    let by = forms(&each_once(by.iter()))?;
    let (made_it, stay): (Vec<_>, Vec<_>) = left.iter().partition(|key| made.contains(key));
    let mut said = Vec::new();
    if !made_it.is_empty() {
        // Of several that say so, this device cannot tell which made it.
        let what = match makers.len() {
            1 => "the device that made this one",
            _ => "a device that says it made this one",
        };
        said.push((what, forms(&made_it)?));
    }
    match stay.len() {
        0 => {}
        1 => said.push(("a device that stays here", forms(&stay)?)),
        _ => said.push(("devices that stay here", forms(&stay)?)),
    }
    let mut line: String = said
        .iter()
        .map(|(what, forms)| {
            format!("Another reset that you read, by {by}, left out {what}: {forms}. ")
        })
        .collect();
    line.push_str(
        "Ask the people you know in the channel, by another way, which one is theirs. If you are \
         not sure, do not move.",
    );
    Ok(Some(line))
}

/// What pauses this device's sending in a channel (decision 2026-10-24,
/// rule 26): every reset that does, and never one of them picked, since a
/// key left out can write one too (decision 2026-10-10 §7, amended 23
/// December).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Pause {
    /// Who wrote those that this device read, each maker once with the time
    /// that its first one here says, in the order it read them. None where it
    /// could read none: there is then one at least in `unread`.
    pub by: Vec<SaysReset>,
    /// Those that this device could not read (decision 2026-12-24 (no clean
    /// break), rule 6): the pause holds while either asks for it.
    pub unread: UnreadResets,
    /// Whether the person named each of those makers, or it is a device of
    /// theirs.
    pub named: bool,
    /// Every key that any of them leaves out, each once: of those that this
    /// device shows there, so it can be none.
    pub left_out: Vec<[u8; 32]>,
    /// How the person leaves the old channel.
    pub way_on: WayOn,
}

/// The maker of an offer, and the time that the offer says it was made.
pub type SaysReset = ([u8; 32], u64);

/// How a person leaves a channel that was reset, by the resets read there.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WayOn {
    /// The name by which they have a channel that one leads to.
    has: Option<String>,
    /// Whether one leads to a channel that `shared move` can take them to,
    /// as far as is known before its seal is opened.
    moves: bool,
    /// Whether one is for them, though this device cannot move by it.
    for_them: bool,
}

impl WayOn {
    /// A move with `shared move`, and nothing else.
    #[cfg(test)]
    pub(crate) fn a_move() -> Self {
        Self {
            has: None,
            moves: true,
            for_them: true,
        }
    }

    /// How they leave the old channel `name`.
    fn line(&self, name: &str) -> String {
        let word = crate::shared_routes::shell_word(name);
        match (&self.has, self.moves) {
            (Some(new), false) => format!(
                "You have the new channel, as {}. To leave the old one, run cordelia shared drop \
                 {word}. Then subscribe your agent to the new one.",
                sharing::quoted(new)
            ),
            // Any key that holds the channel can say that it leads into one
            // that they have, or lead to one of its own. So neither is said to
            // be the one.
            (Some(new), true) => format!(
                "The resets lead to different channels. You have one of them, as {}. Another is \
                 open to you with cordelia shared move {word}. Ask the person who reset it, by \
                 another way, which channel is theirs. Then move, or drop the old one with \
                 cordelia shared drop {word}.",
                sharing::quoted(new)
            ),
            (None, true) => format!("Move with cordelia shared move {word}."),
            (None, false) if !self.for_them => {
                format!("{ASK_FOR_IT} Then drop the old one with cordelia shared drop {word}.")
            }
            (None, false) => format!(
                "This device cannot move to the new channel. To leave the old one, run cordelia \
                 shared drop {word}. Or reset it yourself with cordelia shared reset {word}."
            ),
        }
    }

    /// The one command that leaves the old channel `name`, where there is one
    /// alone: with several, or where they ask for the new channel first, the
    /// line says what to do.
    fn command(&self, name: &str) -> Option<String> {
        let word = crate::shared_routes::shell_word(name);
        match (&self.has, self.moves) {
            (Some(_), false) => Some(format!("cordelia shared drop {word}")),
            (None, true) => Some(format!("cordelia shared move {word}")),
            (Some(_), true) | (None, false) => None,
        }
    }

    /// How they go on in the old channel `name`, and what that means.
    fn stay(&self, name: &str) -> String {
        let stay = format!(
            "cordelia shared stay {}, in a terminal",
            crate::shared_routes::shell_word(name)
        );
        match self.for_them || self.has.is_some() {
            true => format!(
                "Or stay with {stay}. If you stay, any device that the reset left out can read \
                 what you write."
            ),
            false => format!(
                "To go on in the old channel, run {stay}. A device that the reset removed can \
                 then read what you write there."
            ),
        }
    }
}

/// What a person whom a reset left out is told, before what they do then: it
/// is most often no choice of anybody's, as a removal keeps only the devices
/// that have a name.
const ASK_FOR_IT: &str = "The reset was without you. This can happen when the device that made \
                          it has no name for yours. Ask its person, or another member, to share \
                          the new channel with you.";

impl Pause {
    /// The one command that leaves the old channel `name`, where there is one
    /// alone, and where one device reset it that the person named. Any device
    /// that holds the channel can write a reset, one in someone else's hands
    /// among them, so for any other the person sees by whom first. None while
    /// this device could not read one of them: they read that first.
    pub fn command(&self, name: &str) -> Option<String> {
        self.way_on.command(name).filter(|_| self.by_one_named())
    }

    fn by_one_named(&self) -> bool {
        self.named && self.by.len() == 1 && self.unread.is_empty()
    }

    /// That the old channel `name` is paused, in a line that shows one thing.
    pub fn short(&self, name: &str) -> String {
        let what = sharing::quoted(name);
        match (self.command(name), &self.way_on.has) {
            _ if self.unread.needs_an_update => format!(
                "{what} was reset in a form that this version cannot read. {UPDATE_THIS_DEVICE}"
            ),
            _ if !self.by_one_named() => {
                format!("{what} was reset. Run cordelia status to see by whom.")
            }
            (Some(moves), None) => format!("{what} was reset. To move, run {moves}."),
            (Some(drops), Some(_)) => {
                format!("{what} was reset, and you have the new channel. Run {drops}.")
            }
            (None, _) => format!("{what} was reset. Run cordelia status to see what to do."),
        }
    }

    /// Of the resets `offers`, read in the channel `channel`, and of
    /// `unread`, which could not be; `None` where there is neither. No seal is
    /// opened.
    fn of(
        conn: &Connection,
        judging: &Judging,
        channel: &[u8; 32],
        offers: &[OfferRow],
        unread: UnreadResets,
    ) -> Result<Option<Self>, PersonError> {
        if offers.is_empty() && unread.is_empty() {
            return Ok(None);
        }
        let shown = crate::shared::shown_keys(conn, channel)?;
        let left_out: Vec<Vec<[u8; 32]>> = offers
            .iter()
            .map(|offer| judging.left_out(offer, &shown))
            .collect();
        let filings = lists::holds(conn)?.filings;
        let has = offers.iter().find_map(|offer| {
            let filed = filings
                .iter()
                .find(|(act, _)| act.item.channel == offer.new_channel);
            filed.map(|(act, _)| act.item.name.clone())
        });
        let moves = offers.iter().any(|offer| {
            judging.seals_to_the_person(offer)
                && !judging.holds.contains(&offer.new_channel)
                && !seals_removed(&judging.removed, offer)
        });
        let mut by: Vec<SaysReset> = Vec::new();
        for offer in offers {
            if !by.iter().any(|(maker, _)| *maker == offer.maker) {
                by.push((offer.maker, offer.made));
            }
        }
        let anothers = lists::anothers(conn)?;
        let named = by.iter().all(|(maker, _)| {
            judging.persons.holds(maker) || anothers.iter().any(|one| one.key == *maker)
        });
        Ok(Some(Self {
            by,
            unread,
            named,
            left_out: each_once(left_out.iter().flatten()),
            way_on: WayOn {
                has,
                moves,
                for_them: offers
                    .iter()
                    .any(|offer| judging.seals_to_the_person(offer)),
            },
        }))
    }
}

/// What pauses this device's sending in the channel of `row`, where a reset
/// does (decision 2026-10-24, rule 26): each that it read there and the
/// person did not stay after ([`Judging::is_a_reset`]), and each that it saw
/// there and could not read ([`unread`]). None in a channel that is not held.
pub fn pause_of(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<Option<Pause>, PersonError> {
    if row.state != State::Held {
        return Ok(None);
    }
    let mut offers = st(rows::offers_in(conn, &row.channel))?;
    offers.retain(|offer| !offer.stayed);
    if offers.is_empty() && !unread::any(conn)? {
        return Ok(None);
    }
    let Some(judging) = Judging::of(conn, &identity.public_key(), None)? else {
        return Ok(None);
    };
    offers.retain(|offer| judging.is_a_reset(offer));
    let unread = unread::that_pause(conn, &judging, &row.channel)?;
    Pause::of(conn, &judging, &row.channel, &offers, unread)
}

/// What is said of the channel `name`, which `pause` pauses: who reset it,
/// that nothing is sent there, how the person leaves it, and how they stay.
pub(crate) fn paused_line(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    pause: &Pause,
    name: &str,
) -> Result<String, PersonError> {
    let what = sharing::quoted(name);
    let not_read = unread_said(conn, held, own, &pause.unread, &what, a_few)?;
    if pause.by.is_empty() {
        return Ok(format!(
            "{not_read} This device sends nothing more there. {} To leave the channel, run \
             cordelia shared drop {}. {}",
            what_reads_it(&pause.unread),
            crate::shared_routes::shell_word(name),
            pause.way_on.stay(name)
        ));
    }
    let mut line = format!(
        "{}{}. Your devices send nothing more there. {} {}",
        who_reset(conn, held, own, &pause.by, &what, a_few)?,
        without(pause.left_out.len()),
        pause.way_on.line(name),
        pause.way_on.stay(name)
    );
    if !pause.unread.is_empty() {
        line.push_str(&format!(
            " There is another reset. {not_read} {}",
            what_reads_it(&pause.unread)
        ));
    }
    Ok(line)
}

/// The next step where a later version wrote what this one cannot read
/// (decision 2026-12-24 (no clean break)).
pub(crate) const UPDATE_THIS_DEVICE: &str = "Update Cordelia on this device.";

/// What is said of the resets `unread` of the channel named as `what`, which
/// this device could not read (decision 2026-12-24 (no clean break), rule 6):
/// who wrote them, as [`who_reset`] says it of those that it read, but for
/// when, which only a reader knows. Nothing where there is none.
fn unread_said(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    unread: &UnreadResets,
    what: &str,
    named: fn(&[String]) -> String,
) -> Result<String, PersonError> {
    let mut each = Vec::new();
    for maker in &unread.by {
        each.push(form_to_decide(conn, held, own, maker)?);
    }
    let which = match unread.needs_an_update {
        true => "this version cannot read",
        false => "an earlier version on this device could not read",
    };
    Ok(match &each[..] {
        [] => String::new(),
        [one] => format!("{one} reset {what} in a form that {which}."),
        several => format!(
            "{} devices say that they reset {what}, in a form that {which}: {}.",
            several.len(),
            named(several)
        ),
    })
}

/// What has the resets `unread` read, and what to do where that does not: no
/// update may read it, and no relay may have it any more.
fn what_reads_it(unread: &UnreadResets) -> &'static str {
    match unread.needs_an_update {
        true => {
            "Update Cordelia on this device. If that does not change this, ask whoever made the \
             reset."
        }
        false => {
            "This device asks its relays for it again. If that does not change this, ask whoever \
             made the reset."
        }
    }
}

/// Each of `keys` once, in the order it first comes.
fn each_once<'a>(keys: impl Iterator<Item = &'a [u8; 32]>) -> Vec<[u8; 32]> {
    let mut once: Vec<[u8; 32]> = Vec::new();
    for key in keys {
        if !once.contains(key) {
            once.push(*key);
        }
    }
    once
}

/// Who reset a channel, named as `what`, by the offers of `by`: the one
/// device that says so, or those that do, since this device cannot check
/// which of several did (decision 2026-10-10 §7, amended 23 December). `named`
/// names them: every one in a prompt, whose yes rests on it
/// ([`crate::look::joined`]), and [`a_few`] in a line that a program reads,
/// since a key left out can write offers under many keys.
pub(crate) fn who_reset(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    by: &[SaysReset],
    what: &str,
    named: fn(&[String]) -> String,
) -> Result<String, PersonError> {
    let mut each = Vec::new();
    for (maker, made) in by {
        let on = date_of(i64::try_from(*made).unwrap_or(i64::MAX));
        each.push((form_to_decide(conn, held, own, maker)?, on));
    }
    Ok(match &each[..] {
        [(one, on)] => format!("{one} reset {what} on {on}"),
        several => {
            let several: Vec<String> = several
                .iter()
                .map(|(one, on)| format!("{one} on {on}"))
                .collect();
            format!(
                "{} devices say that they reset {what}: {}",
                several.len(),
                named(&several)
            )
        }
    })
}

/// Whom an offer leaves out, said after who wrote it: how many of the keys
/// that this device shows, and nothing where it shows none of them. It can
/// leave out one that this device does not know, so that is never said to be
/// nobody.
pub(crate) fn without(left_out: usize) -> String {
    match left_out {
        0 => String::new(),
        n => format!(", without {}", sharing::counted(n as u64, "device")),
    }
}

/// The first few of `things` by name, then how many more
/// ([`crate::look::named_few`]).
pub(crate) fn a_few(things: &[String]) -> String {
    crate::look::named_few(things, things.len(), "", "devices")
}

/// The keys whose messages this device shows nothing of in the channel of
/// `row`, though it shows the keys (the review of #281, medium 1): while
/// offers pause it there, the keys any of them leaves out (two removals
/// by two people leave out two devices: the review of #282, medium 2); in a channel
/// it moved from, each key that wrote there that an offer into the channel
/// it moved to leaves out, but the person's own devices. Of those offers
/// the ones by who holds that channel count ([`by_who_holds_it`]), and
/// until this device has read one of them, each does: so an offer that a
/// key left out writes brings its own messages back only where it is given
/// the new channel and writes there, and then until the record there of a
/// maker that leaves it out is read (decision 2026-10-10 §7, amended 23
/// December). What a key sent before the offer that leaves it out is hidden
/// too: the store does not say which of its messages came after it. `shared
/// stay` ends a pause, and brings them back.
pub fn hidden_by_an_offer(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
) -> Result<Vec<[u8; 32]>, PersonError> {
    match row.state {
        State::Held => Ok(pause_of(conn, identity, row)?
            .map(|pause| pause.left_out)
            .unwrap_or_default()),
        State::Moved => {
            let own = identity.public_key();
            let persons = the_persons(&crate::person::who_counts(conn)?, &own);
            let offers = st(rows::offers_in(conn, &row.channel))?;
            let mut moved_to = None;
            for offer in &offers {
                moved_to = st(kept::channel(conn, &offer.new_channel))?
                    .filter(|new| new.came == kept::Came::Moved(row.channel));
                if moved_to.is_some() {
                    break;
                }
            }
            let Some(new) = moved_to else {
                return Ok(Vec::new());
            };
            let mut counted = by_who_holds_it(conn, &own, &row.channel, &new)?;
            if counted.is_empty() {
                counted = offers;
                counted.retain(|offer| offer.new_channel == new.channel);
            }
            let sealed: Vec<Holders> = counted
                .iter()
                .map(|offer| offer.sealed_to.iter().collect())
                .collect();
            Ok(st(kept::index_signers(conn, row.id))?
                .into_iter()
                .filter(|key| !persons.holds(key) && sealed.iter().any(|to| !to.holds(key)))
                .collect())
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

// ── A reset that no relay stored ─────────────────────────────────────

/// A reset that this device made and that nobody else read (decision
/// 2026-10-24 (removal), rule 23, amended 23 December): no relay of the old
/// channel's card holds its offer. A relay that holds as much in that channel
/// as it takes for one stores nothing of a device that never wrote there. The
/// pass pushes the offer again, each time, until each relay holds it, or for
/// `SHARED_OFFER_DELIVERED_SECS`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NotRead {
    /// The old channel, where the others go on.
    pub channel: [u8; 32],
    /// The person's name for it.
    name: String,
    /// Whether a removal made it.
    at_removal: bool,
    /// Each relay of its card that refused the offer, as a person reads it;
    /// none where no relay has answered yet.
    pub refused_by: Vec<String>,
    /// The relays of its card that may still answer: those that did not refuse
    /// it.
    not_answered: Vec<[u8; 32]>,
}

impl NotRead {
    /// Whether a relay of `connected` may still answer the first push of it:
    /// where one refused it, another can store it.
    pub fn waits_for(&self, connected: &[[u8; 32]]) -> bool {
        let mut left = self.not_answered.iter();
        left.any(|relay| connected.contains(relay))
    }

    /// What a relay's refusal means, and what the person does then: a member
    /// whose device wrote in the old channel before has a record there, and
    /// writes its offer over it at no more room. Where no relay answered yet,
    /// that none has it.
    fn says(&self) -> String {
        let days = DELIVERING_SECS / 86_400;
        let has = match self.refused_by.len() {
            0 => {
                return format!(
                    "No relay has the reset yet. Until one does, the other people go on in the \
                     old channel. While it is on, this device goes on trying for {days} days."
                );
            }
            1 => "has",
            _ => "have",
        };
        let took_out = match self.at_removal {
            true => "removed",
            false => "left out",
        };
        format!(
            "{} {has} no room for the reset, and did not store it. The other people in the \
             channel did not read it. They still write in the old one, where each device that you \
             {took_out} can read. Ask one of them to reset it too, with cordelia shared reset, \
             without those devices. Ask them to share the new channel with you. While it is on, \
             this device goes on trying for {days} days.",
            crate::kem::and(&self.refused_by),
        )
    }

    /// The status's line of it, by the person's name for the channel.
    pub fn line(&self) -> String {
        format!("{}: {}", sharing::quoted(&self.name), self.says())
    }

    /// The same, short, for a line that shows one thing.
    pub fn short(&self) -> String {
        format!(
            "the other people in {} did not read your reset. Run cordelia status.",
            sharing::quoted(&self.name)
        )
    }
}

/// Each reset that this device made, whose offer waits, that nobody else read
/// as far as it knows (see [`NotRead`]), with the relays that refused it at the
/// latest push, `refused`. **One relay that holds the offer is enough:** each
/// member has every relay of the card among its own, or could not have taken
/// the channel (decision 2026-10-10 §8.2), and reads the channel at each. And
/// none is said where nobody else wrote in the old channel, or where a member
/// who stays has reset it without those that this device left out. One that
/// keeps nobody is said too: a device that a reset leaves out stops by it as
/// any other, and goes on where it read none. No reset of theirs ends what is
/// said then, as this device cannot tell a member from a device that the
/// removed one made up.
pub fn resets_not_read(
    conn: &Connection,
    own: &[u8; 32],
    own_relays: &[OwnRelay],
    refused: &crate::state::OffersRefused,
) -> Result<Vec<NotRead>, PersonError> {
    let mut found = Vec::new();
    let (Some(held), Some(judging)) = (held(conn)?, Judging::of(conn, own, None)?) else {
        return Ok(found);
    };
    let devices = own_devices(conn, &held)?;
    let anew = anew_name(own)?;
    for made in st(rows::made_all(conn))? {
        let Some(row) = st(kept::channel(conn, &made.channel))? else {
            continue;
        };
        if !delivering(conn, &row)? {
            continue;
        }
        let card = card_of(&row)?;
        let slot = slot_id(&derive::slot_key(&card.secret()?)?, &anew);
        let relays = card.relays().keys().to_vec();
        let mut stored = false;
        for relay in &relays {
            let answered = st(pass_rows::answer(conn, row.id, relay, &slot))?;
            stored |=
                answered.is_some_and(|(rev, is)| rev >= made.rev && is == pass_rows::Answer::Holds);
        }
        if stored {
            continue;
        }
        let mine = st(rows::offer_from(conn, &made.channel, own))?
            .filter(|mine| mine.new_channel == made.new_channel);
        if let Some(mine) = &mine {
            let wrote = wrote_in(conn, &row)?;
            let mut there = wrote.iter().chain(&mine.sealed_to);
            if there.all(|key| devices.holds(key) || judging.removed.holds(key)) {
                continue;
            }
            let shown = crate::shared::shown_keys(conn, &made.channel)?;
            let out: Holders = judging.left_out(mine, &shown).iter().collect();
            let stays: Holders = mine.sealed_to.iter().collect();
            let theirs = st(rows::offers_in(conn, &made.channel))?;
            if theirs.iter().any(|theirs| {
                judging.is_a_reset(theirs)
                    && stays.holds(&theirs.maker)
                    && !seals_removed(&judging.removed, theirs)
                    && !seals_removed(&out, theirs)
            }) {
                continue;
            }
        }
        let (refused, not_answered): (Vec<_>, Vec<_>) = relays.into_iter().partition(|relay| {
            let at = refused.get(&(made.channel, *relay));
            at.is_some_and(|rev| *rev >= made.rev)
        });
        found.push(NotRead {
            channel: made.channel,
            name: row.name.clone(),
            at_removal: made.at_removal,
            refused_by: refused
                .iter()
                .map(|relay| relay_shown(own_relays, relay))
                .collect(),
            not_answered,
        });
    }
    Ok(found)
}

/// What `cordelia shared reset` says of the offer that it wrote in the old
/// channel, after the new one's words: where no relay stored it, that nobody
/// read it.
pub fn offer_made_line(not_read: Option<&NotRead>) -> String {
    match not_read {
        Some(not_read) => not_read.says(),
        None => "The offer to move is in the old channel, for the devices that stay.".into(),
    }
}

/// The reset of the channel `channel` that this device just made, where no
/// relay stored its offer. It waits until each relay of the card that the node
/// is connected to has answered, or one has stored it,
/// `SHARED_OFFER_ANSWER_WAIT_SECS` at most.
pub async fn not_read_once_answered(
    state: &crate::state::AppState,
    channel: &[u8; 32],
) -> Result<Option<NotRead>, PersonError> {
    use std::time::{Duration, Instant};
    let deadline = Instant::now() + Duration::from_secs(SHARED_OFFER_ANSWER_WAIT_SECS);
    loop {
        let not_read = resets_not_read_now(state)?
            .into_iter()
            .find(|one| one.channel == *channel);
        let Some(not_read) = not_read else {
            return Ok(None);
        };
        let waits = state.networked && not_read.waits_for(&sharing::connected_relays(state));
        if !waits || Instant::now() >= deadline {
            return Ok(Some(not_read));
        }
        tokio::time::sleep(Duration::from_millis(250)).await;
    }
}

/// [`resets_not_read`], as the node knows its relays and what they refused
/// now.
pub fn resets_not_read_now(state: &crate::state::AppState) -> Result<Vec<NotRead>, PersonError> {
    let own_relays = sharing::own_relays(state);
    let refused = state.own_channels.shared_said().offers_refused;
    let conn = state.db.lock().unwrap_or_else(|e| e.into_inner());
    let _one = one_read(&conn);
    resets_not_read(&conn, &state.identity.public_key(), &own_relays, &refused)
}

// ── A removal ────────────────────────────────────────────────────────

/// This device applied, at `now`, a statement that removes `removed`, the
/// keys that the one before did not (decision 2026-10-24, rule 23): every
/// shared channel it holds is not yet clean, since every device of the
/// person held every one. And no list keeps a channel that a device which
/// counts no more moved the person to, so the resets that follow go by none
/// ([`crate::following::end_ties`]). In the transaction that applies it.
pub(crate) fn removal_applied(
    conn: &Connection,
    removed: &[[u8; 32]],
    now: i64,
) -> Result<(), PersonError> {
    note_taken_out_of(conn, removed)?;
    for row in st(kept::channels(conn))? {
        if matches!(row.state, State::Held | State::NotInForce) {
            st(rows::not_clean(conn, &row.channel, now, false))?;
        }
    }
    // What it kept of the channels it first held goes: the test of a
    // channel made clears no mark set now (decision 2026-10-24 (removal),
    // rule 25, amended 13 November).
    crate::shared::forget_first_held(conn)?;
    crate::following::end_ties(conn)?;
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

/// A channel that a removed device took the person's devices out of, by a
/// drop or a move, where another person's device wrote (decision 2026-10-24
/// (removal), rule 23, amended 23 December).
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
struct TakenOutOf {
    channel: String,
    name: String,
    /// The removed device.
    by: String,
    /// Whether it dropped the channel, or moved them to another.
    how: TakenOut,
    /// Each other person's device that wrote there, the one this device
    /// first held an entry of first, [`NAMED_LEFT_THERE`] at most.
    wrote: Vec<String>,
    /// How many more wrote there.
    more: usize,
}

/// How a removed device took the person's devices out of a channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
enum TakenOut {
    Dropped,
    /// It reset the channel itself, by its own offer there.
    Reset,
    /// It moved them, and this device does not know who made the channel
    /// that it moved them to. A device that follows a move by the person's
    /// lists reads nothing more in the old channel, so it can have read no
    /// offer there; or it read one of a device that the person never named,
    /// which can be the removed device's own.
    Moved,
}

/// How `maker`, by its drop, took the person's devices out of the channel of
/// `row`: `None` where it only followed the reset of a member whom the person
/// named, or of another device of theirs, as a person asks of any device.
/// Nobody was taken out of it then: each of the others moves by that same
/// reset, and one whom it left out was left out on purpose (decision
/// 2026-10-24 (removal), rule 23, amended 23 December).
fn how_taken_out(
    conn: &Connection,
    row: &Channel,
    maker: &[u8; 32],
) -> Result<Option<TakenOut>, PersonError> {
    if row.state != State::Moved {
        return Ok(Some(TakenOut::Dropped));
    }
    let mut led_there = Vec::new();
    for offer in st(rows::offers_in(conn, &row.channel))? {
        let to = st(kept::channel(conn, &offer.new_channel))?;
        if to.is_some_and(|to| to.came == kept::Came::Moved(row.channel)) {
            led_there.push(offer.maker);
        }
    }
    if led_there.contains(maker) {
        return Ok(Some(TakenOut::Reset));
    }
    let counting = crate::person::who_counts(conn)?;
    let named = lists::anothers(conn)?;
    let a_member = led_there
        .iter()
        .any(|key| counting.counts(key) || named.iter().any(|one| one.key == *key));
    Ok((!a_member).then_some(TakenOut::Moved))
}

/// How many devices of other people a line or a list of them names, before
/// it says how many more: a key that a removed device made can write in a
/// channel too, under any number of keys. The first to write there come
/// first, which no later key can change.
const NAMED_LEFT_THERE: usize = 16;

/// Note each channel that a key of `removed` took the person's devices out
/// of, by the drops of the list this device last wrote, read before that
/// list is worked out again. The removal resets none of them: the seed of
/// one dropped is gone from this device, and the person's devices have left
/// one moved from. So the person is told of each ([`notices`]). The latest
/// 64 are kept, as a list keeps drops.
///
/// A device that follows no phrase yet comes to know of removals too, from
/// the hand-over it is given (`cordelia accept`): it holds no list, and
/// notes nothing.
fn note_taken_out_of(conn: &Connection, removed: &[[u8; 32]]) -> Result<(), PersonError> {
    let mut drops = lists::holds(conn)?.drops;
    drops.retain(|(act, _)| removed.contains(&act.maker));
    if drops.is_empty() {
        return Ok(());
    }
    let mut kept = taken_out_of(conn)?;
    let before = kept.len();
    let not_others = own_or_removed(conn, removed)?;
    let rows = st(kept::channels(conn))?;
    for (act, _) in drops {
        let from = act.item.channel;
        let channel = hex::encode(from);
        let Some(row) = rows.iter().find(|row| row.channel == from) else {
            continue;
        };
        if kept.iter().any(|one| one.channel == channel) {
            continue;
        }
        let mut wrote = wrote_in(conn, row)?;
        wrote.retain(|key| !not_others.holds(key));
        let Some(how) = how_taken_out(conn, row, &act.maker)?.filter(|_| !wrote.is_empty()) else {
            continue;
        };
        kept.push(TakenOutOf {
            channel,
            name: row.name.clone(),
            by: hex::encode(act.maker),
            how,
            more: wrote.len().saturating_sub(NAMED_LEFT_THERE),
            wrote: wrote
                .iter()
                .take(NAMED_LEFT_THERE)
                .map(hex::encode)
                .collect(),
        });
    }
    if kept.len() == before {
        return Ok(());
    }
    let past = kept.len().saturating_sub(SHARED_MAX_DROPPED);
    let written = serde_json::to_string(&kept[past..])
        .map_err(|e| PersonError::Held(format!("the channels taken out of: {e}")))?;
    meta::set(conn, meta::SHARED_TAKEN_OUT_OF, &written)?;
    Ok(())
}

/// Each device of the person's, one that they removed at any time or that
/// `removed` removes now among them: none is another person's, and a channel
/// is shared with none of them.
fn own_or_removed(conn: &Connection, removed: &[[u8; 32]]) -> Result<Holders, PersonError> {
    let mut keys = crate::person::who_counts(conn)?.devices_held();
    if let Some(held) = held(conn)? {
        for key in crate::person::removed_known(conn, &held.statement.statement)?.keys() {
            keys.add(key);
        }
    }
    for key in removed {
        keys.add(key);
    }
    Ok(keys)
}

fn taken_out_of(conn: &Connection) -> Result<Vec<TakenOutOf>, PersonError> {
    Ok(meta::get(conn, meta::SHARED_TAKEN_OUT_OF)?
        .and_then(|kept| serde_json::from_str(&kept).ok())
        .unwrap_or_default())
}

fn key_of_hex(hex: &str) -> Option<[u8; 32]> {
    <[u8; 32]>::try_from(hex::decode(hex).ok()?).ok()
}

/// Who is still in the channel `channel` that `one` names, as this device
/// knows: each device noted that has written in no channel that the person
/// holds or held after it, along the moves. `None` where nobody is, or where
/// this device holds the channel again: the person can reset it then, and is
/// told so.
fn still_there(
    conn: &Connection,
    channel: &[u8; 32],
    one: &TakenOutOf,
) -> Result<Option<Vec<[u8; 32]>>, PersonError> {
    let rows = st(kept::channels(conn))?;
    let holds = |row: &&Channel| matches!(row.state, State::Held | State::NotInForce);
    if rows.iter().filter(holds).any(|row| row.channel == *channel) {
        return Ok(None);
    }
    let mut moved: Vec<[u8; 32]> = Vec::new();
    for row in rows.iter().filter(holds) {
        let back = crate::following::back_along_moves(conn, &row.channel)?;
        let Some(at) = back.iter().position(|earlier| earlier == channel) else {
            continue;
        };
        for later in rows.iter().filter(|row| back[..at].contains(&row.channel)) {
            moved.extend(wrote_in(conn, later)?);
        }
    }
    let not_others = own_or_removed(conn, &[])?;
    let mut there: Vec<[u8; 32]> = one.wrote.iter().filter_map(|key| key_of_hex(key)).collect();
    there.retain(|key| !moved.contains(key) && !not_others.holds(key));
    Ok((one.more > 0 || !there.is_empty()).then_some(there))
}

/// Another person's device, by its words and the name that a device of the
/// person's that still counts gave it, if one did.
fn anothers_form(conn: &Connection, key: &[u8; 32]) -> Result<String, PersonError> {
    let name = sharing::name_that_counts(conn, key)?;
    Ok(format!("({}) {name}", six_words(key)))
}

/// What is said of a channel, by its `name` and its `words`, that the removed
/// device `device`, named as [`crate::look::named_device`] names one, took the
/// person's devices out of ([`note_taken_out_of`]), as `how` says: who is
/// still there ([`still_there`]), `named` of `total`, whose writing it reads,
/// or that this device does not know; and what ends that, which no device of
/// the person's can do alone. It never says to share with all of them: one
/// may have been left out on purpose, by a reset that the removed device made
/// for the person. And where this device cannot tell who made the reset, it
/// says so first, with what to do if a member did: nothing.
///
/// **They come by `cordelia accept`, and not by `cordelia shared move`.** In
/// the channel they are in, the one offer that they may read is the removed
/// device's: it leads to the channel that it made, which it reads.
fn taken_out_of_line(
    device: &str,
    name: &str,
    how: TakenOut,
    words: &str,
    named: &[String],
    total: usize,
) -> String {
    let shown = crate::messages::cleaned(name);
    let there = match total {
        0 => "It can still read what people write there. This device does not know who is still \
              there."
            .to_string(),
        _ => format!(
            "It can still read what these devices of other people write there: {}.",
            crate::look::named_few(named, total, "one device", "devices")
        ),
    };
    let share_it = format!(
        "Share the new channel with each that belongs in it. Run cordelia share {} <device ID>. \
         They then run cordelia accept, as that command says. They must not run cordelia shared \
         move: it leads to the channel that the removed device made. If you left one of them out \
         on purpose, do not share it with them",
        crate::shared_routes::shell_word(name)
    );
    let (did, ends) = match (how, total) {
        (TakenOut::Reset, _) => ("moved your devices out of", share_it),
        (TakenOut::Moved, _) => (
            "moved your devices on from",
            format!(
                "This device does not know who reset it. If a member did, do nothing: each \
                 device that stays moves by that reset. If the removed device did, do this. \
                 {share_it}"
            ),
        ),
        (TakenOut::Dropped, 0) => (
            "dropped",
            "Ask a member to reset it without that device, and to share the new channel with you"
                .to_string(),
        ),
        (TakenOut::Dropped, _) => (
            "dropped",
            "Ask one of them to reset it without that device, and to share the new channel with \
             you"
            .to_string(),
        ),
    };
    format!("{device}, which you removed, {did} \"{shown}\" (channel {words}). {there} {ends}")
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
/// - **A channel that follows a repository,** where it is the own channel
///   of one that this device follows, which the person's yes there named
///   (decision 2026-11-06 (joining), rule 2.8; [`followed`]): each key the
///   list names, but those its channel line or this device's own makings
///   anew left out before.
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
    let followed = followed(conn, own, row)?;
    staying_by(conn, held, own, row, own_devices, &followed)
}

/// [`staying_with_no_question`], where the channel of `row` follows the
/// list of `followed`, or none.
fn staying_by(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    row: &Channel,
    own_devices: bool,
    followed: &Followed,
) -> Result<Staying, PersonError> {
    let listed = listing_of(conn, held, own, row)?;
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
    // Nor does one stay that a reset read there left out (rule 26), or that
    // one which this device could not read can have left out.
    let left_before = followed.left_out_before(conn, own, &row.channel, &listed.asked)?;
    for key in &left_before {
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
    let line = new_line_of(conn, held, followed, &removing, &left_before, &stay)?;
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
    // A device that a list names, and that never wrote there, may use none
    // of the channel's relays: its ML-KEM key is asked for at no other (rule
    // 7).
    format!(
        "\"{}\": {} {is} not updated, or not at the channel's relays. So the new channel is not \
         for {it}. Update {it}, or give {it} those relays. Then share the new channel with {it} \
         again.",
        crate::messages::cleaned(name),
        crate::kem::and(&devices)
    )
}

/// The line said of a channel a removal made anew (decision 2026-10-10
/// §3.5), with how many devices of other people stay, where this device
/// knows, and how many keys it left out besides the removed ones (property
/// 7). Those left out are named apart ([`left_out_lines`]).
///
/// Where no relay stored its offer, `not_read` says so in place of who moves:
/// it is reset for the person's own devices alone.
fn made_anew_line(
    name: &str,
    new: &[u8; 32],
    others: Option<usize>,
    left: LeftOut,
    not_read: Option<&NotRead>,
) -> String {
    let (reset, then) = match (not_read, others) {
        (Some(not_read), _) => ("reset on your own devices", not_read.says()),
        (None, Some(0)) => ("reset", "No device of another person stays in it.".into()),
        (None, Some(_)) => (
            "reset",
            "The people who stay move when they say yes, on a device of theirs.".into(),
        ),
        (None, None) => ("reset", String::new()),
    };
    let mut line = format!(
        "\"{}\" is {reset}. It is channel {} now. {then}",
        crate::messages::cleaned(name),
        channel_words(new)
    );
    line.truncate(line.trim_end().len());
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
    // Read before any act of these resets, which works the lists out again:
    // a subscription moves with its channel whoever made its last act.
    let agents = crate::shared_messages::in_force(conn)?;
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
        said.extend(anew_one_at_removal(conn, identity, &row, &agents, now)?);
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
/// the new one; that nobody stays whom neither the person nor a list named;
/// how many keys past the 64 it left out; and how many it could not list,
/// who are let in only by someone in it, since the person holds no card of
/// the new channel to share.
pub fn made_anew_past_a_bound_line(name: &str, new: &[u8; 32], left: LeftOut) -> String {
    let mut line = format!(
        "\"{}\" is reset without the device that you removed. It is channel {} now. It was pushed \
         off your list of {SHARED_MAX_CHANNELS} shared channels. So your devices have neither it nor \
         the new channel. Ask someone in it to share the new channel with you. It keeps only the \
         devices that you named, or that the list of its repository names.",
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
/// with no key asked about (rule 24), and each agent of `agents` that
/// subscribed to it. Returns the lines said of it: that it was made anew,
/// with its new channel line, or that it could not be.
fn anew_one_at_removal(
    conn: &Connection,
    identity: &NodeIdentity,
    row: &Channel,
    agents: &[([u8; 32], String)],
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
        agents,
        now,
    );
    match made {
        Ok((new, line)) => {
            let devices = own_devices(conn, &held)?;
            let others = stay.iter().filter(|key| !devices.holds(key)).count();
            let mut said = vec![made_anew_line(&row.name, &new, Some(others), left, None)];
            if !no_new_key.is_empty() {
                said.push(left_out_with_no_new_key_line(&row.name, &no_new_key));
            }
            said.extend(line);
            if let Some(made) = st(rows::made_of_channel(conn, &row.channel))? {
                said.extend(left_out_lines(
                    conn, &held, &own, &row.name, &made, &stay, true,
                )?);
            }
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
        let agents = crate::shared_messages::in_force(conn)?;
        in_one(conn, || {
            anew_one_at_removal(conn, identity, &row, &agents, now)
        })?;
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
        // One that a reset pauses waits for its person, and for nothing else
        // (decision 2026-10-24 (removal), rule 26).
        if pause_of(conn, identity, &row)?.is_some() {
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
        // Nor while a list kept from before that names it waits for the
        // person's yes: the reset would leave out the keys that list names
        // (decision 2026-11-06 (joining), rule 2.8). The status says it
        // there.
        if crate::following::waits_for_a_yes(conn, &row.channel)? {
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
    let agents = crate::shared_messages::in_force(conn)?;
    match make_anew_of(
        conn, identity, &filing, row, relays, &stay, None, &line, &agents, now,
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
///   of it, into the row's new channel, seals to no key it knows is
///   removed. `shared reset`, and the reset after the switch, seal to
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
                if offer.new_channel != made.new_channel || seals_removed(&removed, &offer) {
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

/// The act that files the channel of `row` again as this device's own,
/// where this device holds it, not clean, and no list carries an act on it
/// (decision 2026-10-24 (removal), rule 23, amended 23 December). It says
/// what this device holds: the card, which the channel's ID fixes, and the
/// name, which the removed device can have given it last. `None` for any
/// other channel.
pub(crate) fn filed_again(
    conn: &Connection,
    own: &[u8; 32],
    row: &Channel,
    now: i64,
) -> Result<Option<Do>, PersonError> {
    if row.state != State::Held || !is_not_clean(conn, &row.channel)? {
        return Ok(None);
    }
    let acted_on = held_or_dropped(conn, Some((own, now)))?;
    if acted_on.contains(&row.channel) {
        return Ok(None);
    }
    // The channel it was moved from, where no list says so any more: the
    // removed device made that move, and it stands, as the person's devices
    // follow it.
    let moved_from = match row.came {
        kept::Came::Moved(from) if !acted_on.contains(&from) => st(kept::channel(conn, &from))?
            .filter(|old| old.state == State::Moved)
            .map(|old| old.channel),
        _ => None,
    };
    Ok(Some(Do::FileAgain {
        filing: filing_of(row)?,
        moved_from,
    }))
}

/// What a filing of the channel of `row` says of it, as this device holds
/// it.
fn filing_of(row: &Channel) -> Result<Filing, PersonError> {
    Ok(Filing {
        channel: row.channel,
        card: card_of(row)?,
        name: row.name.clone(),
        came: match row.came {
            kept::Came::Made => Came::Made,
            kept::Came::Taken(key) => Came::Taken(key),
            kept::Came::Moved(from) => Came::Moved(from),
        },
    })
}

/// Each channel that this device holds and no list files any more
/// ([`filed_again`]): `shared reset` and `shared drop` find it by its name,
/// as one that is filed.
pub(crate) fn filed_by_no_list(
    conn: &Connection,
    own: &[u8; 32],
    now: i64,
) -> Result<Vec<Filing>, PersonError> {
    let mut found = Vec::new();
    for row in st(kept::channels(conn))? {
        if let Some(Do::FileAgain { filing, .. }) = filed_again(conn, own, &row, now)? {
            found.push(filing);
        }
    }
    Ok(found)
}

/// Make the channel of `filing`, whose row is `row`, anew at `relays`, with
/// the new seed sealed to each of `stay` (§7, steps 1 to 3), in one
/// transaction: a new card; the offer written in the old channel over this
/// device's anew record; the new channel filed under the same name in the
/// old one's place, with each subscription of the old one; this device's
/// empty anew record in the new one; and the new channel line, its keys
/// after `without` those of `line`, kept (decision 2026-11-06 (joining),
/// rule 5). `agents` are the subscriptions in force, of every channel. A
/// channel that no list files any more is filed again first
/// ([`filed_again`]). Returns the new channel, and what it says of its line.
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
    agents: &[([u8; 32], String)],
    now: i64,
) -> Out<([u8; 32], Vec<String>)> {
    // On a change of an old layout the new card would be filed under a
    // secret sealed with X25519 alone (decision 2026-12-16 (post-quantum
    // seals), rule 12).
    let held = sharing::standing_to_file(conn)?;
    let agents: Vec<String> = agents
        .iter()
        .filter(|(channel, _)| *channel == row.channel)
        .map(|(_, agent)| agent.clone())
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
        let again = filed_again(conn, &identity.public_key(), row, now)?;
        let moves = Do::MoveWith {
            from: row.channel,
            to: to.clone(),
            agents: agents.clone(),
        };
        for what in again.into_iter().chain([moves]) {
            match sharing::act(conn, identity, &held, what, now) {
                Ok(()) => {}
                Err(Failed::Error(e)) => return Err(e),
                Err(Failed::Refused(refused)) => {
                    refusal = Some(refused);
                    return Err(PersonError::Held("refused, and undone".into()));
                }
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

/// What it says after a line that names keys after `without`: the line is
/// as public as the repository it goes in.
pub const LINE_IS_READ: &str = "Everyone who can read that repository sees the IDs of the devices \
                                that the line leaves out.";

/// Who a making anew leaves out, for its new channel line (decision
/// 2026-11-06 (joining), rule 5), worked out before it is made.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct NewLine {
    /// Every key it leaves out, each once, whether or not its line names it:
    /// the keys the person removed first, but those that a followed list
    /// does not name; then those a person left out, in the order listed.
    pub left_out: Vec<[u8; 32]>,
    /// The keys its line names after `without`, each once, those to name
    /// first where the line has no room for all of them. The line itself
    /// has them in the order of their bytes ([`ChannelLine::to_line`]).
    pub without: Vec<[u8; 32]>,
}

/// The list that the channel of `row` follows, as this device holds it
/// (decision 2026-11-06 (joining), rules 2.8 and 5): that of the repository
/// whose follow here has the channel as its own
/// ([`crate::following::list_of`]), whether its line names the channel yet
/// or an earlier one, whose new line is not merged. `None` where it follows
/// none here.
struct Followed {
    list: Option<crate::members::Members>,
    /// The keys left out before, which a later making anew never frees:
    /// the `without` keys of the list's channel line, then those that each
    /// reset left out back along the moves, this device's own or one that the
    /// person moved by.
    carried: Vec<[u8; 32]>,
    /// Of `carried`, those that a reset of another's left out.
    by_a_reset: Vec<[u8; 32]>,
}

impl Followed {
    /// Of the keys `asked` that a device lists in the channel `channel`, and
    /// of those the list names, each that a reset read there left out
    /// ([`left_out_by_a_reset`]), and each that one which this device could not
    /// read can have left out ([`left_out_perhaps`]).
    fn left_out_before(
        &self,
        conn: &Connection,
        own: &[u8; 32],
        channel: &[u8; 32],
        asked: &[[u8; 32]],
    ) -> Result<Vec<[u8; 32]>, PersonError> {
        let listed = self.list.iter().flat_map(|list| &list.devices);
        let known = asked.iter().copied().chain(listed.map(|device| device.key));
        let known: Vec<[u8; 32]> = known.collect();
        let mut out = left_out_by_a_reset(conn, own, channel, &known)?;
        out.extend(left_out_perhaps(conn, own, channel, &known)?);
        Ok(each_once(out.iter()))
    }
}

/// The list the channel of `row` follows ([`Followed`]). It is never found
/// back along the moves: those stand in the person's lists, which a device
/// removed later could write, and who stays at its removal comes only from
/// what it could not (decision 2026-10-24, rule 24). For the same reason a
/// channel that such a device moved the person to follows none
/// ([`crate::following::end_ties`]).
fn followed(conn: &Connection, own: &[u8; 32], row: &Channel) -> Result<Followed, PersonError> {
    let list = crate::following::list_of(conn, &row.channel)?;
    followed_by(conn, own, row, list)
}

/// [`followed`], where the channel of `row` follows `list`: or `None`, as
/// it does once a device whose move took a list's follow there counts no
/// more.
fn followed_by(
    conn: &Connection,
    own: &[u8; 32],
    row: &Channel,
    list: Option<crate::members::Members>,
) -> Result<Followed, PersonError> {
    let line = list.as_ref().and_then(|list| list.channel.as_ref());
    // Back along the moves, to the channel the list names: what each reset
    // left out on the way is carried over, one of this device's and one that
    // the person moved by. It adds to who is left out alone.
    let made = st(follows::made_lines(conn))?;
    let judging = Judging::of(conn, own, None)?;
    let mut carried: Vec<[u8; 32]> = Vec::new();
    let mut by_a_reset: Vec<[u8; 32]> = Vec::new();
    let mut channel = row.channel;
    for _ in 0..=SHARED_MAX_DROPPED {
        if line.is_some_and(|line| line.channel == channel) {
            break;
        }
        if let Some(made) = made.iter().find(|made| made.new_channel == channel) {
            carried.extend(&made.left_out);
        }
        match st(kept::channel(conn, &channel))?.map(|row| row.came) {
            Some(kept::Came::Moved(from)) => {
                if let (Some(judging), Some(old)) = (&judging, st(kept::channel(conn, &from))?) {
                    // By those who hold the channel that it led to: any key in
                    // the old one can write a reset that names it, and leave
                    // everybody out. Where this device read nothing there yet
                    // of a maker's, by each that says so, which keeps fewer.
                    let mut led_here = match st(kept::channel(conn, &channel))? {
                        Some(new) => by_who_holds_it(conn, own, &from, &new)?,
                        None => Vec::new(),
                    };
                    if led_here.is_empty() {
                        led_here = st(rows::offers_in(conn, &from))?;
                        led_here.retain(|offer| offer.new_channel == channel);
                    }
                    let there = st(kept::keys(conn, old.id))?;
                    let listed = list.iter().flat_map(|list| &list.devices);
                    let known = there.into_iter().map(|key| key.key);
                    let known: Vec<_> = known.chain(listed.map(|device| device.key)).collect();
                    by_a_reset.extend(left_out_of(judging, &led_here, &known));
                }
                channel = from;
            }
            _ => break,
        }
    }
    carried.extend(&by_a_reset);
    if let Some(line) = line {
        carried.splice(0..0, line.without.iter().copied());
    }
    Ok(Followed {
        list,
        carried,
        by_a_reset,
    })
}

/// Every key the person removed that this device knows
/// ([`crate::person::removed_known`]), the one it came to know of last
/// first.
fn removed_newest_first(conn: &Connection, held: &Held) -> Result<Vec<[u8; 32]>, PersonError> {
    let seen: std::collections::HashMap<[u8; 32], i64> =
        st(cordelia_storage::person::removed_keys_seen(conn))?
            .into_iter()
            .collect();
    let mut removed: Vec<[u8; 32]> = crate::person::removed_known(conn, &held.statement.statement)?
        .keys()
        .copied()
        .collect();
    removed.sort_by_key(|key| std::cmp::Reverse(seen.get(key).copied()));
    Ok(removed)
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
/// - **No removed key is passed over as one that never held the channel,**
///   though the line is as public as the repository it goes in (amended 23
///   December). This device cannot tell: one that was off at the removal
///   first holds the channel after it, and a list may have let the removed
///   key in. A key that is not named, and that the list still names, is
///   handed the new channel.
/// - **Carried over,** and named after `without` too: the keys of
///   [`Followed::carried`] that the list still names, or each, where no
///   list does, so that a later making anew never frees a key left out
///   before. What another device's making anew left out cannot be known
///   here (§10, the known limit).
/// - **Where the line has no room for all** ([`keep_line`]), it names the
///   keys removed now first, then every other key the person removed, the
///   newest first, then those left out now, and then those carried over: a
///   removal comes before anyone left out by hand. The cost: once the person
///   has removed more than about a hundred devices, somebody left out now
///   can fall off the line, and it says how many it does not name.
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
    let removed = removed_newest_first(conn, held)?;
    let stay: Holders = stay.iter().collect();
    let mut left_out: Holders = removing.iter().collect();
    for key in removed.iter().filter(|key| named(key)) {
        left_out.add(key);
    }
    // In this order the line names them, as far as it has room.
    let mut without = left_out.clone();
    // Every key a person left out is kept, whether or not the list names
    // it: the status compares it with the list as it comes to be.
    for key in chosen.iter().filter(|key| !stay.holds(key)) {
        left_out.add(key);
        if named(key) {
            without.add(key);
        }
    }
    for key in carried.iter().filter(|key| named(key) && !stay.holds(key)) {
        without.add(key);
    }
    Ok(NewLine {
        left_out: left_out.keys().copied().collect(),
        without: without.keys().copied().collect(),
    })
}

/// The new channel line of a making anew of the channel `old` into `card`,
/// its keys after `without` those of `line` (decision 2026-11-06 (joining),
/// rule 5), kept with the keys it left out, for the status to show: in the
/// write that made it, after its row ([`rows::made`]). A line is at most
/// `MEMBERS_LINE_MAX_BYTES`, so that the list it is put in has room for its
/// devices' lines: the keys past that are not named, as keys that cannot be
/// named are not, and it says so. A line that would not read back, as of a
/// card whose relays a list cannot name, is not said, and nothing is kept:
/// no list could name its channel. Returns the lines it says.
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
        if length + word + count > MEMBERS_LINE_MAX_BYTES {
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

/// The lines a making anew says of its new channel line, where it has one:
/// where to put it, the line, who reads the keys it names, and how many
/// keys left out a cut line does not name.
fn line_said(line: Option<String>, cut: u64) -> Vec<String> {
    line_said_as(PUT_THE_LINE.to_string(), line, cut, &mut false)
}

/// [`line_said`], where `put` says where to put the line, and `said_who`
/// whether who reads the keys was said already, of a line before it: it is
/// said once.
fn line_said_as(put: String, line: Option<String>, cut: u64, said_who: &mut bool) -> Vec<String> {
    let Some(line) = line else {
        return Vec::new();
    };
    let names_a_device = !line.ends_with(" without 0");
    let mut said = vec![put, line];
    if names_a_device && !std::mem::replace(said_who, true) {
        said.push(LINE_IS_READ.to_string());
    }
    if cut > 0 {
        said.push(format!(
            "The line is cut. It does not name {} that the reset leaves out. If the list names \
             one of them, delete its line.",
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
    /// Of `asked`, the keys that a reset read there left out.
    pub left_out_before: Vec<[u8; 32]>,
    /// Of `asked`, the keys that a reset which this device could not read
    /// there can have left out (decision 2026-12-24 (no clean break), rule 6).
    pub left_out_perhaps: Vec<[u8; 32]>,
    /// The keys listed as left out because the person removed them.
    pub removed: usize,
    /// How many rows the table let go, left out and counted.
    pub let_go: u64,
}

/// What `shared anew` says once it has listed every key (§7).
pub const LABEL_FIRST: &str = "The devices that you named come first. Name the devices that you \
                               know with cordelia label before you go on. Then out for the rest \
                               leaves out only devices that you do not know. Compare the device \
                               ID of each one that you keep with the one that its person reads \
                               to you.";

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
    // Those that the person named first, as [`LABEL_FIRST`] says: a name
    // that a removed device gave is none of theirs.
    let named: Vec<[u8; 32]> = lists::anothers(conn)?
        .into_iter()
        .map(|one| one.key)
        .collect();
    ordered.sort_by_key(|key| !named.contains(&key.key));

    // The keys the offer that made this channel sealed to and that have
    // not written here yet (§7, "not moved yet"): no table row holds them,
    // so without this a making anew before they moved left them out
    // unasked (#291). Each is asked about like any other key.
    // A channel past its bound lists its table alone (§7).
    let mut not_moved = match row.state {
        State::NotInForce => Vec::new(),
        _ => not_moved_yet(conn, own, &row.channel)?,
    };
    not_moved
        .retain(|key| !listing.own_devices.holds(key) && !table.iter().any(|row| row.key == *key));
    let mut known: Vec<[u8; 32]> = table.iter().map(|key| key.key).collect();
    known.extend(&not_moved);
    let left_before = left_out_by_a_reset(conn, own, &row.channel, &known)?;

    let shown_name = crate::messages::cleaned(&row.name);
    listing.lines.push(format!(
        "Each device that this device knows in \"{shown_name}\":"
    ));
    for key in listing.own_devices.keys() {
        listing.lines.push(format!(
            "  {}: stays, because it is your own device",
            form_to_decide(conn, held, own, key)?
        ));
    }
    for key in ordered {
        if listing.own_devices.holds(&key.key) {
            continue;
        }
        let form = form_to_decide(conn, held, own, &key.key)?;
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
        let wrote = format!(
            "{first}{last}, {entries}, device ID {}",
            encode_public_key(&key.key)?
        );
        listing.lines.push(match left_before.contains(&key.key) {
            false => format!("  {form}: {wrote}"),
            true => format!("  {form}: {A_RESET_LEFT_IT_OUT} {}", with_a_capital(&wrote)),
        });
        listing.asked.push(key.key);
    }
    if !not_moved.is_empty() {
        listing.lines.push(format!(
            "The last reset of \"{shown_name}\" was for these devices. They did not move here yet:"
        ));
        for key in not_moved {
            let form = form_to_decide(conn, held, own, &key)?;
            if removed.holds(&key) {
                listing
                    .lines
                    .push(format!("  {form}: left out, because you removed it"));
                listing.removed += 1;
                continue;
            }
            let id = encode_public_key(&key)?;
            listing.lines.push(match left_before.contains(&key) {
                false => format!("  {form}, device ID {id}"),
                true => format!("  {form}: {A_RESET_LEFT_IT_OUT} Device ID {id}"),
            });
            listing.asked.push(key);
            listing.not_moved.push(key);
        }
    }
    let of_a_reset = |key: &&[u8; 32]| left_before.contains(key);
    listing.left_out_before = listing.asked.iter().filter(of_a_reset).copied().collect();
    listing.left_out_perhaps = left_out_perhaps(conn, own, &row.channel, &listing.asked)?;
    if !listing.left_out_perhaps.is_empty() {
        listing.lines.push(A_RESET_NOT_READ.into());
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
    let followed = followed(conn, &own, &row)?;
    // Those that the person left out, and those of the list that a reset did
    // and that wrote nothing here, so that nobody asked about them.
    let mut chosen = listing.asked.clone();
    chosen.extend(followed.left_out_before(conn, &own, &row.channel, &[])?);
    let line = new_line_of(conn, &held, &followed, &[], &chosen, &stay)?;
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
            devices.push(form_to_decide(conn, &held, &own, key)?);
        }
        return refused(sharing::NO_NEW_KEY, crate::kem::no_new_keys(&devices));
    }
    let agents = crate::shared_messages::in_force(conn)?;
    let (new, line) = make_anew_of(
        conn, identity, &of.filing, &row, relays, &of.stay, None, &of.line, &agents, now,
    )?;
    let at: Vec<String> = of
        .relays
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    let mut lines = vec![format!(
        "Reset \"{}\". It is channel {} now, at {}.",
        crate::messages::cleaned(&of.filing.name),
        channel_words(&new),
        at.join(" and ")
    )];
    lines.extend(line);
    lines.extend(listed_and_not_kept_line(
        conn,
        &held,
        &identity.public_key(),
        &row,
        &new,
    )?);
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
    let by = form_to_decide(conn, held, own, &judged.offer.maker)?;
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
            form_to_decide(conn, held, own, other)?
        ),
        OfferIs::ForThisDevice(_) => format!(
            "reset by {by} on {on} into channel {new}{}",
            without(judged.left_out.len())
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

/// `cordelia shared move <name> [--to <channel words or ID>] [--words]`
/// (§5.1, §5.5, §7): what it moves to, and its yes, or why it is refused.
pub fn move_plan(
    conn: &Connection,
    identity: &NodeIdentity,
    own_relays: &[OwnRelay],
    name: &str,
    words: Option<&str>,
    to: Option<&str>,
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
    // Four words are 44 bits, and a key left out can search for a channel
    // of its own that has the same four: its full ID, in hex as a list's
    // channel line has it, names one channel alone.
    if let Some(to) = to {
        let to = to.split_whitespace().collect::<Vec<_>>().join(" ");
        open.retain(|(one, _)| {
            channel_words(&one.offer.new_channel) == to
                || hex::encode(one.offer.new_channel) == to.to_lowercase()
        });
    }
    // Offers into one channel are one move (§7, amended 23 December; #298).
    // The channel's ID is worked out from its seed and its relays, so each
    // of them opened to the one card, whoever wrote it: a key left out can
    // write a maker's offer over in its own slot, and can lead nobody to
    // another channel with it. Two channels are two moves, told apart by
    // their IDs and never by their words, and the person names the one.
    let mut channels: Vec<[u8; 32]> = open.iter().map(|(one, _)| one.offer.new_channel).collect();
    channels.sort_unstable();
    channels.dedup();
    let (new_channel, card) = match channels[..] {
        [one] => (one, open[0].1),
        [] => {
            let elsewhere = all.iter().find_map(|one| match one.is {
                OfferIs::SealedElsewhere(other) => Some(other),
                _ => None,
            });
            return match elsewhere {
                Some(other) if to.is_none() => refused(
                    "sealed_elsewhere",
                    above(format!(
                        "The new channel is for {} and not for this device. Run cordelia shared \
                         move {} on that device.",
                        form_to_decide(conn, &held, &own, &other)?,
                        crate::shared_routes::shell_word(name)
                    )),
                ),
                _ => {
                    let without_you = all.iter().any(|one| one.is == OfferIs::WithoutYou);
                    let ask = if without_you { ASK_FOR_IT } else { "" };
                    let mut line = format!(
                        "This device read no reset of \"{shown_name}\" that it can move to. {ask}"
                    );
                    line.truncate(line.trim_end().len());
                    // One that the pause gave this command for: its seal for
                    // this device does not open.
                    let not_read = unread::seen_by(conn, &own, &row.channel)?;
                    if !not_read.is_empty() {
                        line.push_str(&format!(
                            " It could not read another reset. {}",
                            what_reads_it(&not_read)
                        ));
                    }
                    if all.iter().any(|one| one.resets) && !without_you {
                        let word = crate::shared_routes::shell_word(name);
                        line.push_str(&format!(
                            " To leave the old one, run cordelia shared drop {word}. Or reset it \
                             yourself with cordelia shared reset {word}."
                        ));
                    }
                    refused("no_offer", above(line))
                }
            };
        }
        _ => {
            return refused(
                "two_offers",
                above(format!(
                    "\"{shown_name}\" was reset twice. Give the four words of the new channel, or \
                     its full ID, with --to. Ask the person who reset it, by another way, for the \
                     four words of their new channel."
                )),
            );
        }
    };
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
    let at: Vec<String> = card
        .relays()
        .keys()
        .iter()
        .map(|key| relay_shown(own_relays, key))
        .collect();
    // Of several offers that name the channel, none is known to be its
    // maker's before the move, and the maker's own can be a fault. So who
    // reset it, who stays and who is left out are each said by every one of
    // them, a fault among them. A key can stay by one and be left out by
    // another: the yes is asked on who may read there.
    let naming: Vec<&Judged> = all
        .iter()
        .filter(|one| one.offer.new_channel == new_channel)
        .collect();
    let by: Vec<SaysReset> = naming
        .iter()
        .map(|one| (one.offer.maker, one.offer.made))
        .collect();
    let mut stays = Vec::new();
    for key in each_once(naming.iter().flat_map(|one| &one.offer.sealed_to)) {
        if !persons.holds(&key) {
            stays.push(format!("  {}", form_to_decide(conn, &held, &own, &key)?));
        }
    }
    let mut follow = Vec::new();
    for key in listing_of(conn, &held, &own, &row)?.own_devices.keys() {
        if *key != own {
            follow.push(form_to_decide(conn, &held, &own, key)?);
        }
    }
    let mut left = Vec::new();
    for key in each_once(naming.iter().flat_map(|one| &one.left_out)) {
        left.push(form_to_decide(conn, &held, &own, &key)?);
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
        "{}. The new channel is {}, at {}.",
        who_reset(
            conn,
            &held,
            &own,
            &by,
            &format!("\"{shown_name}\""),
            crate::look::joined
        )?,
        channel_words(&new_channel),
        at.join(" and ")
    )];
    if by.len() > 1 {
        lines.push(
            "This device cannot check which of them did. It is the same channel for each.".into(),
        );
    }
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
    lines.push(match (left.is_empty(), by.len()) {
        (true, _) => "This device shows no device that is left out.".to_string(),
        (false, 1) => format!("These devices are left out: {}", left.join(", ")),
        (false, _) => format!(
            "At least one of these offers leaves out these devices: {}",
            left.join(", ")
        ),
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
            "Offers that this device read: {}. Faults among them: 0.",
            all.len()
        ),
        false => format!(
            "Offers that this device read: {}. Faults among them: {} ({}).",
            all.len(),
            faults.len(),
            why.join(", ")
        ),
    });
    // A member who did not know of the removal made such an offer in good
    // faith, and the channel is the one it made, whoever wrote its offer
    // over without that key (decision 2026-10-24, rules 4 and 23). Last,
    // beside the yes, so that no list above it, which a key left out can
    // make long, takes it off the screen.
    if naming
        .iter()
        .any(|one| one.is == OfferIs::Fault(Fault::SealsRemoved))
    {
        lines.push(
            "An offer into this channel is for a device that you removed. That device may read \
             what you write there."
                .into(),
        );
    }
    // After it, for the same reason: what the other resets say of who made
    // this one, and of who stays by it.
    if let Some(judging) = Judging::of(conn, &own, None)? {
        let others = all
            .iter()
            .filter(|one| one.resets && one.offer.new_channel != new_channel);
        let others: Vec<OfferRow> = others.map(|one| one.offer.clone()).collect();
        let kept = each_once(naming.iter().flat_map(|one| &one.offer.sealed_to));
        lines.extend(another_left_out(
            conn, &held, &judging, &others, &by, &kept,
        )?);
        // And one that this device could not read can be the one of the people
        // they know, and leave out whoever wrote this one.
        let not_read = unread::seen(conn, &judging, &row.channel)?;
        if !not_read.is_empty() {
            let what = format!("\"{shown_name}\"");
            lines.push(format!(
                "There is another reset. {} {} If you are not sure, do not move yet.",
                unread_said(conn, &held, &own, &not_read, &what, a_few)?,
                what_reads_it(&not_read)
            ));
        }
    }
    Ok(Plan {
        asks: lines.join("\n"),
        what: MoveTo {
            from: row.channel,
            to: Filing {
                channel: new_channel,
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
        // fault (the review of #281, low 3). Any offer into the channel
        // will do: each opens to the one card (§7, amended 23 December).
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
                    "This device read no reset of \"{}\" that it can move to.",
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

/// The offers read in the channel `from` that made the channel of `new`
/// anew, by a maker known to hold it: this device, or a key that has written
/// in it and that the person did not remove. Only a holder of its seed can
/// write there. A key left out still holds the old channel, and can write an
/// offer there that names the new one, even with a seal of this device's
/// taken from another: it is not among these, so nothing that it says of who
/// stays is taken (#291's reviews; decision 2026-10-10 §7, amended 23
/// December). None until this device has read what a maker wrote in the new
/// channel.
fn by_who_holds_it(
    conn: &Connection,
    own: &[u8; 32],
    from: &[u8; 32],
    new: &Channel,
) -> Result<Vec<OfferRow>, PersonError> {
    let wrote = wrote_in(conn, new)?;
    // A maker the person removed counts for nothing, though it wrote here.
    let removed = match held(conn)? {
        Some(held) => crate::person::removed_known(conn, &held.statement.statement)?,
        None => Holders::new(),
    };
    let mut offers = st(rows::offers_into(conn, &new.channel))?;
    offers.retain(|offer| {
        offer.channel == *from
            && (offer.maker == *own
                || (wrote.contains(&offer.maker) && !removed.holds(&offer.maker)))
    });
    Ok(offers)
}

/// The keys that the offer which made the channel `channel` sealed to,
/// but this device: those that move there with it (§7), whether or not
/// they have written there yet. An offer counts only by who holds this
/// channel ([`by_who_holds_it`]).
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
    // Each key as the offers wrote it: a key and its twin sealed to are
    // each asked about (rule 5 of decision 2026-11-06 (joining) keeps them
    // once), but this device's own is its own.
    let mut keys = Vec::new();
    for offer in by_who_holds_it(conn, own, &from, &row)? {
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
/// filed as `name`: where a reset of it was read there
/// ([`Judging::is_a_reset`]) and they did not leave it, by whom it was reset,
/// one line of every such reset together ([`who_reset`]), whether they stayed
/// or are paused;
/// and, in a channel moved to, each key that the offer sealed to and that
/// has not written there yet. No seal is opened here.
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
    if row.state == State::Held
        && let Some(judging) = Judging::of(conn, own, None)?
    {
        let mut resets = st(rows::offers_in(conn, channel))?;
        resets.retain(|offer| judging.is_a_reset(offer));
        let not_read = unread::seen(conn, &judging, channel)?;
        if !not_read.is_empty() {
            lines.push(format!(
                "{} A device that the reset removed can also read what you write here. {}",
                unread_said(conn, held, own, &not_read, "this channel", a_few)?,
                what_reads_it(&not_read)
            ));
        }
        if let Some(pause) = Pause::of(conn, &judging, channel, &resets, UnreadResets::default())? {
            let reads = match pause.way_on.for_them {
                true => {
                    "You did not move. Any device that the reset left out can also read what you \
                     write here."
                }
                false => "A device that the reset removed can also read what you write here.",
            };
            lines.push(format!(
                "{}{}. {reads} {}",
                who_reset(conn, held, own, &pause.by, "this channel", a_few)?,
                without(pause.left_out.len()),
                pause.way_on.line(name)
            ));
        }
    }
    for key in not_moved_yet(conn, own, channel)? {
        lines.push(format!(
            "not moved yet: {}",
            form_to_decide(conn, held, own, &key)?
        ));
    }
    Ok(lines)
}

/// What `log` says at a terminal of making anew in the channel of `row`
/// (§2.4, §5.1, §7; decision 2026-10-24, rule 25), a line each: whether
/// it is not yet clean; each offer read there, and each fault, with its
/// maker; in a channel moved to, each key the offer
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
    let not_read = unread::seen_by(conn, &own, &row.channel)?;
    if !not_read.is_empty() {
        let said = unread_said(conn, &held, &own, &not_read, "this channel", a_few)?;
        lines.push(format!("  {said} {}", what_reads_it(&not_read)));
    }
    let shown = crate::shared::shown_keys(conn, &row.channel)?;
    for key in not_moved_yet(conn, &own, &row.channel)? {
        lines.push(format!(
            "  not moved yet: {}",
            form_to_decide(conn, &held, &own, &key)?
        ));
    }
    for signer in st(kept::index_signers(conn, row.id))? {
        if !shown.contains(&signer)
            && Holder::of(&signer) != Holder::of(&own)
            && !removed.holds(&signer)
        {
            lines.push(format!(
                "  {} is no longer shown here, because {SHARED_MAX_KEYS} devices come before it",
                form_to_decide(conn, &held, &own, &signer)?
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
    let what = format!("\"{shown_name}\"");
    let not_read = unread_said(conn, &held, &own, &pause.unread, &what, crate::look::joined)?;
    if pause.by.is_empty() {
        return Ok(Ok(Plan {
            asks: format!(
                "{not_read} This device sends nothing more there until you leave the channel or \
                 stay. {} If you stay, any device that the reset left out can read what your \
                 agents write there. This device cannot say which devices those are",
                what_reads_it(&pause.unread)
            ),
            what: filing.channel,
        }));
    }
    let by = who_reset(conn, &held, &own, &pause.by, &what, crate::look::joined)?;
    let mut left = Vec::new();
    for key in &pause.left_out {
        left.push(form_to_decide(conn, &held, &own, key)?);
    }
    let who_reads = match left.is_empty() {
        true => "any device that the reset left out can read what your agents write there. This \
                 device shows none of them"
            .to_string(),
        false => format!(
            "the devices left out can read what your agents write there: {}",
            left.join(", ")
        ),
    };
    let asks = format!(
        "{by}{}. Your devices send nothing more in the old channel until you leave it or stay. {} \
         {}If you stay, {who_reads}",
        without(pause.left_out.len()),
        pause.way_on.line(name),
        match pause.unread.is_empty() {
            true => String::new(),
            false => format!(
                "There is another reset. {not_read} {} This device cannot say whom that one left \
                 out. ",
                what_reads_it(&pause.unread)
            ),
        }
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
    unread::stay(conn, channel)?;
    // It covers what this device keeps. A reset that the bound let go was in
    // nothing that the person said yes to: the channel is read again from its
    // start, and that one pauses it then ([`keep_offers_within`]).
    if let Some(row) = st(kept::channel(conn, channel))? {
        st(kept::read_again_now(conn, row.id))?;
    }
    Ok(format!(
        "This device writes in \"{}\" again. Any device that the reset left out can read it. Your \
         other devices wait until you stay on each of them.",
        crate::messages::cleaned(name)
    ))
}

// ── Delivering the old channel's offer ───────────────────────────────

/// Each channel this device made anew whose offer is now at each relay of
/// the old card, or has waited 30 days: its entries are taken out of the
/// store, as of any channel moved from (§6.3). Run where a relay answered
/// a push, and where the table of shared channels is kept. The 30 days are
/// counted in the hourly work alone, which gives the time that what goes
/// by age goes by (decision 2026-12-23 (forgetting), rule 1): `by_age`.
pub(crate) fn deliveries(
    conn: &Connection,
    own: &[u8; 32],
    by_age: Option<i64>,
) -> Result<(), PersonError> {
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
        if at_each || by_age.is_some_and(|now| now - made.made_at >= DELIVERING_SECS) {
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
    /// The channel, where it is a drop.
    pub dropped: Option<[u8; 32]>,
    /// What a notice of it is named by.
    pub id: [u8; 32],
}

impl Named {
    /// The line said of it, after its device. The person may have done it
    /// themselves, on a device that they lost later, and then it stays.
    pub fn line(&self) -> String {
        format!(
            "{}. If it was not you, undo it with {}",
            self.item, self.undo
        )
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

/// What a notice of a channel that a removed device took the person's
/// devices out of is named by.
fn notice_of_taken_out(channel: &[u8; 32]) -> [u8; 32] {
    let mut named = b"cordelia shared channel taken out of".to_vec();
    named.extend_from_slice(channel);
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
            "a share of a new channel, after a member resets it".into(),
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
        let (kind, mut item, mut undo) = described(&act, &filings)?;
        let mut dropped = None;
        if let AnyAct::Drop(drop) = &act {
            let channel = drop.item.channel;
            dropped = Some(channel);
            // A drop has no name in it: this device keeps the one that it
            // held the channel by.
            if let Some(row) = st(kept::channel(conn, &channel))? {
                let name = crate::messages::cleaned(&row.name);
                let words = channel_words(&channel);
                item = format!("\"{name}\" (channel {words}) dropped");
                // One moved from: the person's devices are in the channel
                // it moved them to, or in one made anew after that one, and
                // those who did not follow are here.
                let mut moved_to = None;
                for to in filings.iter().filter(|_| row.state == State::Moved) {
                    let back = crate::following::back_along_moves(conn, &to.channel)?;
                    if to.channel != channel && back.contains(&channel) {
                        moved_to = Some(to);
                    }
                }
                if let Some(to) = moved_to {
                    let new = channel_words(&to.channel);
                    item = format!("\"{name}\" moved from channel {words} to channel {new}");
                    undo = format!(
                        "cordelia share {} <device ID>, for each device that belongs in it and \
                         did not move",
                        crate::shared_routes::shell_word(&to.name)
                    );
                }
            }
        }
        named.push(Named {
            maker: act.maker(),
            act: kind,
            item,
            undo,
            dropped,
            id: notice_of(&act),
        });
    }
    Ok(named)
}

/// What a recovery says of the person's shared channels
/// ([`shared_at_a_recovery`]), a line each.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AtARecovery {
    /// What it brings back, before its yes: the channels, the agents that
    /// subscribe to them, and the names of other people's devices.
    pub brings: Vec<String>,
    /// What waits until a device that the person still has is added again,
    /// and the channels that are not brought back, before its yes.
    pub waits: Vec<String>,
    /// Each act that it takes of a device that someone else may have, with
    /// what undoes it, at the end of its look.
    pub undone: Vec<String>,
}

/// What a recovery says of the person's shared channels (decision
/// 2026-10-10 §3.5; amended 23 December): of the lists `lists` of the
/// devices it shows, what it takes by the rules of §3.4, with the devices of
/// `gone` (answered lost or in someone else's hands), and those that the change
/// recovered from had removed, `before`, as removed keys, and
/// those of `have` in no list. Before the yes, each channel, subscription
/// and name that it brings back, once, and each act of a device of `have`,
/// as passed over until that device is added again.
///
/// **An act of a device that is lost is the person's own,** and nothing says
/// how to undo it. One of a device of `hands`, which someone else may have,
/// is said at the end, with what undoes it then: the yes does not turn on it. So is
/// one of a device of `before` then: whoever has both can hand on in the one's list
/// what they sign as the other.
pub fn shared_at_a_recovery(
    lists: &[([u8; 32], cordelia_crypto::acts::SharedList)],
    gone: &[([u8; 32], String)],
    before: &[[u8; 32]],
    hands: &[[u8; 32]],
    have: &[([u8; 32], String)],
) -> Result<AtARecovery, PersonError> {
    let named = |key: &[u8; 32]| -> String {
        let label = gone
            .iter()
            .chain(have)
            .find(|(of, _)| of == key)
            .map(|(_, label)| label.as_str())
            .unwrap_or("");
        crate::look::named_device(
            &crate::messages::cleaned(label),
            &cordelia_crypto::fingerprint::shown(key),
        )
    };
    let (written, past_bound) = lists::recovered(lists, |key| {
        let is_removed = gone.iter().any(|(of, _)| of == key) || before.contains(key);
        is_removed.then_some(Maker::Removed)
    });
    let acts = lists::acts_of(&written);
    let filed = |acts: &[AnyAct]| -> Vec<Filing> {
        acts.iter()
            .filter_map(|act| match act {
                AnyAct::Filing(act) => Some(act.item.clone()),
                _ => None,
            })
            .collect()
    };
    let quoted_names = |filings: &[Filing]| -> Vec<String> {
        filings
            .iter()
            .map(|filing| sharing::quoted(&filing.name))
            .collect()
    };
    let filings = filed(&acts);
    let mut said = AtARecovery::default();
    if !filings.is_empty() {
        said.brings.push(format!(
            "  {}: {}",
            sharing::counted(filings.len() as u64, "shared channel"),
            quoted_names(&filings).join(", ")
        ));
    }
    for act in &acts {
        let (_, item, undo) = described(act, &filings)?;
        match act {
            AnyAct::Subscription(of) if of.item.subscribed => {
                said.brings.push(format!("  {item}"));
            }
            // With its device ID: the person shares each channel again with
            // the people in it, and that command asks for one.
            AnyAct::Label(of) if of.item.label.is_some() => {
                let id = encode_public_key(&of.item.key)?;
                said.brings.push(format!("  {item}: {id}"));
            }
            _ => {}
        }
        let earlier = !hands.is_empty() && before.contains(&act.maker());
        if earlier || hands.contains(&act.maker()) {
            said.undone.push(format!(
                "  {item}, by {}. If it was not you, undo it with {undo}",
                named(&act.maker())
            ));
        }
    }
    if !said.undone.is_empty() {
        said.undone.insert(0, HANDS_DID.into());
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
        said.waits.push(HAVE_DID.into());
        said.waits.extend(passed);
    }
    // A channel past a bound is not made anew: this machine never read it,
    // and holds no table of its keys to seal to (§3.5).
    let past = quoted_names(&filed(&lists::acts_of(&past_bound)));
    if !past.is_empty() && !gone.is_empty() {
        said.waits.push(past_a_bound_at_a_recovery(&past));
    }
    Ok(said)
}

/// Said before what a device that someone else may have did in the shared
/// channels, at the end of a recovery.
const HANDS_DID: &str = "A device that someone else possibly has did these things in your shared \
                         channels. They came back too. Each line says what undoes it, once sync \
                         is on here:";

/// Said before what a device that the person still has did there.
const HAVE_DID: &str = "The devices that you still have did these things in your shared channels. \
                        Each thing counts again when you add its device again:";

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

/// The acts of the removed keys that are in force (§3.5): what a removal
/// says at its end, and `cordelia devices` until each is undone or a person
/// clears it. And each that a reset took along ([`taken_along`]).
pub fn acts_of_removed(conn: &Connection) -> Result<Vec<Named>, PersonError> {
    let mut named = acts_named(conn, |_, maker| maker == Maker::Removed)?;
    named.extend(taken_along(conn)?);
    Ok(named)
}

/// Each subscription, or end of one, that a removed device made in a channel
/// that was reset since, and that still counts in the channel that the person
/// moved to from it. A reset takes the subscriptions along as this device's
/// own acts (decision 2026-10-24 (removal), rule 23), so none of them is an
/// act of the removed key's any more, and what it did goes on. Each is named
/// of the channel that the person has now, with what undoes it there.
fn taken_along(conn: &Connection) -> Result<Vec<Named>, PersonError> {
    let holds = lists::holds(conn)?;
    let filings: Vec<Filing> = holds
        .filings
        .iter()
        .map(|(act, _)| act.item.clone())
        .collect();
    let in_force = crate::shared_messages::in_force(conn)?;
    let mut named = Vec::new();
    for now_in in &filings {
        let back = crate::following::back_along_moves(conn, &now_in.channel)?;
        // The acts of each agent in the channels before, the nearest first.
        let mut before: std::collections::BTreeMap<&str, Vec<_>> = Default::default();
        for was_in in back.iter().skip(1) {
            let there = holds.subscriptions.iter();
            for (act, maker) in there.filter(|(act, _)| act.item.channel == *was_in) {
                let of_it = before.entry(act.item.agent.as_str()).or_default();
                of_it.push((act, *maker));
            }
        }
        for (agent, acts) in before {
            let subscribes = in_force
                .iter()
                .any(|(channel, of)| *channel == now_in.channel && of == agent);
            // A reset takes a subscription along under its maker's name: the
            // act that goes on is the first of those that say the same.
            let goes_on = acts
                .iter()
                .take_while(|(act, _)| act.item.subscribed == subscribes)
                .last();
            let Some((act, Maker::Removed)) = goes_on else {
                continue;
            };
            let mut now_there = (*act).clone();
            now_there.item.channel = now_in.channel;
            let (kind, item, undo) = described(&AnyAct::Subscription(now_there), &filings)?;
            named.push(Named {
                maker: act.maker,
                act: kind,
                item,
                undo,
                dropped: None,
                id: notice_of(&AnyAct::Subscription((*act).clone())),
            });
        }
    }
    Ok(named)
}

/// A notice: what it is named by, its kind, and what it says.
pub(crate) type Told = ([u8; 32], &'static str, String);

/// What a notice of `cordelia devices` says of each channel not yet clean,
/// and of each act of a removed key in force, each with what it is named
/// by (§3.5): `(id, kind, says)`.
pub(crate) fn notices(conn: &Connection) -> Result<Vec<Told>, PersonError> {
    let mut told = Vec::new();
    let sync_on =
        crate::commands::sync_is_on(conn).map_err(|e| PersonError::Held(e.to_string()))?;
    let held = held(conn)?;
    let removed = held
        .as_ref()
        .map_or(0, |held| held.statement.statement.removed.len());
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
                (false, false) => not_clean_named_line(&row.name, &devices, sync_on),
            },
        ));
    }
    let labels = crate::look::removed_labels(conn)?;
    let device_of = |maker: &[u8; 32]| {
        let label = labels
            .iter()
            .find(|(key, _)| key == maker)
            .map_or(String::new(), |(_, label)| crate::messages::cleaned(label));
        crate::look::named_device(&label, &cordelia_crypto::fingerprint::shown(maker))
    };
    // Each channel that a removed device took the person's devices out of,
    // whether or not its drop is still in force; and then its other acts.
    let mut taken_out = Vec::new();
    for one in taken_out_of(conn)? {
        let (Some(channel), Some(by)) = (key_of_hex(&one.channel), key_of_hex(&one.by)) else {
            continue;
        };
        taken_out.push(channel);
        let Some(there) = still_there(conn, &channel, &one)? else {
            continue;
        };
        // Each with its device ID, which a command asks for.
        let mut named = Vec::new();
        for key in there.iter().take(crate::look::NAMED_IN_A_LINE) {
            named.push(format!(
                "{}, {}",
                anothers_form(conn, key)?,
                encode_public_key(key)?
            ));
        }
        let words = channel_words(&channel);
        let total = there.len() + one.more;
        told.push((
            notice_of_taken_out(&channel),
            "removed_act",
            taken_out_of_line(&device_of(&by), &one.name, one.how, &words, &named, total),
        ));
    }
    for named in acts_of_removed(conn)? {
        let device = device_of(&named.maker);
        let row = match named.dropped {
            Some(channel) if taken_out.contains(&channel) => continue,
            Some(channel) => st(kept::channel(conn, &channel))?,
            None => None,
        };
        // One out of which this device saw nobody else write: they can be
        // there all the same, as one who only reads, or who wrote since.
        let how = match &row {
            Some(row) => how_taken_out(conn, row, &named.maker)?,
            None => None,
        };
        let line = match (row, how) {
            (Some(row), Some(how)) => {
                let words = channel_words(&row.channel);
                taken_out_of_line(&device, &row.name, how, &words, &[], 0)
            }
            _ => removed_act_line(&device, &named),
        };
        told.push((named.id, "removed_act", line));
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
    own: &[u8; 32],
    applied_at: Option<i64>,
    not_read: &[NotRead],
) -> Result<Vec<String>, PersonError> {
    let (Some(applied_at), Some(held)) = (applied_at, held(conn)?) else {
        return Ok(Vec::new());
    };
    let kept_lines = st(follows::made_lines(conn))?;
    let followed = st(follows::follows(conn))?;
    let mut said_who = false;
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
        let offer = st(rows::offer_from(conn, &made.channel, own))?
            .filter(|offer| offer.new_channel == made.new_channel);
        let mut left_out = Vec::new();
        let not_read = not_read.iter().find(|one| one.channel == made.channel);
        match (made.past_bound, &offer) {
            (true, _) => {
                lines.push(made_anew_past_a_bound_line(&name, &made.new_channel, left));
                lines.extend(not_read.map(NotRead::line));
            }
            (false, None) => {
                lines.push(made_anew_line(
                    &name,
                    &made.new_channel,
                    None,
                    left,
                    not_read,
                ));
            }
            (false, Some(offer)) => {
                let devices = own_devices(conn, &held)?;
                let others = |key: &&[u8; 32]| !devices.holds(key);
                let others = offer.sealed_to.iter().filter(others).count();
                lines.push(made_anew_line(
                    &name,
                    &made.new_channel,
                    Some(others),
                    left,
                    not_read,
                ));
                let sealed_to = &offer.sealed_to;
                let read = not_read.is_none();
                left_out = left_out_lines(conn, &held, own, &name, &made, sealed_to, read)?;
                if let Some(old) = st(kept::channel(conn, &made.channel))? {
                    let new = &made.new_channel;
                    left_out.extend(listed_and_not_kept_line(conn, &held, own, &old, new)?);
                }
            }
        }
        if let Some(kept) = kept_lines.iter().find(|kept| kept.channel == made.channel) {
            // The repository is named where this device follows the one that
            // the channel is of. Another device of the person's may follow
            // one that this device does not.
            let of = followed
                .iter()
                .find(|follow| follow.channel == Some(made.new_channel));
            let put = match of {
                Some(follow) => format!(
                    "Put this in place of its channel line in .cordelia/members of {}, in a pull \
                     request:",
                    follow.identity
                ),
                None => format!(
                    "If the list of a repository names {}, put this in place of its channel line, \
                     in a pull request:",
                    sharing::quoted(&name)
                ),
            };
            lines.extend(line_said_as(
                put,
                kept.line.clone(),
                kept.cut,
                &mut said_who,
            ));
        }
        lines.extend(left_out);
    }
    Ok(lines)
}

/// The lines that name each device of another person's that the reset
/// `made` of the channel `name` left out, sealed as it was to `sealed_to`
/// (decision 2026-10-24 (removal), rule 24): each that this device knows in
/// the old channel, and that has not written in the new one. Its person is
/// paused there (rule 26), and has nowhere to write until the new one is
/// shared with them. One on a line, with the command
/// that ends it, the first to write there first, [`NAMED_LEFT_THERE`] at
/// most. The removed device can have written there under a key of its own,
/// and given that key a person's name: so only a name counts that a device
/// which still counts gave, and the lines say to compare the device ID.
/// Never a device of the person's own that is in no list since. Nothing
/// where nobody was left out.
fn left_out_lines(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    name: &str,
    made: &MadeRow,
    sealed_to: &[[u8; 32]],
    read: bool,
) -> Result<Vec<String>, PersonError> {
    let Some(old) = st(kept::channel(conn, &made.channel))? else {
        return Ok(Vec::new());
    };
    let sealed: Holders = sealed_to.iter().collect();
    // A device of the person's own that the change lists nowhere is no other
    // person's: they add it again, and it has the channel by their lists. A
    // key that they named as another person's is that person's, whatever
    // device of theirs had added it (rule 6).
    let named = lists::anothers(conn)?;
    let own_not_listed: Vec<[u8; 32]> = cordelia_storage::acts::left_out(conn)?
        .into_iter()
        .map(|shown| shown.key)
        .filter(|key| !named.iter().any(|one| one.key == *key))
        .collect();
    let moved = match st(kept::channel(conn, &made.new_channel))? {
        Some(new) => wrote_in(conn, &new)?,
        None => Vec::new(),
    };
    let listed = listing_of(conn, held, own, &old)?;
    let (known, a_reset_did) = (listed.asked, listed.left_out_before);
    let perhaps = listed.left_out_perhaps;
    let first = wrote_in(conn, &old)?;
    let mut left: Vec<[u8; 32]> = known
        .into_iter()
        .filter(|key| !sealed.holds(key) && !moved.contains(key))
        .filter(|key| !own_not_listed.contains(key))
        .collect();
    left.sort_by_key(|key| {
        first
            .iter()
            .position(|one| one == key)
            .unwrap_or(usize::MAX)
    });
    // One that another's reset left out is not shared with as the others are:
    // its command stands in no line. Nor does that of one which a reset that
    // this device could not read can have left out.
    let (before, left): (Vec<_>, Vec<_>) =
        left.into_iter().partition(|key| a_reset_did.contains(key));
    let (can_be, left): (Vec<_>, Vec<_>) = left.into_iter().partition(|key| perhaps.contains(key));
    let mut left_before = Vec::new();
    let mut says = |keys: &[[u8; 32]], what: &str| -> Result<(), PersonError> {
        if keys.is_empty() {
            return Ok(());
        }
        let mut named = Vec::new();
        for key in keys.iter().take(NAMED_LEFT_THERE) {
            named.push(anothers_form(conn, key)?);
        }
        left_before.push(format!(
            "{what}: {}. Ask who reset it before you share the new channel with one.",
            and_more(&named, keys.len())
        ));
        Ok(())
    };
    says(&before, "A reset that you read left these out too")?;
    says(
        &can_be,
        "A reset that this device could not read can have left these out",
    )?;
    if left.is_empty() {
        return Ok(left_before);
    }
    let shown = crate::messages::cleaned(name);
    let mut lines = vec![match read {
        true => format!(
            "These devices of other people are left out of \"{shown}\". Each that is updated \
             stops in the old channel, and waits for the new one. One that is not updated goes on \
             there, where the removed device reads. To share it with one, run its command:"
        ),
        false => format!(
            "These devices of other people are left out of \"{shown}\". They did not read the \
             reset, and go on in the old channel, where the removed device reads. To share it \
             with one, run its command:"
        ),
    }];
    let word = crate::shared_routes::shell_word(name);
    for key in left.iter().take(NAMED_LEFT_THERE) {
        lines.push(format!(
            "  {}: cordelia share {word} {}",
            anothers_form(conn, key)?,
            encode_public_key(key)?
        ));
    }
    if left.len() > NAMED_LEFT_THERE {
        lines.push(format!("  and {} more", left.len() - NAMED_LEFT_THERE));
        lines.push(SOME_MADE_UP.into());
    }
    lines.push(BEFORE_YOU_SHARE.into());
    lines.push(SHOWN_ONLY_HERE.into());
    lines.extend(left_before);
    Ok(lines)
}

/// The names `named`, the first of `total`, and how many more there are.
fn and_more(named: &[String], total: usize) -> String {
    match total.saturating_sub(named.len()) {
        0 => crate::look::joined(named),
        more => format!("{} and {more} more", named.join(", ")),
    }
}

/// What is said after this device's own reset of the channel of `old`, which
/// made the channel `new`, of the devices that its list names and that a reset
/// which this device read did not keep (rule 26): the new channel line names
/// each after `without`. One that this device knows from the old channel is
/// said on its own ([`left_out_lines`]), or was asked about. Of the rest, one
/// can have joined after that reset, and nothing here can tell it from one that
/// it left out: so the person is told how to let it in.
fn listed_and_not_kept_line(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    old: &Channel,
    new: &[u8; 32],
) -> Result<Option<String>, PersonError> {
    let list = crate::following::list_of(conn, new)?;
    let followed = followed_by(conn, own, old, list)?;
    let mut out = followed.left_out_before(conn, own, &old.channel, &[])?;
    out.extend(&followed.by_a_reset);
    let Some(list) = &followed.list else {
        return Ok(None);
    };
    let removed = crate::person::removed_known(conn, &held.statement.statement)?;
    let known = listing_of(conn, held, own, old)?.asked;
    let out_before = |key: &[u8; 32]| list.channel.as_ref().is_some_and(|of| of.leaves_out(key));
    out.retain(|key| !removed.holds(key) && !known.contains(key) && !out_before(key));
    let labels: Vec<String> = each_once(out.iter())
        .iter()
        .filter_map(|key| list.label_of(key).map(str::to_string))
        .collect();
    if labels.is_empty() {
        return Ok(None);
    }
    let named = &labels[..labels.len().min(NAMED_LEFT_THERE)];
    let why = match left_out_perhaps(conn, own, &old.channel, &out)?.is_empty() {
        true => "and a reset that you read did not keep them",
        false => "and a reset that this device could not read can have left them out",
    };
    Ok(Some(format!(
        "The list names these devices, {why}: {}. The new channel line leaves them out. If one \
         joined after that reset, take its device ID out of that line.",
        and_more(named, labels.len())
    )))
}

/// What a list of a channel's keys says of one that a reset read there left
/// out (rule 26), before the rest.
const A_RESET_LEFT_IT_OUT: &str = "a reset that you read left it out.";

/// What a list of a channel's keys says where a reset there could not be read
/// (decision 2026-12-24 (no clean break), rule 6).
const A_RESET_NOT_READ: &str = "This device could not read a reset of this channel. So it cannot \
                                say whom that reset left out. Ask who made it before you keep \
                                anyone.";

/// `said`, which begins a sentence, with its first letter a capital.
fn with_a_capital(said: &str) -> String {
    let mut letters = said.chars();
    match letters.next() {
        Some(first) => first.to_uppercase().chain(letters).collect(),
        None => String::new(),
    }
}

/// Said where more devices were left out than are named: what is left to do.
const SOME_MADE_UP: &str = "The removed device can have made some of them up. Ask each person who \
                            was in the channel whether they have the new one.";

/// Said after the devices that a reset left out: one of them may belong
/// outside.
const BEFORE_YOU_SHARE: &str = "Before you share it with one, compare its device ID with the one \
                                that its person reads to you. The removed device can have put a \
                                device of its own on this list. If you left one of them out on \
                                purpose, do not share it with them.";

/// Said last of them.
const SHOWN_ONLY_HERE: &str = "This list is shown only here. Keep it until you have shared the \
                               channel with each one that belongs.";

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
///
/// **With sync off (`sync_on`) no shared channel is reset,** by hand or, on a
/// machine that has recovered, by the node: so turning it on comes first.
pub fn not_clean_named_line(name: &str, devices: &[String], sync_on: bool) -> String {
    let word = crate::shared_routes::shell_word(name);
    let shown = crate::messages::cleaned(name);
    if !sync_on {
        let who = match devices.is_empty() {
            true => "you did not reset it after you removed a device".to_string(),
            false => format!(
                "{}, which you removed, can still read new messages there",
                crate::look::named_few(devices, devices.len(), "", "devices")
            ),
        };
        return format!(
            "\"{shown}\": {who}. Sync is off on this device, so it resets no shared channel. Run \
             cordelia sync claude first. If this line stays after that, run cordelia shared \
             reset {word}"
        );
    }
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

/// The names of the shared channels that this device holds and that wait for
/// a reset after a removal or a recovery.
pub(crate) fn not_reset_yet(conn: &Connection) -> Result<Vec<String>, PersonError> {
    let mut names = Vec::new();
    for mark in st(rows::not_clean_all(conn))? {
        if let Some(row) = st(kept::channel(conn, &mark.channel))?
            && row.state == State::Held
        {
            names.push(row.name);
        }
    }
    Ok(names)
}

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

/// A device of another person's that a removal keeps in a shared channel.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StaysThere {
    pub key: [u8; 32],
    /// Its fingerprint words, and the name the person gave it; or that it
    /// has none, with the name that a repository's list gives it.
    pub shown: String,
    /// The device whose label keeps it: where that one is removed, it does
    /// not stay. `None` where a repository's list keeps it.
    pub by: Option<[u8; 32]>,
    /// Whether the person gave it no name, so that a repository's list alone
    /// keeps it: any device that can push to the repository can list a key.
    pub unnamed: bool,
}

/// Who a removal keeps in one shared channel, beside the person's own
/// devices.
///
/// **A list and the labels never decide together.** In the own channel of a
/// repository's follow its list decides, but no longer once a device whose
/// move took the follow there counts no more: the labels decide then
/// (decision 2026-11-06 (joining), rule 2.8). Which devices still count is
/// what the change lists, which the command knows and the node does not. So
/// both answers are here, and the command shows the one that will hold.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeptIn {
    /// The channel's name.
    pub name: String,
    /// The person's devices whose moves took a list's follow there.
    pub movers: Vec<[u8; 32]>,
    /// Who stays by the list whose own channel it is. `None` where it is no
    /// list's.
    pub by_the_list: Option<Vec<StaysThere>>,
    /// Who stays by the labels, each with the device that made its label.
    pub by_labels: Vec<StaysThere>,
}

/// What a removal names of the shared channels before its yes: the names
/// of those it makes anew, of those it leaves not clean, of those past a
/// bound, the acts, and who it keeps in each that it makes anew.
pub type AtARemoval = (
    Vec<String>,
    Vec<String>,
    Vec<String>,
    Vec<Named>,
    Vec<KeptIn>,
);

/// What the device of `identity` names of its shared channels at a removal,
/// before its yes (§3.5): each shared channel the person holds that one of
/// `own_relays` reaches, by name, which the removal makes anew; each that
/// none does, which it leaves not clean (decision 2026-10-24, rules 24 and
/// 25); each channel past a bound, which it makes anew where it reaches
/// it, and which the person's devices hold neither before nor after; and
/// each act in force of any device of the person's that counts, each with
/// its maker and what undoes it, for the command to name those of the
/// device it removes. And who each channel that it makes anew keeps
/// ([`others_who_stay`]): a person can see one that does not belong there,
/// as one that the removed device let in.
pub fn at_a_removal(
    conn: &Connection,
    own: &[u8; 32],
    own_relays: &[OwnRelay],
) -> Result<AtARemoval, PersonError> {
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
    let mut kept_in = Vec::new();
    if let Some(held) = held(conn)? {
        for row in st(kept::channels(conn))? {
            let made_anew = matches!(row.state, State::Held | State::NotInForce)
                && sharing::any_own(own_relays, &card_of(&row)?);
            if made_anew {
                let followed = followed(conn, own, &row)?;
                let by_the_list = match followed.list {
                    Some(_) => Some(others_who_stay(conn, &held, own, &row, &followed)?),
                    None => None,
                };
                let no_list = followed_by(conn, own, &row, None)?;
                kept_in.push(KeptIn {
                    movers: crate::following::moved_to_by(conn, &row.channel)?,
                    by_the_list,
                    by_labels: others_who_stay(conn, &held, own, &row, &no_list)?,
                    name: row.name,
                });
            }
        }
    }
    Ok((names(reached), names(unreached), past, acts, kept_in))
}

/// Each device of another person's that a removal would keep in the channel
/// of `row`, as things stand before it ([`staying_with_no_question`]), where
/// the channel follows the list of `followed`, or none. A
/// key that the person named as another person's and that a device added as
/// one of theirs is among them, where the channel's list names it, or where
/// it wrote in a channel with none: the removal of that device passes over
/// it (decision 2026-10-24 (removal), rule 6).
fn others_who_stay(
    conn: &Connection,
    held: &Held,
    own: &[u8; 32],
    row: &Channel,
    followed: &Followed,
) -> Result<Vec<StaysThere>, PersonError> {
    let (stay, ..) = staying_by(conn, held, own, row, true, followed)?;
    let devices = own_devices(conn, held)?;
    let anothers = lists::anothers(conn)?;
    let named = |key: &[u8; 32]| {
        let is_it = |one: &&lists::Anothers| Holder::of(&one.key) == Holder::of(key);
        anothers.iter().find(is_it)
    };
    // Who the channel would keep, whether or not it counts as a device now.
    let kept: Vec<[u8; 32]> = match &followed.list {
        Some(list) => {
            let carried: Holders = followed.carried.iter().collect();
            let keys = list.devices.iter().map(|device| device.key);
            keys.filter(|key| !carried.holds(key)).collect()
        }
        None => {
            let table = st(kept::keys(conn, row.id))?.into_iter();
            table.map(|one| one.key).collect()
        }
    };
    let statement = &held.statement.statement;
    let added_since =
        |key: &&[u8; 32]| devices.holds(key) && !statement.lists(key) && named(key).is_some();
    let mut found = Vec::new();
    let others = stay.iter().filter(|key| !devices.holds(key));
    for key in others.chain(kept.iter().filter(added_since)) {
        let in_the_list = followed.list.as_ref().and_then(|list| list.label_of(key));
        let given = named(key).map(|one| one.label.as_str());
        let name = sharing::name_part(given, in_the_list);
        // A list keeps its keys whoever named them. One that a device added
        // as the person's own stays only by its label.
        let by_a_list = followed.list.is_some() && !devices.holds(key);
        found.push(StaysThere {
            key: *key,
            shown: format!("({}) {name}", six_words(key)),
            by: match by_a_list {
                true => None,
                false => named(key).map(|one| one.by),
            },
            unnamed: named(key).is_none(),
        });
    }
    Ok(found)
}

#[cfg(test)]
pub(crate) mod tests;
