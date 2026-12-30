//! A channel of the device's own that is read at a relay from its start,
//! and what of the device's own the relay turns out to lack (decision
//! 2026-10-04 §16).
//!
//! A device believes a relay in two things: the place to go on from, and that
//! it stored what it was sent. A relay that was in other hands for a while, or
//! whose store was restored from a backup, can be wrong in both. So a device
//! reads each channel of its own again from its start at each relay, once in
//! CHANNEL_READ_AGAIN_SECS ([`begin_one`]), and at the end of every read from
//! the start, whatever it was made for, it looks at what the relay handed
//! ([`Handed`]) for what the relay said it stored ([`ended`]).
//!
//! **Each device looks after what it signed, and in the channel of a name
//! only what stands** ([`stands`]). What another device signed is that
//! device's to send again. And two entries of this device's are not sent
//! again: one that another device wrote over, and one that was carried where
//! another device's copy of that version is held here. The second is the
//! rule by which what was carried is sent at first (§7.3;
//! [`super::to_send`]). How far a relay was sent what was carried goes past
//! each copy that was held back so, and that the relay was never sent. Sent
//! now, such a copy would bring back a file that another device deleted,
//! once the delete was swept. So it would where an entry that nobody can read
//! took the place of that delete ([`super::covered`]).

use std::collections::HashMap;

use rusqlite::Connection;

use cordelia_core::protocol::{CHANNEL_READ_AGAIN_SECS, MAX_ENTRIES_OF_A_CHANNEL_AT_RELAY};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_storage::at_relays as kept_rows;
use cordelia_storage::entries::{self, Named};
use cordelia_storage::relay::{Mark, NO_MARK};

use super::{Kind, Own, Page};
use crate::person::{PersonError, in_one};

/// Who signed an entry that a relay handed, and at which revision.
type SignedAt = ([u8; 32], u64);

/// What a relay has handed of one channel since it began to hand it from
/// its start. It is kept in memory, by whoever pulls. A stop of the node
/// drops it: the rest of the channel is read on from the place kept, and
/// what the relay lacks is looked for at the next read from the start, a
/// week after that one began.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Handed {
    /// The mark and the place that the next page is asked from.
    at: (Mark, u64),
    /// How many entries were noted.
    noted: usize,
    /// For each slot, each entry that was handed there. `None` once the
    /// relay handed more than a relay holds of a channel: nothing is said
    /// then of what it lacks.
    slots: Option<HashMap<[u8; 32], Vec<SignedAt>>>,
}

impl Handed {
    /// What was handed once `page` is taken, which was asked for from
    /// `asked`: `so_far` is what was before it. `None` where the pages did
    /// not begin at the channel's start, or do not follow one another.
    ///
    /// A page begins at the start where it was asked from there, where it
    /// is of another holding than the one asked in, and where its place is
    /// below the one asked from: a relay hands the channel from its start
    /// where it has not come to that place (`relay::pull`).
    pub fn after_page(
        so_far: Option<Handed>,
        asked: (Mark, u64),
        page: &Page<'_>,
    ) -> Option<Handed> {
        if page.mark == NO_MARK {
            return None;
        }
        let from_the_start = asked.1 == 0 || asked.0 != page.mark || page.next < asked.1;
        let mut handed = match from_the_start {
            true => Handed {
                at: asked,
                noted: 0,
                slots: Some(HashMap::new()),
            },
            false => so_far.filter(|handed| handed.at == asked)?,
        };
        handed.at = (page.mark, page.next);
        handed.noted += page.entries.len();
        if handed.noted > MAX_ENTRIES_OF_A_CHANNEL_AT_RELAY {
            handed.slots = None;
        }
        if let Some(slots) = &mut handed.slots {
            for entry in page.entries {
                let there = slots.entry(entry.slot).or_default();
                there.push((entry.author, entry.rev));
            }
        }
        Some(handed)
    }

    /// Whether the relay lacks `held`, an entry of `own`'s in `channel`
    /// that it said it stored.
    fn lacks(
        &self,
        conn: &Connection,
        channel: &[u8; 32],
        own: &[u8; 32],
        held: &Named,
    ) -> Result<bool, PersonError> {
        let Some(slots) = &self.slots else {
            return Ok(false);
        };
        let there = slots.get(&held.slot).map_or(&[][..], Vec::as_slice);
        // It holds this one, or this device's later one.
        let holds = |(author, rev): &SignedAt| author == own && *rev >= held.rev;
        if there.iter().any(holds) {
            return Ok(false);
        }
        if !held.delete {
            return Ok(true);
        }
        // A relay sweeps a slot that holds nothing but deletes of 90 days
        // ago (§2.3). So a delete is lacked only where the relay holds what
        // it was written over: this device's own earlier entry, or
        // another's that this device held before it. Sent anywhere else, it
        // would be kept for 90 days more, and take away a file made again
        // under its name.
        for (author, rev) in there.iter().filter(|(_, rev)| *rev < held.rev) {
            let before = author == own
                || entries::author_entry(conn, channel, &held.slot, author)?
                    .is_some_and(|under| under.entry.rev == *rev && under.seq < held.seq);
            if before {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

/// Whether `held`, an entry of `own`'s in the channel of a name, is one to
/// send a relay again: no other device's version above it is held here, and
/// where it was `carried`, no entry of another's at its revision. An edit that
/// this device made was sent, and not only passed over. So one at the revision
/// of another device's, made apart, is sent again.
///
/// Only where another's entry stands above it is the slot opened: one that is
/// no version stands over nothing (§2.3).
fn stands(
    conn: &Connection,
    channel: &Own,
    own: &[u8; 32],
    held: &Named,
    carried: bool,
) -> Result<bool, PersonError> {
    match held.anothers {
        Some(rev) if rev == held.rev => Ok(!carried),
        Some(rev) if rev > held.rev => {
            let entry = entries::author_entry(conn, &channel.id, &held.slot, own)?;
            let came = match carried {
                true => super::Came::Carried,
                false => super::Came::Written,
            };
            match (entry, &channel.secret) {
                (Some(its), Some(secret)) => Ok(!super::covered(
                    conn,
                    &channel.id,
                    secret,
                    &its.entry,
                    own,
                    came,
                )?),
                _ => Ok(false),
            }
        }
        _ => Ok(true),
    }
}

/// Begin to read again from its start, at `relay`, the one channel of `own`
/// of which such a read began there longest ago, where that is
/// CHANNEL_READ_AGAIN_SECS before `now` or more: the device's place in it
/// goes back to the first. Returns the channel, where one was due.
///
/// It is counted from when a read began, and not from when one ended: a
/// channel whose read never ends at a relay is due there no sooner than any
/// other, and keeps none of them from being read.
pub fn begin_one(
    conn: &Connection,
    relay: &[u8; 32],
    own: &[Own],
    now: i64,
) -> Result<Option<[u8; 32]>, PersonError> {
    let within = i64::try_from(CHANNEL_READ_AGAIN_SECS).unwrap_or(i64::MAX);
    let due = kept_rows::due_from_the_start(conn, relay, now, within)?;
    let pulled = |id: &[u8; 32]| own.iter().any(|own| own.is_pulled() && own.id == *id);
    let Some(channel) = due.into_iter().find(pulled) else {
        return Ok(None);
    };
    kept_rows::from_the_start(conn, relay, &channel, now)?;
    Ok(Some(channel))
}

/// `relay` has handed `channel` from its start to its end: `handed` is all
/// of it. Each entry that this device signed there, that the relay said it
/// stored and did not hand, waits to be sent to it again, as what a relay
/// had no room for does (see the module's documentation for what is not).
/// Returns how many wait that did not before.
///
/// All of it is one hold of the database's lock, whatever the relay handed:
/// so it goes by the revisions, and opens a slot only where the relay lacks
/// this device's entry there and another's stands above it.
pub fn ended(
    conn: &Connection,
    identity: &NodeIdentity,
    relay: &[u8; 32],
    channel: &Own,
    handed: &Handed,
) -> Result<usize, PersonError> {
    let own = identity.public_key();
    in_one(conn, || {
        let kept = kept_rows::kept(conn, relay, &channel.id)?;
        // In the channel of a name the entries of a slot are versions of one
        // file, whoever signed them, and what was carried is sent by a rule
        // of its own. In any other each entry is its device's own word.
        let of_a_name = matches!(channel.kind, Kind::Name(_));
        let carried_up_to = match of_a_name {
            true => kept_rows::carried_up_to(conn)?,
            false => 0,
        };
        let mut lacked = Vec::new();
        for held in entries::named_by(conn, &channel.id, &own)? {
            let carried = held.seq <= carried_up_to;
            let sent_to = match carried {
                true => kept.carried_to,
                false => kept.sent_to,
            };
            if held.seq <= sent_to
                && handed.lacks(conn, &channel.id, &own, &held)?
                && (!of_a_name || stands(conn, channel, &own, &held, carried)?)
            {
                lacked.push(held.seq);
            }
        }
        Ok(kept_rows::wait_again(conn, relay, &channel.id, &lacked)?)
    })
}

#[cfg(test)]
mod tests;
