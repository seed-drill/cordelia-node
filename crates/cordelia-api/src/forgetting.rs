//! What a device says it forgot, it forgets (decision 2026-12-23
//! (forgetting)): plain functions over the node's database.
//!
//! - **A secret it left goes by age** ([`left_by_age`], rule 2): 90 days
//!   after the device left it, in the hourly task.
//! - **What opens a shared channel goes with the channel** ([`what_opens`],
//!   rule 3): the seed of one dropped or moved from, and each seal of a
//!   seed that was read there.
//! - **A device that leaves its phrase keeps nothing it shared, typed or
//!   followed** ([`what_it_shared`], rule 4), whichever way it leaves.
//!
//! What goes by age goes by a time that another node agreed to (rule 1,
//! [`crate::state::SyncControl::by_age`]): every `now` here is that time.

use rusqlite::Connection;

use cordelia_storage::shared::{self as kept, Channel, State};
use cordelia_storage::shared_anew as rows;
use cordelia_storage::shared_pass as pass_rows;
use cordelia_storage::{acts, entries, follows, person as held_rows, shared_lists, shared_sharing};

use crate::person::PersonError;

/// Forget each secret of a change that the device left 90 days before
/// `now` or longer, and the notes of the names that only such a secret
/// could bring in (decision 2026-10-04 §3, §7.3). The secret applied stays.
/// Returns how many secrets went.
///
/// Nothing but a carry that a person asks for reads a secret left. A
/// device that was off for several changes counts from when it left, and
/// not from when each change was made.
pub(crate) fn left_by_age(conn: &Connection, now: i64) -> Result<usize, PersonError> {
    let forgotten = held_rows::forget_left_secrets(conn, now)?;
    held_rows::forget_names_before(conn, Some(now))?;
    Ok(forgotten)
}

/// Forget what opens the channel of `row`, which was dropped or moved from
/// and whose entries have gone: its seed, and in each offer read there the
/// seal that this device's key opens to a new channel's seed. The device
/// holds that new channel by its filing, where it moved there.
pub(crate) fn what_opens(conn: &Connection, row: &Channel) -> Result<(), PersonError> {
    kept::forget_seed(conn, row.id)?;
    rows::forget_seals_in(conn, &row.channel)?;
    Ok(())
}

/// [`what_opens`], of every channel dropped or moved from whose entries have
/// gone. One whose take-out has not ended, or whose offer still goes to its
/// relays (decision 2026-10-10 §7), is passed over: its own end forgets it.
pub(crate) fn what_opens_a_channel_left(conn: &Connection) -> Result<(), PersonError> {
    for row in kept::channels(conn)? {
        let left = matches!(row.state, State::Dropped | State::Moved);
        if left
            && pass_rows::channel_out(conn, row.id)?.is_none()
            && !crate::shared_anew::delivering(conn, &row)?
        {
            what_opens(conn, &row)?;
        }
    }
    Ok(())
}

/// Forget everything the device shared, typed or followed under the phrase
/// it leaves (decision 2026-10-10 §3.1, §3.4; decision 2026-11-06
/// (joining), rule 2.5): the shared channels it held with their entries
/// and seeds, its list of them, the shares it wrote and the keys typed,
/// each of which holds or brings a channel of that person's, the offers it
/// read, and every repository it follows. `but` is the one key typed that
/// stays ([`acts::forget_all`]).
pub(crate) fn what_it_shared(conn: &Connection, but: Option<&[u8; 32]>) -> Result<(), PersonError> {
    acts::forget_all(conn, but)?;
    shared_lists::forget_all(conn)?;
    for row in kept::channels(conn)? {
        entries::remove_channel(conn, &row.channel)?;
    }
    kept::forget_all(conn)?;
    for share in shared_sharing::shares(conn)? {
        entries::remove_channel(conn, &share.pair)?;
    }
    shared_sharing::forget_all(conn)?;
    rows::forget_all(conn)?;
    follows::unfollow_all(conn)?;
    Ok(())
}

#[cfg(test)]
mod tests;
