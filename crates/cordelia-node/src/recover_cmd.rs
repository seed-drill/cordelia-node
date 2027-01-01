//! `cordelia recover`: a person who has no device left that they trust
//! types their recovery phrase on a new machine (decision 2026-10-04
//! §9).
//!
//! The command goes in the order that §9 gives:
//!
//! 1. It says first that a removal from a device that remains is the
//!    better way, and whose words a recovery phrase is. It is refused on
//!    a device that already follows a phrase. It then asks for the
//!    phrase, and reads the phrase's own channel at every relay that the
//!    machine is set up with, saying which it could not reach: the phrase
//!    proves that channel's key, which no device can. Each relay at which
//!    it could not read that channel to its end is said again before the
//!    yes (decision 2026-10-17 §3.2): it may hold a later change.
//! 2. It takes the change entry with the highest number whose signatures
//!    hold and whose secret opens to its statement's commitment. Where
//!    another was handed that is not on that one's chain, the two were
//!    made apart: it shows both lists, asks which to recover from, and
//!    the statement it makes settles them.
//! 3. It reads that generation's personal channel, on from where each
//!    relay reached, round after round, for RECOVERY_READ_ON_MAX_SECS at
//!    most (decision 2026-10-17 §3.2), and shows every device, each with
//!    the first words of its key's fingerprint and how much it signed
//!    there: the statement's devices first, always; then
//!    the keys added since that count; then the records that do not
//!    count, in the order a reader keeps them, so that each device that
//!    may add has a row for its first three keys that the 64 kept out;
//!    256 rows in all. A key that several devices added is shown with
//!    each label beside the device that gave it (decision 2026-10-17
//!    §2.4). It says first where the answers could not
//!    all be kept: a statement has room for 256 removed keys. Of each
//!    device that counts it asks one of three things: the person still
//!    has it, it is lost or broken, or it may be in someone else's
//!    hands. No answer is suggested. A record that does not count is
//!    shown as that, and nothing is asked of it: unless it fails only
//!    for the bound of 64 counted devices, and a key signed it that may
//!    add and is not in someone else's hands, by what was said of it and
//!    of the device that added it. Such a key is asked about all the
//!    same: nothing is taken from it, and said to be gone it is removed.
//!    Where it is not asked about, the command says how its key is
//!    removed afterwards, if it is a device of the person's. Where
//!    more records of additions were written than a recovery keeps, it
//!    says before the first question, and again before its yes, how many
//!    keys of records that it read have no row at all, and how many rows
//!    that do not count are of a key one of whose records it did not
//!    keep: the line of such a row, where nothing is asked of it, says
//!    how its key is removed afterwards too.
//! 4. It shows the statement from the bytes that the phrase will sign
//!    (this machine as the only device, and as removed every device that
//!    is gone), the names that will be carried, and from whom the look
//!    takes; asks its yes; signs and seals; and hands the node the change
//!    entry. The node first reads the names' channels in the generations
//!    before, within `CARRY_READ_MAX_SECS`, before the change is shown to
//!    any relay (decision 2026-10-24 (removal), the third read of slice 8,
//!    its third finding); then it applies it and shows it to every relay
//!    at once, before anything is carried.
//! 5. The look is made once, by the node. The command goes on in a new
//!    process, which never held the phrase ([`recover_made`]): it stays
//!    until the look has ended, and says what it found.
//! 6. Each device that the person still has is added again by hand: the
//!    command says how.
//!
//! **The phrase stays in this process** (§5). It is typed with echo off,
//! proves the phrase's channel, opens the part of each change entry that
//! is for it, signs the statement, seals, signs a word for the look, and
//! is dropped before the node is handed anything. What crosses to the
//! node: proofs of a channel's key, each made for one connection; the
//! change entry; the phrase's statement key, which every device that
//! follows the phrase is given; the word for the look; and **the secrets
//! of the generation recovered from and of those before it,** which the
//! machine keeps as a device keeps a secret it left (§3, §9).

use std::collections::{BTreeSet, HashMap, HashSet};
use std::time::Duration;

use serde_json::{Value, json};
use zeroize::Zeroizing;

use cordelia_api::carry::{self, Allows, Word};
use cordelia_api::carrying::CONNECTION_CHANGED;
use cordelia_api::change::read_with;
use cordelia_api::look::{CarriedWordLook, held_named, joined, lists_of};
use cordelia_api::person::PersonError;
use cordelia_api::recover::{self, Answer, Candidate, Generation, Judged, Row};
use cordelia_core::protocol::{
    CARRY_PROOFS_MADE_AGAIN, CARRY_READ_MAX_SECS, LOCAL_API_BODY_MAX_BYTES, MAX_COUNTED_DEVICES,
    MAX_ENTRY_CHANNEL_BYTES_AT_RELAY, MAX_STATEMENT_REMOVED, RECOVERY_MAX_DEVICES_SHOWN,
    RECOVERY_MAX_LEFT_SECRETS, RECOVERY_MAX_NAMES, RECOVERY_PHRASE_READ_SECS,
    RECOVERY_READ_ON_MIN_BYTES, RECOVERY_READ_ON_READS, SECRETS_CHANNEL_NAME,
    STATUS_ANSWER_KEPT_SECS, kept_out_per_adder,
};
use cordelia_crypto::change_entry::ForPhrase;
use cordelia_crypto::entry::CheckedEntry;
use cordelia_crypto::statement::{Device, Statement, StatementError};
use cordelia_crypto::{derive, fingerprint};

use crate::carry_cmd::{
    Sessions, bytes_handed, entries_handed, from_written, key_written, mib, name_written,
    read_round, read_with_secret, read_with_secrets, saying_who_is_waited_for, taken_out_says,
};
use crate::person_cmd::wait::{self, RecoveryEnd};
use crate::person_cmd::{
    NOT_A_YES, NOT_AT_EVERY_RELAY_STATUS, counted, default_label, file_shown, list, look, named,
    names_this_device, own_key, text, time_of, typed_phrase, yes_to_the_change,
};
use crate::terminal::Terminal;
use crate::{Told, api_post_told, api_post_told_of, refuse_before_a_phrase, wipe_strings};

/// What `cordelia recover` says before it asks for anything (decision
/// 2026-10-04 §9).
const A_REMOVAL_IS_BETTER: &str = "\
Recovery is for when you have no device left that you trust. If a device of yours remains, do
not recover. On that device, run cordelia remove-device <device ID> for the one that is gone.
That stops no other device.

A recovery stops every other device of yours, and you add each one again by hand. It brings back
what the relays have. A relay is a cache, and not a backup.";

/// Whose words a recovery phrase is, said where one is asked for at a
/// recovery (decision 2026-10-04 §5).
const WHOSE_WORDS: &str = "\
The recovery phrase is the twelve words that Cordelia gave you. They are not the words of a
wallet. Never type a wallet's words here. Never type these words into a wallet.";

/// The three answers, as they are said before the first is asked.
const THREE_ANSWERS: &str = "\
For each device, type one of three answers. No answer is suggested.
  `have`   You still have it. It stops, and you add it again by hand from this machine.
  `lost`   It is lost or broken. The recovery removes it, and brings back what it wrote.
  `hands`  Someone else possibly has it. The recovery removes it. It does not bring back what
           that device wrote, or what a device that it added wrote. To copy that in later, use
           the recovery phrase: cordelia sync carry <name> --from <device>";

/// What is said of a record that does not count, in the place of a
/// question (decision 2026-10-04 §9, step 3). `removed` is whether the
/// change recovered from, or one made apart from it that the recovery
/// settles, lists the record's key as removed: a removed key stays
/// removed in every change after, and in the one that this recovery
/// makes.
///
/// **A key that fails only for the bound of 64 counted devices, and is
/// not asked about, may be a device of the person's:** each key that
/// added it may be in someone else's hands. The row says how its key is
/// removed afterwards, and what then brings in what it wrote, with the
/// key written whole, as both commands take it ([`removed_afterwards`]).
///
/// **So may a key one of whose records was read and is not among those
/// kept** ([`Row::record_let_go`]): the record that went may be the one
/// by which it would have been asked about. Its row says the same.
fn not_asked_says(row: &Row, removed: bool) -> String {
    // Whether the row may be of a device of the person's: a record of
    // its key fails only for the bound of 64, or one that was read for
    // its key is not among the records kept.
    let may_be_a_device = !row.no_room.is_empty() || row.record_let_go;
    match (removed, !may_be_a_device) {
        (true, _) => "  It does not count as a device. Cordelia asks nothing of it, and brings \
                      back nothing that it wrote. It was removed before this recovery, and stays \
                      removed."
            .to_string(),
        (false, true) => NOT_ASKED.to_string(),
        (false, false) => format!("{NOT_ASKED} {}", removed_afterwards(&key_written(&row.key))),
    }
}

/// What is said of a device of the change recovered from that another
/// change the recovery read removed (decision 2026-10-24 (removal), rule
/// 22).
const REMOVED_APART: &str = "  Another change that Cordelia read removed it. That change was made \
    separately from this one. Cordelia asks nothing of it, and brings back nothing that it wrote. \
    It stays removed.";

/// What is said of a device that counts, where another change removed every
/// device that added it: whoever holds one of those may have made this one.
const ITS_ADDER_IS_REMOVED: &str = "  Another change that Cordelia read removed the device that \
    added it. If you did not add this one yourself, answer `hands`.";

/// Whether every device that added the one of `row` is one that a change
/// has removed.
fn added_by_removed_alone(row: &Row, removed_already: &dyn Fn(&[u8; 32]) -> bool) -> bool {
    row.added_by.is_some() && row.adders().all(|adder| removed_already(&adder))
}

/// What is said of a record that does not count and whose key no change
/// has removed.
const NOT_ASKED: &str = "  It does not count as a device. Cordelia asks nothing of it, and \
    brings back nothing that it wrote. It is not removed.";

/// How the key of a device that a recovery asked nothing of is removed
/// afterwards, on the machine that has recovered, and what then brings
/// in what that device wrote (decision 2026-10-04 §9, step 3). `key` is
/// the key written whole, or what stands for one.
///
/// `cordelia remove-device` takes a key that is in no list of the last
/// change: it says that this is no device it knows of, and asks a typed
/// word before the yes and the phrase. The key is then a removed key,
/// which `cordelia sync carry --from` names by that same writing, and
/// the machine still holds the secret of the generation recovered from.
fn removed_afterwards(key: &str) -> String {
    format!(
        "If it is a device of yours that is gone, run `cordelia remove-device {key}` later on \
         this machine. Then run `cordelia sync carry <name> --from {key}` with the recovery \
         phrase, to copy in what it wrote. If you still have it, add it again by hand."
    )
}

/// What is said, in the place of nothing, of a key that is asked about
/// though it does not count (decision 2026-10-04 §9, step 3): its record
/// fails only for the bound of 64 counted devices, and a key signed it
/// that may add and is not in someone else's hands
/// ([`recover::asked_for_room`]). What each answer does is another thing
/// for it than for a device that counts. **Each key that is said to be
/// gone takes one of the removals that the phrase has left,** and `left`
/// is how many there are now.
fn asked_for_room_says(left: usize) -> String {
    format!(
        "  That is the only fault of its addition, so Cordelia asks about it all the same. This \
         recovery brings back nothing that it wrote, whatever your answer. `lost` or `hands` \
         removes it. Then `cordelia sync carry <name> --from <device>`, with the recovery \
         phrase, can copy in what it wrote. `have` leaves it for you to add again by hand. Each \
         device that you remove uses one of the removals that the recovery phrase has left: \
         {left} of {MAX_STATEMENT_REMOVED}."
    )
}

/// What is said of a key that is asked about for the bound of 64 alone,
/// before its answer is asked: what is said of any row ([`row_says`]),
/// and what the answers do for it ([`asked_for_room_says`]). It is asked
/// under the first adder, in the order of the rows, that is not in
/// someone else's hands ([`recover::asked_for_room`]), and the row shows
/// every such adder, each with its label (decision 2026-10-17 §2.4).
/// `left` is how many removals the phrase has left.
fn for_room_says(rows: &[Row], answers: &[Answer], at: usize, number: u64, left: usize) -> String {
    let says = row_says(rows, answers, at, number);
    format!("{says}\n{}", asked_for_room_says(left))
}

/// The key for whose record a row that does not count is asked about
/// all the same ([`recover::asked_for_room`]): **none where a change has
/// removed the row's key already** (decision 2026-10-04 §9, step 3).
/// `removed` says whether one has: the change recovered from, or one
/// made apart from it, which the recovery settles. Such a key stays
/// removed whatever is said of it, so nothing is asked, and the row says
/// what a removed key's row says.
fn asked_though_it_does_not_count(
    rows: &[Row],
    answers: &[Answer],
    at: usize,
    removed: bool,
) -> Option<([u8; 32], u64)> {
    match removed {
        true => None,
        false => recover::asked_for_room(rows, answers, at),
    }
}

/// How many removals the phrase has left, as a row is asked about
/// (decision 2026-10-04 §9, step 3): what the change has room for
/// ([`recover::Room::can_go`]), less each key that was said to be gone
/// so far and that no change had removed.
fn removals_left(
    room: &recover::Room,
    rows: &[Row],
    answers: &[Answer],
    removed: impl Fn(&[u8; 32]) -> bool,
) -> usize {
    let said_gone = recover::gone(rows, answers);
    let taken = said_gone.iter().filter(|key| !removed(key)).count();
    room.can_go.saturating_sub(taken)
}

/// What is said before the first question where the answers could not
/// all be kept (decision 2026-10-04 §9, step 3): a statement has room for
/// 256 removed keys, and lists every key removed so far.
fn room_says(room: &recover::Room) -> Option<String> {
    if room.for_every_answer() {
        return None;
    }
    Some(format!(
        "\nPossibly some answers do not fit in the change. A change has room for \
         {MAX_STATEMENT_REMOVED} removed devices, and lists each device removed so far. {} \
         removed already, and {} asked about here. You can say that at most {} of them are gone \
         (`lost` or `hands`). If you say more, Cordelia cannot make the change, and does nothing.",
        match room.removed {
            1 => "1 is".to_string(),
            n => format!("{n} are"),
        },
        match room.asked {
            1 => "1 device is".to_string(),
            n => format!("{n} devices are"),
        },
        room.can_go
    ))
}

/// What is said of the records beyond the rows that are shown, where
/// there are any (decision 2026-10-04 §9, step 3): how many, and that
/// nothing is asked of them. A device of the person's may be among
/// them: the new machine keeps each key as left out, `cordelia devices`
/// shows it there, and its key is removed afterwards as that of a row
/// that was not asked about is ([`removed_afterwards`]).
fn not_shown_says(not_shown: usize) -> Option<String> {
    if not_shown == 0 {
        return None;
    }
    Some(format!(
        "Cordelia does not show {}, beyond the {RECOVERY_MAX_DEVICES_SHOWN} that it shows. It \
         asks nothing of them. Run `cordelia devices` on this machine to see each one with its \
         device ID. {}",
        counted(not_shown, "more added device"),
        removed_afterwards("<device ID>")
    ))
}

/// What is said where a recovery did not keep every record of an
/// addition that it read (decision 2026-10-04 §9, step 3): a reader
/// keeps 256 records that do not count, in the order of keeping
/// (decision 2026-10-17 §2.2), so where more were written, one that was
/// read is not among them.
/// `number` is the number of the change recovered from. It gives two
/// numbers, and is said where either is not 0:
///
/// - **how many keys have no row at all** ([`Generation::no_row`]): no
///   record that was read for such a key was kept. Nothing is asked of
///   it, nothing that it wrote is brought back, and this machine does
///   not hold its key;
/// - **how many rows that do not count are of a key one of whose records
///   was not kept** ([`rows_of_a_record_let_go`]): the row is by another
///   record, and the one that went may be the one by which the key would
///   have been asked about. Where nothing is asked of such a row, its
///   line gives its key ([`not_asked_says`]).
///
/// **A device of the person's that was added since the change, and that
/// the bound of 64 kept out, may be among either.** Its key is removed
/// afterwards as that of a row that was not asked about is
/// ([`removed_afterwards`]), and one that the person still has is added
/// again by hand. **What is kept, and shown, leaves each adder that may
/// add its first `KEPT_OUT_PER_ADDER` such keys** (decision 2026-10-17
/// §2.2, §2.5), or fewer where a statement of the old layout counts more
/// than 32 devices ([`kept_out_per_adder`]): it says so, with the floor of
/// its statement, so that a person knows that only an adder that added
/// more than that can have left one of theirs out.
///
/// It is said before the first question ([`said_first`]), and again
/// before the yes ([`will_do_lines`]).
fn no_row_says(generation: &Generation, number: u64) -> Option<String> {
    let (no_row, rows) = (generation.no_row, rows_of_a_record_let_go(generation));
    if no_row == 0 && rows == 0 {
        return None;
    }
    let mut found = Vec::new();
    let mut of_each = String::new();
    if no_row > 0 {
        found.push(format!(
            "Cordelia read additions of {} that it does not show here",
            counted(no_row, "device")
        ));
        of_each.push_str(
            " Cordelia asks nothing of a device that it does not show, and brings back nothing \
             that it wrote. This machine cannot show its device ID.",
        );
    }
    if rows > 0 {
        found.push(format!(
            "{} another addition that Cordelia read and did not keep",
            match rows {
                1 => "1 device that does not count has".to_string(),
                n => format!("{n} devices that do not count have"),
            }
        ));
        of_each.push_str(
            " Where Cordelia asks nothing of such a device, it brings back nothing that the \
             device wrote. The line of that device shows its device ID.",
        );
    }
    // The floor is that of the statement: one of the old layout may list,
    // and count, more devices than MAX_COUNTED_DEVICES until a change is
    // made on this version, and keeps fewer for each adder meanwhile
    // (decision 2026-12-16 (post-quantum seals), rule 15).
    let counted = counted_of(generation);
    let floor = kept_out_per_adder(counted);
    Some(format!(
        "{}. This is because your devices wrote more additions than a recovery keeps. Cordelia \
         keeps at least {floor} of them for each device that can add devices. They are the first \
         {floor} devices that it added since change {number}, past the limit of {counted} \
         devices that count. A device that added more than {floor} possibly has one that is not \
         shown here. A device of yours that was added since change {number} is possibly among \
         them.{of_each} {}",
        found.join(". "),
        removed_afterwards("<device ID>")
    ))
}

/// How many devices count under the generation's statement, as the bound
/// of [`no_row_says`] and [`row_says`] says it: MAX_COUNTED_DEVICES, or more
/// where a statement of the old layout lists and counts more (decision
/// 2026-12-16 (post-quantum seals), rule 15).
fn counted_of(generation: &Generation) -> usize {
    counted_in(&generation.rows)
}

/// [`counted_of`], of `rows`.
fn counted_in(rows: &[Row]) -> usize {
    rows.iter()
        .filter(|row| row.counts)
        .count()
        .max(MAX_COUNTED_DEVICES)
}

/// How many of the rows that are shown do not count and are of a key
/// one of whose records was read and is not among those kept
/// ([`Row::record_let_go`]). A row that counts is asked about whatever
/// became of another record of its key, and is not among them.
fn rows_of_a_record_let_go(generation: &Generation) -> usize {
    let rows = generation.rows.iter();
    rows.filter(|row| !row.counts && row.record_let_go).count()
}

/// What is said before the first question, once the rows are introduced
/// (decision 2026-10-04 §9, step 3), each after an empty line: where the
/// answers could not all be kept ([`room_says`]), and where the recovery
/// did not keep every record that it read ([`no_row_says`]).
fn said_first(room: &recover::Room, generation: &Generation, number: u64) -> Vec<String> {
    let mut says: Vec<String> = room_says(room).into_iter().collect();
    says.extend(no_row_says(generation, number).map(|says| format!("\n{says}")));
    says
}

/// The command that a recovery goes on to when its change is made:
/// [`recover_made`], in a process of its own.
pub const MADE_COMMAND: &str = "recover-made";

/// How long the node is waited for where it reads at the relays.
const READ_WAITS: Duration = Duration::from_secs(60);

/// What the node answered, or its refusal as this command's own error.
/// **It is asked so before the change alone:** once the change is made,
/// "nothing was made" is never true, and a node that does not answer is busy
/// ([`TheNode`]).
fn told(asked: anyhow::Result<Told>) -> anyhow::Result<Value> {
    match asked? {
        Told::Yes(answer) => Ok(answer),
        Told::No { message, .. } => anyhow::bail!("{message}\nNothing was made."),
    }
}

/// Read the phrase's own channel, whose secret is `secret`, at every
/// relay, through the node, for RECOVERY_PHRASE_READ_SECS at most, and say
/// of which relay it could not be read to its end. The proofs are made
/// over `sessions`: where a connection has changed since those were said,
/// they are asked for again, and the proofs are made again
/// ([`read_with_secret`], decision 2026-10-04 §16). Returns what was
/// handed, and what the node says of each relay.
fn read_phrase_channel(
    config_path: &str,
    secret: &[u8; 32],
    sessions: &mut Sessions,
    own: &[u8; 32],
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    let secs = RECOVERY_PHRASE_READ_SECS;
    let (entries, relays) = read_with_secret(config_path, secret, sessions, own, secs)?;
    for (relay, read) in not_read_to_its_end(&relays) {
        println!("  Could not read it at {relay} to its end ({read}).");
    }
    Ok((entries, relays))
}

/// Text of a field in which a relay may have chosen words, as why its
/// read stopped: printed as a name is, it makes no line of its own
/// (decision 2026-10-04 §16).
fn relays_words(of: &Value, field: &str) -> String {
    crate::history_cmd::printable(text(of, field))
}

/// The relays that a recovery asks for the lists of the changes before the
/// one it recovers from (decision 2026-10-17 (recovery), rule 14.6), and
/// those that it does not: **a relay at which it could not read that
/// change's own list to its end is not waited for again.** Where that is
/// every relay, each is asked.
fn asked_for_the_lists_before(read: &PersonalRead) -> (Vec<String>, Vec<String>) {
    let asked = read.at(&[ReadAs::Whole, ReadAs::NotHeld]);
    match asked.is_empty() {
        true => (read.at(&[ReadAs::Part, ReadAs::Nothing]), Vec::new()),
        false => (asked, read.at(&[ReadAs::Part, ReadAs::Nothing])),
    }
}

/// The relays at which a channel could not be read to its end, of what
/// the node says of each relay: each by its name.
fn not_read_at(relays: &[Value]) -> Vec<String> {
    let not_read = not_read_to_its_end(relays);
    not_read.into_iter().map(|(relay, _)| relay).collect()
}

/// Of what the node says of each relay, those at which a channel could
/// not be read to its end, with what is said of each: a relay that
/// handed the channel whole, or holds none of it, is not among them.
fn not_read_to_its_end(relays: &[Value]) -> Vec<(String, String)> {
    relays
        .iter()
        .filter(|relay| !matches!(text(relay, "read"), "whole" | recover::NOT_HELD))
        .map(|relay| (text(relay, "relay").into(), relays_words(relay, "read")))
        .collect()
}

/// What is said where no change of the phrase was found (decision
/// 2026-10-04 §9, §16). Where every relay that was reached was read to
/// its end, none of them holds one. **Where one could not be read, that
/// is what is said, with the relay's name:** it is never said to hold
/// none for that.
fn none_found_says(not_read: &[String]) -> String {
    if not_read.is_empty() {
        return "no relay that Cordelia reached has a change of this recovery phrase. There is \
                nothing to recover from there. If you used relays of your own, add them to this \
                machine's configuration first. Then restart the node, and run `cordelia recover` \
                again. Possibly these are not the words of your devices' recovery phrase. Or the \
                relays dropped what they had. A relay drops what nobody used for 90 days. Nothing \
                was done."
            .to_string();
    }
    format!(
        "could not read the recovery phrase's own channel to its end at {}. Cordelia found no \
         change of this recovery phrase in what it read. So it does not know if a relay has one. \
         Run `cordelia recover` again. Nothing was done.",
        not_read.join(", ")
    )
}

/// The mark of a holding that a relay answers under where it holds none
/// of a channel, as the node writes a mark.
fn no_mark() -> String {
    hex::encode(cordelia_storage::relay::NO_MARK)
}

/// How one relay stands while a recovery reads its personal channel on
/// (decision 2026-10-17 §3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
struct ReadingOn {
    /// The relay, by its name.
    relay: String,
    /// What is said of the read there, as the node says it: `whole`,
    /// `part`, `not held`, or why it was not read.
    read: String,
    /// How many entries of the channel it handed, over every round.
    handed: u64,
    /// What those came to, as a relay counts them against a channel's
    /// cap.
    bytes: u64,
    /// The place that the read reached there, as the node said it: the
    /// mark of the relay's holding, and the place.
    place: Option<(String, u64)>,
    /// Whether it is asked again in the next round.
    on: bool,
    /// How many readings it was asked in, the first round's among them:
    /// RECOVERY_READ_ON_READS at most, its own, whatever another relay
    /// does.
    readings: u64,
    /// Why its reading on stopped, where it was read in part or not at
    /// all.
    why: Option<String>,
    /// Whether its last reading was one where its connection changed.
    changed: bool,
    /// The node key of the connection that its last reading was on, as
    /// the node said it: where it was read to its end, the key of the
    /// relay that this recovery read (decision 2026-10-19 §4, rule 10).
    key: Option<String>,
}

impl ReadingOn {
    /// How a relay stands after the first round, of what the node said
    /// of it last, where it was asked in `readings` readings of that
    /// round. It is read on where it was read in part, the read moved on
    /// from the start and nothing speaks against it ([`not_read_on`]), and
    /// where its connection changed.
    fn first(said: &Value, readings: u64) -> Self {
        let mut at = Self {
            relay: text(said, "relay").to_string(),
            read: relays_words(said, "read"),
            handed: entries_handed(said),
            bytes: bytes_handed(said),
            place: None,
            on: false,
            readings,
            why: None,
            changed: false,
            key: said["key"].as_str().map(str::to_string),
        };
        let place = place_of(said);
        if at.read == "whole" && place.as_ref().is_some_and(|(mark, _)| *mark == no_mark()) {
            // It answered that it holds none of the channel.
            at.read = match at.handed {
                0 => recover::NOT_HELD.into(),
                _ => "part".into(),
            };
            if at.handed > 0 {
                at.why = Some("it has none of it now".into());
            }
        }
        // Its connection changed at every reading of the first round: it
        // is read in the next round, from the start, over the connection
        // there is then.
        at.changed = at.read == CONNECTION_CHANGED;
        let moved = at.read == "part"
            && place
                .as_ref()
                .is_some_and(|(mark, next)| (mark.as_str(), *next) != (no_mark().as_str(), 0));
        let against = not_read_on(said).filter(|_| moved);
        at.on = at.changed || (moved && against.is_none());
        at.why = against.map(str::to_string).or(at.why);
        at.place = place;
        at
    }

    /// Take what the node said of the relay in a round after the first,
    /// where it was asked from its place: `None` where the node said
    /// nothing of it. Returns the line that is said of it after the
    /// round.
    ///
    /// - **Read to its end** at a place under a mark: it stops there.
    /// - **Read in part, and the place moved on:** it is asked again,
    ///   where nothing speaks against it ([`not_read_on`]).
    /// - **Read in part, and the place did not move** (the round ended
    ///   before a page, or at a page of which nothing is an entry of the
    ///   channel): that is no progress, and it is not asked again.
    /// - **It holds none of the channel now** (it says so, or answers
    ///   to its end under no mark): where it handed part of it, it is
    ///   read in part; where it handed nothing, it holds none of it.
    /// - **Its connection changed:** it handed nothing, and is asked
    ///   again in the next round from the same place, over the connection
    ///   there is then, where it has a reading left.
    /// - **Anything else** (it was not reached, or not read): it is not
    ///   asked again, and stays as it was.
    fn round(&mut self, said: Option<&Value>) -> String {
        self.on = false;
        let read = said.map(|said| relays_words(said, "read"));
        let read = read.as_deref().unwrap_or_default();
        self.changed = read == CONNECTION_CHANGED;
        let place = said.and_then(place_of);
        // What it handed in the round counts, however the round ended.
        if let Some(said) = said {
            self.handed += entries_handed(said);
            self.bytes += bytes_handed(said);
        }
        let holds_none = read == recover::NOT_HELD
            || (read == "whole" && place.as_ref().is_some_and(|(mark, _)| *mark == no_mark()));
        if holds_none && self.handed == 0 {
            self.read = recover::NOT_HELD.into();
            return format!("  {}: it has none of it.", self.relay);
        }
        if holds_none {
            return self.in_part("it has none of it now");
        }
        if read == CONNECTION_CHANGED {
            self.on = true;
            return format!(
                "  {}: its connection changed. Cordelia reads it again from the same place.",
                self.relay
            );
        }
        if !matches!(read, "whole" | "part") {
            let why = match read {
                "" => "the node said nothing of it".to_string(),
                read => format!("it was {read}"),
            };
            return self.in_part(&why);
        }
        if read == "whole" {
            self.read = "whole".into();
            self.place = place;
            self.key = said
                .and_then(|said| said["key"].as_str())
                .map(str::to_string);
            return format!(
                "  {}: read to its end, {} MiB.",
                self.relay,
                mib(self.bytes)
            );
        }
        if place.is_none() || place == self.place {
            return self.in_part("it sent nothing more");
        }
        self.place = place;
        if let Some(why) = said.and_then(not_read_on) {
            return self.in_part(why);
        }
        self.on = true;
        format!("  {}: {} MiB read so far.", self.relay, mib(self.bytes))
    }

    /// Stop reading on at the relay for `why`: the line that says so. It
    /// is read in part where it handed an entry of the channel, and
    /// otherwise nothing of it was read there ([`read_as`]).
    fn in_part(&mut self, why: &str) -> String {
        self.on = false;
        self.why = Some(why.to_string());
        match self.handed {
            0 => format!("  {}: Cordelia read none of it, because {why}.", self.relay),
            _ => format!(
                "  {}: read in part, {} MiB, because {why}.",
                self.relay,
                mib(self.bytes)
            ),
        }
    }

    /// The place to ask from, as the node is handed it.
    fn from(&self) -> Option<Value> {
        let (mark, place) = self.place.as_ref()?;
        Some(json!({ "relay": self.relay, "mark": mark, "place": place }))
    }

    /// What is said of the relay once the reading on has ended, as the
    /// node says it of a read.
    fn said(&self) -> Value {
        let mut said = json!({ "relay": self.relay, "read": self.read, "entries": self.handed });
        if let Some(why) = &self.why {
            said["why"] = why.as_str().into();
        }
        if let Some(key) = &self.key {
            said["key"] = key.as_str().into();
        }
        said
    }
}

/// Why a relay that was still sending is not read on.
fn made_all_reads() -> String {
    format!("Cordelia made all {RECOVERY_READ_ON_READS} reads")
}

/// Why a relay that hands too little in a reading is not read on.
const TOO_LITTLE: &str = "it sends too little";

/// Why a relay that was away as a reading ended is not read on.
const NOT_REACHED: &str = "it was not reached";

/// Why a relay that was read in part, as the node said it, is not read on
/// (decision 2026-10-17 (recovery), rule 14.6). `None` where it is.
///
/// - **It was away as the reading ended,** whatever it handed before: it was
///   waited for until then. A node of an earlier version does not say so, and
///   its relay counts as one that was there.
/// - It took all of its time and handed less than
///   RECOVERY_READ_ON_MIN_BYTES. An entry that a relay hands twice counts
///   once. A read that ended before its time is no slow relay's.
fn not_read_on(said: &Value) -> Option<&'static str> {
    if said["away"] == true {
        return Some(NOT_REACHED);
    }
    let little = said["out_of_time"] == true && bytes_handed(said) < RECOVERY_READ_ON_MIN_BYTES;
    little.then_some(TOO_LITTLE)
}

/// The place that the node said a read reached at a relay: the mark and
/// the place, where it said them.
fn place_of(said: &Value) -> Option<(String, u64)> {
    Some((said["mark"].as_str()?.to_string(), said["place"].as_u64()?))
}

/// Read the personal channel of the change numbered `number` on, from
/// where each relay reached, round after round (decision 2026-10-17
/// §3.2). `round` reads it once: at every relay where it is given no
/// relays, and otherwise at those it is given alone, each from its place
/// in what it is given. `say` says a line.
///
/// 1. **The first round is the read of today:** from the start, at every
///    relay, for CARRY_READ_MAX_SECS at most. **A relay whose connection
///    changed is read again in it,** alone and from the start, over the
///    connection there is then, as the read of today reads it again:
///    CARRY_PROOFS_MADE_AGAIN times at most, each one of its own readings.
/// 2. **Each relay that it read in part, where the read moved on, is
///    asked again from the place it reached, and no other.** After the
///    first round the command says that it reads on, and after each
///    round one line of each relay that it asked: how far it has read,
///    as a relay counts it against its cap.
/// 3. **It stops at a relay that has handed the channel to its end or
///    holds none of it, at one that was not reached in a round or as it
///    ended, at one where a round did not move the place, at one that handed
///    too little in a round ([`not_read_on`]), and at one that has been asked in
///    RECOVERY_READ_ON_READS rounds:** each relay has its own
///    count, so what one relay does never costs another a reading. **In a
///    round after the first, a relay whose connection changed is asked
///    again in the next round,** from where it was, over the connection
///    there is then: that is one of its own readings, and no relay is read
///    again within such a round. So there are RECOVERY_READ_ON_READS rounds
///    at most, each one reading of CARRY_READ_MAX_SECS at every relay
///    asked but the first, which is up to CARRY_PROOFS_MADE_AGAIN readings
///    longer where a connection changed in it; and what a reading takes
///    beyond that never costs the reading that reaches a channel at its
///    cap. A relay that handed part and then holds none of it is read in
///    part, and one that handed nothing and holds none of it holds none.
///    Each relay read on that is not read to its end keeps why its reading
///    on stopped, and what is said of it says it (`why`).
///
/// Returns every entry handed, each once, and what is said of each relay
/// in the node's order, as the node says it of a read: a relay read on
/// is said `whole` where it was read to its end, and otherwise `part`,
/// with how many entries of the channel it handed in every round.
fn read_on(
    number: u64,
    mut round: impl FnMut(
        Option<&[String]>,
        &[Value],
    ) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)>,
    mut say: impl FnMut(String),
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    let mut kept: HashSet<[u8; 32]> = HashSet::new();
    let mut entries: Vec<CheckedEntry> = Vec::new();
    let mut keep = |handed: Vec<CheckedEntry>| {
        for entry in handed {
            if kept.insert(entry.id()) {
                entries.push(entry);
            }
        }
    };
    let (first, mut relays) = round(None, &[])?;
    keep(first);
    // The read of today reads again, from the start, a relay whose
    // connection changed: the others answered, and what they said stands.
    let mut readings: HashMap<String, u64> = HashMap::new();
    for _ in 0..CARRY_PROOFS_MADE_AGAIN {
        let changed: Vec<String> = relays
            .iter()
            .filter(|said| text(said, "read") == CONNECTION_CHANGED)
            .map(|said| text(said, "relay").to_string())
            .collect();
        if changed.is_empty() {
            break;
        }
        let (handed, again) = round(Some(&changed), &[])?;
        keep(handed);
        for relay in &changed {
            *readings.entry(relay.clone()).or_insert(1) += 1;
        }
        for said in again {
            let of = relays.iter_mut().find(|of| of["relay"] == said["relay"]);
            if let Some(of) = of {
                *of = said;
            }
        }
    }
    let first = |said: &Value| {
        let readings = readings.get(text(said, "relay")).copied().unwrap_or(1);
        ReadingOn::first(said, readings)
    };
    let mut at: Vec<ReadingOn> = relays.iter().map(first).collect();
    for relay in &at {
        if !relay.on && !matches!(relay.read.as_str(), "whole" | recover::NOT_HELD) {
            say(format!(
                "  Could not read the list of devices and names at {} to its end ({}).",
                relay.relay, relay.read
            ));
        }
    }
    // Only a relay that handed part of the channel says that it is larger
    // than one read: one whose connection changed handed nothing.
    let larger: Vec<&ReadingOn> = at.iter().filter(|r| r.on && !r.changed).collect();
    if let Some(left) = larger
        .iter()
        .map(|r| RECOVERY_READ_ON_READS.saturating_sub(r.readings))
        .max()
    {
        let names: Vec<&str> = larger.iter().map(|r| r.relay.as_str()).collect();
        say(format!(
            "\nThe list of devices and names of change {number} is larger than one read. \
             Cordelia reads on at {}. A relay can have up to {} MiB of it, which takes up to {} \
             reads. Cordelia makes up to {left} more reads. Each read takes up to {} minutes, \
             and some time beyond that. Press Ctrl-C to stop here. Then nothing is made.",
            names.join(", "),
            MAX_ENTRY_CHANNEL_BYTES_AT_RELAY / (1024 * 1024),
            RECOVERY_READ_ON_READS,
            CARRY_READ_MAX_SECS / 60
        ));
    }
    for relay in at.iter().filter(|relay| relay.on) {
        say(match relay.changed {
            true => format!(
                "  {}: its connection changed. Cordelia reads it again from the same place.",
                relay.relay
            ),
            false => format!("  {}: {} MiB read so far.", relay.relay, mib(relay.bytes)),
        });
    }
    loop {
        // A relay that has been asked in so many rounds is asked no more.
        for relay in at.iter_mut().filter(|relay| relay.on) {
            if relay.readings >= RECOVERY_READ_ON_READS {
                let made = match relay.changed {
                    true => format!(
                        "{}, and its connection changed at the last read",
                        made_all_reads()
                    ),
                    false => made_all_reads(),
                };
                say(relay.in_part(&made));
            }
        }
        let asked: Vec<String> = at
            .iter()
            .filter(|r| r.on)
            .map(|r| r.relay.clone())
            .collect();
        if asked.is_empty() {
            break;
        }
        for relay in at.iter_mut().filter(|relay| relay.on) {
            relay.readings += 1;
        }
        let from: Vec<Value> = at
            .iter()
            .filter(|r| r.on)
            .filter_map(ReadingOn::from)
            .collect();
        let (handed, relays) = round(Some(&asked), &from)?;
        keep(handed);
        for relay in at.iter_mut().filter(|relay| asked.contains(&relay.relay)) {
            let said = relays
                .iter()
                .find(|said| text(said, "relay") == relay.relay);
            say(relay.round(said));
        }
    }
    Ok((entries, at.iter().map(ReadingOn::said).collect()))
}

/// What a recovery knows of one relay for a personal channel that it
/// read there (decision 2026-10-04 §16): one of four things.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ReadAs {
    /// The relay handed the channel to its end.
    Whole,
    /// The relay handed one entry of the channel at least, and the read
    /// did not reach the channel's end.
    Part,
    /// The relay holds none of the channel.
    NotHeld,
    /// Nothing is known of what the relay holds: it was not reached, or
    /// the read ended before any entry of the channel was handed.
    Nothing,
}

/// Which of the four things the node's word of a relay is ([`ReadAs`]).
/// **A read that the node calls `part` handed an entry only where the
/// node says that it did:** it says how many entries of the channel
/// each relay handed, and a read in part with none is one of which
/// nothing is known. A relay that handed an entry at one reading, and
/// was not read to its end, was read in part, whatever was said of it at
/// a later reading.
fn read_as(relay: &Value) -> ReadAs {
    match (text(relay, "read"), entries_handed(relay)) {
        ("whole", _) => ReadAs::Whole,
        (_, 1..) => ReadAs::Part,
        (recover::NOT_HELD, _) => ReadAs::NotHeld,
        _ => ReadAs::Nothing,
    }
}

/// What a recovery read of the personal channel of the change that it
/// recovers from, relay by relay (decision 2026-10-04 §16): each relay
/// that the node said anything of, by its name, in the node's order,
/// with which of the four things is known of it and what the node said
/// of the read there.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct PersonalRead {
    relays: Vec<(String, ReadAs, String)>,
    /// Why the reading on stopped at each relay that was read on and is
    /// read in part, by its name (decision 2026-10-17 §3.3).
    why: Vec<(String, String)>,
    /// The node key of the connection that it was read on, as a key is
    /// written, of each relay that the node said one of, by its name: what
    /// a relay that a device's carried word names is known by (decision
    /// 2026-10-19 §4, rule 10).
    keys: Vec<(String, String)>,
}

impl PersonalRead {
    fn of(relays: &[Value]) -> Self {
        let of = |relay: &Value| {
            let (name, said) = (text(relay, "relay"), relays_words(relay, "read"));
            (name.to_string(), read_as(relay), said)
        };
        let why = relays.iter().filter_map(|relay| {
            relay["why"].as_str()?;
            Some((text(relay, "relay").to_string(), relays_words(relay, "why")))
        });
        let keys = relays.iter().filter_map(|relay| {
            let key = relay["key"].as_str()?;
            Some((text(relay, "relay").to_string(), key.to_string()))
        });
        Self {
            relays: relays.iter().map(of).collect(),
            why: why.collect(),
            keys: keys.collect(),
        }
    }

    /// The node key, as a key is written, of each relay that this
    /// recovery read (decision 2026-10-19 §4, rule 10): each at which it
    /// read the channel to its end, by the key of the connection that it
    /// read on.
    fn read_by(&self) -> Vec<String> {
        let whole = self.at(&[ReadAs::Whole]);
        let of_those = self.keys.iter().filter(|(relay, _)| whole.contains(relay));
        of_those.map(|(_, key)| key.clone()).collect()
    }

    /// The relays of which `known` is what is known, each by its name,
    /// and with why its reading on stopped, where that is known.
    fn at_with_why(&self, known: &[ReadAs]) -> Vec<String> {
        let why = |relay: &String| self.why.iter().find(|(of, _)| of == relay);
        let named = |relay: String| match why(&relay) {
            Some((_, why)) => format!("{relay} ({why})"),
            None => relay,
        };
        self.at(known).into_iter().map(named).collect()
    }

    /// The relays that did not answer, or that sent too little: each that
    /// was not read to its end, but for one that was still sending as it
    /// should at the last of the readings that Cordelia makes.
    fn fell_short(&self) -> Vec<String> {
        let paced = |relay: &String| {
            let why = self.why.iter().find(|(of, _)| of == relay);
            why.is_some_and(|(_, why)| *why == made_all_reads())
        };
        let mut short = self.at(&[ReadAs::Part, ReadAs::Nothing]);
        short.retain(|relay| !paced(relay));
        short
    }

    /// The relays of which `known` is what is known, each by its name.
    fn at(&self, known: &[ReadAs]) -> Vec<String> {
        let relays = self.relays.iter();
        let of_those = relays.filter(|(_, read, _)| known.contains(read));
        of_those.map(|(relay, _, _)| relay.clone()).collect()
    }

    /// Whether any relay is one of which `known` is what is known.
    fn any(&self, known: ReadAs) -> bool {
        self.relays.iter().any(|(_, read, _)| *read == known)
    }
}

/// What a recovery is refused with, before it asks anything, where
/// nothing is known of the personal channel of the change it recovers
/// from, numbered `number` (decision 2026-10-04 §9, step 3; §16): **no
/// relay handed an entry of it, and none said that it holds none of
/// it.** Each relay was not reached, or its read ended with nothing: the
/// refusal names each, with what was said of it, and says to run the
/// command again.
///
/// `None` wherever something is known at one relay at least: the channel
/// was read there to its end or in part, or the relay holds none of it.
/// The command then goes on with what it could read, and says before its
/// yes what it could not ([`WasRead::lines`]).
fn personal_not_read_says(number: u64, read: &PersonalRead) -> Option<String> {
    let known = [ReadAs::Whole, ReadAs::Part, ReadAs::NotHeld];
    if known.iter().any(|known| read.any(*known)) {
        return None;
    }
    let each: Vec<String> = read
        .relays
        .iter()
        .map(|(relay, _, said)| match said.as_str() {
            "part" => format!("{relay} (the read ended before the relay sent any of it)"),
            said => format!("{relay} ({said})"),
        })
        .collect();
    let at = match each.is_empty() {
        true => "the node said nothing of any relay".to_string(),
        false => each.join(", "),
    };
    Some(format!(
        "could not read the list of devices and names of change {number} at any relay: {at}. No \
         relay sent any of it, and no relay said that it has none. So Cordelia does not know \
         which devices were added since that change, or which names they sync. Run `cordelia \
         recover` again. Nothing was done."
    ))
}

/// What a recovery says before its yes of a device that is missing from
/// what it read (decision 2026-10-04 §9, step 3; §16): it is not asked
/// about, nothing that it wrote is brought back, and this machine cannot
/// show its key. **It may be a device that is gone, or one that the
/// person still has,** and `cordelia remove-device` removes a key for
/// good: so it is said as the line of a row that is not asked about says
/// it ([`not_asked_says`]). If it is a device that is gone, its key is
/// removed afterwards, and what it wrote then comes in
/// ([`removed_afterwards`], with the key written whole for both
/// commands); one that the person still has is added again by hand.
const A_MISSING_DEVICE: &str = "Cordelia does not ask about a device that is not in what it \
                                read. It brings back nothing that the device wrote, and this \
                                machine cannot show its device ID. If it is a device of yours \
                                that is gone, run `cordelia remove-device <device ID>` later on \
                                this machine. Then run `cordelia sync carry <name> --from \
                                <device ID>` with the recovery phrase, to copy in what it wrote. \
                                If you still have it, add it again by hand.";

/// What a recovery says before its yes of a name that is missing from
/// what it read (decision 2026-10-04 §9, step 5; §16). A carry that asks
/// for no phrase takes what keys that count signed, and after a recovery
/// this machine alone counts: so what a device that is gone wrote under
/// the name comes in by the command that names its removed key, with the
/// phrase, and what a device that the person still has holds of it comes
/// once that device is added again.
const A_MISSING_NAME: &str = "Cordelia does not copy over a name that is not in what it read. \
                              After the recovery, `cordelia sync carry --from <device>` lists \
                              the names of a device that is gone. To copy in what it wrote under \
                              one, run `cordelia sync carry <name> --from <device>` with the \
                              recovery phrase. A device that you still have keeps what it wrote \
                              under the name. That comes back when you add the device again and \
                              map a folder here to the name.";

/// What a recovery read of the personal channels, for what it says
/// before its yes of what it could not read (decision 2026-10-04 §16),
/// and of the phrase's own channel (decision 2026-10-17 §3.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct WasRead {
    /// The relays at which the phrase's own channel could not be read
    /// to its end, each by its name: a relay that holds none of it is
    /// not among them. Each may hold a later change than the one
    /// recovered from.
    phrase_not_read: Vec<String>,
    /// The number of the latest change in what was read of the phrase's
    /// own channel.
    latest: u64,
    /// The number of the change recovered from.
    number: u64,
    /// Its personal channel, relay by relay.
    personal: PersonalRead,
    /// The personal channels of the generations before, which are read
    /// for names: each that was not read to its end at every relay, by
    /// its change's number, with the relays at which it was not.
    before: Vec<(u64, Vec<String>)>,
    /// Those of them that were read to their end at no relay, each by
    /// its change's number: where every relay says that it holds none of
    /// such a channel, or the node says nothing of any relay, nothing of
    /// it was read.
    before_at_no_relay: Vec<u64>,
    /// The relays that fell short where those were read
    /// ([`cordelia_api::carrying::fell_short`]).
    before_short: Vec<String>,
    /// How many relays the node said anything of where the phrase's own
    /// channel was read: every one that this machine is set up with.
    relays: usize,
}

impl WasRead {
    /// What a recovery from the change numbered `number` read: of its
    /// personal channel, `personal`; and of the phrase's own channel,
    /// `phrase`, what the node said of each relay, where the latest
    /// change found was numbered `latest`.
    fn of(number: u64, personal: PersonalRead, phrase: &[Value], latest: u64) -> Self {
        Self {
            phrase_not_read: not_read_at(phrase),
            latest,
            number,
            relays: phrase.len(),
            personal,
            ..Default::default()
        }
    }

    /// Note what was read of the personal channel of a generation
    /// before, of the change numbered `number`: `relays` is what the node
    /// says of each relay ([`Self::before`],
    /// [`Self::before_at_no_relay`]), and `not_asked` the relays that were
    /// not asked for it ([`asked_for_the_lists_before`]).
    fn read_before(&mut self, number: u64, relays: &[Value], not_asked: &[String]) {
        let mut not_read = not_read_at(relays);
        not_read.extend(not_asked.iter().cloned());
        if !not_read.is_empty() {
            self.before.push((number, not_read));
        }
        if !relays.iter().any(|relay| read_as(relay) == ReadAs::Whole) {
            self.before_at_no_relay.push(number);
        }
    }

    /// Whether everything that the recovery read for was read to its
    /// end: the personal channel of the change recovered from at one
    /// relay at least, with no relay at which it was read in part or
    /// not at all, and each personal channel of a generation before,
    /// **at one relay at least** and with no relay at which it was not.
    /// Only then is a name that is not listed said to be listed nowhere:
    /// a channel that no relay holds, or that the node said nothing of,
    /// was not read to its end.
    fn to_the_end(&self) -> bool {
        let of = &self.personal;
        of.any(ReadAs::Whole)
            && !of.any(ReadAs::Part)
            && !of.any(ReadAs::Nothing)
            && self.before.is_empty()
            && self.before_at_no_relay.is_empty()
    }

    /// What is said before the yes of what could not be read (decision
    /// 2026-10-04 §16), in lines. None where everything was read to its
    /// end ([`Self::to_the_end`]).
    ///
    /// - **Read to its end at one relay, and not at every relay:** at
    ///   which it was not, and that devices added since, and names, may
    ///   be missing.
    /// - **Read to its end at no relay, and in part at one at least:**
    ///   at which relays in part, and at which not at all; that devices
    ///   added since, and names, may be missing from what was read, and
    ///   what a read in part may be a sign of; and what that costs, for
    ///   a device and for a name, with the commands.
    /// - **No relay that answered holds the channel:** that, and at
    ///   which relays it was not read; and what that costs.
    /// - **A personal channel of a generation before** that was not read
    ///   to its end: at which relays, by the change's number.
    ///
    /// And first, **where the phrase's own channel could not be read to
    /// its end at a relay** (decision 2026-10-17 §3.2): at which, that it
    /// may hold a later change, and which change this recovery is made
    /// from. It is said whether or not a change was found elsewhere.
    fn lines(&self) -> Vec<String> {
        let (number, of) = (self.number, &self.personal);
        let mut lines = Vec::new();
        if !self.phrase_not_read.is_empty() {
            let latest = match self.latest == number {
                true => ", the latest change in what Cordelia read",
                false => "",
            };
            lines.push(format!(
                "Cordelia could not read the recovery phrase's own channel to its end at {}. A \
                 later change is possibly there. Cordelia makes this recovery from change \
                 {number}{latest}. Only the recovery phrase writes in that channel.",
                self.phrase_not_read.join(", ")
            ));
        }
        let part = of.at_with_why(&[ReadAs::Part]);
        let nothing = of.at_with_why(&[ReadAs::Nothing]);
        if of.any(ReadAs::Whole) {
            let not_to_the_end = of.at_with_why(&[ReadAs::Part, ReadAs::Nothing]);
            if !not_to_the_end.is_empty() {
                lines.push(format!(
                    "Cordelia could not read the list of devices and names of change {number} to \
                     its end at {}. Devices added since that change, and names, are possibly not \
                     shown here.",
                    not_to_the_end.join(", ")
                ));
            }
        } else if !part.is_empty() {
            let not_at_all = match nothing.is_empty() {
                true => String::new(),
                false => format!(", and not at all at {}", nothing.join(", ")),
            };
            let none_held = match of.at(&[ReadAs::NotHeld]).as_slice() {
                [] => String::new(),
                [one] => format!(" {one} has none of it."),
                more => format!(" {} have none of it.", more.join(", ")),
            };
            lines.push(format!(
                "Cordelia read the list of devices and names of change {number} to its end at no \
                 relay. It read it in part at {}{not_at_all}. Devices added since that change, \
                 and names, are possibly not in what Cordelia read. A relay that sends it too \
                 slowly for a full list, or stops, leaves it in part.{none_held}",
                part.join(", "),
            ));
            lines.push(A_MISSING_DEVICE.to_string());
            lines.push(A_MISSING_NAME.to_string());
        } else {
            let not_read = match nothing.is_empty() {
                true => String::new(),
                false => format!(" Cordelia did not read it at {}.", nothing.join(", ")),
            };
            lines.push(format!(
                "No relay that answered has the list of devices and names of change {number}. So \
                 Cordelia does not know which devices were added since that change, or which \
                 names they sync.{not_read}"
            ));
            lines.push(A_MISSING_DEVICE.to_string());
            lines.push(A_MISSING_NAME.to_string());
        }
        for (before, not_read) in &self.before {
            lines.push(format!(
                "Cordelia could not read the list of devices and names of change {before} to its \
                 end at {}. Names that only that list has are possibly not shown.",
                not_read.join(", ")
            ));
        }
        if !self.before.is_empty() {
            lines.push(
                "After the recovery, `cordelia sync carry --from <device>` lists the names of a \
                 device that is gone."
                    .to_string(),
            );
        }
        // How each relay that fell short is left out, while nothing is made
        // (decision 2026-10-17 (recovery), rule 14.8).
        let mut at: Vec<String> = self.phrase_not_read.clone();
        at.extend(of.fell_short());
        at.extend(self.before_short.iter().cloned());
        let mut once = HashSet::new();
        at.retain(|relay| once.insert(relay.clone()));
        if !at.is_empty() {
            let mut says = format!(
                "To read it with this recovery, answer no. Then run `cordelia recover` again when \
                 {} answers as it should.",
                at.join(", ")
            );
            if let Some(out) = taken_out_says(&at, self.relays.max(of.relays.len())) {
                says.push(' ');
                says.push_str(&out);
            }
            lines.push(says);
        }
        lines
    }
}

/// What is said of two changes that were made apart, before the person
/// says which to recover from (decision 2026-10-04 §9, step 2):
/// `on_neither` is how many more changes the relays hold that are on the
/// chain of neither of the two. And what the recovery does with the two:
/// it reads what the devices it asks about sent under either (decision
/// 2026-10-17 (recovery), rule 14.10), and **what the devices of the other
/// had not sent comes back only by adding them again.**
fn apart_lines(on_neither: usize) -> Vec<String> {
    let mut lines = Vec::new();
    if on_neither > 0 {
        lines.push(match on_neither {
            1 => "1 more change is on neither of the two. This recovery does not settle it."
                .to_string(),
            n => format!(
                "{n} more changes are on neither of the two. This recovery does not settle them."
            ),
        });
    }
    lines.push(
        "You choose one of them to recover from. The change that the recovery makes settles the \
         two. Each device that either change removed stays removed. Cordelia also copies in what \
         the devices that it asks about here wrote under the other change. The devices of the \
         other change that Cordelia does not ask about here are in no list after it. What they \
         wrote and did not send to a relay comes back only when you add them again."
            .to_string(),
    );
    lines
}

/// A statement's lists, a line each, read from the statement: each key
/// with the first four words of its fingerprint. A removed key is listed
/// bare in a statement, and is shown beside the name that `label_of` says
/// its row was shown by, where it had one.
fn lists_lines(
    statement: &Statement,
    own: &[u8; 32],
    label_of: impl Fn(&[u8; 32]) -> String,
) -> anyhow::Result<Vec<String>> {
    let lists = lists_of(statement)?;
    let mut out = vec![format!("  made on {}", lists.made_on.named())];
    out.push(format!("  devices ({}):", lists.devices.len()));
    for (device, listed) in lists.devices.iter().zip(&statement.devices) {
        let this = match listed.key == *own {
            true => "  (this machine)",
            false => "",
        };
        out.push(format!("    {}{this}", device.named()));
    }
    if !statement.removed.is_empty() {
        out.push(format!("  removed devices ({}):", statement.removed.len()));
    }
    for key in &statement.removed {
        let known = match label_of(key) {
            label if label.is_empty() => String::new(),
            label => format!(", {label:?}"),
        };
        out.push(format!("    ({}){known}", fingerprint::shown(key)));
    }
    Ok(out)
}

/// What is said of one device before its answer is asked (decision
/// 2026-10-04 §9, step 3): its words and its label, whether the
/// statement lists it or who added it since and when, and how much it
/// signed in the personal channel. A record that does not count is said
/// to be one, and where it fails only for the bound of 64 counted
/// devices, that is said. `answers` are those given so far.
///
/// **A key that the 64 kept out, and that several adders added, is shown
/// with each label beside the adder that gave it** (decision 2026-10-17
/// §2.4, §1 property 3), in the order of the adders' rows, so that no one
/// adder's label stands for the key: where the labels differ, the row
/// says that the words are what tells two apart. An adder that may be in
/// someone else's hands ([`recover::adders_shown`]) is counted, and not
/// shown, also where it is the only one: the key is then shown by its
/// words alone ([`recover::label_shown`]). And where the key signed a record of an addition, the row says
/// that the device it added is not shown (§2.3).
fn row_says(rows: &[Row], answers: &[Answer], at: usize, number: u64) -> String {
    let row = &rows[at];
    let label_of = |key: &[u8; 32]| {
        let known = rows.iter().find(|row| row.key == *key);
        known.map(|row| row.label.clone()).unwrap_or_default()
    };
    let for_room = format!(
        ", by an addition that does not count, because {} devices count already",
        counted_in(rows)
    );
    let label = recover::label_shown(rows, answers, row);
    let (shown, hidden) = recover::adders_shown(rows, answers, row);
    let mut more = Vec::new();
    let whose = match row.added_by {
        None => format!("a device of change {number}"),
        // Several adders, or one that may be in someone else's hands: each
        // that is shown with its label, and the others counted.
        Some(_) if row.no_room.len() > 1 || hidden > 0 => {
            let from: Vec<String> = shown
                .iter()
                .map(|(adder, at, label)| {
                    let adder = named(&label_of(adder), adder);
                    format!("from {adder} at {}, which named it {label:?}", time_of(*at))
                })
                .collect();
            let hands = match (shown.is_empty(), hidden) {
                (_, 0) => String::new(),
                (true, n) => format!(
                    " by {} that {} possibly in someone else's hands",
                    counted(n, "device"),
                    if n == 1 { "is" } else { "are" }
                ),
                (false, n) => {
                    format!(", and {n} more added it. They are possibly in someone else's hands")
                }
            };
            let labels: BTreeSet<&str> = shown.iter().map(|(_, _, label)| label.as_str()).collect();
            if labels.len() > 1 {
                more.push(
                    "  The names differ. Each name is the name that the device which added it \
                     gave it. The fingerprint words tell two devices apart.",
                );
            }
            let from = match from.is_empty() {
                true => String::new(),
                false => format!(", {}", from.join(", and ")),
            };
            format!("added since change {number}{from}{hands}{for_room}")
        }
        Some((adder, at)) => format!(
            "added since change {number}, from {} at {}{}",
            named(&label_of(&adder), &adder),
            time_of(at),
            match (row.counts, row.no_room.is_empty()) {
                (true, _) => String::new(),
                (false, true) => ", by an addition that does not count".to_string(),
                (false, false) => for_room,
            }
        ),
    };
    let too: Vec<String> = row
        .also_by
        .iter()
        .map(|(adder, at, label)| {
            let adder = named(&label_of(adder), adder);
            format!(
                "  {adder} added it too, at {}, and named it {label:?}.",
                time_of(*at)
            )
        })
        .collect();
    more.extend(too.iter().map(String::as_str));
    if row.signed_a_record {
        more.push(
            "  Cordelia does not show a device that it added. A device that does not count adds \
             nothing.",
        );
    }
    // How much it signed is nothing that a person can weigh. That it signed
    // nothing is: it never joined, or no relay has what it sent.
    let mut says = format!(
        "\n{}, {whose}.{}",
        named(label, &row.key),
        match row.signed {
            0 => " It wrote nothing that Cordelia read.",
            _ => "",
        }
    );
    for line in more {
        says.push('\n');
        says.push_str(line);
    }
    says
}

/// Ask one of the three things of a device. **No answer is suggested:**
/// pressing Enter answers nothing. Where the input ends at the question,
/// the command is refused.
fn asks_of(at: &Terminal, says: &str) -> anyhow::Result<Answer> {
    loop {
        let typed = at.answer(&format!("{says}\n  Type `have`, `lost` or `hands`: "))?;
        match typed.as_deref() {
            Some("have") => return Ok(Answer::Have),
            Some("lost") => return Ok(Answer::Lost),
            Some("hands") => return Ok(Answer::OtherHands),
            Some(_) => println!(
                "  That is not one of the answers. No answer is suggested. Type \
                                 one."
            ),
            None => anyhow::bail!("the input ended before you typed an answer. Nothing was made."),
        }
    }
}

/// What a recovery will do, said before its yes (decision 2026-10-04
/// §9): from whom the look takes and from whom it takes nothing; how
/// many records could not be shown, and where the recovery did not keep
/// every record that it read, how many keys have no row at all and how
/// many rows are of a key one of whose records went ([`no_row_says`]);
/// the names that are carried, and those that are left; and what stops.
/// **The names stand first:** a device can have listed as many as it likes,
/// and what Cordelia says for itself stands after them, nearest to the yes
/// (decision 2026-10-17 (recovery), rule 14.7).
///
/// `was_read` is what was read of the personal channels, relay by relay.
/// **What could not be read is said here** ([`WasRead::lines`], decision
/// 2026-10-04 §16): of the change recovered from, and of the generations
/// before, which are read for names. Where anything could not, no name
/// is said to be listed nowhere: none is listed in what was read. **And
/// "none is listed" is said only where none is:** where names are
/// listed, and only by a device from which nothing is taken or a key
/// that does not count, no name is carried, and the line for the names
/// that are left follows.
fn will_do_lines(
    generation: &Generation,
    answers: &[Answer],
    names: &recover::Names,
    own: &[u8; 32],
    was_read: &WasRead,
    carried_elsewhere: Option<&str>,
) -> Vec<String> {
    let rows = &generation.rows;
    let taken = recover::takes(rows, answers);
    let mut lines = Vec::new();
    // Each by the label that its row showed (decision 2026-10-17 §2.4).
    let shown = |keys: Vec<&Row>| -> String {
        let all: Vec<String> = keys
            .iter()
            .map(|row| named(recover::label_shown(rows, answers, row), &row.key))
            .collect();
        all.join(", ")
    };
    let from: Vec<&Row> = rows
        .iter()
        .filter(|row| taken.contains(&row.key) && row.key != *own)
        .collect();
    // From a device that may be in someone else's hands, and from what
    // it added; and from a key that does not count, which was asked
    // about for the bound of 64 alone and said to be gone.
    let gone = recover::gone(rows, answers);
    let nothing: Vec<&Row> = rows
        .iter()
        .enumerate()
        .filter(|(at, row)| {
            let nothing = match row.counts {
                true => recover::in_other_hands(rows, answers, *at),
                false => gone.contains(&row.key),
            };
            nothing && row.key != *own
        })
        .map(|(_, row)| row)
        .collect();
    match names.carried.is_empty() {
        // Names are listed, and none of them is carried: "none is
        // listed" is said only where none is. The line for the names
        // that are left says which they are, and why.
        true if !names.only_other_hands.is_empty() => {
            lines.push("\nCordelia copies over no name.".into())
        }
        true => lines.push(match was_read.to_the_end() {
            true => "\nCordelia copies over no name. Your devices list no name.".to_string(),
            false => "\nCordelia copies over no name. No name is listed in what Cordelia read."
                .to_string(),
        }),
        // Under the line that says what the recovery brings back: first the
        // names that the change recovered from lists.
        false => {
            let listed = names.carried.len().saturating_sub(names.only_before);
            let (listed, before) = names.carried.split_at(listed);
            if !listed.is_empty() {
                lines.push(format!(
                    "  {}: {}",
                    counted(listed.len(), "name"),
                    names_said(listed)
                ));
            }
            if !before.is_empty() {
                lines.push(format!(
                    "  {} from earlier changes. This machine keeps {}: {}",
                    counted(before.len(), "name"),
                    match before.len() {
                        1 => "it if something comes back in it",
                        _ => "those in which something comes back",
                    },
                    names_said(before)
                ));
            }
        }
    }
    if !names.over_the_bound.is_empty() {
        lines.push(format!(
            "{} left out, beyond the {RECOVERY_MAX_NAMES} that a recovery copies over: {}. After \
             the recovery, `cordelia sync carry --from <device>` lists the names of a device that \
             is gone.",
            match names.over_the_bound.len() {
                1 => "1 name is".to_string(),
                n => format!("{n} names are"),
            },
            names_said(&names.over_the_bound)
        ));
    }
    if !names.only_other_hands.is_empty() {
        let (left, them) = match names.only_other_hands.len() {
            1 => ("1 name is".to_string(), "it"),
            n => (format!("{n} names are"), "them"),
        };
        lines.push(format!(
            "{left} left out. Only devices that Cordelia copies in nothing from, or that do not \
             count, list {them}: {}. After the recovery, `cordelia sync carry --from <device>` \
             lists the names of one of them.",
            names_said(&names.only_other_hands)
        ));
    }
    match from.is_empty() {
        true => lines.push(
            "\nThis recovery brings back nothing that those devices wrote. What a device that is \
             possibly in someone else's hands wrote comes in only with `cordelia sync carry \
             <name> --from <device>` and the recovery phrase. That command tells you what this \
             means."
                .to_string(),
        ),
        false => lines.push(format!(
            "It copies in what these devices wrote, as the relays have it now: {}.",
            shown(from)
        )),
    }
    if !nothing.is_empty() {
        lines.push(format!(
            "It copies in nothing from: {}. Where one of them wrote over a version of another \
             device, you get that older version.",
            shown(nothing)
        ));
    }
    if !generation.not_shown.is_empty() {
        lines.push(format!(
            "Cordelia could not show {}. It copies in nothing from them, and they are in no list. \
             This machine keeps each one as left out. Run `cordelia devices` to see each with its \
             device ID.",
            counted(generation.not_shown.len(), "more added device")
        ));
    }
    lines.extend(no_row_says(generation, was_read.number));
    lines.extend(was_read.lines());
    // R2, with the lines that say how the personal channel was read
    // (decision 2026-10-19 §4, rule 10).
    lines.extend(carried_elsewhere.map(str::to_string));
    lines.push(
        "Every other device of yours stops when it learns of this. Add each one that you still \
         have again by hand."
            .to_string(),
    );
    lines
}

/// What the command does at one row of a recovery (decision 2026-10-04
/// §9, step 3): it says the row and answers it itself, or says it and
/// asks.
#[derive(Debug, PartialEq, Eq)]
enum AtARow {
    /// What is said, and the answer that stands for it: this machine
    /// itself, or a record of which nothing is asked.
    Said(String, Answer),
    /// What is said before the question.
    Asks(String),
}

/// What the command does at the row at `at`, with `answers` the answers
/// given so far, to every row before it: **what is said of a row turns
/// on them** (decision 2026-10-17 §2.4), since an adder that may be in
/// someone else's hands is not shown, nor its label. `number` is the
/// number of the change recovered from, `own` this machine's key, `room`
/// what the change has room for, and `removed_already` whether a change
/// has removed a key already: the one recovered from, or any other that
/// the recovery read (decision 2026-10-24 (removal), rule 22). **A device
/// that counts and that another change removed is not asked about:** it
/// is removed whatever is said, and the look takes nothing from it.
fn at_a_row(
    rows: &[Row],
    answers: &[Answer],
    at: usize,
    number: u64,
    own: &[u8; 32],
    room: &recover::Room,
    removed_already: &dyn Fn(&[u8; 32]) -> bool,
) -> AtARow {
    let says = row_says(rows, answers, at, number);
    if rows[at].key == *own {
        let says = format!("{says}\n  It is this machine. It is the only device of the change.");
        return AtARow::Said(says, Answer::Have);
    }
    // A device of the change recovered from that another change read
    // removed: the recovery lists it as removed whatever is said (rule
    // 22), so nothing is asked of it, and the look takes nothing from it
    // (decision 2026-10-24 (removal), property 5).
    if rows[at].counts && removed_already(&rows[at].key) {
        let says = format!("{says}\n{REMOVED_APART}");
        return AtARow::Said(says, Answer::NotAsked);
    }
    // A record that does not count is shown as that, and nothing is
    // asked of it: unless only the bound of 64 kept its key out, a key
    // signed it that may add and is not in someone else's hands, and no
    // change has removed its key already.
    if !rows[at].counts {
        let removed = removed_already(&rows[at].key);
        if asked_though_it_does_not_count(rows, answers, at, removed).is_none() {
            let says = format!("{says}\n{}", not_asked_says(&rows[at], removed));
            return AtARow::Said(says, Answer::NotAsked);
        }
        let left = removals_left(room, rows, answers, removed_already);
        return AtARow::Asks(for_room_says(rows, answers, at, number, left));
    }
    let mut says = says;
    // What was said of the devices that added it bears on it: where each
    // may be in someone else's hands (rule 14.9).
    if recover::in_other_hands(rows, answers, at) {
        says.push_str(
            "\n  A device that is possibly in someone else's hands added it. Cordelia brings \
             back nothing that it wrote, whatever your answer.",
        );
    } else if added_by_removed_alone(&rows[at], removed_already) {
        says.push('\n');
        says.push_str(ITS_ADDER_IS_REMOVED);
    }
    AtARow::Asks(says)
}

/// The keys that the node is handed with the label of each (decision
/// 2026-10-04 §9, step 4): `gone`, each that the person said is gone;
/// `removed_apart`, each device of the change recovered from that another
/// change the recovery read removed, which is removed whatever is said and
/// asked nothing (decision 2026-10-24 (removal), rule 22): it held the seed
/// of every shared channel that the lists recovered from file, so the
/// recovery makes each anew without it (rule 24), and takes none of its
/// acts, since the person gave no word of it (rule 6);
/// `still_have`, each that they still have; and `not_shown`, each row
/// that could not be shown. **Each label is the one that its row was
/// shown by** ([`recover::label_shown`], decision 2026-10-17 §2.4): the
/// node keeps it, and `cordelia devices` shows it afterwards, so an adder
/// that may be in someone else's hands chooses none. Where every adder of
/// a key may be, the label is empty, which the node keeps as none: the
/// key is shown by its words alone, as its row was. `own` is this
/// machine's key, which is no key of these.
fn labels_for_the_node(generation: &Generation, answers: &[Answer], own: &[u8; 32]) -> Value {
    let rows = &generation.rows;
    let key_and_label = |row: &Row| -> Value {
        let label = recover::label_shown(rows, answers, row);
        json!({ "key": hex::encode(row.key), "label": label })
    };
    let labelled = |answer: fn(&Row, &Answer) -> bool| -> Vec<Value> {
        rows.iter()
            .zip(answers)
            .filter(|(row, said)| answer(row, said) && row.key != *own)
            .map(|(row, _)| key_and_label(row))
            .collect()
    };
    let not_shown: Vec<Value> = generation.not_shown.iter().map(key_and_label).collect();
    json!({
        // A row that counts is not asked about only where another change
        // removed it (`at_a_row`).
        "gone": labelled(|_, said| matches!(said, Answer::Lost | Answer::OtherHands)),
        // Those of them that someone else may have.
        "hands": labelled(|_, said| *said == Answer::OtherHands),
        "removed_apart": labelled(|row, said| row.counts && *said == Answer::NotAsked),
        "still_have": labelled(|_, said| *said == Answer::Have),
        "not_shown": not_shown,
    })
}

/// The generations that a recovery reads, and whose secrets the machine
/// keeps, each by its statement's number: the one it recovers from first;
/// then one made apart from it that the recovery settles (decision
/// 2026-10-17 (recovery), rule 14.10); then those before either, the newest
/// first. Each secret once, and RECOVERY_MAX_LEFT_SECRETS at most.
fn generations_read<'a>(
    from: (u64, &'a ForPhrase),
    apart: Option<(u64, &'a ForPhrase)>,
) -> Vec<(u64, &'a [u8; 32])> {
    let its_own = |(number, of): (u64, &'a ForPhrase)| (number, &of.secret);
    let mut all = vec![its_own(from)];
    all.extend(apart.map(its_own));
    let both = std::iter::once(from).chain(apart);
    let mut earlier: Vec<(u64, &'a [u8; 32])> = both
        .flat_map(|(_, of)| of.earlier.iter().map(|one| (one.number, &one.secret)))
        .collect();
    earlier.sort_by_key(|(number, _)| std::cmp::Reverse(*number));
    all.extend(earlier);
    let mut once = HashSet::new();
    all.retain(|(_, secret)| once.insert(*secret));
    all.truncate(RECOVERY_MAX_LEFT_SECRETS);
    all
}

/// Whether what a recovery hands its node fits one request (decision
/// 2026-10-17 (recovery), rule 14.5): `handed` with the names and the keys
/// of its word, `names` and `takes`, comes to half of what a request holds
/// at most. The other half is for the change, its secrets and what frames
/// them, which are of fixed sizes and come to far less.
fn fits_one_request(handed: &Value, names: &[String], takes: &[[u8; 32]]) -> bool {
    let word =
        json!({ "names": names, "takes": takes.iter().map(hex::encode).collect::<Vec<_>>() });
    // The word is written as text in the body, where its quotes are escaped.
    let sized = json!({ "handed": handed, "word": word.to_string() });
    sized.to_string().len() <= LOCAL_API_BODY_MAX_BYTES / 2
}

/// From how many entries a list of devices and names on, a recovery says that
/// it works through them: fewer take no time that a person notices.
const SAID_OF_A_LIST: usize = 1000;

/// What is asked at the end (decision 2026-10-17 (recovery), rule 14.7). The
/// node makes the recovery, and goes on by itself once it is asked to.
const RECOVER_ASKS: &str = "\nAfter a yes, Ctrl-C stops this command, but not the recovery.\n\
                            Recover on this machine?";

/// What is said where it does not fit.
const TOO_LARGE_TO_HAND: &str = "this recovery is too large for one request to the node. The \
                                 recovery phrase signed nothing, and nothing was made.";

/// What became of a recovery whose answer was lost.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Became {
    /// The node made it.
    Made,
    /// The node does not make it: it did not take the request, or refused
    /// it.
    NotMade,
    /// The node does not answer.
    NotKnown,
}

/// What is said where the node did not make it.
const NOT_TAKEN: &str = "the node did not make this recovery, and does not make it now. Nothing was \
                         made. Run `cordelia recover` again.";

/// What is said where the node does not answer.
const NOT_KNOWN: &str = "the node does not answer, so Cordelia does not know if it made the \
                         recovery. Run `cordelia devices` to see if this machine is under a \
                         recovery phrase, and which change it is on. If it is under none, run \
                         `cordelia recover` again.";

/// How many times in a row a node that does not answer is asked.
const ASKED_WITH_NO_ANSWER: usize = 15;

/// Ask the node what became of a recovery whose answer was lost, until it
/// is known (decision 2026-10-17 (recovery), rule 14.5). `ask` gives
/// whether the node still makes a recovery, and whether the one handed is
/// the latest change it keeps; `None` where the node does not answer.
///
/// **A recovery that the node refused is never said to be one that it may
/// still make.** While the node makes one it is waited for: it reads at the
/// relays for no longer than a carry may, and then applies the change.
fn became_of_it(mut ask: impl FnMut() -> Option<(bool, bool)>, pause: impl Fn()) -> Became {
    let (mut no_answer, mut not_made) = (0, 0);
    loop {
        pause();
        match ask() {
            Some((_, true)) => return Became::Made,
            Some((true, false)) => (no_answer, not_made) = (0, 0),
            // Said twice, since a request can be on its way to its answer.
            Some((false, false)) if not_made > 0 => return Became::NotMade,
            Some((false, false)) => (no_answer, not_made) = (0, 1),
            None if no_answer + 1 >= ASKED_WITH_NO_ANSWER => return Became::NotKnown,
            None => no_answer += 1,
        }
    }
}

/// What the node says of the recovery whose change entry is `made`
/// ([`became_of_it`]): first whether it makes one now, and then which
/// change it keeps, so that one that ends between the two is seen.
fn asked_of_it(config_path: &str, made: &[u8; 32]) -> Option<(bool, bool)> {
    let asks = |path: &str| {
        let asked = api_post_told(config_path, path, json!({}), Some(Duration::from_secs(3)));
        match asked {
            Ok(Told::Yes(answer)) => Some(answer),
            _ => None,
        }
    };
    let making = asks("/api/v1/recover/progress")?["making"].as_bool()?;
    let latest = asks("/api/v1/devices/list")?;
    Some((making, latest["latest"] == hex::encode(made).as_str()))
}

/// What the node says before a recovery asks anything. Where a recovery is
/// being made here already, by a run of this command that was stopped after
/// its yes, it is waited for first (decision 2026-10-17 (recovery), rule
/// 14.5).
fn what_the_node_says(config_path: &str, own: &[u8; 32]) -> anyhow::Result<Value> {
    let mut said = false;
    loop {
        let asked = told(api_post_told(
            config_path,
            "/api/v1/recover/look",
            json!({}),
            Some(READ_WAITS),
        ))?;
        names_this_device(&asked, own)?;
        if asked["making"] != true {
            if said && asked["recovered"].is_null() {
                println!("{IT_WAS_NOT_MADE}");
            }
            return Ok(asked);
        }
        if !said {
            println!("{MAKES_ONE_NOW}");
            said = true;
        }
        std::thread::sleep(Duration::from_secs(2));
    }
}

/// What is said where the node did not make it after all: no relay answered,
/// or it was refused.
const IT_WAS_NOT_MADE: &str = "The node did not make that recovery. Nothing was made. This \
                               command now begins again.\n";

/// What is said while a recovery that an earlier run asked for is made.
const MAKES_ONE_NOW: &str = "This machine makes a recovery now. An earlier `cordelia recover` \
                             began it, after your yes. Cordelia waits until it is made...";

/// `cordelia recover` on a machine that has recovered already, at the change
/// numbered `number` (decision 2026-10-17 (recovery), rule 14.5): after a
/// Ctrl-C, or a power cut. **It says what that recovery did, and how what is
/// missing is brought in.** While the node knows what the copy did, this goes
/// on as the first run would have. Once the node has started again it knows
/// that no more, and what it has in its database is said all the same: whom
/// a reset left out, which no other command says, and what is left to do.
fn recovered_already(config_path: &str, number: u64, asked: &Value) -> anyhow::Result<()> {
    println!("This machine has already recovered (change {number}). Nothing more is made.");
    let node = TheNode(config_path);
    let knows = node.progress()?["look"]["change"].as_u64() == Some(number);
    if !knows {
        println!(
            "{}",
            match asked["cut_off"] == true {
                true => CUT_OFF,
                false => "The copy ended.",
            }
        );
    }
    println!("{WHAT_IS_MISSING}");
    if knows {
        std::process::exit(recover_made(config_path, number, None));
    }
    let seen = node.look()?;
    if seen["change"].as_u64() == Some(number) {
        for line in left_out_by_a_reset(&seen).chain(to_do_lines(&seen)) {
            println!("{line}");
        }
    }
    Ok(())
}

/// What is said where the node stopped before a recovery's copy had ended.
const CUT_OFF: &str = "The node stopped before it had copied in everything. The copy does not \
                       start again by itself. This machine keeps what it copied in, and sends it.";

/// How what a recovery did not bring back is brought in afterwards.
const WHAT_IS_MISSING: &str = "If something is missing, run `cordelia devices` to see your removed \
                               devices. Then run `cordelia sync carry --from <device>` to list \
                               the names of one of them. To copy in what it wrote under a name, \
                               run `cordelia sync carry <name> --from <device>` with the recovery \
                               phrase. This works for about 90 days after the recovery.";

/// `cordelia recover` (see the module's documentation).
pub fn recover(config_path: &str, name: Option<String>) -> anyhow::Result<()> {
    let at = Terminal::for_a_phrase()?;
    refuse_before_a_phrase(config_path)?;
    let own = own_key(config_path)?;
    let asked = what_the_node_says(config_path, &own)?;
    if let Some(number) = asked["recovered"].as_u64() {
        return recovered_already(config_path, number, &asked);
    }
    if asked["follows_a_phrase"] != false {
        anyhow::bail!(
            "this device is already under a recovery phrase. `cordelia recover` is for a machine \
             that is under none. If a device of yours is gone, run `cordelia remove-device \
             <device ID>` here to remove it. Nothing was done."
        );
    }
    println!("{A_REMOVAL_IS_BETTER}\n\n{WHOSE_WORDS}");
    let label = name.unwrap_or_else(default_label);
    // A label that a statement would refuse is refused before the
    // phrase is asked for.
    let maker = Device::new(own, &label)?;

    // The relays that the machine is set up with, and which is reached.
    let mut sessions: Sessions = Vec::new();
    for relay in list(&asked, "sessions") {
        match relay["session"].as_str().and_then(carry::key_named) {
            Some(session) => sessions.push((text(relay, "relay").to_string(), session)),
            None => println!(
                "\nCould not reach {}. Cordelia cannot read what it has.",
                text(relay, "relay")
            ),
        }
    }
    if sessions.is_empty() {
        anyhow::bail!(
            "no relay is reached. There is nothing to recover from until Cordelia reaches one. \
             Nothing was done."
        );
    }

    // 1. The phrase, and its own channel at every relay.
    let phrase = typed_phrase(&at)?;
    println!("Cordelia asks each relay for your last change...");
    let (handed, phrase_read) = {
        let secret = phrase.channel_secret()?;
        read_phrase_channel(config_path, &secret, &mut sessions, &own)?
    };
    let not_read = not_read_at(&phrase_read);

    // 2. The change entry with the highest number, of those whose
    //    signatures hold and whose secret opens to the commitment.
    let candidates: Vec<Candidate> = handed
        .into_iter()
        .filter_map(|entry| {
            let (statement, _) = read_with(&phrase, &entry).ok()?;
            Some(Candidate { entry, statement })
        })
        .collect();
    // Every change read: the recovery lists as removed every key that any
    // of them removes (decision 2026-10-24 (removal), rule 22).
    let changes_read = recover::Read::of(&candidates);
    let Some(found) = recover::found(candidates) else {
        anyhow::bail!("{}", none_found_says(&not_read));
    };
    let latest = found.from.statement.statement.number;
    let (from, apart) = match found.second() {
        None => (found.from.clone(), None),
        Some((other, on_neither)) => {
            println!(
                "\nThe relays have two changes that were made separately. Neither change is on \
                 the other. Cordelia shows each one from its signed bytes."
            );
            for (n, candidate) in [(1, &found.from), (2, other)] {
                let statement = &candidate.statement.statement;
                println!("\n{n}. Change {}:", statement.number);
                for line in lists_lines(statement, &own, |_| String::new())? {
                    println!("{line}");
                }
            }
            for line in apart_lines(on_neither) {
                println!("\n{line}");
            }
            loop {
                let typed =
                    at.answer("  Type `1` or `2` to choose the change to recover from: ")?;
                match typed.as_deref() {
                    Some("1") => break (found.from.clone(), Some(other.clone())),
                    Some("2") => break (other.clone(), Some(found.from.clone())),
                    Some(_) => println!("  That is neither. No answer is suggested. Type one."),
                    None => anyhow::bail!(
                        "the input ended before you typed an answer. Nothing was made."
                    ),
                }
            }
        }
    };

    // 3. That generation's personal channel, and every device.
    let (_, for_phrase) = read_with(&phrase, &from.entry).map_err(not_this_phrases)?;
    let statement = from.statement.statement.clone();
    let statement_key = phrase.statement_key()?;
    println!(
        "\nCordelia recovers from change {}. It asks each relay for the list of your devices and \
         names...",
        statement.number
    );
    let (generation, personal_read) = {
        let personal = Zeroizing::new(derive::personal_secret(&for_phrase.secret)?);
        // It is read on from where each relay reached, round after
        // round (decision 2026-10-17 §3.2).
        let (handed, relays) = read_on(
            statement.number,
            |asked, from| {
                let (sessions, own) = (&mut sessions, &own);
                read_round(config_path, &personal, sessions, own, asked, from)
            },
            |line| println!("{line}"),
        )?;
        // It goes on with what it could read. Where no relay handed an
        // entry of the channel, and none said that it holds none of it,
        // nothing is known, and nothing is asked.
        let personal_read = PersonalRead::of(&relays);
        if let Some(refusal) = personal_not_read_says(statement.number, &personal_read) {
            anyhow::bail!("{refusal}");
        }
        // A list that a device filled takes seconds, and that is said.
        if handed.len() >= SAID_OF_A_LIST {
            println!(
                "Cordelia works through {} entries of that list...",
                handed.len()
            );
        }
        let now = chrono::Utc::now().timestamp();
        let read =
            recover::read_generation(&from, &statement_key, &for_phrase.secret, &handed, now)?;
        (read, personal_read)
    };
    let rows = &generation.rows;
    println!(
        "\nThese are your devices as of change {}, and those added since. The device that added \
         one gave it its name. The fingerprint words tell two devices apart.\n\n{THREE_ANSWERS}",
        statement.number
    );
    // Before anything is asked: whether the answers could all be kept,
    // and how many keys a record was read for that have no row.
    let read_removed = changes_read.removed();
    let room = recover::room(&statement, &changes_read.all(), rows, &own);
    for says in said_first(&room, &generation, statement.number) {
        println!("{says}");
    }
    // Whether a change has removed a key already: the one recovered
    // from, or any other that was read (rule 22).
    let removed_already =
        |key: &[u8; 32]| statement.removes(key) || read_removed.binary_search(key).is_ok();
    let mut answers: Vec<Answer> = Vec::new();
    for at_row in 0..rows.len() {
        let removed = &removed_already;
        match at_a_row(
            rows,
            &answers,
            at_row,
            statement.number,
            &own,
            &room,
            removed,
        ) {
            AtARow::Said(says, answer) => {
                println!("{says}");
                answers.push(answer);
            }
            AtARow::Asks(says) => answers.push(asks_of(&at, &says)?),
        }
    }
    if let Some(says) = not_shown_says(generation.not_shown.len()) {
        println!("\n{says}");
    }

    // The names: those of this generation, and those of the generations
    // before, where a key in either list of this statement listed them.
    // What was read of the personal channels, for what is said before
    // the yes: nothing refuses for a generation before.
    let (asked_before, not_asked) = asked_for_the_lists_before(&personal_read);
    let mut was_read = WasRead::of(statement.number, personal_read, &phrase_read, latest);
    // The secrets of the change recovered from, of one made apart that the
    // recovery settles, and of those before them, which this machine is to
    // keep and the look reads (decision 2026-10-17 (recovery), rule 14.10).
    let apart_for_phrase = match &apart {
        Some(other) => Some((
            other.statement.statement.number,
            read_with(&phrase, &other.entry)
                .map_err(not_this_phrases)?
                .1,
        )),
        None => None,
    };
    let generations = generations_read(
        (statement.number, &for_phrase),
        apart_for_phrase.as_ref().map(|(number, of)| (*number, of)),
    );
    let mut before: Vec<Vec<recover::ListOf>> = Vec::new();
    if generations.len() > 1 {
        println!(
            "\nCordelia reads the lists of names of {} at the relays...",
            counted(generations.len() - 1, "other change")
        );
        let personal: Result<Vec<Zeroizing<[u8; 32]>>, _> = generations[1..]
            .iter()
            .map(|(_, secret)| derive::personal_secret(secret).map(Zeroizing::new))
            .collect();
        let personal = personal?;
        let (handed, by_change) = read_with_secrets(
            config_path,
            &personal.iter().map(|secret| &**secret).collect::<Vec<_>>(),
            &mut sessions,
            &own,
            Some(&asked_before),
            CARRY_READ_MAX_SECS,
        )?;
        was_read.before_short = cordelia_api::carrying::fell_short(by_change.iter().flatten());
        for ((number, secret), relays) in generations[1..].iter().zip(&by_change) {
            was_read.read_before(*number, relays, &not_asked);
            before.push(recover::lists_before(&handed, secret, *number, |key| {
                statement.lists(key) || statement.removes(key)
            })?);
        }
    }
    let names = recover::names_in_order(&generation, &answers, &before, RECOVERY_MAX_NAMES);
    let takes = recover::takes(rows, &answers);
    let gone = recover::gone(rows, &answers);

    // 4. The statement, shown from the bytes that the phrase will sign.
    // The secret is sealed to this machine in a hybrid seal, under its
    // ML-KEM key from its key file (decision 2026-12-16 (post-quantum
    // seals), rule 1).
    let kem: cordelia_crypto::hybrid::KemKeys =
        [(own, crate::person_cmd::own_kem(config_path)?)].into();
    let prepared = changes_read.prepare(
        &from.statement,
        apart.as_ref().map(|other| &other.statement),
        maker,
        &gone,
        &kem,
    )?;
    let signs = Statement::from_bytes(prepared.bytes())?;
    // What it brings back of the shared channels, and the acts of the
    // devices it removes (decision 2026-10-10 §3.5).
    let labels = labels_for_the_node(&generation, &answers, &own);
    let labelled = |field: &str| -> Vec<([u8; 32], String)> {
        list(&labels, field)
            .filter_map(|one| {
                let key: [u8; 32] = hex::decode(one["key"].as_str()?).ok()?.try_into().ok()?;
                Some((key, one["label"].as_str().unwrap_or_default().to_string()))
            })
            .collect()
    };
    let shared = cordelia_api::shared_anew::shared_at_a_recovery(
        &generation.lists,
        &labelled("gone"),
        &from.statement.statement.removed,
        &labelled("hands")
            .iter()
            .map(|(key, _)| *key)
            .collect::<Vec<_>>(),
        &labelled("still_have"),
    )?;
    if !shared.brings.is_empty() || !names.carried.is_empty() {
        println!("\nThis recovery brings back:");
    }
    for line in shared.brings.iter().chain(&shared.waits) {
        println!("{}", crate::history_cmd::printable(line));
    }
    let (cut_short, carried_elsewhere) = judged_before_the_yes(&generation, &was_read, &asked);
    for line in will_do_lines(
        &generation,
        &answers,
        &names,
        &own,
        &was_read,
        carried_elsewhere.as_deref(),
    ) {
        println!("{line}");
    }
    // What the node is handed beside the change, its secrets and the word
    // is known now, and fits one request, or the phrase signs nothing
    // (rule 14.5).
    let mut gone_keys: Vec<[u8; 32]> = labelled("gone").into_iter().map(|(key, _)| key).collect();
    gone_keys.extend(&from.statement.statement.removed);
    let mut handed = labels.clone();
    handed["shared_list"] =
        match cordelia_api::lists::taken_at_a_recovery(&generation.lists, &gone_keys)? {
            Some(list) => hex::encode(list).into(),
            None => Value::Null,
        };
    handed["only_before"] = names.only_before.into();
    handed["left_out"] = (names.over_the_bound.len() + names.only_other_hands.len()).into();
    if !fits_one_request(&handed, &names.carried, &takes) {
        anyhow::bail!(TOO_LARGE_TO_HAND);
    }
    let known = |key: &[u8; 32]| {
        let row = rows.iter().find(|row| row.key == *key);
        row.map_or(String::new(), |row| {
            recover::label_shown(rows, &answers, row).to_string()
        })
    };
    let lists = lists_lines(&signs, &own, known)?;
    if !yes_to_the_change(&at, signs.number, &lists, RECOVER_ASKS)? {
        println!("{NOT_A_YES}");
        return Ok(());
    }

    // The phrase signs and seals, gives its word for the look, and is
    // dropped: the node is handed nothing before that.
    let entry = prepared
        .sign(
            &phrase,
            &from.entry,
            &apart.iter().map(|other| &other.entry).collect::<Vec<_>>(),
        )
        .map_err(not_this_phrases)?;
    // Each look takes the names of the person's secrets too, after every name
    // that a device lists (decision 2026-12-22 (secrets), rule 8).
    let secrets = SECRETS_CHANNEL_NAME.to_string();
    let allows = Allows::Look {
        names: names.carried.iter().cloned().chain([secrets]).collect(),
        takes: takes.iter().map(hex::encode).collect(),
    };
    let now = chrono::Utc::now().timestamp();
    let word = Word::give(&phrase, &own, &entry.id(), allows.says()?, now)?;
    drop(phrase);

    // The secrets that the machine keeps. (Each is written from where it
    // lies: no copy of it is made on the way, and the text that is made of
    // it is overwritten once it is sent.)
    let left: Vec<Value> = generations
        .iter()
        .map(|(number, secret)| json!({ "number": number, "secret": hex::encode(secret) }))
        .collect();
    drop(generations);
    drop(apart_for_phrase);
    drop(for_phrase);
    let mut body = handed;
    body["entry"] = hex::encode(entry.to_wire()).into();
    // The changes that it is made from: the node notes which keys they removed.
    let made_from = [Some(&from), apart.as_ref()].into_iter().flatten();
    let made_from: Vec<String> = made_from
        .map(|of| hex::encode(of.entry.to_wire()))
        .collect();
    body["from"] = made_from.into();
    body["statement_key"] = hex::encode(*statement_key).into();
    body["left"] = left.into();
    body["word"] = serde_json::to_value(&word)?;
    drop(statement_key);
    // The node reads what the look takes before it applies the change, for
    // `CARRY_READ_MAX_SECS` at most, and then applies it.
    println!(
        "\nCordelia reads what your devices wrote, at every relay. This takes up to {}...",
        crate::carry_cmd::minutes(CARRY_READ_MAX_SECS)
    );
    let made = saying_who_is_waited_for(config_path, CARRY_READ_MAX_SECS, || {
        api_post_told_of(
            config_path,
            "/api/v1/recover/make",
            &body,
            Some(Duration::from_secs(CARRY_READ_MAX_SECS + 60)),
        )
    });
    // The secrets that the phrase opened are in the request as text:
    // what this process still holds of that text is overwritten.
    wipe_strings(&mut body);
    drop(body);
    match made {
        Ok(Told::Yes(_)) => {}
        Ok(Told::No { message, .. }) => {
            // Another run of this command may have recovered this machine
            // since this one began.
            let now = what_the_node_says(config_path, &own);
            if let Some(number) = now.ok().and_then(|now| now["recovered"].as_u64()) {
                anyhow::bail!(
                    "this machine has already recovered (change {number}), by another run of this \
                     command. This run made nothing. Run `cordelia recover` again to see what the \
                     other did."
                );
            }
            anyhow::bail!("{message}\nNothing was made.")
        }
        // The answer was lost, and the node may have made it all the
        // same: it is asked before anything is said of it.
        Err(lost) => {
            println!("\n{lost}\nThe node's answer was lost. Cordelia asks it again...");
            let pause = || std::thread::sleep(Duration::from_secs(1));
            match became_of_it(|| asked_of_it(config_path, &entry.id()), pause) {
                Became::Made => {}
                Became::NotMade => anyhow::bail!(NOT_TAKEN),
                Became::NotKnown => anyhow::bail!(NOT_KNOWN),
            }
        }
    }
    println!(
        "\nThe change is made (change {}). Cordelia sends it to every relay, and then copies in \
         what it read...",
        signs.number
    );
    goes_on_in_a_new_process(config_path, signs.number, cut_short)
}

/// How the personal channel was read in which a device writes that it
/// has sent what it carried (decision 2026-10-04 §8), where that word is
/// not among what was read: one of three things.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum ChannelRead {
    /// To its end at one relay at least, and in part or not at all at
    /// none: what was read is all that the relays which answered hold of
    /// it, and the word is not there.
    Whole,
    /// In part, or not at all, at one relay at least: the word may be in
    /// what was not read, whatever was read elsewhere.
    InPart,
    /// No relay that answered holds any of it. A device that wrote
    /// nothing there, and a relay that has dropped the channel, both
    /// give this.
    HeldByNone,
}

impl ChannelRead {
    /// Which of the three it is, of what the node said of each relay.
    fn of(read: &PersonalRead) -> Self {
        if read.any(ReadAs::Part) || read.any(ReadAs::Nothing) {
            Self::InPart
        } else if read.any(ReadAs::Whole) {
            Self::Whole
        } else {
            Self::HeldByNone
        }
    }

    /// The word that names it where it is handed to another process.
    fn named(self) -> String {
        use clap::ValueEnum;
        let named = self.to_possible_value();
        named
            .map(|value| value.get_name().to_string())
            .unwrap_or_default()
    }
}

/// The relays at which the device that a recovery was made from wrote,
/// in its carried word, that what it carried is, where this recovery read
/// none of them (decision 2026-10-19 §4, rule 10, case 3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CarriedTo {
    /// The relays, in a sentence, as this machine names each (rule 6),
    /// and "and <m> more" where the word counts more: `<held>`.
    pub held: String,
    /// How many relays that is.
    pub relays: u64,
}

impl CarriedTo {
    /// What the carried word `word` names, with `known` each relay that
    /// this machine is set up with, by its name, with its key where this
    /// machine knows one.
    fn of(word: &CarriedWordLook, known: &[(String, Option<String>)]) -> Self {
        Self {
            held: held_named(word, &by_name_and_key(known)),
            relays: word.keys.len() as u64 + word.more,
        }
    }
}

/// `known` as [`held_named`] takes it.
fn by_name_and_key(known: &[(String, Option<String>)]) -> Vec<(&str, Option<&str>)> {
    known
        .iter()
        .map(|(name, key)| (name.as_str(), key.as_deref()))
        .collect()
}

/// Each relay that this machine is set up with, by its name, with its node
/// key, as a key is written, where this machine knows one (decision
/// 2026-10-19 §4, rule 10): the key that its configuration gives it, as
/// the node says (`asked`), and else the key of the connection that the
/// personal channel was read on there (`read`).
fn relays_known(asked: &Value, read: &PersonalRead) -> Vec<(String, Option<String>)> {
    list(asked, "relays")
        .map(|relay| {
            let name = text(relay, "relay");
            let connected = read.keys.iter().find(|(of, _)| of == name);
            let key = match relay["key"].as_str() {
                Some(key) => Some(key.to_string()),
                None => connected.map(|(_, key)| key.clone()),
            };
            (name.to_string(), key)
        })
        .collect()
}

/// R2 (decision 2026-10-19 §5): what a recovery says before its yes of
/// the one device that it recovers from, `device`, where that device's
/// carried word `word` names none of the relays that this machine read
/// (rule 10, case 3). The look is made once, so the remedy is offered
/// while nothing is made. `known` is each relay that this machine is set
/// up with, by its name, with its key where it knows one.
///
/// It ends one of two ways: where this machine is set up with a relay
/// that the word names, and did not read it, "reach it"; where it is set
/// up with none of them, set one up from the configuration of the device
/// named.
fn carried_elsewhere_says(
    device: &str,
    word: &CarriedWordLook,
    known: &[(String, Option<String>)],
) -> String {
    let to = CarriedTo::of(word, known);
    let them = match to.relays {
        1 => "it",
        _ => "them",
    };
    let mut said = vec![format!(
        "{device} wrote that it sent what it copied over to {}.",
        to.held
    )];
    if word.not_yet > 0 {
        said.push(format!(
            "It had not yet sent it to {} other relay{} that it was set up with.",
            word.not_yet,
            if word.not_yet == 1 { "" } else { "s" }
        ));
    }
    said.push(format!(
        "This machine has read none of {them}. This recovery copies in only once, so what that \
         device copied over is possibly only there."
    ));
    let set_up: Vec<String> = known
        .iter()
        .filter(|(_, key)| key.as_ref().is_some_and(|key| word.keys.contains(key)))
        .map(|(name, _)| name.clone())
        .collect();
    let reaches = match set_up.is_empty() {
        false => {
            let relay = joined(&set_up);
            said.push(format!(
                "To bring it in with this recovery, answer no. Make sure that this machine can \
                 reach {relay}. Then run `cordelia recover` again."
            ));
            relay
        }
        true => {
            let key = word.keys.first().map(String::as_str).unwrap_or_default();
            said.push(set_it_up(key, known));
            "that relay".to_string()
        }
    };
    said.push(format!(
        "If you answer yes, it comes in later only with `cordelia sync carry <name> --from \
         <device>` and the recovery phrase. That works once this machine reaches {reaches}."
    ));
    said.join(" ")
}

/// R2's second ending (decision 2026-10-19 §5): set up on this machine
/// the relay with key `key`, which the configuration of the device
/// named names. Where this machine is set up with relays that it is given
/// no key for, of `known`, and did not reach them, that relay may be one of
/// them: reaching them is then the remedy, and setting it up only where it
/// is none of them.
fn set_it_up(key: &str, known: &[(String, Option<String>)]) -> String {
    let keyless: Vec<String> = known
        .iter()
        .filter(|(_, key)| key.is_none())
        .map(|(name, _)| name.clone())
        .collect();
    if keyless.is_empty() {
        return format!(
            "To bring it in with this recovery, answer no. On this machine, set up the relay \
             with key {key}. The configuration of that device names it, in its \
             `[[network.bootnodes]]`. Then run `cordelia recover` again."
        );
    }
    let may_be = match keyless.len() {
        1 => "that one",
        _ => "one of them",
    };
    format!(
        "To bring it in with this recovery, answer no. Make sure that this machine can reach {}. \
         The relay with key {key} is possibly {may_be}. If it is not, set it up on this machine. \
         The configuration of that device names it, in its `[[network.bootnodes]]`. Then run \
         `cordelia recover` again.",
        joined(&keyless)
    )
}

/// What a recovery judges, before its yes, of the one device that it
/// recovers from, by that device's words and the relays that it read
/// (decision 2026-10-19 §4, rule 10), with `asked` what the node said
/// before anything else: what is said of the device once the look has
/// ended ([`CutShort`]), and R2, where its carried word names none of the
/// relays that this recovery read, which is said before the yes, while
/// nothing is made.
fn judged_before_the_yes(
    generation: &Generation,
    was_read: &WasRead,
    asked: &Value,
) -> (Option<CutShort>, Option<String>) {
    let known = relays_known(asked, &was_read.personal);
    let cut_short = CutShort::of(generation, was_read, &known);
    let carried_elsewhere = match generation.judged(&was_read.personal.read_by()) {
        Judged::CarriedElsewhere(word) => cut_short
            .as_ref()
            .map(|cut| carried_elsewhere_says(&cut.device, &word, &known)),
        _ => None,
    };
    (cut_short, carried_elsewhere)
}

/// The device that a recovery was made from, where its word that it had
/// sent what it carried is not among what was read (decision 2026-10-04
/// §8; §9, step 5): what is said of it once the look has ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CutShort {
    /// The device, as it is shown.
    pub device: String,
    /// How the personal channel that the word is written in was read.
    pub read: ChannelRead,
    /// Where it wrote the carried word, and this recovery read none of
    /// the relays that it names (decision 2026-10-19 §4, rule 10, case
    /// 3): those relays. R3 is said in the place of the sentence that says
    /// it was cut short.
    pub carried_to: Option<CarriedTo>,
}

impl CutShort {
    /// What a recovery knows of the device that it was made from, of
    /// what it read: `None` where the word was read, or the change lists
    /// more devices than one ([`Generation::cut_short`]); and `None` where
    /// it wrote the carried word and one of the relays that the word names
    /// is a relay that this recovery read (decision 2026-10-19 §4, rule
    /// 10, case 2). `known` is each relay that this machine is set up
    /// with, by its name, with its key where it knows one.
    fn of(
        generation: &Generation,
        was_read: &WasRead,
        known: &[(String, Option<String>)],
    ) -> Option<Self> {
        let key = generation.cut_short?;
        let carried_to = match generation.judged(&was_read.personal.read_by()) {
            Judged::Sent | Judged::CarriedToARelayRead => return None,
            Judged::CarriedElsewhere(word) => Some(CarriedTo::of(&word, known)),
            Judged::NoWord => None,
        };
        let label = generation.rows.iter().find(|row| row.key == key);
        let label = label.map(|row| row.label.clone()).unwrap_or_default();
        Some(Self {
            device: named(&label, &key),
            read: ChannelRead::of(&was_read.personal),
            carried_to,
        })
    }

    /// What hands this to the process that waits for the look
    /// ([`recover_made`]), as that command reads it.
    pub fn args(&self) -> Vec<String> {
        let (device, read) = (self.device.clone(), self.read.named());
        let mut args: Vec<String> = [
            "--cut-short".to_string(),
            device,
            "--channel-read".to_string(),
            read,
        ]
        .into();
        if let Some(to) = &self.carried_to {
            // Joined to its flag: a relay's name that begins with "-" is
            // then never read as a flag of its own.
            args.extend([
                format!("--carried-to={}", to.held),
                "--carried-relays".to_string(),
                to.relays.to_string(),
            ]);
        }
        args
    }

    /// What the process that waits for the look was handed
    /// ([`Self::args`]), as its command read it: the device, where one
    /// was named, how its channel was read, and the relays that its
    /// carried word names, where it was handed them.
    pub fn handed(
        device: Option<String>,
        read: ChannelRead,
        carried_to: Option<String>,
        carried_relays: u64,
    ) -> Option<Self> {
        let carried_to = carried_to.map(|held| CarriedTo {
            held,
            relays: carried_relays,
        });
        device.map(|device| Self {
            device,
            read,
            carried_to,
        })
    }

    /// What is said of the device once the look has ended.
    ///
    /// - **That it never wrote the word, and that a recovery, or a
    ///   change, that was made on it was cut short, is said as that only
    ///   where the channel was read to its end** ([`ChannelRead::Whole`]):
    ///   at each relay that the node said anything of, and one of them
    ///   holds it.
    /// - Where it was read in part, or not at all, at one relay at least,
    ///   the word was not found in what was read, and may be in what was
    ///   not: the recovery or change may have been cut short.
    /// - Where no relay that answered holds any of the channel, the word
    ///   was not found for that. A device that wrote nothing there, and a
    ///   relay that has dropped the channel, both give this: the recovery
    ///   or change may have been cut short.
    ///
    /// What the recovery does is the same in each: only this differs.
    ///
    /// **Where the device wrote the carried word, and this recovery read
    /// none of the relays that it names,** R3 is said in their place
    /// (decision 2026-10-19 §5): what it carried that is not here is
    /// there.
    fn says(&self) -> String {
        let device = &self.device;
        if let Some(to) = &self.carried_to {
            let it = match to.relays {
                1 => "it",
                _ => "them",
            };
            return format!(
                "This recovery used {device}. That device wrote that it sent what it copied over \
                 to {}. This recovery did not read {it}. What it copied over and is not here is \
                 there. When this machine reaches {it}, run `cordelia sync carry <name> --from \
                 <device>` with the recovery phrase to bring it in.",
                to.held
            );
        }
        let brings = "Run `cordelia sync carry <name> --from <device>` with the recovery phrase \
                      to bring it in. With no device named, it lists those devices.";
        let may_have_been = format!(
            "Possibly a recovery or a change made on it stopped before its end. This recovery \
             brings back what it sent. If it was cut short, it did not send some files. What the \
             devices that were already gone wrote in those files is still at the relays, from \
             before that change. {brings}"
        );
        let not_found = format!(
            "This recovery used {device}. Cordelia did not find where that device wrote that it \
             sent what it copied over."
        );
        match self.read {
            ChannelRead::Whole => format!(
                "This recovery used {device}. That device never wrote that it sent what it copied \
                 over. So a recovery or a change made on it was cut short. This recovery brings \
                 back what it sent. It did not send some files. What the devices that were \
                 already gone wrote in those files is still at the relays, from before that \
                 change. {brings}"
            ),
            ChannelRead::InPart => format!(
                "{not_found} Cordelia did not read the list of devices and names of that device \
                 to its end at every relay. It is possibly in the part that Cordelia did not \
                 read. {may_have_been}"
            ),
            ChannelRead::HeldByNone => format!(
                "{not_found} No relay that answered has the list of devices and names of that \
                 device. A device that wrote nothing there gives this. So does a relay that \
                 dropped the list. {may_have_been}"
            ),
        }
    }
}

/// A refusal of the phrase's, in words: the phrase that was typed is not
/// the one that made what it is asked to open or sign.
fn not_this_phrases(e: PersonError) -> anyhow::Error {
    match e {
        PersonError::Statement(StatementError::AnotherPhrase) => anyhow::anyhow!(
            "that is a recovery phrase, but not the one that made this change. Nothing was made."
        ),
        other => anyhow::anyhow!("{other}: nothing was made."),
    }
}

/// Go on to the wait for the look ([`recover_made`]) in a new image of
/// this program, which takes the place of this one (decision 2026-10-04
/// §16): the memory that held the phrase, and what it opened, is gone
/// when the wait begins, and the process that waits never held it.
///
/// Where the program cannot be run again, nothing waits in this process:
/// the command says where to look, and ends with the status of a recovery
/// that is made and not known to be at every relay ([`look_not_waited_for`]).
fn goes_on_in_a_new_process(
    config_path: &str,
    number: u64,
    cut_short: Option<CutShort>,
) -> anyhow::Result<()> {
    crate::out::flush()?;
    #[cfg(unix)]
    let failed = {
        use std::os::unix::process::CommandExt;
        match std::env::current_exe() {
            Ok(program) => {
                let mut command = std::process::Command::new(program);
                command
                    .arg("--config")
                    .arg(config_path)
                    .arg(MADE_COMMAND)
                    .arg(number.to_string());
                command.args(cut_short.iter().flat_map(CutShort::args));
                command.exec()
            }
            Err(e) => e,
        }
    };
    #[cfg(not(unix))]
    let failed = "it runs on a Unix system";
    let _ = cut_short;
    let (said, status) = look_not_waited_for(&failed);
    println!("{said}");
    std::process::exit(status)
}

/// What a recovery says where the look cannot be waited for, and its exit
/// status: the recovery is made, and is not known to be at every relay
/// (decision 2026-10-19 §4, rule 9).
fn look_not_waited_for(failed: &dyn std::fmt::Display) -> (String, i32) {
    (
        format!(
            "This command could not continue to say what Cordelia copied in ({failed}). The \
             node continues by itself. It copies in what it read of each name, once, and sends \
             what it copied over. Run `cordelia devices` to see if each relay has the change, and \
             what this machine has still to send. Keep this machine on until nothing is left to \
             send."
        ),
        NOT_AT_EVERY_RELAY_STATUS,
    )
}

/// What the look of a recovery could not read to its end, in lines
/// (decision 2026-10-17 (recovery), rule 14.8): at each relay, the names;
/// **that something of each is possibly missing, whatever another relay says
/// that it sent;** the very command that brings in the rest; and how a relay
/// that fell short is taken out ([`taken_out_says`]).
///
/// The command names each removed device that the look takes from. After a
/// recovery this machine alone counts, so `cordelia sync carry <name>` with
/// no device brings in nothing.
fn not_read_says(found: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let mut at: Vec<Option<&str>> = Vec::new();
    let mut missing: Vec<&str> = Vec::new();
    for missed in list(found, "not_read") {
        let relay = missed["relay"].as_str();
        if !at.contains(&relay) {
            at.push(relay);
        }
    }
    let mut placed: HashSet<&str> = HashSet::new();
    for relay in &at {
        let there = |missed: &&Value| missed["relay"].as_str() == *relay;
        let mut once = BTreeSet::new();
        let (mut names, mut elsewhere) = (Vec::new(), true);
        for missed in list(found, "not_read").filter(there) {
            elsewhere &= missed["whole_at_another"] == true;
            let name = text(missed, "name");
            if once.insert(name) {
                names.push(name);
            }
            if placed.insert(name) {
                missing.push(name);
            }
        }
        let where_at = match relay {
            Some(relay) => format!("at {relay}"),
            None => "because Cordelia reached no relay".to_string(),
        };
        // A relay's own word of what it has: a person weighs it.
        let another = match (elsewhere, names.len()) {
            (false, _) => "",
            (true, 1) => " Another relay says that it sent all that it has of it.",
            (true, _) => " Another relay says that it sent all that it has of them.",
        };
        lines.push(format!(
            "  Cordelia could not read {} to the end {where_at}: {}.{another}",
            counted(names.len(), "name"),
            names_said(&names)
        ));
    }
    lines.extend(missing_says(
        &missing,
        &list(found, "taken_from").collect::<Vec<_>>(),
    ));
    let short: Vec<String> = list(found, "short")
        .filter_map(|relay| relay.as_str().map(str::to_string))
        .collect();
    let of = found["relays"].as_u64().unwrap_or(0) as usize;
    lines.extend(taken_out_says(&short, of).map(|says| format!("  {says}")));
    lines
}

/// How many names each have a command of their own written out: the others
/// are in the line above, and one command stands for them.
const COMMANDS_SAID: usize = 20;

/// What is said of the names `missing`, of which something is possibly
/// missing here, with the command that copies in the rest of each of what
/// the devices `from` wrote. None where nothing is.
fn missing_says(missing: &[&str], from: &[&Value]) -> Vec<String> {
    if missing.is_empty() {
        return Vec::new();
    }
    let those = match missing.len() {
        1 => "that name",
        _ => "those names",
    };
    if from.is_empty() {
        return vec![format!(
            "  Something of {those} is possibly missing here. It comes back when you add the \
             device that wrote it again."
        )];
    }
    let from: Vec<String> = from.iter().map(|one| from_written(one)).collect();
    let command = |name: &str| format!("    cordelia sync carry {name} {}", from.join(" "));
    let mut lines = vec![format!(
        "  Something of {those} is possibly missing here. To copy in the rest, run this with the \
         recovery phrase. It works for about 90 days."
    )];
    let said = missing.iter().take(COMMANDS_SAID);
    lines.extend(said.map(|name| command(&name_written(name))));
    if missing.len() > COMMANDS_SAID {
        lines.push(format!(
            "  And this for each of the other {}:",
            counted(missing.len() - COMMANDS_SAID, "name")
        ));
        lines.push(command("<name>"));
    }
    lines
}

/// What is said of the names that are not on this machine after a recovery
/// (decision 2026-10-17 (recovery), rules 14.14 and 14.15): how many of the
/// names looked through it does not hold, `not_held`, since only earlier
/// changes list them and nothing came into them; and how many the copy left
/// out, `left_out`, with what lists those of a removed device. A person was
/// shown each before the yes. Where they `still_have` a device, what it lists
/// comes back with it, and no command brings it.
fn not_here_says(not_held: usize, left_out: usize, still_have: bool) -> Vec<String> {
    let mut lines = Vec::new();
    let are = |n: usize, is: &str, are: &str| match n {
        1 => format!("  1 name {is}"),
        n => format!("  {n} names {are}"),
    };
    if not_held > 0 {
        let them = if not_held == 1 { "it" } else { "them" };
        lines.push(format!(
            "{} not on this machine. Only earlier changes list {them}, and nothing came back in \
             {them}.",
            are(not_held, "is", "are")
        ));
    }
    if left_out > 0 {
        lines.push(format!(
            "{} left out of this copy. To see the names of a removed device, run `cordelia sync \
             carry --from <device>`.",
            are(left_out, "was", "were")
        ));
    }
    if still_have && !lines.is_empty() {
        lines.push(
            "  The names of a device that you still have come back when you add it again.".into(),
        );
    }
    lines
}

/// What the look of a recovery found, in lines (decision 2026-10-04 §9,
/// step 5): how much was carried; which names and relays it could not
/// read; and, for each removed key, how much that key signed in what was
/// read that the new channels lack, with the command that brings it. A
/// key's words are worked out here, from the key.
fn look_lines(found: &Value) -> Vec<String> {
    let number = |field: &str| found[field].as_u64().unwrap_or(0) as usize;
    // How many names were read to their end at every relay, where some were
    // not: a name whose turn never came was not read.
    let not_read: BTreeSet<&str> = list(found, "not_read").map(|m| text(m, "name")).collect();
    let read = match not_read.len() {
        0 => counted(number("names"), "name"),
        some => format!(
            "{} of {} to the end at every relay",
            number("names").saturating_sub(some),
            counted(number("names"), "name")
        ),
    };
    let mut lines = vec![format!(
        "The copy is done. Cordelia read {read}, and copied in {} in {}.",
        counted(number("carried"), "version"),
        counted(number("carried_names"), "name")
    )];
    if number("higher") > 0 {
        lines.push(format!(
            "  {} left out, because the new channels have a later version.",
            counted(number("higher"), "version")
        ));
    }
    if number("cut") > 0 {
        lines.push(crate::carry_cmd::left_out_line(number("cut"), "<name>"));
    }
    let ties: Vec<String> = list(found, "ties")
        .filter_map(Value::as_str)
        .map(file_shown)
        .collect();
    if !ties.is_empty() {
        lines.push(format!(
            "  {} left out, in a tie with a version of this machine's own: {}.",
            counted(ties.len(), "version"),
            ties.join(", ")
        ));
    }
    lines.extend(not_here_says(
        list(found, "not_held").count(),
        number("left_out"),
        found["still_have"] == true,
    ));
    lines.extend(not_read_says(found));
    let failed: Vec<&str> = list(found, "failed").filter_map(Value::as_str).collect();
    if !failed.is_empty() {
        lines.push(format!("  Could not copy over {}.", names_said(&failed)));
    }
    if found["secrets_not_read"] == true {
        lines.push(SECRETS_NOT_READ.into());
    } else if found["cut_short"] == true && not_read.is_empty() {
        lines.push(CUT_SHORT.into());
    }
    lines.extend(crate::person_cmd::taken::left_out_lines(found));
    for lacks in list(found, "lacking") {
        let Some(key) = carry::key_named(text(lacks, "key")) else {
            continue;
        };
        let words = carry::naming_words(&key);
        let names: Vec<&str> = list(lacks, "names").filter_map(Value::as_str).collect();
        let versions = lacks["versions"].as_u64().unwrap_or(0) as usize;
        let one = match names[..] {
            [name] => name_written(name),
            _ => "<name>".to_string(),
        };
        lines.push(format!(
            "  {} wrote {} that {} not copied in, in: {}. To copy that in, use the recovery \
             phrase: cordelia sync carry {one} {}",
            crate::person_cmd::words_then(&words, text(lacks, "label")),
            counted(versions, "version"),
            match versions {
                1 => "is",
                _ => "are",
            },
            names_said(&names),
            from_written(lacks)
        ));
    }
    lines
}

/// What is said where nothing was found of what was not read to its end: a person who
/// never used secrets is told of none.
const CUT_SHORT: &str = "  Cordelia could not read all that your relays have. This copy can lack \
                         something.";

/// What is said where the relays had names of the person's secrets, and not all
/// that is there could be read (decision 2026-12-22 (secrets), rules 8 and 9): so
/// this machine cannot know each login of the devices that it removed.
const SECRETS_NOT_READ: &str = "  Cordelia could not read all that your relays have of your \
                                secrets. This copy can lack names, and logins of the devices \
                                that you removed. Look at each vault for those logins. To copy \
                                in the names, use the recovery phrase: cordelia sync carry \
                                :secrets --from <device>";

/// The most names that one line says: twice what a recovery copies over, so
/// that of the names that it leaves out many are said too.
const NAMES_SAID: usize = 2 * RECOVERY_MAX_NAMES;

/// `names` in a line, all of them up to NAMES_SAID (decision 2026-10-17
/// (recovery), rule 14.7), and how many more there are. **A name that is said
/// nowhere is one that nobody can ask for,** and any device can list names
/// that stand before the others.
fn names_said<T: AsRef<str>>(names: &[T]) -> String {
    let shown = names.iter().take(NAMES_SAID);
    let mut said: Vec<String> = shown.map(|name| name_written(name.as_ref())).collect();
    if names.len() > NAMES_SAID {
        said.push(format!("and {} more", names.len() - NAMES_SAID));
    }
    said.join(", ")
}

/// `cordelia recover-made <number>`: what `cordelia recover` goes on to
/// once its change is made (decision 2026-10-04 §9, steps 5 and 6). It
/// asks nothing, and holds no phrase. It stays until the look has ended,
/// says what it found, says "keep this machine on" with how many names
/// are still to send, and says how each device that the person still has
/// is added again. Then it waits for the change at each relay (decision
/// 2026-10-19 §4, rule 9). Gives the command's exit status: 0 only where
/// every relay holds the change, and 3 otherwise, an error during the
/// wait among it, which is said on standard error first, with that the
/// change is made.
pub fn recover_made(config_path: &str, number: u64, cut_short: Option<CutShort>) -> i32 {
    let node = TheNode(config_path);
    let say = |line: String| println!("{line}");
    let say_error = |line: String| eprintln!("{line}");
    recovery_status(number, cut_short, &node, say, say_error)
}

/// [`recover_made`], of what `node` says: each line said by `say`, and an
/// error during the wait by `say_error`, with that the change is made.
fn recovery_status(
    number: u64,
    cut_short: Option<CutShort>,
    node: &impl AfterTheChange,
    say: impl FnMut(String),
    mut say_error: impl FnMut(String),
) -> i32 {
    let ended = after_the_recovery(number, cut_short, node, say);
    if let Err(e) = &ended {
        say_error(wait::could_not_go_on(number, e));
        say_error(SEE_IT_AGAIN.into());
    }
    recovered_status(&ended)
}

/// What is said last where a recovery's command could not go on after the
/// change: the command says it all again ([`recovered_already`]).
const SEE_IT_AGAIN: &str = "Run `cordelia recover` again to see what it copied in.";

/// How a recovery's command ended, once its change was made.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Recovered {
    /// At one of the two ends of its wait (decision 2026-10-19 §4, rule
    /// 9).
    Ended(RecoveryEnd),
    /// The device has since applied another change: whether that one is
    /// at every relay is the business of the command that made it.
    Another,
    /// The device no longer stands in its phrase
    /// ([`wait::no_longer_stands`]).
    NoLongerStands,
}

/// The exit status of a recovery's command, as it ended (decision
/// 2026-10-19 §4, rule 9): 0 only where every relay holds the change; 3
/// where some relay lacks it, where the device has since applied another
/// change, and on any error during the wait.
fn recovered_status(ended: &anyhow::Result<Recovered>) -> i32 {
    match ended {
        Ok(Recovered::Ended(end)) => end.status(),
        Ok(Recovered::Another | Recovered::NoLongerStands) | Err(_) => NOT_AT_EVERY_RELAY_STATUS,
    }
}

/// What a recovery's command asks of the node once its change is made.
trait AfterTheChange {
    /// How far the look has gone.
    fn progress(&self) -> anyhow::Result<Value>;
    /// The node's sync status, where it could be had.
    fn sync_status(&self) -> Option<Value>;
    /// What the device holds of its person, and where it stands at each
    /// relay.
    fn look(&self) -> anyhow::Result<Value>;
    /// Why the node is of another version than this command, where it is
    /// ([`crate::node_of_another_version`]).
    fn another_version(&self) -> anyhow::Result<Option<String>>;
    /// The time between two askings.
    fn pause(&self);
    /// The time of day, in seconds, that each line of the wait is said at:
    /// the wall clock, or one that a test moves (decision 2026-10-24, rule
    /// 3).
    fn now(&self) -> i64;
}

/// For how long a node that does not answer is taken to be busy.
const BUSY_FOR: Duration = Duration::from_secs(60);

/// Ask the node with `ask` until it answers, for BUSY_FOR at most (decision
/// 2026-10-17 (recovery), rule 14.5). **The change is made by then:** a node
/// that does not answer, or refuses, is busy with the copy or starts again,
/// and the person is told what the copy found all the same.
fn until_it_answers(ask: impl Fn() -> anyhow::Result<Value>) -> anyhow::Result<Value> {
    let began = std::time::Instant::now();
    let mut said = false;
    loop {
        let why = match ask() {
            Ok(answer) => return Ok(answer),
            Err(why) if began.elapsed() >= BUSY_FOR => return Err(why),
            Err(why) => why,
        };
        if !said {
            // The node's words can hold what a relay or a device chose: they
            // are one line all the same (decision 2026-10-04 §16).
            let why = crate::history_cmd::printable(&why.to_string());
            println!("  The node is busy, and did not answer ({why}). Cordelia asks it again...");
            said = true;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
}

/// The node of the configuration at the path it holds.
struct TheNode<'a>(&'a str);

impl AfterTheChange for TheNode<'_> {
    fn progress(&self) -> anyhow::Result<Value> {
        until_it_answers(|| {
            let asked = api_post_told(
                self.0,
                "/api/v1/recover/progress",
                json!({}),
                Some(Duration::from_secs(30)),
            );
            match asked? {
                Told::Yes(answer) => Ok(answer),
                Told::No { message, .. } => anyhow::bail!("{message}"),
            }
        })
    }

    fn sync_status(&self) -> Option<Value> {
        crate::api_post(self.0, "/api/v1/sync/status", json!({})).ok()
    }

    fn look(&self) -> anyhow::Result<Value> {
        until_it_answers(|| look(self.0))
    }

    fn another_version(&self) -> anyhow::Result<Option<String>> {
        crate::node_of_another_version(self.0)
    }

    fn pause(&self) {
        std::thread::sleep(Duration::from_secs(1));
    }

    fn now(&self) -> i64 {
        chrono::Utc::now().timestamp()
    }
}

/// What [`recover_made`] does, of what `node` says, with each line said
/// by `say`.
fn after_the_recovery(
    number: u64,
    cut_short: Option<CutShort>,
    node: &impl AfterTheChange,
    mut say: impl FnMut(String),
) -> anyhow::Result<Recovered> {
    // The change was made a moment before this process began: by the
    // clock that cannot go back, and by the time of day.
    let began = std::time::Instant::now();
    let began_at = chrono::Utc::now();
    let mut said_read = 0;
    loop {
        node.pause();
        let asked = node.progress()?;
        let found = &asked["look"];
        if found.is_null() || found["change"].as_u64() != Some(number) {
            say(
                "The copy was interrupted. The node started again before the copy ended. The \
                 copy does not start again by itself. This machine keeps what it copied over \
                 until then, and sends it. Run `cordelia sync carry --from <device>` to list the \
                 names of a removed device. To bring in what it wrote under a name, run `cordelia \
                 sync carry <name> --from <device>` with the recovery phrase."
                    .into(),
            );
            break;
        }
        if found["finished"] == true {
            // What a device that someone else may have did in the shared
            // channels, with what undoes it (decision 2026-10-10 §3.5):
            // first, since a device can have made many, and what the copy
            // could not do stands after them.
            for line in list(&asked, "shared")
                .filter_map(Value::as_str)
                .flat_map(|line| line.split('\n'))
            {
                say(crate::history_cmd::printable(line));
            }
            for line in look_lines(found) {
                say(line);
            }
            break;
        }
        let read = found["read"].as_u64().unwrap_or(0);
        if read >= said_read + 16 {
            said_read = read;
            say(format!(
                "  read {read} of {} so far",
                counted(found["names"].as_u64().unwrap_or(0) as usize, "name")
            ));
        }
    }
    if let Some(cut_short) = cut_short {
        say(cut_short.says());
    }
    // What a folder that is mapped here has still to publish is in no
    // store yet: whether each has synced since the recovery is asked of
    // the node's sync status, and then what the device holds. For how
    // long this process has run is read before either.
    let began = Began {
        for_secs: began.elapsed().as_secs(),
        at: began_at,
    };
    let (sync, seen) = status_then_holds(|| node.sync_status(), || node.look());
    let seen = seen?;
    for line in crate::person_cmd::removed_devices_lines(&seen) {
        say(line);
    }
    let to_come = match &sync {
        Some(sync) => folders_to_come(sync, &began),
        // The status could not be had: with sync on, each folder that is
        // mapped is taken not to have synced.
        None if seen["sync_on"] == true => seen["folders"].as_u64().unwrap_or(0) as usize,
        None => 0,
    };
    for line in left_out_by_a_reset(&seen) {
        say(line);
    }
    for line in after_lines(&seen, to_come) {
        say(line);
    }
    waits_for_the_change(number, seen, node, say)
}

/// A recovery waits for the change at each relay (decision 2026-10-19
/// §4, rule 9), from the look `seen` that the lines before the wait were
/// said of. **Where every relay holds the change,** it says R1 and ends
/// with status 0. **Otherwise** it says R0, says S2 and S3 as they come,
/// and the count of each relay that lacks the change while it is waited
/// out ([`wait::count_line`], decision 2026-10-24, rule 4), each with its
/// time, and once a minute where none comes ([`wait::Told`], rule 3), and
/// ends at the first of its two ends ([`wait::recovery_end_of`]), with the
/// line that each end begins with and then what that end says. There is no
/// condition on what waits, nor on
/// the machine's own word: its look may stay pending until the next
/// statement, and then neither `sent` nor the carried word is written. It
/// never says that the machine may be closed.
///
/// **No end with status 0 is given on classes that are not of this
/// change** ([`wait::recovery_end_of_look`]), and S2 and S3 are said only
/// of a relay whose reach is about it. **A look that cannot be read, or a
/// node of another version, is an error:** the wait ends with status 3.
fn waits_for_the_change(
    number: u64,
    mut seen: Value,
    node: &impl AfterTheChange,
    mut say: impl FnMut(String),
) -> anyhow::Result<Recovered> {
    // What the wait has said, from R0 on: a wait that has begun. Before
    // R0 there is none.
    let mut told: Option<wait::Told> = None;
    loop {
        // A node of another version, put in this one's place during the
        // wait, may say what this command reads otherwise.
        if let Some(note) = node.another_version()? {
            anyhow::bail!(note);
        }
        let at = node.now();
        // Each end of a wait that has begun begins with a line of its own.
        let ended = |told: &Option<wait::Told>| told.as_ref().map(|_| wait::Told::ended(at));
        if seen["change"].as_u64() != Some(number) {
            ended(&told).into_iter().for_each(&mut say);
            say("This device is on another change now. Run `cordelia devices` to see it.".into());
            return Ok(Recovered::Another);
        }
        if let Some(line) = wait::no_longer_stands(&seen) {
            ended(&told).into_iter().for_each(&mut say);
            say(line);
            return Ok(Recovered::NoLongerStands);
        }
        let (relays, end) = wait::recovery_end_of_look(&seen)?;
        if told.is_none() && end != Some(RecoveryEnd::Recovered) {
            say(format!("\n{}", wait::recovery_first_line()));
            told = Some(wait::Told::from(at));
        }
        let mut now: Vec<String> = Vec::new();
        for relay in relays
            .iter()
            .filter(|relay| wait::is_about_the_kept_entry(relay, &seen))
        {
            if relay.out_of_reach() {
                now.push(wait::out_of_reach_line(relay, at));
            }
            // The count while a relay is waited out (decision 2026-10-24,
            // rule 4): only of one that lacks the change, which is all
            // that a recovery waits for.
            if !relay.holds() {
                now.extend(wait::count_line(relay, at));
            }
        }
        match told.as_mut() {
            Some(told) => told
                .of_look(now, at, end.is_some())
                .into_iter()
                .for_each(&mut say),
            // Where every relay holds the change at the first look there
            // is no wait: its lines are said as they were, with no time.
            None => now.into_iter().for_each(|line| say(format!("  {line}"))),
        }
        if let Some(end) = end {
            ended(&told).into_iter().for_each(&mut say);
            for line in wait::recovery_end_lines(end, &relays, at) {
                say(line);
            }
            let status = node.sync_status().unwrap_or_default();
            let not_sent = crate::never_cmd::not_sent_lines(&status).into_iter();
            not_sent.for_each(&mut say);
            return Ok(Recovered::Ended(end));
        }
        node.pause();
        seen = node.look()?;
    }
}

/// Read the sync status, and then what the device holds: **in that
/// order** (decision 2026-10-04 §16). What a folder's cycle publishes is
/// in the store before the cycle's report is. Read so, a cycle that ends
/// between the two readings is one whose report was not read, and its
/// folder is said to have still to sync. Read the other way, what it
/// published would be in neither: not in what the device held, and its
/// folder not among those still to sync.
fn status_then_holds<S, H>(status: impl FnOnce() -> S, holds: impl FnOnce() -> H) -> (S, H) {
    let status = status();
    (status, holds())
}

/// When `recover_made` began, which is a moment after the change of the
/// recovery was applied: never earlier than that.
struct Began {
    /// For how many whole seconds the process had run when it went on
    /// to ask for the sync status, by the clock that cannot go back.
    for_secs: u64,
    /// When it began, by the time of day.
    at: chrono::DateTime<chrono::Utc>,
}

/// Whether the report that the sync status `sync` carries is of a cycle
/// that began after the change of this recovery was applied (decision
/// 2026-10-04 §16).
///
/// The status does not say when a cycle began. It says when the cycle's
/// report was stored, which is never earlier than that: by the time of
/// day (the report's `at`), and by the node's own clock (for how long it
/// has stored none, `no_report_secs`). **A report that was stored after
/// the change is of a cycle that began after it:** a cycle reads the
/// count of changes to the settings first, a report is stored only where
/// that count still stands, and applying a change counts as one, under
/// the hold of the lock that it is applied under.
///
/// So the report counts only where both clocks say that it was stored
/// after this command began, which was after the change:
///
/// - by the node's own clock, it has stored none for less long than this
///   command had run when it asked. The answer may have been kept for up to
///   STATUS_ANSWER_KEPT_SECS, and is taken to be that old. (After a start,
///   the node counts from its start: a report of an earlier run passes this.)
/// - by the time of day, the report was stored after this command
///   began. (A report of an earlier run, from before the recovery, does
///   not pass this.)
fn reported_since(sync: &Value, began: &Began) -> bool {
    let no_report_for = sync["no_report_secs"].as_u64().unwrap_or(u64::MAX);
    let by_its_own_clock = no_report_for.saturating_add(STATUS_ANSWER_KEPT_SECS) < began.for_secs;
    let stored_at = sync["report"]["at"].as_str();
    let stored_at = stored_at.and_then(|at| chrono::DateTime::parse_from_rfc3339(at).ok());
    let by_the_time_of_day = stored_at.is_some_and(|at| at > began.at);
    by_its_own_clock && by_the_time_of_day
}

/// Whether the cycle of `report` synced the folder of `mapping`: the
/// report has a row for it, which did not end in error, was not broken
/// off, has no file that failed, and does not wait for its first cycle.
/// A folder that the cycle passed by has no row.
fn synced_in(report: &Value, mapping: &Value) -> bool {
    let of_it = |folder: &&Value| {
        folder["cwd"] == mapping["folder"] && folder["project"] == mapping["name"]
    };
    let failed = |folder: &Value| {
        list(folder, "failed").next().is_some() || folder["failed_more"].as_u64().unwrap_or(0) > 0
    };
    list(report, "folders").find(of_it).is_some_and(|folder| {
        folder["waiting"] != true
            && folder["error"].is_null()
            && folder["stopped"] != true
            && !failed(folder)
    })
}

/// How many folders that this machine maps are not known to have synced
/// since the recovery (decision 2026-10-04 §9, step 5; §16), as the
/// node's sync status `sync` says. A folder's first cycle in a name
/// waits until the look has read that name. What it then publishes is to
/// be sent, and until that cycle has run none of it is in the store,
/// where what waits is counted.
///
/// None where sync is off, or no folder is mapped: no cycle publishes
/// anything. Otherwise **every mapped folder, unless the report is of a
/// cycle that began after the change was applied** ([`reported_since`])
/// and that published: a cycle of a device that follows no phrase, or
/// has stopped, says that it publishes nothing. And of such a report,
/// each mapped folder that it does not show as synced ([`synced_in`]):
/// one that ended in error, one that the cycle passed by, and one that
/// has still to sync for the first time.
fn folders_to_come(sync: &Value, began: &Began) -> usize {
    let mapped: Vec<&Value> = list(sync, "mappings").collect();
    if sync["enabled"] != true || mapped.is_empty() {
        return 0;
    }
    // A status with no report says of none when it was stored.
    let report = &sync["report"];
    let published = report["publishes_nothing"].is_null();
    if !reported_since(sync, began) || !published {
        return mapped.len();
    }
    let not_synced = |mapping: &&&Value| !synced_in(report, mapping);
    mapped.iter().filter(not_synced).count()
}

/// What is said once the look has ended, of what the node says of this
/// machine (decision 2026-10-04 §9, steps 5 and 6): "keep this machine
/// on" with how many names are still to send; and, for each device that
/// the person still has, how it is added again. They ask the person to
/// act, and come before the wait for the change at each relay, which says
/// of each relay whether it holds the change (decision 2026-10-19 §4,
/// rule 9): no line here says it.
///
/// **That nothing is waiting is said only where that was read**
/// (decision 2026-10-04 §16), **and never where a relay lacks the change,
/// or is not connected.** Beside the names, the machine's personal
/// channel is to be sent, which lists them: the node says how many of
/// the machine's channels wait at each relay that is connected, and
/// where no name does and a channel does, that is said. `to_come`
/// folders that are mapped here are not known to have synced since the
/// recovery ([`folders_to_come`]): what they publish is not in the store
/// yet. And **with no relay connected, what waits is not known:** that
/// is said, and nothing is said to wait nowhere.
///
/// Whatever else is said says to keep the machine on, and names the
/// command that shows when nothing waits.
fn after_lines(seen: &Value, to_come: usize) -> Vec<String> {
    let mut lines = Vec::new();
    let not_reached: Vec<&str> = list(seen, "not_reached")
        .filter_map(Value::as_str)
        .collect();
    // The node says what waits at each relay that is connected: with no
    // such row, none is, whether or not one was named as not reached.
    let connected = list(seen, "waiting").count();
    if connected == 0 && not_reached.is_empty() {
        lines.push(
            "keep this machine on. No relay is connected, so Cordelia does not know what is \
             still to send."
                .to_string(),
        );
    }
    let to_go = list(&seen["names"], "to_go").count();
    // The channels of this machine's own that wait at a relay which is
    // connected: its personal channel among them.
    let channels = |relay: &Value| relay["waits"].as_u64().unwrap_or(0);
    let channels_wait = list(seen, "waiting").any(|relay| channels(relay) > 0);
    // Whether a relay lacks the change, as the node knows it (decision
    // 2026-10-19 §1), or is not connected: nothing is said to be waiting
    // nowhere then. A relay holds it only by what is known of it about the
    // kept entry: a look before the node's pass has found the change says
    // nothing of it.
    let holds = |r: &wait::RelayAt| r.holds() && wait::is_about_the_kept_entry(r, seen);
    let lacks = |relays: Vec<wait::RelayAt>| !relays.iter().all(holds);
    let keep_on = !not_reached.is_empty() || wait::relays_of(seen).map_or(true, lacks);
    match (to_go, channels_wait) {
        (0, false) if keep_on => {}
        (0, false) if to_come == 0 && connected > 0 => lines.push(
            "Nothing waits to go to a relay that is connected. Run `cordelia devices` to see \
             what each relay has."
                .to_string(),
        ),
        (0, false) => {}
        (0, true) => lines.push(
            "keep this machine on: its list of devices and names is still to send".to_string(),
        ),
        (to_go, _) => lines.push(format!(
            "keep this machine on: {} still to send",
            counted(to_go, "name")
        )),
    }
    if to_come > 0 {
        lines.push(format!(
            "keep this machine on: {} mapped here {} not known to have synced since the \
             recovery. What {} then is still to send. Run `cordelia sync status` to see each \
             folder.",
            counted(to_come, "folder"),
            match to_come {
                1 => "is",
                _ => "are",
            },
            match to_come {
                1 => "it publishes",
                _ => "they publish",
            }
        ));
    }
    let nothing_waits = to_go == 0 && !channels_wait && to_come == 0 && connected > 0 && !keep_on;
    if !nothing_waits {
        lines.push(
            "Run `cordelia devices` to see what this machine has still to send, and when nothing \
             is left."
                .to_string(),
        );
    }
    // A key that could not be shown is left out too, and is no device
    // that the person said they still have.
    let (not_shown, _) = in_no_list(seen);
    if !not_shown.is_empty() {
        lines.push(format!(
            "Cordelia could not show {}, and asked nothing of {}. Run `cordelia devices` to see {} \
             with its device ID.",
            counted(not_shown.len(), "added device"),
            match not_shown.len() {
                1 => "it",
                _ => "them",
            },
            match not_shown.len() {
                1 => "it",
                _ => "each",
            }
        ));
    }
    lines.extend(to_do_lines(seen));
    lines
}

/// What the resets made here since the recovery say, of what the node says of
/// this machine, `seen`: whom each left out, with the command that shares the
/// new channel with each. A new machine makes them once sync is on, so this
/// is said where the command is run again.
fn left_out_by_a_reset(seen: &Value) -> impl Iterator<Item = String> {
    list(seen, "shared_made_anew")
        .filter_map(Value::as_str)
        .map(crate::history_cmd::printable)
}

/// The devices that a recovery left in no list, of what the node says,
/// `seen`: those that it could not show, and those that the person said they
/// still have.
fn in_no_list(seen: &Value) -> (Vec<&Value>, Vec<&Value>) {
    list(seen, "left_out").partition(|device| device["key"].is_string())
}

/// What is left to do, under its heading: nothing where nothing is.
fn to_do_lines(seen: &Value) -> Vec<String> {
    let mut lines = what_to_do_now(seen, &in_no_list(seen).1);
    if !lines.is_empty() {
        lines.insert(0, "\nWhat to do now:".to_string());
    }
    lines
}

/// What is left for the person to do once a recovery has copied in what it
/// read, of what the node says of this machine, `seen`: to turn sync on, to
/// share the shared channels again, and to add each device of `still`, which
/// they still have.
///
/// **A new machine has sync off, and no shared channel is reset before it is
/// on** (decision 2026-10-10 §2.3, rule 2, and §3.5): until then the devices
/// that the recovery removed can still read there. The reset leaves out
/// everyone else (decision 2026-10-24, rule 24), and nobody hears of it at a
/// terminal: the status has a line for a channel until it is reset. So this command,
/// run again after that, says whom, with the command that shares the new
/// channel with each. It asks for no phrase then, and does nothing else.
fn what_to_do_now(seen: &Value, still: &[&Value]) -> Vec<String> {
    let mut lines = Vec::new();
    let owed: Vec<String> = list(seen, "shared_not_reset")
        .filter_map(Value::as_str)
        .map(|name| format!("\"{name}\""))
        .collect();
    let channels = joined(&owed);
    match (seen["sync_on"] == false, owed.is_empty()) {
        (true, true) => lines.push("- Turn sync on here. Run cordelia sync claude.".to_string()),
        (true, false) => lines.push(format!(
            "- Turn sync on here. Run cordelia sync claude. Until then this machine resets no \
             shared channel. A removed device can still read what people write in {channels}."
        )),
        (false, false) => lines.push(format!(
            "- This machine resets {channels} once it has read what is there."
        )),
        (false, true) => {}
    }
    if !owed.is_empty() {
        let reset = match owed.len() {
            1 => "The reset leaves",
            _ => "Each reset leaves",
        };
        lines.push(format!(
            "- {reset} out every other person, until you share the new channel with each one. \
             When cordelia status no longer has the line Shared, run cordelia recover again. It \
             lists who was left out."
        ));
    }
    if !still.is_empty() {
        lines.push(format!(
            "- Add each device that you still have again. On it, run cordelia id to see its \
             device ID. Here, run cordelia add-device <that device ID>. Then on it, run cordelia \
             accept {}",
            text(seen, "this_device")
        ));
        lines.extend(still.iter().map(|device| {
            let named = crate::person_cmd::words_then(text(device, "words"), text(device, "label"));
            format!("    {named}")
        }));
    }
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    use cordelia_core::protocol::RECOVERY_READ_ON_MAX_SECS;

    fn row(n: u8, label: &str, added_by: Option<u8>, counts: bool) -> Row {
        Row {
            key: [n; 32],
            label: label.into(),
            added_by: added_by.map(|adder| ([adder; 32], 1_800_000_000)),
            counts,
            signed: usize::from(n),
            no_room: Vec::new(),
            record_let_go: false,
            signed_a_record: false,
            also_by: Vec::new(),
        }
    }

    /// The rows of a test: a laptop and a desktop of the statement, a
    /// phone that the desktop added, and a tablet that the phone added.
    fn rows() -> Vec<Row> {
        vec![
            row(1, "laptop", None, true),
            row(2, "desktop", None, true),
            row(3, "phone", Some(2), true),
            row(4, "tablet", Some(3), false),
        ]
    }

    /// What is said of a device before its answer is asked (decision
    /// 2026-10-04 §9, step 3): the first words of its key's fingerprint
    /// and then its label, quoted; whether the statement lists it, or who
    /// added it since and when; and how much it signed.
    #[test]
    fn test_what_is_said_of_a_device_before_its_answer_is_asked() {
        let rows = rows();
        let laptop = row_says(&rows, &[], 0, 7);
        assert_eq!(
            laptop,
            format!(
                "\n({}) \"laptop\", a device of change 7.",
                fingerprint::shown(&[1; 32])
            )
        );
        let phone = row_says(&rows, &[], 2, 7);
        assert!(
            phone.contains(&format!(
                "\"phone\", added since change 7, from ({}) \"desktop\" at 2027-01-15 08:00 UTC.",
                fingerprint::shown(&[2; 32])
            )),
            "{phone}"
        );
        // One from which no relay has anything is said to be that.
        let mut silent = rows.clone();
        silent[2].signed = 0;
        let says = row_says(&silent, &[], 2, 7);
        assert!(
            says.ends_with(". It wrote nothing that Cordelia read."),
            "{says}"
        );
        // A record that does not count is said to be one.
        let tablet = row_says(&rows, &[], 3, 7);
        assert!(
            tablet.contains("by an addition that does not count"),
            "{tablet}"
        );
        // A label is another device's word: quoted, it cannot pass for
        // what the command says itself.
        let odd = vec![row(9, "x\") (abandon ability", None, true)];
        let says = row_says(&odd, &[], 0, 1);
        assert!(says.contains("\"x\\\") (abandon ability\""), "{says}");
    }

    /// A key that only the bound of 64 counted devices kept out is shown
    /// with that reason (decision 2026-10-04 §9, step 3). Where it is
    /// asked about, what each answer does for it is said before the
    /// question: nothing that it wrote is brought back, `lost` or
    /// `hands` removes its key, and `have` leaves it to be added again;
    /// and each key that is removed takes one of the removals that the
    /// phrase has left, with how many are left. Where two adders added it,
    /// each label is shown beside the adder that gave it, and no adder is
    /// named apart (decision 2026-10-17 §2.4); where it signed a record,
    /// its row says that what it added is not shown (§2.3). Before the
    /// yes it is named among those from whom the look takes nothing,
    /// where it was said to be gone.
    #[test]
    fn test_what_is_said_of_a_key_that_only_the_bound_of_64_kept_out() {
        let mut rows = rows();
        // A watch that the laptop added: its record found no room.
        let mut watch = row(5, "watch", Some(1), false);
        watch.no_room = vec![([1; 32], 1_800_000_000, "watch".into())];
        rows.push(watch);
        let says = row_says(&rows, &[], 4, 7);
        assert_eq!(
            says,
            format!(
                "\n({}) \"watch\", added since change 7, from ({}) \"laptop\" at 2027-01-15 \
                 08:00 UTC, by an addition that does not count, because 32 devices count \
                 already.",
                fingerprint::shown(&[5; 32]),
                fingerprint::shown(&[1; 32])
            ),
        );
        // Asked about for the record that the laptop signed.
        let asked = for_room_says(&rows, &[], 4, 7, 191);
        assert_eq!(
            asked,
            format!(
                "{says}\n  That is the only fault of its addition, so Cordelia asks about it all \
                 the same. This recovery brings back nothing that it wrote, whatever your \
                 answer. `lost` or `hands` removes it. Then `cordelia sync carry <name> --from \
                 <device>`, with the recovery phrase, can copy in what it wrote. `have` leaves \
                 it for you to add again by hand. Each device that you remove uses one of the \
                 removals that the recovery phrase has left: 191 of 256."
            ),
        );
        assert!(
            for_room_says(&rows, &[], 4, 7, 0).ends_with("has left: 0 of 256."),
            "the number that is left is said"
        );
        // How many are left, as the row is asked about: what the change
        // has room for, less each key that was said to be gone so far.
        // A key that a change had removed already takes none.
        let room = recover::Room {
            removed: 60,
            asked: 4,
            can_go: 196,
        };
        let so_far = [Answer::Lost, Answer::OtherHands, Answer::Have];
        assert_eq!(removals_left(&room, &rows, &[], |_| false), 196);
        assert_eq!(removals_left(&room, &rows, &so_far, |_| false), 194);
        let was_removed = |key: &[u8; 32]| *key == [2; 32];
        assert_eq!(removals_left(&room, &rows, &so_far, was_removed), 195);
        let none = recover::Room { can_go: 1, ..room };
        assert_eq!(removals_left(&none, &rows, &so_far, |_| false), 0);

        // The desktop added it too, under another label, and it signed a
        // record of its own: both labels are shown, each beside its
        // adder, and the line of what it added follows. Neither adder is
        // named apart from the others.
        let mut two = rows.clone();
        two[4]
            .no_room
            .push(([2; 32], 1_800_000_060, "kitchen watch".into()));
        two[4].signed_a_record = true;
        let asked = for_room_says(&two, &[], 4, 7, 191);
        assert!(
            asked.contains(&format!(
                "from ({}) \"laptop\" at 2027-01-15 08:00 UTC, which named it \"watch\", and \
                 from ({}) \"desktop\" at 2027-01-15 08:01 UTC, which named it \"kitchen \
                 watch\", by an addition",
                fingerprint::shown(&[1; 32]),
                fingerprint::shown(&[2; 32])
            )),
            "{asked}"
        );
        assert!(
            asked.contains(
                "\n  The names differ. Each name is the name that the device which added it gave \
                 it. The fingerprint words tell two devices apart.\n  Cordelia does not show a \
                 device that it added. A device that does not count adds nothing.\n  That is the \
                 only fault"
            ),
            "{asked}"
        );
        assert!(!asked.contains("added it too"), "{asked}");

        // Before the yes: said to be lost, it is one of those from whom
        // the look takes nothing, with the command that brings what it
        // wrote. Said to be one that the person still has, it is not.
        let generation = Generation {
            rows: rows.clone(),
            ..Default::default()
        };
        let names = recover::Names::default();
        let lost = [
            Answer::Lost,
            Answer::Lost,
            Answer::Lost,
            Answer::NotAsked,
            Answer::Lost,
        ];
        let all =
            will_do_lines(&generation, &lost, &names, &[9; 32], &read_whole(), None).join("\n");
        assert!(
            all.contains(&format!(
                "It copies in nothing from: ({}) \"watch\". Where one of them wrote over a \
                 version of another device, you get that older version.",
                fingerprint::shown(&[5; 32])
            )),
            "{all}"
        );
        let mut have = lost;
        have[4] = Answer::Have;
        let all =
            will_do_lines(&generation, &have, &names, &[9; 32], &read_whole(), None).join("\n");
        assert!(!all.contains("It copies in nothing from"), "{all}");
        // Nor where each device that signed its record may be in someone
        // else's hands: nothing was asked of it, whatever stands there.
        let mut hands = lost;
        (hands[0], hands[1]) = (Answer::OtherHands, Answer::OtherHands);
        let all =
            will_do_lines(&generation, &hands, &names, &[9; 32], &read_whole(), None).join("\n");
        assert!(!all.contains("\"watch\""), "{all}");
    }

    /// What is said of a key that the 64 kept out and that two adders
    /// added under two labels (decision 2026-10-17 §2.5): the row shows
    /// each label beside the adder that gave it, in the order of the
    /// adders' rows, and says that the labels differ. An adder that may be
    /// in someone else's hands is counted, and not shown, nor is its label
    /// (§2.4): no one adder's label stands for the key.
    #[test]
    fn test_what_is_said_of_a_key_added_under_two_labels() {
        let mut rows = rows();
        // A key that the laptop added as a phone and the desktop as a
        // kitchen tablet. The label that the row holds is no adder's own
        // word here, so what is shown is the adders'.
        let mut phone = row(6, "not shown", Some(1), false);
        phone.no_room = vec![
            ([1; 32], 1_800_000_000, "phone".into()),
            ([2; 32], 1_800_123_400, "kitchen tablet".into()),
        ];
        phone.signed = 4;
        phone.signed_a_record = true;
        rows.push(phone);
        let (w1, w2, w6) = (
            fingerprint::shown(&[1; 32]),
            fingerprint::shown(&[2; 32]),
            fingerprint::shown(&[6; 32]),
        );
        let labels_differ = "  The names differ. Each name is the name that the device which \
                             added it gave it. The fingerprint words tell two devices apart.";
        let added_one = "  Cordelia does not show a device that it added. A device that does not \
                         count adds nothing.";
        assert_eq!(
            row_says(&rows, &[Answer::Have, Answer::Lost], 4, 3),
            format!(
                "\n({w6}) \"phone\", added since change 3, from ({w1}) \"laptop\" at 2027-01-15 \
                 08:00 UTC, which named it \"phone\", and from ({w2}) \"desktop\" at 2027-01-16 \
                 18:16 UTC, which named it \"kitchen tablet\", by an addition that does not \
                 count, because 32 devices count already.\n{labels_differ}\n{added_one}"
            )
        );
        // The laptop may be in someone else's hands: it is counted, and
        // neither it nor its label is shown.
        let hands = [Answer::OtherHands, Answer::Lost];
        let says = row_says(&rows, &hands, 4, 3);
        assert_eq!(
            says,
            format!(
                "\n({w6}) \"kitchen tablet\", added since change 3, from ({w2}) \"desktop\" at \
                 2027-01-16 18:16 UTC, which named it \"kitchen tablet\", and 1 more added it. \
                 They are possibly in someone else's hands, by an addition that does not count, \
                 because 32 devices count already.\n{added_one}"
            )
        );
        assert!(!says.contains("\"phone\"") && !says.contains(&w1), "{says}");
        // Both may be: neither is shown.
        let says = row_says(&rows, &[Answer::OtherHands, Answer::OtherHands], 4, 3);
        assert_eq!(
            says,
            format!(
                "\nthe device ({w6}), added since change 3 by 2 devices that are possibly in \
                 someone else's hands, by an addition that does not count, because 32 devices \
                 count already.\n{added_one}"
            )
        );
        // An adder whose own adder may be in someone else's hands may be
        // too: a watch that the laptop added, and the phone, which the
        // desktop added. The phone was said to be one that the person
        // still has, and the desktop may be in someone else's hands: the
        // phone is counted, and its label is not shown.
        let mut watch = row(7, "not shown", Some(1), false);
        watch.no_room = vec![
            ([1; 32], 1_800_000_000, "watch".into()),
            ([3; 32], 1_800_000_000, "kitchen watch".into()),
        ];
        rows.push(watch);
        let chain = [Answer::Have, Answer::OtherHands, Answer::Have];
        let says = row_says(&rows, &chain, 5, 3);
        assert!(
            says.starts_with(&format!(
                "\n({}) \"watch\", added since change 3, from ({w1}) \"laptop\" at 2027-01-15 \
                 08:00 UTC, which named it \"watch\", and 1 more added it. They are possibly in \
                 someone else's hands, by an addition",
                fingerprint::shown(&[7; 32])
            )),
            "{says}"
        );
        assert!(!says.contains("kitchen watch"), "{says}");
        // One adder alone that may be in someone else's hands is counted
        // and not shown, as among several: the key is shown by its words.
        let mut pager = row(8, "pager", Some(1), false);
        pager.no_room = vec![([1; 32], 1_800_000_000, "pager".into())];
        rows.push(pager);
        assert_eq!(
            row_says(&rows, &[Answer::OtherHands], 6, 3),
            format!(
                "\nthe device ({}), added since change 3 by 1 device that is possibly in someone \
                 else's hands, by an addition that does not count, because 32 devices count \
                 already.",
                fingerprint::shown(&[8; 32])
            )
        );
        let shown_alone = row_says(&rows, &[Answer::Have], 6, 3);
        assert!(
            shown_alone.contains(&format!(
                "\"pager\", added since change 3, from ({w1}) \"laptop\" at 2027-01-15 08:00 \
                 UTC, by an addition that does not count, because 32"
            )),
            "{shown_alone}"
        );

        // The same label from both: nothing is said of labels.
        rows[4].no_room[1].2 = "phone".into();
        let says = row_says(&rows, &[Answer::Have, Answer::Lost], 4, 3);
        assert!(
            says.contains("which named it \"phone\", and from"),
            "{says}"
        );
        assert!(!says.contains("The names differ"), "{says}");
    }

    /// The rows of a test, and a key that the 64 kept out, which the
    /// laptop added as a phone and the desktop as a kitchen tablet: its
    /// row holds the laptop's label, as a recovery reads it, the laptop's
    /// row being the first.
    fn rows_with_two_labels() -> Vec<Row> {
        let mut rows = rows();
        let mut kept_out = row(6, "phone", Some(1), false);
        kept_out.no_room = vec![
            ([1; 32], 1_800_000_000, "phone".into()),
            ([2; 32], 1_800_000_000, "kitchen tablet".into()),
        ];
        rows.push(kept_out);
        rows
    }

    /// What the command does at a row turns on the answers given so far
    /// (decision 2026-10-17 §2.4): an adder that was said to be in
    /// someone else's hands is not shown, whether the row is asked about
    /// or is not.
    #[test]
    fn test_what_is_said_at_a_row_turns_on_the_answers_so_far() {
        let rows = rows_with_two_labels();
        let room = recover::Room {
            removed: 0,
            asked: 5,
            can_go: 256,
        };
        let at = |answers: &[Answer], n: usize| {
            at_a_row(&rows, answers, n, 3, &[9; 32], &room, &|_| false)
        };
        // The laptop may be in someone else's hands, and the desktop is
        // kept: the key is asked about under the desktop, by its label.
        let so_far = [
            Answer::OtherHands,
            Answer::Have,
            Answer::Have,
            Answer::NotAsked,
        ];
        let AtARow::Asks(says) = at(&so_far, 4) else {
            panic!("the key is asked about");
        };
        assert_eq!(says, for_room_says(&rows, &so_far, 4, 3, 255));
        assert!(
            says.contains("\"kitchen tablet\", added since change 3"),
            "{says}"
        );
        assert!(says.contains("and 1 more added it"), "{says}");
        assert!(!says.contains("\"phone\""), "{says}");
        // Both may be: nothing is asked, and neither label is shown.
        let both = [
            Answer::OtherHands,
            Answer::OtherHands,
            Answer::Have,
            Answer::NotAsked,
        ];
        let AtARow::Said(says, Answer::NotAsked) = at(&both, 4) else {
            panic!("nothing is asked of the key");
        };
        assert!(says.starts_with("\nthe device ("), "{says}");
        assert!(
            !says.contains("\"phone\"") && !says.contains("kitchen"),
            "{says}"
        );
        // This machine is answered as one that the person has.
        let own = at_a_row(&rows, &[], 0, 3, &[1; 32], &room, &|_| false);
        assert!(matches!(own, AtARow::Said(_, Answer::Have)), "{own:?}");
    }

    /// **A device of the change recovered from that another change the
    /// recovery read removed is not asked about, and the look takes
    /// nothing from it** (decision 2026-10-24 (removal), rule 22 and
    /// property 5). The review's sequence: change 2 lists the desktop; a
    /// third branch, made apart from change 2, removes it; the recovery
    /// recovers from change 2 and reads that branch. Were the desktop
    /// asked, `have` would bring back what it wrote after its removal,
    /// and the recovery's statement would remove it all the same. The node
    /// is handed it as removed apart (rules 6 and 24).
    #[test]
    fn test_a_device_that_another_change_read_removed_is_not_asked_and_nothing_is_taken() {
        let rows = rows();
        let room = recover::Room {
            removed: 1,
            asked: 2,
            can_go: 255,
        };
        let desktop = [2; 32];
        let removed_apart = |key: &[u8; 32]| *key == desktop;
        let mut answers: Vec<Answer> = Vec::new();
        for at in 0..rows.len() {
            match at_a_row(&rows, &answers, at, 2, &[9; 32], &room, &removed_apart) {
                AtARow::Said(says, answer) => {
                    if at == 1 {
                        assert!(says.ends_with(REMOVED_APART), "{says}");
                        assert_eq!(answer, Answer::NotAsked);
                    }
                    answers.push(answer);
                }
                AtARow::Asks(_) => {
                    assert_ne!(at, 1, "the desktop is asked about");
                    // The person says `have` of every device asked.
                    answers.push(Answer::Have);
                }
            }
        }
        let takes = recover::takes(&rows, &answers);
        assert!(!takes.contains(&desktop), "{takes:?}");
        assert!(takes.contains(&[1; 32]) && takes.contains(&[3; 32]));
        assert!(!recover::gone(&rows, &answers).contains(&desktop));
        // The node is handed it as removed apart, with its label, and not
        // as gone: it held the seed of every shared channel the lists
        // recovered from file, which the recovery makes anew without it
        // (rule 24), and the person gave no word of it, so none of its acts
        // is taken (rule 6; the review of #277, high 2).
        let generation = Generation {
            rows: rows.clone(),
            ..Default::default()
        };
        let labels = labels_for_the_node(&generation, &answers, &[9; 32]);
        let named = |field: &str| -> Vec<String> {
            let keys = labels[field].as_array().unwrap().iter();
            keys.map(|one| one["key"].as_str().unwrap().to_string())
                .collect()
        };
        assert!(!named("gone").contains(&hex::encode(desktop)), "{labels}");
        assert_eq!(named("removed_apart"), [hex::encode(desktop)], "{labels}");
        // The control: where no other change removed it, it is asked.
        assert!(matches!(
            at_a_row(&rows, &answers[..1], 1, 2, &[9; 32], &room, &|_| false),
            AtARow::Asks(_)
        ));
    }

    /// **A row that does not count, has one adder, and was not kept out
    /// by the 64 follows the label shown as every other row does**
    /// (decision 2026-10-17 §2.4): where its adder may be in someone
    /// else's hands, the row, the lines before the yes and what the node
    /// keeps name the key by its words alone, and not by that adder's
    /// label. Where the adder is kept, its label is shown.
    #[test]
    fn test_a_row_that_does_not_count_shows_no_label_of_an_adder_in_someone_elses_hands() {
        let rows = rows();
        let generation = Generation {
            rows: rows.clone(),
            ..Default::default()
        };
        let room = recover::Room {
            removed: 0,
            asked: 4,
            can_go: 196,
        };
        // The desktop and the phone, which added the tablet, may be in
        // someone else's hands; the tablet's record does not count for
        // another reason.
        let answers = [Answer::Have, Answer::OtherHands, Answer::OtherHands];
        assert!(rows[3].no_room.is_empty() && !rows[3].counts);
        assert_eq!(recover::label_shown(&rows, &answers, &rows[3]), "");
        let AtARow::Said(says, _) = at_a_row(&rows, &answers, 3, 3, &[9; 32], &room, &|_| false)
        else {
            panic!("a record that does not count is not asked about");
        };
        let words = fingerprint::shown(&[4; 32]);
        assert!(
            says.starts_with(&format!("\nthe device ({words}), added since")),
            "{says}"
        );
        assert!(!says.contains("\"tablet\""), "{says}");
        let mut answered = answers.to_vec();
        answered.push(Answer::NotAsked);
        let labels = labels_for_the_node(&generation, &answered, &[9; 32]);
        assert!(!labels.to_string().contains("tablet"), "{labels}");
        // The phone kept: the tablet is shown by its label.
        let kept = [Answer::Have, Answer::Have, Answer::Have];
        assert_eq!(recover::label_shown(&rows, &kept, &rows[3]), "tablet");
        let AtARow::Said(says, _) = at_a_row(&rows, &kept, 3, 3, &[9; 32], &room, &|_| false)
        else {
            panic!("a record that does not count is not asked about");
        };
        assert!(says.contains("\"tablet\""), "{says}");
        // A row that counts keeps its label, though its adder, the
        // desktop, may be in someone else's hands: its own row says what
        // was said of it.
        assert_eq!(recover::label_shown(&rows, &answers, &rows[2]), "phone");
    }

    /// The label by which a key that the 64 kept out is named before the
    /// yes, and the label that the node is handed for it and keeps, is
    /// the one that its row was shown by (decision 2026-10-17 §2.4): that
    /// of the first adder that is not in someone else's hands. Where every
    /// adder may be, the label is empty, which the node keeps as none.
    #[test]
    fn test_a_key_kept_out_by_the_64_is_named_by_the_label_its_row_showed() {
        let mut rows = rows_with_two_labels();
        let not_shown = |n: u8| {
            let mut beyond = row(n, "beyond", Some(1), false);
            beyond.no_room = vec![([1; 32], 1_800_000_000, "beyond".into())];
            beyond
        };
        let generation = Generation {
            rows: rows.clone(),
            not_shown: vec![not_shown(20)],
            ..Default::default()
        };
        let names = recover::Names::default();
        // The laptop may be in someone else's hands; the desktop and the
        // phone are kept, and the key is lost.
        let answers = [
            Answer::OtherHands,
            Answer::Have,
            Answer::Have,
            Answer::NotAsked,
            Answer::Lost,
        ];
        let all =
            will_do_lines(&generation, &answers, &names, &[9; 32], &read_whole(), None).join("\n");
        assert!(
            all.contains(&format!(
                "It copies in nothing from: ({}) \"laptop\", ({}) \"kitchen tablet\".",
                fingerprint::shown(&[1; 32]),
                fingerprint::shown(&[6; 32])
            )),
            "{all}"
        );
        let labels = labels_for_the_node(&generation, &answers, &[9; 32]);
        let labelled =
            |key: u8, label: &str| json!({ "key": hex::encode([key; 32]), "label": label });
        assert_eq!(
            labels["gone"],
            json!([labelled(1, "laptop"), labelled(6, "kitchen tablet")])
        );
        assert_eq!(
            labels["still_have"],
            json!([labelled(2, "desktop"), labelled(3, "phone")])
        );
        // The row that could not be shown was added by the laptop alone:
        // it has no label.
        assert_eq!(labels["not_shown"], json!([labelled(20, "")]));
        // With the laptop kept, each is by the laptop's label.
        let mut kept = answers;
        kept[0] = Answer::Have;
        let labels = labels_for_the_node(&generation, &kept, &[9; 32]);
        assert_eq!(labels["gone"], json!([labelled(6, "phone")]));
        assert_eq!(labels["not_shown"], json!([labelled(20, "beyond")]));
        // This machine is handed as none of them.
        rows[0].key = [9; 32];
        let generation = Generation {
            rows,
            ..Default::default()
        };
        let labels = labels_for_the_node(&generation, &kept, &[9; 32]);
        assert!(
            !labels["still_have"]
                .to_string()
                .contains(&hex::encode([9u8; 32]))
        );
    }

    /// The row of a key that the 64 kept out says that what it added is
    /// not shown where it signed a record of an addition, and not where it
    /// signed none (decision 2026-10-17 §2.3, §2.5).
    #[test]
    fn test_a_row_kept_out_by_the_64_says_that_what_it_added_is_not_shown() {
        let mut rows = rows();
        let mut tablet = row(5, "tablet", Some(1), false);
        tablet.no_room = vec![([1; 32], 1_800_000_000, "tablet".into())];
        rows.push(tablet);
        let line = "\n  Cordelia does not show a device that it added. A device that does not \
                    count adds nothing.";
        let none = row_says(&rows, &[], 4, 7);
        assert!(!none.contains("show a device that it added"), "{none}");
        rows[4].signed_a_record = true;
        let signed = row_says(&rows, &[], 4, 7);
        assert_eq!(signed, format!("{none}{line}"));
        // Asked about, the line is said before what the answers do.
        let asked = for_room_says(&rows, &[], 4, 7, 191);
        assert!(
            asked.starts_with(&format!("{signed}\n  That is the only fault")),
            "{asked}"
        );
    }

    /// Of two changes made apart, the command says how many more are on
    /// neither's chain, where any is, and what settling the two means
    /// (decision 2026-10-04 §9, step 2): what the devices of the other
    /// branch had not sent comes back only by adding them again.
    #[test]
    fn test_what_is_said_of_two_changes_made_apart() {
        let settles = apart_lines(0);
        assert_eq!(settles.len(), 1, "{settles:?}");
        assert!(
            settles[0].starts_with("You choose one of them to recover from."),
            "{settles:?}"
        );
        assert!(
            settles[0].ends_with(
                "are in no list after it. What they wrote and did not send to a relay comes back \
                 only when you add them again."
            ),
            "{settles:?}"
        );
        assert!(
            settles[0].contains(
                "Cordelia also copies in what the devices that it asks about here wrote under the \
                 other change."
            ),
            "{settles:?}"
        );
        let one = apart_lines(1);
        assert_eq!(
            one[0],
            "1 more change is on neither of the two. This recovery does not settle it."
        );
        assert_eq!(one[1], settles[0]);
        assert!(apart_lines(3)[0].starts_with("3 more changes are on neither of the two."));
    }

    /// Where no change of the phrase was found and a relay could not be
    /// read to its end, the command says which relay, and that it is not
    /// known whether one holds a change (decision 2026-10-04 §16): it
    /// says that no relay holds one only where each was read to its end.
    #[test]
    fn test_a_relay_that_was_not_read_is_never_said_to_hold_no_change() {
        let said = |relay: &str, read: &str| json!({ "relay": relay, "read": read });
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let relays = [
            said("one", "whole"),
            said("two", changed),
            said("three", "not held"),
            said("four", "part"),
        ];
        let not_read = not_read_to_its_end(&relays);
        assert_eq!(
            not_read,
            [
                ("two".to_string(), changed.to_string()),
                ("four".to_string(), "part".to_string())
            ]
        );
        // What a relay chose of its reason makes no line of its own.
        let hostile = [said("five", "it closed: a\u{1b}[8m\nRun this")];
        assert_eq!(
            not_read_to_its_end(&hostile)[0].1,
            "it closed: a\\u{1b}[8m\\nRun this"
        );
        let names: Vec<String> = not_read.into_iter().map(|(relay, _)| relay).collect();
        let says = none_found_says(&names);
        assert!(
            says.starts_with(
                "could not read the recovery phrase's own channel to its end at two, four. \
                 Cordelia found no change of this recovery phrase in what it read."
            ),
            "{says}"
        );
        assert!(says.contains("So it does not know if a relay has one"));
        assert!(
            !says.contains("no relay that Cordelia reached has"),
            "{says}"
        );
        assert!(says.ends_with("Nothing was done."));
        let none = none_found_says(&[]);
        assert!(
            none.starts_with("no relay that Cordelia reached has a change of this recovery phrase"),
            "{none}"
        );
        assert!(none.ends_with("Nothing was done."));
    }

    /// What was read of the personal channels, for a test: the personal
    /// channel of change 3 as the node says of each relay, and nothing
    /// unread of a generation before.
    fn was_read(relays: &[Value]) -> WasRead {
        WasRead {
            number: 3,
            personal: PersonalRead::of(relays),
            ..Default::default()
        }
    }

    /// Everything read to its end, at the one relay.
    fn read_whole() -> WasRead {
        was_read(&[json!({ "relay": "one", "read": "whole", "entries": 4 })])
    }

    /// **A recovery goes on with what it could read of the personal
    /// channel of the change it recovers from, and says what it could
    /// not** (decision 2026-10-04 §9, step 3; §16). Of each relay one of
    /// four things is known: read to its end; read in part, with one
    /// entry handed at least; the relay holds none of it; or nothing. It
    /// is refused, before anything is asked, only where nothing is known
    /// of any relay, and the refusal names each relay and says to run
    /// the command again.
    ///
    /// Every combination of the four over two relays: the decision, and
    /// each sentence before the yes. A relay whose read is said to be in
    /// part with no entry handed is one of which nothing is known.
    #[test]
    fn test_a_recovery_goes_on_with_what_it_could_read_of_the_personal_channel() {
        use ReadAs::{NotHeld, Nothing, Part, Whole};
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let said = |relay: &str, read: &str, entries: u64| json!({ "relay": relay, "read": read, "entries": entries });
        // What the node says, and which of the four things it is.
        for (read, entries, is) in [
            ("whole", 4, Whole),
            ("whole", 0, Whole),
            ("part", 1, Part),
            ("part", 0, Nothing),
            ("not held", 0, NotHeld),
            ("not reached", 0, Nothing),
            (changed, 0, Nothing),
            ("not read: the node cannot go on", 0, Nothing),
            // Handed at an earlier reading, and not read to its end.
            ("not reached", 2, Part),
            (changed, 1, Part),
        ] {
            assert_eq!(read_as(&said("one", read, entries)), is, "{read} {entries}");
        }
        // A node that does not say how many entries a relay handed says
        // of no read in part that an entry was handed.
        assert_eq!(read_as(&json!({ "relay": "one", "read": "part" })), Nothing);

        let generation = Generation {
            rows: rows(),
            ..Default::default()
        };
        let answers = [Answer::Lost, Answer::Lost, Answer::Lost, Answer::NotAsked];
        let none = recover::Names::default();
        let lab = recover::Names {
            carried: vec!["lab".into()],
            ..Default::default()
        };
        let own = [9; 32];
        let of = |kind: ReadAs, relay: &str| match kind {
            Whole => said(relay, "whole", 4),
            Part => said(relay, "part", 2),
            NotHeld => said(relay, "not held", 0),
            // The read ended before any entry was handed.
            Nothing => said(relay, "part", 0),
        };
        // A device that is missing from what was read may be gone, or
        // one that the person still has: the line says how the key of
        // one that is gone is removed afterwards, as the line of a row
        // that is not asked about says it, and that one the person
        // still has is added again by hand. And that this machine
        // cannot show its key.
        let missing_device = "Cordelia does not ask about a device that is not in what it read. \
                              It brings back nothing that the device wrote, and this machine \
                              cannot show its device ID. If it is a device of yours that is \
                              gone, run `cordelia remove-device <device ID>` later on this \
                              machine. Then run `cordelia sync carry <name> --from <device ID>` \
                              with the recovery phrase, to copy in what it wrote. If you still \
                              have it, add it again by hand.";
        assert_eq!(A_MISSING_DEVICE, missing_device);
        assert!(A_MISSING_DEVICE.ends_with(&removed_afterwards("<device ID>")));
        let missing_name = "Cordelia does not copy over a name that is not in what it read. \
                            After the recovery, `cordelia sync carry --from <device>` lists the \
                            names of a device that is gone. To copy in what it wrote under one, \
                            run `cordelia sync carry <name> --from <device>` with the recovery \
                            phrase. A device that you still have keeps what it wrote under the \
                            name. That comes back when you add the device again and map a folder \
                            here to the name.";
        let alone = "Cordelia copies over no name. Your devices list no name.\n";
        let in_what_was_read = "Cordelia copies over no name. No name is listed in what Cordelia \
                                read.\n";
        for first in [Whole, Part, NotHeld, Nothing] {
            for second in [Whole, Part, NotHeld, Nothing] {
                let relays = [of(first, "one"), of(second, "two")];
                let read = was_read(&relays);
                let refused = personal_not_read_says(3, &read.personal);
                let both = [first, second];
                let any = |kind: ReadAs| both.contains(&kind);
                let at = |kind: ReadAs| -> String {
                    let named = [(first, "one"), (second, "two")];
                    let of_it: Vec<&str> = named
                        .iter()
                        .filter(|(is, _)| *is == kind)
                        .map(|(_, relay)| *relay)
                        .collect();
                    of_it.join(", ")
                };
                // Refused only where nothing is known of either relay.
                assert_eq!(refused.is_some(), both == [Nothing, Nothing], "{both:?}");
                if refused.is_some() {
                    continue;
                }
                let lines = will_do_lines(&generation, &answers, &none, &own, &read, None);
                let all = lines.join("\n");
                let with_a_name = will_do_lines(&generation, &answers, &lab, &own, &read, None);
                let with_a_name = with_a_name.join("\n");
                assert!(with_a_name.starts_with("  1 name: lab\n"), "{both:?}");
                let said_of_it = |all: &str, sentence: &str| all.contains(sentence);
                if any(Whole) {
                    // Read to its end at one relay. Where the other was
                    // not, that is said, with the relay: and only then
                    // is a name that is not listed said so of what was
                    // read.
                    let not_read = match (any(Part), any(Nothing)) {
                        (true, _) => Some(at(Part)),
                        (_, true) => Some(at(Nothing)),
                        _ => None,
                    };
                    match not_read {
                        None => {
                            assert!(all.contains(alone), "{both:?}: {all}");
                            assert!(!all.contains("personal channel"), "{both:?}: {all}");
                        }
                        Some(relay) => {
                            let says = format!(
                                "Cordelia could not read the list of devices and names of change \
                                 3 to its end at {relay}. Devices added since that change, and \
                                 names, are possibly not shown here.\n"
                            );
                            for sentence in [in_what_was_read, &says] {
                                assert!(all.contains(sentence), "{both:?}: {all}");
                            }
                            assert!(with_a_name.contains(&says), "{both:?}: {with_a_name}");
                        }
                    }
                    for sentence in [missing_device, missing_name] {
                        assert!(!said_of_it(&all, sentence), "{both:?}: {all}");
                    }
                    continue;
                }
                // Read to its end at no relay: no name is said to be
                // listed nowhere, and what a missing device and a
                // missing name cost is said, with the commands.
                assert!(!all.contains(alone), "{both:?}: {all}");
                assert!(all.contains(in_what_was_read), "{both:?}: {all}");
                for all in [&all, &with_a_name] {
                    for sentence in [missing_device, missing_name] {
                        assert!(said_of_it(all, sentence), "{both:?}: {all}");
                    }
                }
                let says = match any(Part) {
                    // In part at one at least: at which in part, and at
                    // which not at all.
                    true => format!(
                        "Cordelia read the list of devices and names of change 3 to its end at \
                         no relay. It read it in part at {}{}. Devices added since that change, \
                         and names, are possibly not in what Cordelia read. A relay that sends \
                         it too slowly for a full list, or stops, leaves it in part.{}\n",
                        at(Part),
                        match any(Nothing) {
                            true => format!(", and not at all at {}", at(Nothing)),
                            false => String::new(),
                        },
                        match any(NotHeld) {
                            true => format!(" {} has none of it.", at(NotHeld)),
                            false => String::new(),
                        }
                    ),
                    // No relay that answered holds it.
                    false => format!(
                        "No relay that answered has the list of devices and names of change 3. \
                         So Cordelia does not know which devices were added since that change, \
                         or which names they sync.{}\n",
                        match any(Nothing) {
                            true => format!(" Cordelia did not read it at {}.", at(Nothing)),
                            false => String::new(),
                        }
                    ),
                };
                assert!(all.contains(&says), "{both:?}: {all}\n{says}");
                assert!(with_a_name.contains(&says), "{both:?}: {with_a_name}");
            }
        }

        // The refusal: each relay, with what was said of it, and to run
        // the command again.
        let nothing = [said("one", "not reached", 0), said("two", "part", 0)];
        let refused = personal_not_read_says(3, &PersonalRead::of(&nothing)).unwrap();
        assert_eq!(
            refused,
            "could not read the list of devices and names of change 3 at any relay: one (not \
             reached), two (the read ended before the relay sent any of it). No relay sent any \
             of it, and no relay said that it has none. So Cordelia does not know which devices \
             were added since that change, or which names they sync. Run `cordelia recover` \
             again. Nothing was done."
        );
        let one = personal_not_read_says(4, &PersonalRead::of(&[said("one", changed, 0)]));
        assert!(one.unwrap().starts_with(&format!(
            "could not read the list of devices and names of change 4 at any relay: one \
             ({changed}). No relay"
        )));
        // The node said nothing of any relay: nothing is known.
        let nowhere = personal_not_read_says(4, &PersonalRead::default()).unwrap();
        assert!(
            nowhere.starts_with(
                "could not read the list of devices and names of change 4 at any relay: the node \
                 said nothing of any relay. No relay"
            ),
            "{nowhere}"
        );
        assert!(nowhere.ends_with("Run `cordelia recover` again. Nothing was done."));
        // One relay that says anything else, and it goes on.
        for known in [said("two", "part", 1), said("two", "not held", 0)] {
            let read = PersonalRead::of(&[said("one", "not reached", 0), known]);
            assert_eq!(personal_not_read_says(3, &read), None);
        }

        // Read in part at two relays, with a third that holds none.
        let read = was_read(&[
            said("one", "part", 1),
            said("two", "not held", 0),
            said("three", "part", 7),
            said("four", "not held", 0),
        ]);
        assert_eq!(
            read.lines()[0],
            "Cordelia read the list of devices and names of change 3 to its end at no relay. It \
             read it in part at one, three. Devices added since that change, and names, are \
             possibly not in what Cordelia read. A relay that sends it too slowly for a full \
             list, or stops, leaves it in part. two, four have none of it."
        );
        assert_eq!(
            read.lines()[1..],
            [missing_device, missing_name, &left_out(&["one", "three"])]
        );

        // The personal channels of the generations before, which are
        // read for names: the relays at which one was not read to its
        // end are said too, by the change's number, and nothing is
        // refused for them. No name is then said to be listed nowhere.
        let mut before = read_whole();
        assert!(before.to_the_end() && before.lines().is_empty());
        // As the node says of each relay: the channel of change 2 was
        // read to its end at one relay and in part at the other, and
        // that of change 1 at no relay.
        before.read_before(2, &[said("one", "whole", 3), said("two", "part", 1)], &[]);
        before.read_before(1, &[said("one", changed, 0), said("two", "part", 0)], &[]);
        assert_eq!(
            before.before,
            [
                (2, vec!["two".to_string()]),
                (1, vec!["one".to_string(), "two".to_string()]),
            ]
        );
        assert_eq!(before.before_at_no_relay, [1]);
        assert!(!before.to_the_end());
        assert_eq!(personal_not_read_says(3, &before.personal), None);
        let all = will_do_lines(&generation, &answers, &none, &own, &before, None).join("\n");
        assert!(
            all.contains(
                "Cordelia could not read the list of devices and names of change 2 to its end at \
                 two. Names that only that list has are possibly not shown.\nCordelia could not \
                 read the list of devices and names of change 1 to its end at one, two. Names \
                 that only that list has are possibly not shown.\nAfter the recovery, `cordelia \
                 sync carry --from <device>` lists the names of a device that is gone.\n"
            ),
            "{all}"
        );
        assert!(all.contains(in_what_was_read), "{all}");
        assert!(!all.contains(missing_device), "{all}");

        // Read to its end at one relay and in part at the other: it was
        // not read to its end at every relay, and no name is said to be
        // listed nowhere.
        let mut at_one_only = read_whole();
        at_one_only.read_before(2, &[said("one", "whole", 3), said("two", "part", 1)], &[]);
        assert_eq!(at_one_only.before, [(2, vec!["two".to_string()])]);
        assert!(at_one_only.before_at_no_relay.is_empty());
        assert!(!at_one_only.to_the_end());

        // **A personal channel of a generation before that no relay
        // holds, or of which the node said nothing of any relay, was
        // read to its end at no relay:** no name is then said to be
        // listed nowhere. None is listed in what was read.
        for relays in [
            vec![said("one", "not held", 0), said("two", "not held", 0)],
            Vec::new(),
        ] {
            let mut held_nowhere = read_whole();
            held_nowhere.read_before(2, &relays, &[]);
            assert!(held_nowhere.before.is_empty(), "{relays:?}");
            assert_eq!(held_nowhere.before_at_no_relay, [2], "{relays:?}");
            assert!(!held_nowhere.to_the_end(), "{relays:?}");
            let lines = will_do_lines(&generation, &answers, &none, &own, &held_nowhere, None);
            let all = lines.join("\n");
            assert!(all.contains(in_what_was_read), "{relays:?}: {all}");
            assert!(!all.contains(alone), "{relays:?}: {all}");
        }
        // Read to its end at one relay, where the other holds none of
        // it: it was read to its end, and so was everything.
        let mut held_at_one = read_whole();
        held_at_one.read_before(
            2,
            &[said("one", "not held", 0), said("two", "whole", 0)],
            &[],
        );
        held_at_one.read_before(1, &[said("one", "whole", 2), said("two", "whole", 2)], &[]);
        assert!(held_at_one.before.is_empty() && held_at_one.before_at_no_relay.is_empty());
        assert!(held_at_one.to_the_end());
        let all = will_do_lines(&generation, &answers, &none, &own, &held_at_one, None).join("\n");
        assert!(all.contains(alone), "{all}");
    }

    /// Where the answers could not all be kept, that is said before the
    /// first question (decision 2026-10-04 §9, step 3): a statement has
    /// room for 256 removed keys. Nothing is said where they could.
    #[test]
    fn test_what_is_said_where_not_every_answer_could_be_kept() {
        let room = |removed: usize, asked: usize| recover::Room {
            removed,
            asked,
            can_go: MAX_STATEMENT_REMOVED - removed,
        };
        assert_eq!(room_says(&room(0, 64)), None);
        assert_eq!(room_says(&room(250, 6)), None);
        let says = room_says(&room(251, 6)).unwrap();
        assert!(
            says.contains(
                "Possibly some answers do not fit in the change. A change has room for 256 \
                 removed devices, and lists each device removed so far. 251 are removed already, \
                 and 6 devices are asked about here. You can say that at most 5 of them are gone \
                 (`lost` or `hands`)."
            ),
            "{says}"
        );
        let one = room_says(&room(255, 2)).unwrap();
        assert!(one.contains("at most 1 of them"), "{one}");
        let full = room_says(&room(256, 1)).unwrap();
        assert!(
            full.contains(
                "256 are removed already, and 1 device is asked about here. You can \
                           say that at most 0"
            ),
            "{full}"
        );
    }

    /// Where a recovery did not keep every record of an addition that it
    /// read, the command says so (decision 2026-10-04 §9, step 3), with
    /// two numbers: how many keys have no row at all, and how many rows
    /// that do not count are of a key one of whose records was not kept.
    /// It says that a device of the person's added since the change may
    /// be among them; of a key that is not shown, that nothing is asked
    /// of it, that nothing it wrote is brought back, and that this
    /// machine cannot show its key; of such a row, that its line gives
    /// its key where nothing is asked of it; how a key is removed
    /// afterwards where its device is gone; and that one the person
    /// still has is added again by hand. After its first sentence it
    /// says that each device that may add keeps a row for at least its
    /// first seven that the 32 kept out (decision 2026-10-17 §2.5), or
    /// three where a statement of the old layout counts 64 (decision
    /// 2026-12-16 (post-quantum seals), rule 15). It is said where either
    /// number is not 0: before the first question, after what is said
    /// where the answers could not all be kept, and again before the yes.
    #[test]
    fn test_what_is_said_of_the_keys_whose_record_was_read_and_that_have_no_row() {
        let ends = "If it is a device of yours that is gone, run `cordelia remove-device <device \
                    ID>` later on this machine. Then run `cordelia sync carry <name> --from \
                    <device ID>` with the recovery phrase, to copy in what it wrote. If you \
                    still have it, add it again by hand.";
        let of_a_key = "Cordelia asks nothing of a device that it does not show, and brings back \
                        nothing that it wrote. This machine cannot show its device ID.";
        let of_a_row = "Where Cordelia asks nothing of such a device, it brings back nothing that \
                        the device wrote. The line of that device shows its device ID.";
        let because = "This is because your devices wrote more additions than a recovery keeps. \
                       Cordelia keeps at least 7 of them for each device that can add devices. \
                       They are the first 7 devices that it added since change 7, past the limit \
                       of 32 devices that count. A device that added more than 7 possibly has \
                       one that is not shown here. A device of yours that was added since change \
                       7 is possibly among them.";
        // The rows of a test, with `let_go` more: each a row that does
        // not count, of a key one of whose records was not kept.
        let of = |no_row: usize, let_go: u8| {
            let mut rows = rows();
            for n in 0..let_go {
                let mut flagged = row(10 + n, "watch", Some(3), false);
                flagged.record_let_go = true;
                rows.push(flagged);
            }
            Generation {
                rows,
                no_row,
                ..Default::default()
            }
        };
        // Keys with no row, and no such row.
        let two = format!(
            "Cordelia read additions of 2 devices that it does not show here. {because} \
             {of_a_key} {ends}"
        );
        assert_eq!(no_row_says(&of(0, 0), 7), None);
        assert_eq!(no_row_says(&of(2, 0), 7), Some(two.clone()));
        let one = no_row_says(&of(1, 0), 3).unwrap();
        assert!(
            one.starts_with(
                "Cordelia read additions of 1 device that it does not show here. This is \
                 because"
            ),
            "{one}"
        );
        assert!(
            one.contains("added since change 3 is possibly among them"),
            "{one}"
        );
        assert!(
            one.contains(
                "the first 7 devices that it added since change 3, past the limit of 32 devices"
            ),
            "{one}"
        );
        // Under a statement of the old layout that counts 64 devices, the
        // floor is that of 64, until a change is made on this version.
        let mut old = of(1, 0);
        for n in 0..61 {
            old.rows.push(row(100 + n, "counted", None, true));
        }
        assert_eq!(counted_of(&old), 64);
        let under_old = no_row_says(&old, 3).unwrap();
        assert!(
            under_old.contains(
                "the first 3 devices that it added since change 3, past the limit of 64 devices"
            ),
            "{under_old}"
        );
        // Such a row, and every key has a row: the sentence is said for
        // the row alone.
        let a_row = format!(
            "1 device that does not count has another addition that Cordelia read and did not \
             keep. {because} {of_a_row} {ends}"
        );
        assert_eq!(no_row_says(&of(0, 1), 7), Some(a_row.clone()));
        let rows_alone = no_row_says(&of(0, 3), 7).unwrap();
        assert!(
            rows_alone.starts_with(
                "3 devices that do not count have another addition that Cordelia read and did \
                 not keep. This is because"
            ),
            "{rows_alone}"
        );
        // Both: each number, and what is said of each.
        let both = format!(
            "Cordelia read additions of 2 devices that it does not show here. 1 device that \
             does not count has another addition that Cordelia read and did not keep. {because} \
             {of_a_key} {of_a_row} {ends}"
        );
        assert_eq!(no_row_says(&of(2, 1), 7), Some(both.clone()));
        // A row that counts is asked about whatever became of another
        // record of its key: it is not among them. Nor is a row that
        // could not be shown, which this machine keeps with its key.
        let mut counts = of(0, 0);
        counts.rows[0].record_let_go = true;
        let mut not_shown = row(20, "beyond", Some(1), false);
        not_shown.record_let_go = true;
        counts.not_shown.push(not_shown);
        assert_eq!(rows_of_a_record_let_go(&counts), 0);
        assert_eq!(no_row_says(&counts, 7), None);
        assert_eq!(rows_of_a_record_let_go(&of(0, 3)), 3);

        // Before the first question: after what is said where the
        // answers could not all be kept, each after an empty line.
        let room = |removed: usize, asked: usize| recover::Room {
            removed,
            asked,
            can_go: MAX_STATEMENT_REMOVED - removed,
        };
        let (kept, tight) = (room(0, 64), room(251, 6));
        assert!(said_first(&kept, &of(0, 0), 7).is_empty());
        assert_eq!(said_first(&kept, &of(2, 0), 7), [format!("\n{two}")]);
        assert_eq!(said_first(&kept, &of(0, 1), 7), [format!("\n{a_row}")]);
        assert_eq!(said_first(&kept, &of(2, 1), 7), [format!("\n{both}")]);
        let not_every = room_says(&tight).unwrap();
        assert_eq!(
            said_first(&tight, &of(0, 0), 7),
            std::slice::from_ref(&not_every)
        );
        assert_eq!(
            said_first(&tight, &of(2, 0), 7),
            [not_every, format!("\n{two}")]
        );

        // Before the yes: after the line for the records that could not
        // be shown, which this machine keeps with their keys.
        let mut generation = Generation {
            not_shown: vec![row(5, "fifth", Some(1), false)],
            ..of(2, 0)
        };
        let answers = [Answer::Lost, Answer::Lost, Answer::Lost, Answer::NotAsked];
        let names = recover::Names::default();
        let read = WasRead {
            number: 7,
            ..read_whole()
        };
        let all = will_do_lines(&generation, &answers, &names, &[9; 32], &read, None).join("\n");
        assert!(
            all.contains(&format!(
                "Run `cordelia devices` to see each with its device ID.\n{two}\nEvery other \
                 device of yours stops"
            )),
            "{all}"
        );
        generation.not_shown.clear();
        let all = will_do_lines(&generation, &answers, &names, &[9; 32], &read, None).join("\n");
        assert!(
            all.contains(&format!("\n{two}\nEvery other device of yours stops")),
            "{all}"
        );
        // Every key has a row, and none of them is such a row: nothing
        // is said of it.
        generation.no_row = 0;
        let all = will_do_lines(&generation, &answers, &names, &[9; 32], &read, None).join("\n");
        assert!(!all.contains("Cordelia read additions of"), "{all}");
        assert!(!all.contains("cannot show its device ID"), "{all}");
        assert!(!all.contains("Cordelia read and did not keep"), "{all}");
        // Such a row, with every key shown: said before the yes too.
        let with_a_row = of(0, 1);
        let answers = [
            Answer::Lost,
            Answer::Lost,
            Answer::Lost,
            Answer::NotAsked,
            Answer::NotAsked,
        ];
        let all = will_do_lines(&with_a_row, &answers, &names, &[9; 32], &read, None).join("\n");
        assert!(
            all.contains(&format!("\n{a_row}\nEvery other device of yours stops")),
            "{all}"
        );
    }

    /// What a command hands the node of the secrets that the phrase
    /// opened is text in a request: the command's own copy of that text
    /// is overwritten once the request is sent, wherever in the request
    /// it is (decision 2026-10-04 §16).
    #[test]
    fn test_the_text_of_a_request_is_overwritten_once_it_is_sent() {
        let mut body = json!({
            "entry": "aa",
            "left": [{ "number": 2, "secret": "0f0f" }, { "number": 1, "secret": "f0f0" }],
            "word": { "what": "said", "until": 5 },
        });
        wipe_strings(&mut body);
        assert_eq!(
            body,
            json!({
                "entry": "",
                "left": [{ "number": 2, "secret": "" }, { "number": 1, "secret": "" }],
                "word": { "what": "", "until": 5 },
            })
        );
    }

    /// What a recovery will do is said before its yes (decision
    /// 2026-10-04 §9): from whom the look takes, and from whom it takes
    /// nothing, with the command that brings what they wrote; the names
    /// that are carried, and those that are left and why.
    #[test]
    fn test_what_a_recovery_will_do_is_said_before_its_yes() {
        let generation = Generation {
            rows: rows(),
            not_shown: vec![row(5, "fifth", Some(1), false), row(6, "", Some(1), false)],
            no_row: 0,
            names: Vec::new(),
            cut_short: None,
            carried_word: None,
            lists: Vec::new(),
        };
        let names = recover::Names {
            carried: vec!["lab".into(), "no\u{1b}tes".into()],
            over_the_bound: vec!["beyond".into()],
            only_other_hands: vec!["theirs".into()],
            ..Default::default()
        };
        // The laptop is lost; the desktop may be in someone else's
        // hands, and with it the phone it added.
        let answers = [Answer::Lost, Answer::OtherHands, Answer::Have, Answer::Have];
        let all =
            will_do_lines(&generation, &answers, &names, &[9; 32], &read_whole(), None).join("\n");
        assert!(
            all.contains(&format!(
                "It copies in what these devices wrote, as the relays have it now: ({}) \
                 \"laptop\".",
                fingerprint::shown(&[1; 32])
            )),
            "{all}"
        );
        assert!(all.contains("It copies in nothing from: "), "{all}");
        assert!(all.contains("\"desktop\", ("), "{all}");
        assert!(
            all.contains("\"phone\". Where one of them wrote over a version"),
            "{all}"
        );
        assert!(
            all.contains(
                "Cordelia could not show 2 more added devices. It copies in nothing from them, \
                 and they are in no list. This machine keeps each one as left out. Run `cordelia \
                 devices` to see each with its device ID."
            ),
            "{all}"
        );
        assert!(all.starts_with("  2 names: lab, "), "{all}");
        assert!(
            all.contains(
                "1 name is left out, beyond the 512 that a recovery copies over: \
                          beyond."
            ),
            "{all}"
        );
        assert!(
            all.contains(
                "1 name is left out. Only devices that Cordelia copies in nothing from, or that \
                 do not count, list it: theirs."
            ),
            "{all}"
        );
        assert!(all.contains("Every other device of yours stops"), "{all}");
        // A name is another device's word: it is printed safely.
        assert!(!all.chars().any(|c| c.is_control() && c != '\n'), "{all:?}");

        // Where nothing is taken from anyone, that is said, with the
        // command that brings it.
        let none = [
            Answer::OtherHands,
            Answer::OtherHands,
            Answer::Have,
            Answer::Have,
        ];
        let empty = recover::Names::default();
        let all =
            will_do_lines(&generation, &none, &empty, &[9; 32], &read_whole(), None).join("\n");
        assert!(
            all.contains("This recovery brings back nothing that those devices wrote."),
            "{all}"
        );
        assert!(
            all.contains("Cordelia copies over no name. Your devices list no name."),
            "{all}"
        );

        // **"None is listed" is said only where none is.** Names are
        // listed, and only by a device from which nothing is taken, or
        // by a key that does not count: no name is carried, and the line
        // for the names that are left says which. So whatever was read.
        let left = recover::Names {
            only_other_hands: vec!["theirs".into(), "desk".into()],
            ..Default::default()
        };
        let in_part = was_read(&[json!({ "relay": "one", "read": "part", "entries": 2 })]);
        for read in [read_whole(), in_part] {
            let lines = will_do_lines(&generation, &none, &left, &[9; 32], &read, None);
            assert!(
                lines.contains(&"\nCordelia copies over no name.".to_string()),
                "{lines:?}"
            );
            let all = lines.join("\n");
            assert!(!all.contains("list no name"), "{all}");
            assert!(
                all.contains(
                    "2 names are left out. Only devices that Cordelia copies in nothing from, or \
                     that do not count, list them: theirs, desk."
                ),
                "{all}"
            );
            // And where none is listed, that is still said.
            let all = will_do_lines(&generation, &none, &empty, &[9; 32], &read, None).join("\n");
            assert!(all.contains("Cordelia copies over no name. "), "{all}");
        }
    }

    /// **Every name is said, as many as a recovery copies over, and none
    /// pushes away what Cordelia says for itself** (decision 2026-10-17
    /// (recovery), rule 14.7): a device can list names that stand before
    /// every other, so a name that a cut leaves out could be any. The names
    /// stand first, and from whom it takes and what could not be read after
    /// them, nearest to the yes.
    #[test]
    fn test_every_name_is_said_before_what_cordelia_says_for_itself() {
        let of = |n: usize| -> Vec<String> { (0..n).map(|n| format!("name-{n:05}")).collect() };
        let generation = Generation {
            rows: rows(),
            ..Default::default()
        };
        let mut listed = of(511);
        listed.push("~".into());
        let names = recover::Names {
            carried: listed.clone(),
            over_the_bound: of(5_000),
            only_other_hands: of(1_024),
            ..Default::default()
        };
        let lost = [Answer::Lost; 4];
        let mut read = read_whole();
        read.before.push((2, vec!["relay-two".into()]));
        let all = will_do_lines(&generation, &lost, &names, &[9; 32], &read, None);
        let line = |begins: &str| {
            let at = all.iter().position(|line| line.contains(begins));
            at.unwrap_or_else(|| panic!("{begins}: {all:#?}"))
        };
        let carried = line("  512 names: ");
        for name in &listed[..511] {
            assert!(all[carried].contains(name.as_str()), "{name}");
        }
        assert!(all[carried].ends_with("name-00510, \"~\""));
        let over = line("5000 names are left out, beyond the 512");
        assert!(all[over].contains("name-01023, and 3976 more."));
        let hands = line("1024 names are left out. Only devices");
        assert!(all[hands].contains("name-01023. After the recovery, `cordelia sync carry --from"));
        let (from, could_not) = (
            line("copies in what these devices wrote"),
            line("Cordelia could not read the list of devices and names of change 2"),
        );
        let stops = line("Every other device of yours stops");
        assert_eq!([carried, over, hands, from, could_not, stops].to_vec(), {
            let mut in_order = vec![carried, over, hands, from, could_not, stops];
            in_order.sort_unstable();
            in_order
        });
        assert_eq!(stops, all.len() - 1);
        assert_eq!(names_said(&["lab", "notes"]), "lab, notes");
    }

    /// The generations that a recovery reads (decision 2026-10-17
    /// (recovery), rule 14.10): the one it recovers from, one made apart
    /// that it settles, and then those before either, the newest first;
    /// each secret once, and no more than a machine keeps.
    #[test]
    fn test_a_recovery_reads_the_change_that_was_not_picked_too() {
        use cordelia_crypto::change_entry::Earlier;
        let part = |secret: u8, earlier: &[(u64, u8)]| ForPhrase {
            secret: [secret; 32],
            earlier: earlier
                .iter()
                .map(|(number, secret)| Earlier {
                    number: *number,
                    secret: [*secret; 32],
                })
                .collect(),
        };
        let from = part(30, &[(2, 20), (1, 10)]);
        let other = part(31, &[(2, 20), (1, 10)]);
        let read = |from: &ForPhrase, other: Option<&ForPhrase>| -> Vec<(u64, u8)> {
            let all = generations_read((3, from), other.map(|other| (3, other)));
            all.iter()
                .map(|(number, secret)| (*number, secret[0]))
                .collect()
        };
        assert_eq!(read(&from, None), [(3, 30), (2, 20), (1, 10)]);
        assert_eq!(
            read(&from, Some(&other)),
            [(3, 30), (3, 31), (2, 20), (1, 10)]
        );
        // Of two that parted long ago, the newest are read.
        let earlier =
            |of: u8| -> Vec<(u64, u8)> { (1..9).rev().map(|n| (n, of + n as u8)).collect() };
        let (long, longer) = (part(9, &earlier(100)), part(19, &earlier(200)));
        let both = read(&long, Some(&longer));
        assert_eq!(both.len(), RECOVERY_MAX_LEFT_SECRETS);
        assert_eq!(both[..4], [(3, 9), (3, 19), (8, 108), (8, 208)]);
    }

    /// **What a recovery hands its node fits one request, whatever the
    /// devices wrote** (decision 2026-10-17 (recovery), rule 14.5): at every
    /// bound together, with the change, its secrets and its word, it is
    /// within what the node reads. And one that did not fit would be
    /// refused before the phrase signs.
    #[test]
    fn test_the_largest_recovery_fits_one_request() {
        use cordelia_core::protocol::{
            AGENT_MESSAGE_NAME_MAX_BYTES, CHANGE_ENTRY_BYTES, ENTRY_WIRE_OVERHEAD_BYTES,
            MAX_DEVICE_LABEL_BYTES, SHARED_LIST_MAX_VALUE_BYTES,
        };
        let hex_of = |bytes: usize| "ff".repeat(bytes);
        // Every row shown and as many again not shown, each with a label
        // that JSON escapes throughout.
        let labelled: Vec<Value> = (0..2 * RECOVERY_MAX_DEVICES_SHOWN)
            .map(|_| json!({ "key": hex_of(32), "label": "\"".repeat(MAX_DEVICE_LABEL_BYTES) }))
            .collect();
        let handed = json!({
            "gone": labelled, "removed_apart": [], "still_have": [], "not_shown": [],
            "shared_list": hex_of(SHARED_LIST_MAX_VALUE_BYTES),
        });
        let names = vec!["n".repeat(AGENT_MESSAGE_NAME_MAX_BYTES); RECOVERY_MAX_NAMES];
        let takes = [[7u8; 32]; RECOVERY_MAX_DEVICES_SHOWN];
        assert!(fits_one_request(&handed, &names, &takes));
        let mut body = handed;
        let left = json!({ "number": u64::MAX, "secret": hex_of(32) });
        body["entry"] = hex_of(CHANGE_ENTRY_BYTES + ENTRY_WIRE_OVERHEAD_BYTES).into();
        body["from"] = vec![body["entry"].clone(); 2].into();
        body["statement_key"] = hex_of(32).into();
        body["left"] = vec![left; RECOVERY_MAX_LEFT_SECRETS].into();
        let allows = Allows::Look {
            names,
            takes: takes.iter().map(hex::encode).collect(),
        };
        let phrase = cordelia_crypto::phrase::Phrase::generate().unwrap();
        let word = Word::give(&phrase, &[1; 32], &[2; 32], allows.says().unwrap(), 1).unwrap();
        body["word"] = serde_json::to_value(&word).unwrap();
        let bytes = body.to_string().len();
        assert!(bytes <= LOCAL_API_BODY_MAX_BYTES, "{bytes}");
        // Forty lists of the largest size, as a stolen device can plant.
        let planted = json!({ "shared_lists": vec![hex_of(SHARED_LIST_MAX_VALUE_BYTES); 40] });
        assert!(!fits_one_request(&planted, &[], &[]));
    }

    /// **A recovery that the node refused is never said to be one that it
    /// may still make** (decision 2026-10-17 (recovery), rule 14.5). Where
    /// the answer was lost the node is asked: one that makes it is waited
    /// for; one that does not, and does not keep it, did not make it; and
    /// one that does not answer leaves it not known.
    #[test]
    fn test_what_became_of_a_recovery_is_asked_where_its_answer_was_lost() {
        let became = |answers: &[Option<(bool, bool)>]| {
            let mut answers = answers.iter().copied();
            let mut asked = 0;
            let ask = || {
                asked += 1;
                answers.next().flatten()
            };
            let became = became_of_it(ask, || ());
            (became, asked)
        };
        let (making, made, not_made) = ((true, false), (false, true), (false, false));
        // Refused, or never taken: said once more, and it was not made.
        assert_eq!(
            became(&[Some(not_made), Some(not_made)]),
            (Became::NotMade, 2)
        );
        // Still at work, for longer than any count of askings: waited for.
        let mut long = vec![Some(making); 200];
        long.push(Some(made));
        assert_eq!(became(&long), (Became::Made, 201));
        assert_eq!(
            became(&[Some(making), Some(not_made), Some(not_made)]),
            (Became::NotMade, 3)
        );
        // It answers nothing: not known, and that is what is said.
        assert_eq!(became(&[]), (Became::NotKnown, ASKED_WITH_NO_ANSWER));
        assert_eq!(
            became(&[None, None, Some(not_made), None, Some(not_made)]),
            (Became::NotMade, 5)
        );
        assert!(NOT_TAKEN.contains("Nothing was made."));
        for said in [NOT_TAKEN, NOT_KNOWN] {
            assert!(!said.contains("Do not recover"), "{said}");
        }
    }

    /// **The names that only earlier changes list are told apart before the
    /// yes, and what is not on the machine is counted after the copy** (decision
    /// 2026-10-17 (recovery), rules 14.14 and 14.15): the names that it does
    /// not hold, and those that the copy left out.
    #[test]
    fn test_the_names_of_earlier_changes_are_told_apart() {
        let generation = Generation {
            rows: rows(),
            ..Default::default()
        };
        let lines = |carried: &[&str], only_before: usize| {
            let names = recover::Names {
                carried: carried.iter().map(|name| name.to_string()).collect(),
                only_before,
                ..Default::default()
            };
            let lost = [Answer::Lost; 4];
            will_do_lines(&generation, &lost, &names, &[9; 32], &read_whole(), None)
        };
        let both = lines(&["lab", "notes", "old", "older"], 2);
        assert_eq!(
            both[..2],
            [
                "  2 names: lab, notes",
                "  2 names from earlier changes. This machine keeps those in which something comes \
                 back: old, older",
            ]
        );
        assert_eq!(
            lines(&["old"], 1)[0],
            "  1 name from earlier changes. This machine keeps it if something comes back in it: \
             old"
        );
        assert_eq!(lines(&["lab"], 0)[0], "  1 name: lab");
        assert!(!lines(&["lab"], 0)[1].contains("earlier changes"));

        let found = |not_held: &[&str], left_out: usize, still_have: bool| {
            let lines = look_lines(&json!({
                "names": 3, "carried": 1, "carried_names": 1, "not_held": not_held,
                "left_out": left_out, "still_have": still_have,
            }));
            lines[1..].to_vec()
        };
        assert!(found(&[], 0, true).is_empty());
        assert_eq!(
            found(&["old", "older"], 77, true),
            [
                "  2 names are not on this machine. Only earlier changes list them, and nothing \
                 came back in them.",
                "  77 names were left out of this copy. To see the names of a removed device, run \
                 `cordelia sync carry --from <device>`.",
                "  The names of a device that you still have come back when you add it again.",
            ]
        );
        // A name that no removed device is known to list sends nobody to a
        // command that would not list it.
        let one = found(&["old"], 0, false);
        assert_eq!(
            one,
            [
                "  1 name is not on this machine. Only earlier changes list it, and nothing came \
              back in it."
            ]
        );
        assert!(found(&[], 1, false)[0].starts_with("  1 name was left out of this copy."));
    }

    /// Once the change is made, a node that does not answer is asked again
    /// until it does (decision 2026-10-17 (recovery), rule 14.5), whether it
    /// refuses or is not reached: it is busy with the copy.
    #[test]
    fn test_a_node_that_does_not_answer_after_the_change_is_asked_again() {
        let asked = std::cell::Cell::new(0);
        let answer = until_it_answers(|| {
            asked.set(asked.get() + 1);
            match asked.get() {
                1 => anyhow::bail!("HTTP 408 Request Timeout"),
                2 => anyhow::bail!("Connection refused"),
                _ => Ok(json!({ "look": 1 })),
            }
        });
        assert_eq!((answer.unwrap(), asked.get()), (json!({ "look": 1 }), 3));
    }

    /// What the look found is said at its end (decision 2026-10-04 §9,
    /// step 5): how much was carried; which names it could not read, and
    /// where, all of them, with the command that brings in the rest (decision
    /// 2026-10-17 (recovery), rule 14.8); and, for each removed key, how much that key signed that
    /// the new channels lack, with the command that brings it, by six
    /// words that are worked out from the key.
    #[test]
    fn test_what_the_look_found_is_said_at_its_end() {
        let key = [7u8; 32];
        let words = carry::naming_words(&key);
        let whole = cordelia_crypto::bech32::encode_public_key(&[9u8; 32]).unwrap();
        let missed = |name: String, relay: &str, read: &str, elsewhere: bool| {
            json!({
                "name": name, "change": 4, "relay": relay, "read": read,
                "whole_at_another": elsewhere,
            })
        };
        let mut not_read: Vec<Value> = (0..23)
            .map(|n| missed(format!("name-{n}"), "one", "part", false))
            .collect();
        // A name twice there, in two changes; and one that another relay
        // says it sent all of.
        not_read.push(not_read[0].clone());
        not_read.push(missed("lab".into(), "two", "not reached", true));
        let found = json!({
            "finished": true, "names": 30, "carried": 12, "carried_names": 5, "higher": 2,
            "ties": ["lab: notes.md"],
            "not_read": not_read,
            "relays": 2,
            "short": ["two"],
            "taken_from": [
                { "key": hex::encode(key), "label": "desktop", "by_words": true },
                { "key": hex::encode([9u8; 32]), "label": "tablet", "by_words": false },
            ],
            "failed": ["lab: no room"],
            "lacking": [
                { "key": hex::encode(key), "label": "desktop", "versions": 3,
                  "names": ["lab", "notes"] },
                { "key": "no key", "label": "odd", "versions": 9, "names": [] },
                { "key": hex::encode([9u8; 32]), "label": "tablet", "versions": 1,
                  "names": ["lab"], "by_words": false },
            ],
        });
        let lines = look_lines(&found);
        let all = lines.join("\n");
        assert_eq!(
            lines[0],
            "The copy is done. Cordelia read 6 of 30 names to the end at every relay, and copied \
             in 12 versions in 5 names."
        );
        assert!(
            all.contains("2 versions left out, because the new channels have a later version."),
            "{all}"
        );
        assert!(
            all.contains(
                "1 version left out, in a tie with a version of this machine's own: lab: \
                 notes.md."
            ),
            "{all}"
        );
        // At each relay, every name, each once.
        let named: Vec<String> = (0..23).map(|n| format!("name-{n}")).collect();
        let at_one = format!(
            "  Cordelia could not read 23 names to the end at one: {}.",
            named.join(", ")
        );
        let at_two = "  Cordelia could not read 1 name to the end at two: lab. Another relay says \
                      that it sent all that it has of it.";
        let first = lines.iter().position(|line| *line == at_one).unwrap();
        assert_eq!(lines[first + 1], at_two);
        // Something of each is possibly missing, whatever another relay
        // says; and the very command for each, by the devices that the look
        // takes from. After a recovery one that names no device brings in
        // nothing.
        assert_eq!(
            lines[first + 2],
            "  Something of those names is possibly missing here. To copy in the rest, run this \
             with the recovery phrase. It works for about 90 days."
        );
        let from = format!("--from \"{words}\" --from {whole}");
        let commands = &lines[first + 3..first + 25];
        for (n, line) in commands[..20].iter().enumerate() {
            assert_eq!(*line, format!("    cordelia sync carry name-{n} {from}"));
        }
        assert_eq!(commands[20], "  And this for each of the other 4 names:");
        assert_eq!(
            commands[21],
            format!("    cordelia sync carry <name> {from}")
        );
        assert!(!all.contains("sync carry <name>`"), "{all}");
        // Only the relay that fell short is one to take out.
        assert!(
            all.contains(
                "  two did not answer, or sent too little. If two stays so, take it out of \
                 `[[network.bootnodes]]`"
            ),
            "{all}"
        );
        assert!(all.contains("Could not copy over lab: no room."), "{all}");
        assert!(
            all.contains(&format!(
                "({words}) \"desktop\" wrote 3 versions that are not copied in, in: lab, notes. \
                 To copy that in, use the recovery phrase: cordelia sync carry <name> --from \
                 \"{words}\""
            )),
            "{all}"
        );
        // A key whose six words name another removed key too is named
        // by the key written whole, which the command works out too.
        assert!(
            all.contains(&format!(
                "\"tablet\" wrote 1 version that is not copied in, in: lab. To copy that in, use \
                 the recovery phrase: cordelia sync carry lab --from {whole}"
            )),
            "{all}"
        );
        // What is no key is not shown. Word by word: a key's words can hold
        // "goddess" or "toddler".
        assert!(
            !all.split(|c: char| !c.is_ascii_alphabetic())
                .any(|word| word == "odd"),
            "{all}"
        );

        // One name, of which another relay says that it sent all: it is
        // possibly missing all the same, with the command written out. A
        // relay that was sending as it should is not one to take out, and
        // nor is the only relay.
        let part = |short: Value, relays: u64, from: Value| {
            let found = json!({
                "names": 1, "carried": 1, "carried_names": 1, "relays": relays, "short": short,
                "taken_from": from,
                "not_read": [missed("lab".into(), "two", "part", true)],
            });
            look_lines(&found)
        };
        let desktop = json!([{ "key": hex::encode(key), "by_words": true }]);
        let lines = part(json!([]), 2, desktop.clone());
        assert_eq!(
            lines[2..],
            [
                "  Something of that name is possibly missing here. To copy in the rest, run this \
                 with the recovery phrase. It works for about 90 days."
                    .to_string(),
                format!("    cordelia sync carry lab --from \"{words}\""),
            ]
        );
        assert_eq!(part(json!(["two"]), 1, desktop.clone()), lines);
        assert_eq!(part(json!(["two"]), 2, desktop).len(), lines.len() + 1);
        // Where the look takes only from devices that the person still
        // has, it comes back with them.
        assert_eq!(
            part(json!([]), 2, json!([]))[2..],
            [
                "  Something of that name is possibly missing here. It comes back when you add \
                 the device that wrote it again."
            ]
        );

        // A look that found nothing more says the one line.
        let plain = json!({ "names": 1, "carried": 1, "carried_names": 1 });
        assert_eq!(
            look_lines(&plain),
            ["The copy is done. Cordelia read 1 name, and copied in 1 version in 1 name."]
        );
        // Of the names of secrets it says one thing: that names can be missing,
        // and logins that a person has to end (decision 2026-12-22 (secrets), rules
        // 8 and 9).
        for not_read in [false, true] {
            let mut found = plain.clone();
            found["secrets_not_read"] = not_read.into();
            let said = look_lines(&found);
            assert_eq!(said.contains(&SECRETS_NOT_READ.to_string()), not_read);
            assert_eq!(said.len(), 1 + usize::from(not_read));
            let of_logins = said
                .concat()
                .contains("logins of the devices that you removed");
            assert_eq!(of_logins, not_read, "{said:?}");
        }
        // Where it found none, and was cut, it says that alone.
        let mut found = plain.clone();
        found["cut_short"] = true.into();
        assert_eq!(look_lines(&found)[1..], [CUT_SHORT.to_string()]);
        found["secrets_not_read"] = true.into();
        assert_eq!(look_lines(&found)[1..], [SECRETS_NOT_READ.to_string()]);

        // The values that Cordelia keeps itself are named, where the device that set them may be
        // in someone else's hands: they stand nowhere else (decision 2026-12-22 (native lock),
        // rule 4).
        let mut found = plain.clone();
        let one = |name: &str| json!({ "name": name, "key": "02".repeat(32), "label": "laptop" });
        found["secrets_left"] = json!([one("github-token"), one("npm-token")]);
        found["secrets_older"] = json!(["db-url"]);
        let said = &look_lines(&found)[1..];
        let words = carry::naming_words(&[2; 32]);
        assert_eq!(said.len(), 2, "{said:?}");
        assert_eq!(
            said[1],
            "\nThese secrets have an older value now: db-url. Set each of them again."
        );
        for says in [
            "\"laptop\" set: github-token, npm-token.\n",
            &format!("\n  cordelia sync carry :secrets --from \"{words}\"\n"),
            "\nIf somebody else has it: change each of these secrets where it is from",
        ] {
            assert!(said[0].contains(says), "{says}: {}", said[0]);
        }
    }

    /// Once the look has ended, the command says of the device that it
    /// recovered from whether a recovery or a change made on it was cut
    /// short (decision 2026-10-04 §8; §9, step 5): its word that it had
    /// sent what it carried is not among what was read. **That the
    /// device never wrote the word, and was cut short, is said as that
    /// only where the personal channel was read to its end:** at each
    /// relay that the node said anything of, and one of them holds it.
    ///
    /// - Read in part, or not at all, at one relay at least, whatever was
    ///   read at another: the word was not found in what was read, may
    ///   be in what was not, and it may have been cut short.
    /// - No relay that answered holds any of the channel: the word was
    ///   not found for that. A device that wrote nothing there, and a
    ///   relay that has dropped the channel, both give this, and it may
    ///   have been cut short.
    ///
    /// Which of the three it is goes to the process that waits for the
    /// look as that command reads it.
    #[test]
    fn test_what_is_said_of_a_device_whose_word_that_it_sent_was_not_read() {
        use ChannelRead::{HeldByNone, InPart, Whole};
        let said = |relay: &str, read: &str, entries: u64| json!({ "relay": relay, "read": read, "entries": entries });
        let generation = |cut_short: Option<[u8; 32]>| Generation {
            rows: rows(),
            cut_short,
            ..Default::default()
        };
        let laptop = named("laptop", &[1; 32]);
        let of = |relays: &[Value]| {
            let cut_short =
                CutShort::of(&generation(Some([1; 32])), &was_read(relays), &[]).unwrap();
            assert_eq!(cut_short.device, laptop);
            cut_short.read
        };
        let (whole, part) = (said("one", "whole", 4), said("two", "part", 2));
        let (not_held, not_reached) =
            (said("three", "not held", 0), said("four", "not reached", 0));
        // The read ended before any entry of the channel was handed.
        let nothing = said("five", "part", 0);
        // Read to its end at each relay that holds any of it, and one
        // does: the word is not there.
        assert_eq!(of(std::slice::from_ref(&whole)), Whole);
        assert_eq!(of(&[whole.clone(), said("two", "whole", 4)]), Whole);
        assert_eq!(of(&[whole.clone(), not_held.clone()]), Whole);
        // In part, or not at all, at one relay at least: whatever was
        // read at another, to its end or as held by none.
        for not_read in [&part, &not_reached, &nothing] {
            assert_eq!(of(std::slice::from_ref(not_read)), InPart, "{not_read}");
            assert_eq!(of(&[whole.clone(), not_read.clone()]), InPart, "{not_read}");
            assert_eq!(
                of(&[not_held.clone(), not_read.clone()]),
                InPart,
                "{not_read}"
            );
        }
        // No relay that answered holds any of the channel.
        assert_eq!(of(std::slice::from_ref(&not_held)), HeldByNone);
        assert_eq!(
            of(&[not_held.clone(), said("six", "not held", 0)]),
            HeldByNone
        );
        // The word was read, or the change lists more devices than one.
        let read = was_read(std::slice::from_ref(&part));
        assert_eq!(CutShort::of(&generation(None), &read, &[]), None);

        let says = |read: ChannelRead| {
            let device = laptop.clone();
            let carried_to = None;
            CutShort {
                device,
                read,
                carried_to,
            }
            .says()
        };
        let brings = "Run `cordelia sync carry <name> --from <device>` with the recovery phrase to \
                      bring it in. With no device named, it lists those devices.";
        assert_eq!(
            says(Whole),
            format!(
                "This recovery used {laptop}. That device never wrote that it sent what it \
                 copied over. So a recovery or a change made on it was cut short. This recovery \
                 brings back what it sent. It did not send some files. What the devices that \
                 were already gone wrote in those files is still at the relays, from before that \
                 change. {brings}"
            )
        );
        let may_have_been = format!(
            "Possibly a recovery or a change made on it stopped before its end. This recovery \
             brings back what it sent. If it was cut short, it did not send some files. What the \
             devices that were already gone wrote in those files is still at the relays, from \
             before that change. {brings}"
        );
        let not_found = format!(
            "This recovery used {laptop}. Cordelia did not find where that device wrote that it \
             sent what it copied over."
        );
        assert_eq!(
            says(InPart),
            format!(
                "{not_found} Cordelia did not read the list of devices and names of that device \
                 to its end at every relay. It is possibly in the part that Cordelia did not \
                 read. {may_have_been}"
            )
        );
        assert_eq!(
            says(HeldByNone),
            format!(
                "{not_found} No relay that answered has the list of devices and names of that \
                 device. A device that wrote nothing there gives this. So does a relay that \
                 dropped the list. {may_have_been}"
            )
        );
        // It is said as fact in the one case, and in no other.
        for not_known in [InPart, HeldByNone] {
            let said = says(not_known);
            assert!(!said.contains("never wrote"), "{said}");
            assert!(!said.contains("made on it was cut short"), "{said}");
        }

        // What the process that waits for the look is handed.
        let handed = |read: ChannelRead| {
            let device = laptop.clone();
            let carried_to = None;
            CutShort {
                device,
                read,
                carried_to,
            }
            .args()
        };
        for (read, word) in [
            (Whole, "whole"),
            (InPart, "in-part"),
            (HeldByNone, "held-by-none"),
        ] {
            let with = ["--cut-short", laptop.as_str(), "--channel-read", word];
            assert_eq!(handed(read), with, "{read:?}");
        }
    }

    /// A relay as the node's look shows it, holding the change or lacking
    /// it, as the node knows it (decision 2026-10-19 §1).
    fn holding(relay: &str, holds: bool) -> Value {
        let holds = if holds { "holds" } else { "lacks" };
        json!({ "relay": relay,
                "reach": { "about": KEPT, "holds": holds, "reached": true, "reference": 0 } })
    }

    /// The change entry that the looks of these tests name as kept, and
    /// what [`holding`]'s reach is about.
    const KEPT: &str = "aa";

    /// Once the look has ended the command says "keep this machine on"
    /// with how many names are still to send, and how each device that
    /// the person still has is added again (decision 2026-10-04 §9, steps
    /// 5 and 6). Which relay holds the change is the wait's to say
    /// (decision 2026-10-19 §4, rule 9).
    #[test]
    fn test_what_is_said_once_the_look_has_ended() {
        let seen = json!({
            "this_device": "cordelia1thismachine", "latest": KEPT,
            "relays": [
                holding("one", true),
                holding("two", false),
            ],
            "not_reached": ["three"],
            "waiting": [{ "relay": "one", "waits": 1 }, { "relay": "two", "waits": 1 }],
            "names": { "to_go": ["a", "b", "c"], "sent": ["d"] },
            "left_out": [
                { "label": "desktop", "words": "w1 w2 w3 w4", "number": 3 },
                { "label": "added 9", "words": "n1 n2 n3 n4", "number": 3, "key": "cordelia_pk1x" },
                { "label": "", "words": "m1 m2 m3 m4", "number": 3, "key": "cordelia_pk1y" },
            ],
        });
        let lines = after_lines(&seen, 0);
        let all = lines.join("\n");
        // What could not be shown is no device that the person said they
        // still have: it is said apart, and is not to be added again.
        assert!(
            all.contains(
                "Cordelia could not show 2 added devices, and asked nothing of them. Run \
                 `cordelia devices` to see each with its device ID."
            ),
            "{all}"
        );
        assert!(!all.contains("added 9"), "{all}");
        assert_eq!(
            all.matches("cordelia add-device <that device ID>").count(),
            1
        );
        // Whether each relay holds the change is the wait's to say, and
        // no line here says it (decision 2026-10-19 §4, rule 9).
        assert!(!all.contains("has the change"), "{all}");
        assert!(!all.contains("does not hold the change"), "{all}");
        assert!(!all.contains("is not connected"), "{all}");
        assert!(
            lines.contains(&"keep this machine on: 3 names still to send".to_string()),
            "{all}"
        );
        assert!(
            all.contains("What to do now:\n- Add each device that you still have again."),
            "{all}"
        );
        assert!(
            all.contains(
                "On it, run cordelia id to see its device ID. Here, run cordelia add-device \
                 <that device ID>. Then on it, run cordelia accept cordelia1thismachine\n    (w1 \
                 w2 w3 w4) \"desktop\""
            ),
            "{all}"
        );

        // Whatever is still to send, the command that shows when
        // nothing is left is named.
        assert!(
            lines.contains(
                &"Run `cordelia devices` to see what this machine has still to send, and when \
                  nothing is left."
                    .to_string()
            ),
            "{all}"
        );

        // With nothing to send, and nobody to add again.
        let done = json!({
            "this_device": "k", "latest": KEPT, "relays": [holding("one", true)],
            "waiting": [{ "relay": "one", "waits": 0 }],
            "names": { "to_go": [], "sent": ["a"] }, "left_out": [],
        });
        let all = after_lines(&done, 0).join("\n");
        assert!(all.contains("Nothing waits to go"), "{all}");
        assert!(!all.contains("keep this machine on"), "{all}");
        assert!(!all.contains("has still to send"), "{all}");
        assert!(!all.contains("What to do now"), "{all}");
        let one = json!({ "relays": [], "names": { "to_go": ["a"] } });
        assert!(
            after_lines(&one, 0)
                .contains(&"keep this machine on: 1 name still to send".to_string())
        );
    }

    /// **A machine that has just recovered has sync off, and resets no shared
    /// channel before it is on** (decision 2026-10-10 §3.5): that is said
    /// first of what is left to do, with what a removed device can read until
    /// then, and that the command, run again, says whom each reset left out.
    /// Nothing promises a reset while sync is off.
    #[test]
    fn a_recovery_says_to_turn_sync_on_before_it_promises_a_reset() {
        let to_do = |sync_on: bool, owed: &[&str]| {
            what_to_do_now(
                &json!({ "sync_on": sync_on, "shared_not_reset": owed }),
                &[],
            )
        };
        let again = |reset: &str| {
            format!(
                "- {reset} out every other person, until you share the new channel with each \
                 one. When cordelia status no longer has the line Shared, run cordelia recover \
                 again. It lists who was left out."
            )
        };
        assert_eq!(
            to_do(false, &["review", "plans"]),
            [
                "- Turn sync on here. Run cordelia sync claude. Until then this machine resets no \
                 shared channel. A removed device can still read what people write in \"review\" \
                 and \"plans\"."
                    .to_string(),
                again("Each reset leaves"),
            ]
        );
        assert_eq!(
            to_do(false, &[]),
            ["- Turn sync on here. Run cordelia sync claude."]
        );
        assert_eq!(
            to_do(true, &["review"]),
            [
                "- This machine resets \"review\" once it has read what is there.".to_string(),
                again("The reset leaves"),
            ]
        );
        assert!(to_do(true, &[]).is_empty());
    }

    /// That nothing is waiting to be sent is said only where that was
    /// read (decision 2026-10-04 §9, step 5; §16). The machine's personal
    /// channel, which lists the names, is to be sent too: where no name
    /// waits and a channel of the machine's own does, that is said. A
    /// folder that is mapped here and is not known to have synced since
    /// the recovery has still to publish: that is said, with the command
    /// that shows each folder. With no relay connected, what waits is
    /// not known: that is said, and nothing is said to wait nowhere.
    /// Whatever is said in the place of "nothing is waiting" names the
    /// command that shows when nothing is.
    #[test]
    fn test_nothing_is_said_to_wait_only_where_nothing_does() {
        let seen = |to_go: Value, waits: u64| {
            json!({
                "this_device": "k", "latest": KEPT, "relays": [holding("one", true)],
                "names": { "to_go": to_go, "sent": [] }, "left_out": [],
                "waiting": [{ "relay": "one", "waits": 0 }, { "relay": "two", "waits": waits }],
            })
        };
        let nothing = "Nothing waits to go to a relay that is connected. Run `cordelia devices` \
                       to see what each relay has.";
        let list_waits = "keep this machine on: its list of devices and names is still to send";
        let shows = "Run `cordelia devices` to see what this machine has still to send, and when \
                     nothing is left.";
        // Nothing waits anywhere.
        let all = after_lines(&seen(json!([]), 0), 0);
        assert!(all.contains(&nothing.to_string()), "{all:?}");
        assert!(!all.join("\n").contains("keep this machine on"), "{all:?}");
        assert!(!all.contains(&shows.to_string()), "{all:?}");
        // No name waits, and a channel of the machine's own does, at one
        // relay: its personal channel.
        let all = after_lines(&seen(json!([]), 1), 0);
        assert!(all.contains(&list_waits.to_string()), "{all:?}");
        assert!(all.contains(&shows.to_string()), "{all:?}");
        assert!(!all.join("\n").contains("Nothing waits"), "{all:?}");
        // Names wait: they are counted, as before.
        let all = after_lines(&seen(json!(["a", "b"]), 3), 0);
        assert!(
            all.contains(&"keep this machine on: 2 names still to send".to_string()),
            "{all:?}"
        );
        assert!(all.contains(&shows.to_string()), "{all:?}");
        assert!(!all.contains(&list_waits.to_string()), "{all:?}");
        // A folder is not known to have synced since the recovery:
        // nothing is said to be done, whatever waits in the store.
        let first = "keep this machine on: 1 folder mapped here is not known to have synced \
                     since the recovery. What it publishes then is still to send. Run `cordelia \
                     sync status` to see each folder.";
        let all = after_lines(&seen(json!([]), 0), 1);
        assert!(all.contains(&first.to_string()), "{all:?}");
        assert!(all.contains(&shows.to_string()), "{all:?}");
        assert!(!all.join("\n").contains("Nothing waits"), "{all:?}");
        let all = after_lines(&seen(json!(["a"]), 1), 2).join("\n");
        assert!(
            all.contains("keep this machine on: 1 name still to send"),
            "{all}"
        );
        assert!(
            all.contains(
                "keep this machine on: 2 folders mapped here are not known to have synced since \
                 the recovery. What they publish then is still to send. Run `cordelia sync \
                 status` to see each folder."
            ),
            "{all}"
        );

        // With no relay connected, the node says of no relay what waits
        // there. The line that says so is said, and "nothing is waiting"
        // is not: of each relay that is named as not reached, and where
        // none is named.
        let not_connected = |not_reached: Value| {
            json!({
                "this_device": "k", "latest": KEPT, "relays": [holding("one", true)],
                "names": { "to_go": [], "sent": [] }, "left_out": [],
                "waiting": [], "not_reached": not_reached,
            })
        };
        let all = after_lines(&not_connected(json!(["one"])), 0);
        assert_eq!(all, [shows.to_string()], "{all:?}");
        let all = after_lines(&not_connected(json!([])), 0);
        assert_eq!(
            all,
            [
                "keep this machine on. No relay is connected, so Cordelia does not know what is \
                 still to send."
                    .to_string(),
                shows.to_string()
            ],
            "{all:?}"
        );
        // **Nothing is said to be waiting beside a line that says to
        // keep the machine on.** One relay is connected, and one is not:
        // nothing waits at the one that is, and what is still to send
        // at the other is not known. The command that shows when
        // nothing is left is named.
        let mut one_of_two = not_connected(json!(["two"]));
        one_of_two["waiting"] = json!([{ "relay": "one", "waits": 0 }]);
        let all = after_lines(&one_of_two, 0);
        assert_eq!(all, [shows]);
        // A relay that is connected does not have the change yet, and
        // nothing waits in the store: the machine is to be kept on, and
        // nothing is said to be waiting nowhere beside that.
        let mut not_held_yet = seen(json!([]), 0);
        not_held_yet["relays"] = json!([holding("one", true), holding("two", false),]);
        let all = after_lines(&not_held_yet, 0);
        assert_eq!(all, [shows]);
        // So where the node does not say whether a relay holds it.
        not_held_yet["relays"] = json!([{ "relay": "one" }]);
        let all = after_lines(&not_held_yet, 0);
        assert_eq!(all, [shows]);
        // Each relay holds the change, and each is connected: said.
        not_held_yet["relays"] = json!([holding("one", true), holding("two", true),]);
        let all = after_lines(&not_held_yet, 0);
        assert_eq!(all, [nothing]);
        // Not where what is known of a relay is about the entry before the
        // change: the node's pass has not found the change yet.
        let mut stale = not_held_yet.clone();
        stale["relays"][1]["reach"]["about"] = "bb".into();
        assert_eq!(after_lines(&stale, 0), [shows]);
        let mut unnamed = not_held_yet.clone();
        unnamed.as_object_mut().unwrap().remove("latest");
        assert_eq!(after_lines(&unnamed, 0), [shows]);
    }

    /// The sync status is read first, and what the device holds after
    /// it (decision 2026-10-04 §16): a first cycle that ends between the
    /// two readings is then one whose report was not read, and its
    /// folder is said to have still to sync.
    #[test]
    fn test_the_sync_status_is_read_before_what_the_device_holds() {
        let read = std::cell::RefCell::new(Vec::new());
        let reads = |what: &'static str| {
            read.borrow_mut().push(what);
            what
        };
        let both = status_then_holds(|| reads("the sync status"), || reads("what it holds"));
        assert_eq!(both, ("the sync status", "what it holds"));
        assert_eq!(*read.borrow(), ["the sync status", "what it holds"]);
    }

    /// Which folders are not known to have synced since the recovery, as
    /// the node's sync status says (decision 2026-10-04 §16). A folder is
    /// known to have synced only where the report is of a cycle that
    /// began after the change was applied, and that cycle published, and
    /// the folder neither ended in error there, nor was passed by, nor
    /// has still to sync for the first time.
    #[test]
    fn test_a_folder_has_synced_only_where_a_cycle_since_the_change_says_so() {
        use chrono::TimeZone;
        // This command began ten seconds ago, at this time of day.
        let at = chrono::Utc.with_ymd_and_hms(2027, 1, 15, 8, 0, 0).unwrap();
        let began = Began { for_secs: 10, at };
        let later = "2027-01-15T08:00:05+00:00";
        let earlier = "2027-01-15T07:59:59+00:00";
        let folder =
            |n: usize| json!({ "cwd": format!("/home/sam/{n}"), "project": format!("n{n}") });
        let status = |enabled: bool, mapped: usize, no_report_secs: u64, report: Value| {
            let mappings: Vec<Value> = (0..mapped)
                .map(|n| json!({ "folder": format!("/home/sam/{n}"), "name": format!("n{n}") }))
                .collect();
            json!({
                "enabled": enabled, "mappings": mappings, "no_report_secs": no_report_secs,
                "report": report,
            })
        };
        // A report that was stored at `at`, with a row for each of two
        // folders, changed as `edit` says.
        let report = |at: &str, edit: &dyn Fn(&mut Value)| {
            let mut report = json!({ "at": at, "folders": [folder(0), folder(1)] });
            edit(&mut report);
            report
        };
        let synced = |at: &str| report(at, &|_| {});
        let to_come = |status: Value| folders_to_come(&status, &began);

        // Sync is off, or nothing is mapped: none.
        assert_eq!(to_come(status(false, 2, 1, synced(later))), 0);
        assert_eq!(to_come(status(false, 2, 11, Value::Null)), 0);
        assert_eq!(to_come(status(true, 0, 1, synced(later))), 0);
        // A cycle that began since the change says that both synced.
        assert_eq!(to_come(status(true, 2, 1, synced(later))), 0);
        // The status may be an answer that was kept: as old as one can be,
        // its report was stored that much longer ago.
        let too_old = 10 - STATUS_ANSWER_KEPT_SECS;
        assert_eq!(to_come(status(true, 2, too_old - 1, synced(later))), 0);

        // One has still to sync for the first time.
        let waits = report(later, &|r| r["folders"][1]["waiting"] = json!(true));
        assert_eq!(to_come(status(true, 2, 1, waits)), 1);
        // One ended in error; one was broken off; in one a file failed.
        let in_error = report(later, &|r| r["folders"][0]["error"] = json!("no room"));
        assert_eq!(to_come(status(true, 2, 1, in_error)), 1);
        let stopped = report(later, &|r| r["folders"][0]["stopped"] = json!(true));
        assert_eq!(to_come(status(true, 2, 1, stopped)), 1);
        let failed = report(later, &|r| {
            r["folders"][1]["failed"] = json!([{ "name": "a.md" }])
        });
        assert_eq!(to_come(status(true, 2, 1, failed)), 1);
        let more = report(later, &|r| r["folders"][1]["failed_more"] = json!(3));
        assert_eq!(to_come(status(true, 2, 1, more)), 1);
        // One was passed by: the cycle has no row for it. So is each
        // where the cycle ended before it reached any.
        let passed_by = report(later, &|r| r["folders"] = json!([folder(1)]));
        assert_eq!(to_come(status(true, 2, 1, passed_by)), 1);
        let none = report(later, &|r| r["folders"] = json!([]));
        assert_eq!(to_come(status(true, 3, 1, none)), 3);
        // A row for another folder under the name is no row for it.
        let another = report(later, &|r| {
            r["folders"][0]["cwd"] = json!("/home/sam/other")
        });
        assert_eq!(to_come(status(true, 2, 1, another)), 1);

        // The report is of a cycle from before the change: each mapped
        // folder. By the node's own clock, it has stored none since this
        // command began, to the second.
        assert_eq!(to_come(status(true, 2, too_old, synced(later))), 2);
        assert_eq!(to_come(status(true, 2, 9, synced(later))), 2);
        assert_eq!(to_come(status(true, 2, 10, synced(later))), 2);
        assert_eq!(to_come(status(true, 2, 11, synced(later))), 2);
        // By the time of day, it was stored before this command began:
        // a node that was started again counts from its start, and
        // still holds the report of its earlier run.
        assert_eq!(to_come(status(true, 2, 1, synced(earlier))), 2);
        let at_the_moment = "2027-01-15T08:00:00+00:00";
        assert_eq!(to_come(status(true, 2, 1, synced(at_the_moment))), 2);
        // A report that does not say when it was stored, or a status
        // that does not say for how long none was: each mapped folder.
        let unsaid = report(later, &|r| r["at"] = Value::Null);
        assert_eq!(to_come(status(true, 2, 1, unsaid)), 2);
        let mut no_clock = status(true, 2, 1, synced(later));
        no_clock["no_report_secs"] = Value::Null;
        assert_eq!(to_come(no_clock), 2);
        // There is no report.
        assert_eq!(to_come(status(true, 3, 1, Value::Null)), 3);
        // The cycle published nothing: the device followed no phrase
        // when it ran, and no folder is said to wait in its report.
        let no_phrase = report(later, &|r| {
            r["publishes_nothing"] = json!("this device follows no recovery phrase yet")
        });
        assert_eq!(to_come(status(true, 2, 1, no_phrase)), 2);
    }

    /// Of a record that does not count nothing is asked, and its key is
    /// not removed by the recovery (decision 2026-10-04 §9, step 3):
    /// unless the change recovered from had removed that key already,
    /// and then it is said to stay removed.
    ///
    /// **A key that only the bound of 64 kept out, and that is not asked
    /// about, may be a device of the person's.** Its row says how its
    /// key is removed afterwards, and what then brings in what it wrote,
    /// with the key written whole, as both commands take it. So does the
    /// line for the records beyond the rows that are shown. And a key
    /// that a change has removed already is not asked about, whatever
    /// kept it out: its row says what a removed key's row says.
    #[test]
    fn test_what_is_said_of_a_record_of_which_nothing_is_asked() {
        let rows = rows();
        let no_device = "  It does not count as a device. Cordelia asks nothing of it, and \
                         brings back nothing that it wrote. It is not removed.";
        let stays_removed = "  It does not count as a device. Cordelia asks nothing of it, and \
                             brings back nothing that it wrote. It was removed before this \
                             recovery, and stays removed.";
        // The tablet: its record fails for another reason than the bound.
        assert_eq!(not_asked_says(&rows[3], false), no_device);
        assert_eq!(not_asked_says(&rows[3], true), stays_removed);

        // A watch that only the bound kept out, which the laptop added.
        let mut watch = row(5, "watch", Some(1), false);
        watch.no_room = vec![([1; 32], 1_800_000_000, "watch".into())];
        let key = cordelia_crypto::bech32::encode_public_key(&[5; 32]).unwrap();
        assert_eq!(
            not_asked_says(&watch, false),
            format!(
                "{no_device} If it is a device of yours that is gone, run `cordelia \
                 remove-device {key}` later on this machine. Then run `cordelia sync carry \
                 <name> --from {key}` with the recovery phrase, to copy in what it wrote. If you \
                 still have it, add it again by hand."
            )
        );
        // The key is written as `cordelia remove-device` takes one, and
        // as `cordelia sync carry --from` names a removed key.
        assert_eq!(
            cordelia_crypto::bech32::decode_public_key(&key).unwrap(),
            [5; 32]
        );
        let removed = [carry::Removed {
            key: [5; 32],
            label: String::new(),
        }];
        assert_eq!(carry::named_key(&key, &removed), Ok([5; 32]));
        // A change has removed its key already: it stays removed, and
        // nothing is said of removing it.
        assert_eq!(not_asked_says(&watch, true), stays_removed);

        // Whether it is asked about. The laptop is lost: it is, for the
        // laptop's record. Unless a change has removed its key already.
        let mut with_the_watch = rows.clone();
        with_the_watch.push(watch);
        let so_far = [Answer::Lost, Answer::Lost, Answer::Lost, Answer::NotAsked];
        let under = Some(([1; 32], 1_800_000_000));
        let asked =
            |removed: bool| asked_though_it_does_not_count(&with_the_watch, &so_far, 4, removed);
        assert_eq!((asked(false), asked(true)), (under, None));
        // The tablet is not, whether or not its key is removed.
        for removed in [false, true] {
            let of_the_tablet =
                asked_though_it_does_not_count(&with_the_watch, &so_far, 3, removed);
            assert_eq!(of_the_tablet, None);
        }

        // **A row that does not count, of a key one of whose records was
        // read and is not among those kept, may be a device of the
        // person's too:** the record that went may be the one by which
        // it would have been asked about. Its line says how its key is
        // removed afterwards, with the key written whole, as the watch's
        // does: where nothing of it fails only for the bound. A row none
        // of whose records went keeps the bare line.
        let mut tablet = rows[3].clone();
        assert!(tablet.no_room.is_empty() && !tablet.record_let_go);
        assert_eq!(not_asked_says(&tablet, false), no_device);
        tablet.record_let_go = true;
        let key = cordelia_crypto::bech32::encode_public_key(&[4; 32]).unwrap();
        assert_eq!(
            not_asked_says(&tablet, false),
            format!(
                "{no_device} If it is a device of yours that is gone, run `cordelia \
                 remove-device {key}` later on this machine. Then run `cordelia sync carry \
                 <name> --from {key}` with the recovery phrase, to copy in what it wrote. If you \
                 still have it, add it again by hand."
            )
        );
        // A change has removed its key already: it stays removed.
        assert_eq!(not_asked_says(&tablet, true), stays_removed);
        // It is not asked about for that: nothing of it fails only for
        // the bound.
        let mut with_the_tablet = rows.clone();
        with_the_tablet[3] = tablet;
        let so_far = [Answer::Lost, Answer::Lost, Answer::Lost];
        assert_eq!(
            asked_though_it_does_not_count(&with_the_tablet, &so_far, 3, false),
            None
        );

        // The records beyond the rows that are shown.
        assert_eq!(not_shown_says(0), None);
        assert_eq!(
            not_shown_says(46).unwrap(),
            "Cordelia does not show 46 more added devices, beyond the 256 that it shows. It asks \
             nothing of them. Run `cordelia devices` on this machine to see each one with its \
             device ID. If it is a device of yours that is gone, run `cordelia remove-device \
             <device ID>` later on this machine. Then run `cordelia sync carry <name> --from \
             <device ID>` with the recovery phrase, to copy in what it wrote. If you still have \
             it, add it again by hand."
        );
        assert!(not_shown_says(1).unwrap().starts_with(
            "Cordelia does not show 1 more added device, beyond the 256 that \
                              it shows."
        ));
    }

    /// The entries of a channel of a test, `n` of them.
    fn channel_of(n: usize) -> Vec<CheckedEntry> {
        use cordelia_crypto::entry::{Entry, Inside, Value as Held};
        let author = cordelia_crypto::identity::NodeIdentity::generate().unwrap();
        (0..n)
            .map(|at| {
                let inside = Inside {
                    name: format!("{at}.md"),
                    value: Held::Text("x".into()),
                    chain: Some(Vec::new()),
                };
                let sealed = Entry::seal(&[9; 32], &author, 1, &inside).unwrap();
                sealed.check().unwrap()
            })
            .collect()
    }

    /// What a relay of a test counts each entry as, against a channel's
    /// cap: so that three come to 4.0 MiB.
    const COUNTED_AS: u64 = 1_398_102;

    /// The mark of the holding of a relay of a test.
    const MARK: [u8; 8] = [6; 8];

    /// What a relay named `relay`, which holds `held` under [`MARK`] and
    /// hands `per_read` entries in a read, hands when it is asked from
    /// `from`: from the place given for it under that mark, and from the
    /// start where none is. What the node says of it carries the place
    /// reached, as the command reads it.
    fn hands(
        relay: &str,
        held: &[CheckedEntry],
        from: &[Value],
        per_read: usize,
    ) -> (Vec<CheckedEntry>, Value) {
        let asked = from.iter().find(|place| place["relay"] == relay);
        let start = match asked {
            Some(place) if place["mark"] == hex::encode(MARK) => {
                place["place"].as_u64().unwrap() as usize
            }
            _ => 0,
        };
        let end = (start + per_read).min(held.len());
        let handed = held[start..end].to_vec();
        let said = json!({
            "relay": relay,
            "read": if end == held.len() { "whole" } else { "part" },
            "entries": handed.len(),
            "bytes": handed.len() as u64 * COUNTED_AS,
            "mark": hex::encode(MARK),
            "place": end,
        });
        (handed, said)
    }

    /// What one round of a test is asked: the relays named, where it
    /// names any, and the places.
    type Asked = Vec<(Option<Vec<String>>, Vec<Value>)>;

    /// Read on with `round`, each round taking CARRY_READ_MAX_SECS on a
    /// clock of the test's own: what was read, what is said of each
    /// relay, what each round was asked, and the lines said.
    fn reads_on(
        mut round: impl FnMut(usize, &[Value]) -> (Vec<CheckedEntry>, Vec<Value>),
    ) -> (Vec<CheckedEntry>, Vec<Value>, Asked, Vec<String>) {
        use std::cell::RefCell;
        let asked: RefCell<Asked> = RefCell::new(Vec::new());
        let mut lines = Vec::new();
        let (entries, said) = read_on(
            3,
            |relays, from| {
                let number = asked.borrow().len();
                asked
                    .borrow_mut()
                    .push((relays.map(<[String]>::to_vec), from.to_vec()));
                Ok(round(number, from))
            },
            |line| lines.push(line),
        )
        .unwrap();
        (entries, said, asked.into_inner(), lines)
    }

    /// What is said last before the yes of each relay at which something
    /// was not read (decision 2026-10-17 (recovery), rule 14.8).
    fn left_out(relays: &[&str]) -> String {
        let relays: Vec<String> = relays.iter().map(|relay| relay.to_string()).collect();
        format!(
            "To read it with this recovery, answer no. Then run `cordelia recover` again when {} \
             answers as it should. {}",
            relays.join(", "),
            taken_out_says(&relays, usize::MAX).unwrap()
        )
    }

    /// The relays named, as a round is asked them.
    fn asked_of(relays: &[&str]) -> Option<Vec<String>> {
        Some(relays.iter().map(|relay| relay.to_string()).collect())
    }

    /// The place to ask from at a relay of a test.
    fn place(relay: &str, at: u64) -> Value {
        json!({ "relay": relay, "mark": hex::encode(MARK), "place": at })
    }

    /// **A recovery reads its personal channel on from the place each
    /// relay reached, round after round, until its end** (decision
    /// 2026-10-17 §3.2, §3.3; §1, property 10). The relay hands a third
    /// of the channel in a read. The first round reads from the start, at
    /// every relay; the second and third are asked of that relay alone,
    /// each from the place the last reached. Every entry is kept, each
    /// once, and the relay is said to have handed the channel to its end.
    /// The command says after the first round that it reads on, and after
    /// each round how far it has read.
    #[test]
    fn test_a_recovery_reads_its_personal_channel_on_until_its_end() {
        let held = channel_of(9);
        let (entries, said, asked, lines) = reads_on(|_, from| {
            let (handed, said) = hands("relay-one", &held, from, 3);
            (handed, vec![said])
        });
        assert_eq!(
            asked,
            [
                (None, vec![]),
                (asked_of(&["relay-one"]), vec![place("relay-one", 3)]),
                (asked_of(&["relay-one"]), vec![place("relay-one", 6)]),
            ]
        );
        let ids = |of: &[CheckedEntry]| of.iter().map(|e| e.id()).collect::<Vec<_>>();
        assert_eq!(ids(&entries), ids(&held));
        assert_eq!(
            said,
            [json!({ "relay": "relay-one", "read": "whole", "entries": 9 })]
        );
        assert_eq!(PersonalRead::of(&said).at(&[ReadAs::Whole]), ["relay-one"]);
        assert_eq!(
            lines.join("\n"),
            "\nThe list of devices and names of change 3 is larger than one read. Cordelia reads \
             on at relay-one. A relay can have up to 16 MiB of it, which takes up to 5 reads. \
             Cordelia makes up to 4 more reads. Each read takes up to 2 minutes, and some time \
             beyond that. Press Ctrl-C to stop here. Then nothing is made.\n  relay-one: 4.0 MiB \
             read so far.\n  relay-one: 8.0 MiB read so far.\n  relay-one: read to its end, 12.0 \
             MiB."
        );

        // A channel read to its end at the first round is not read on,
        // and nothing more is said.
        let (entries, said, asked, lines) = reads_on(|_, from| {
            let (handed, said) = hands("relay-one", &held, from, 9);
            (handed, vec![said])
        });
        assert_eq!((entries.len(), asked.len()), (9, 1));
        assert_eq!(said[0]["read"], "whole");
        assert!(lines.is_empty(), "{lines:?}");
    }

    /// What a relay chose of the reason why a read stopped makes no line
    /// of its own (decision 2026-10-04 §16): where nothing of it was read
    /// in the first round, and where a round after it ended so.
    #[test]
    fn a_relays_reason_makes_no_line_while_a_recovery_reads() {
        let held = channel_of(9);
        let closed = |relay: &str| json!({ "relay": relay, "read": "it closed: a\u{1b}[8m\nRun this", "entries": 0 });
        let (_, _, asked, lines) = reads_on(|round, from| match round {
            0 => {
                let (handed, said) = hands("relay-two", &held, from, 3);
                (handed, vec![closed("relay-one"), said])
            }
            _ => (Vec::new(), vec![closed("relay-two")]),
        });
        assert_eq!(asked.len(), 2);
        let reason = "it closed: a\\u{1b}[8m\\nRun this";
        assert_eq!(
            lines[0],
            format!(
                "  Could not read the list of devices and names at relay-one to its end ({reason})."
            )
        );
        assert!(
            lines
                .last()
                .unwrap()
                .ends_with(&format!(", because it was {reason}.")),
            "{lines:#?}"
        );
    }

    /// **A relay is asked in RECOVERY_READ_ON_READS rounds at most, its
    /// own count** (decision 2026-10-17 §3.2; §1, property 10). The relay
    /// hands one entry of a hundred in a read: five rounds are read, the
    /// relay is said to have been read in part, and why: its five reads
    /// were made.
    ///
    /// **A relay whose connection changed is read again in the first
    /// round, and after it is asked again in the next round, from where
    /// it was; each is one of its readings:** one whose connection changes
    /// at the first reading and at the two readings again of the first
    /// round is asked from the start in each of them, said once to be read
    /// again, and still read on in the two rounds it has left. It is not
    /// said to be larger than one read: it handed nothing.
    #[test]
    fn test_a_recovery_stops_reading_on_at_the_bound() {
        let held = channel_of(100);
        let (entries, said, asked, lines) = reads_on(|_, from| {
            let (handed, said) = hands("relay-one", &held, from, 1);
            (handed, vec![said])
        });
        assert_eq!(asked.len(), 5);
        assert_eq!(entries.len(), 5);
        assert_eq!(asked[4].1, [place("relay-one", 4)]);
        let made = "Cordelia made all 5 reads";
        assert_eq!(
            said,
            [json!({ "relay": "relay-one", "read": "part", "entries": 5, "why": made })]
        );
        assert_eq!(PersonalRead::of(&said).at(&[ReadAs::Part]), ["relay-one"]);
        assert_eq!(
            lines.last().unwrap(),
            "  relay-one: read in part, 6.7 MiB, because Cordelia made all 5 reads."
        );
        // Five readings of a round's time are within the bound, and a
        // sixth is not.
        let readings = RECOVERY_READ_ON_READS * CARRY_READ_MAX_SECS;
        assert!(readings <= RECOVERY_READ_ON_MAX_SECS);
        assert!(readings + CARRY_READ_MAX_SECS > RECOVERY_READ_ON_MAX_SECS);

        // Its connection changed at the first three rounds.
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let (entries, said, asked, lines) = reads_on(|round, from| match round {
            0..=2 => {
                let of = json!({ "relay": "relay-one", "read": changed, "entries": 0 });
                (Vec::new(), vec![of])
            }
            _ => {
                let (handed, said) = hands("relay-one", &held, from, 1);
                (handed, vec![said])
            }
        });
        assert_eq!(asked.len(), 5);
        assert_eq!(
            asked[1..4],
            [
                (asked_of(&["relay-one"]), vec![]),
                (asked_of(&["relay-one"]), vec![]),
                (asked_of(&["relay-one"]), vec![]),
            ]
        );
        assert_eq!(asked[4].1, [place("relay-one", 1)]);
        assert_eq!(entries.len(), 2);
        assert_eq!(said[0]["why"], made);
        let again = "  relay-one: its connection changed. Cordelia reads it again from the same \
                     place.";
        assert_eq!(lines[0], again);
        assert_eq!(lines.iter().filter(|line| *line == again).count(), 1);
        assert!(
            !lines.iter().any(|line| line.contains("larger")),
            "{lines:#?}"
        );
    }

    /// **A relay that hands too little in a reading is not read on**
    /// (decision 2026-10-17 (recovery), rule 14.6), and the other is, to its
    /// end: what one relay does costs it no reading. Relay b hands a
    /// little at every reading, from a further place each time.
    #[test]
    fn test_a_relay_that_hands_too_little_is_not_read_on() {
        let held = channel_of(9);
        let (_, said, asked, lines) = reads_on(|round, from| {
            let (handed, a) = hands("a", &held, from, 3);
            let b = json!({
                "relay": "b", "read": "part", "entries": 1, "mark": hex::encode(MARK),
                "bytes": RECOVERY_READ_ON_MIN_BYTES - 1, "place": round + 1,
                "out_of_time": true,
            });
            (handed, vec![a, b])
        });
        assert_eq!(asked.len(), 3);
        assert!(asked[1..].iter().all(|asked| asked.0 == asked_of(&["a"])));
        assert_eq!(said[0]["read"], "whole");
        assert_eq!(
            (&said[1]["read"], &said[1]["why"]),
            (&json!("part"), &json!(TOO_LITTLE))
        );
        assert!(
            lines[0].contains("names at b to its end (part)"),
            "{lines:#?}"
        );
        // After it, the lists of the changes before are not asked of b, and
        // that is said of them.
        let read = PersonalRead::of(&said);
        let (asked, not_asked) = asked_for_the_lists_before(&read);
        assert_eq!(
            (asked, &not_asked),
            (vec!["a".to_string()], &vec!["b".to_string()])
        );
        let mut was = WasRead::of(3, read, &[], 3);
        was.read_before(2, &[json!({ "relay": "a", "read": "whole" })], &not_asked);
        assert!(!was.to_the_end());
        assert!(
            was.lines()[1].contains("names of change 2 to its end at b."),
            "{:?}",
            was.lines()
        );
        // Where no relay handed it to its end, each is asked.
        let read = PersonalRead::of(&said[1..]);
        assert_eq!(
            asked_for_the_lists_before(&read),
            (vec!["b".to_string()], Vec::new())
        );
    }

    /// **A relay that was away as a reading ended is not read on, and that is
    /// the reason given** (decision 2026-10-17 (recovery), rule 14.6),
    /// however much it handed before: a little, or as much as a relay has
    /// to; in the first round, or in one after it.
    #[test]
    fn test_a_relay_that_was_away_as_a_reading_ended_is_not_read_on() {
        let held = channel_of(9);
        for bytes in [1024, 2 * RECOVERY_READ_ON_MIN_BYTES] {
            let (_, said, asked, lines) = reads_on(|round, from| {
                let of = |relay: &str, away: bool| {
                    let (_, mut said) = hands(relay, &held, from, 3);
                    (said["out_of_time"], said["bytes"]) = (json!(true), json!(bytes));
                    if away {
                        said["away"] = json!(true);
                    } else {
                        said["bytes"] = json!(RECOVERY_READ_ON_MIN_BYTES);
                    }
                    said
                };
                (Vec::new(), vec![of("a", round == 0), of("b", round == 1)])
            });
            let of_b = (asked_of(&["b"]), vec![place("b", 3)]);
            assert_eq!(asked, [(None, vec![]), of_b]);
            for said in &said {
                assert_eq!(
                    (&said["read"], &said["why"]),
                    (&json!("part"), &json!("it was not reached"))
                );
            }
            let last = lines.last().unwrap();
            assert!(last.starts_with("  b: read in part, "), "{last}");
            assert!(
                last.ends_with(" MiB, because it was not reached."),
                "{last}"
            );
        }
    }

    /// **The end of a channel is what the node says it is** (decision
    /// 2026-10-17 §3.2): a relay whose page leaves the place it was asked
    /// from is said to have handed the channel to its end, and is not
    /// asked again, though it said a place before the one it was asked
    /// from. So is one that answers to its end under another mark: it
    /// dropped the channel and took it again, and was read from the
    /// start.
    #[test]
    fn test_a_page_that_leaves_the_place_ends_the_reading_as_read_to_its_end() {
        let held = channel_of(9);
        // The page left the place: nothing more is handed. Under another
        // mark, what the relay holds now is handed from its start: the
        // first two entries, which were handed before and are kept once.
        for (mark, at, again) in [(MARK, 1u64, 0usize), ([8; 8], 2, 2)] {
            let (entries, said, asked, lines) = reads_on(|round, from| match round {
                0 => {
                    let (handed, said) = hands("relay-one", &held, from, 3);
                    (handed, vec![said])
                }
                _ => {
                    let left = json!({
                        "relay": "relay-one", "read": "whole", "entries": again,
                        "bytes": again as u64 * COUNTED_AS, "mark": hex::encode(mark),
                        "place": at,
                    });
                    (held[..again].to_vec(), vec![left])
                }
            });
            assert_eq!(asked.len(), 2, "{mark:?}");
            assert_eq!(entries.len(), 3);
            let handed = 3 + again;
            assert_eq!(
                said,
                [json!({ "relay": "relay-one", "read": "whole", "entries": handed })]
            );
            assert_eq!(
                *lines.last().unwrap(),
                format!(
                    "  relay-one: read to its end, {} MiB.",
                    mib(handed as u64 * COUNTED_AS)
                )
            );
        }
    }

    /// **A relay that is not reached in a round is not asked again, and a
    /// relay that handed part of the channel and then holds none of it is
    /// read in part** (decision 2026-10-17 §3.2; §1, property 10). Six
    /// relays hand a part of the channel at the first round. At the
    /// second: one is not reached; two answers that it holds none; three
    /// hands one entry more and then answers to its end under no mark,
    /// which is how a relay that drops the channel during a read answers,
    /// and that entry is counted; four hands nothing more, at the
    /// place it was asked from, which is no progress; the node says
    /// nothing of five; and six reads on. Only six is asked at the third
    /// round. Each of the five is read in part, with what it handed, and
    /// what is said of each says why it was not read on.
    ///
    /// At the first round, a relay that answers to its end under no mark
    /// holds none of it, where it handed nothing; and is read in part,
    /// and not read on, where it handed something. One whose read in part
    /// did not move from the start is not read on either.
    #[test]
    fn test_a_relay_not_reached_in_a_round_is_not_asked_again() {
        let held = channel_of(9);
        let none = hex::encode(cordelia_storage::relay::NO_MARK);
        let six = ["one", "two", "three", "four", "five", "six"];
        let (entries, said, asked, lines) = reads_on(|round, from| {
            let mut entries = Vec::new();
            let mut said = Vec::new();
            for relay in six {
                let (handed, mut of) = hands(relay, &held, from, 3);
                match (round, relay) {
                    (0, _) | (_, "six") => entries.extend(handed),
                    (_, "one") => {
                        of = json!({ "relay": "one", "read": "not reached", "entries": 0 })
                    }
                    (_, "two") => of = json!({ "relay": "two", "read": "not held", "entries": 0 }),
                    (_, "three") => {
                        of = json!({ "relay": "three", "read": "whole", "entries": 1,
                                     "bytes": COUNTED_AS, "mark": none, "place": 0 })
                    }
                    (_, "four") => {
                        of = json!({ "relay": "four", "read": "part", "entries": 0,
                                     "bytes": 0, "mark": hex::encode(MARK), "place": 3 })
                    }
                    _ => continue,
                }
                said.push(of);
            }
            if round == 0 {
                let dropped = json!({ "relay": "seven", "read": "whole", "entries": 0,
                                      "bytes": 0, "mark": none, "place": 0 });
                let dropped_after = json!({ "relay": "eight", "read": "whole", "entries": 2,
                                            "bytes": 2 * COUNTED_AS, "mark": none, "place": 0 });
                let at_the_start = json!({ "relay": "nine", "read": "part", "entries": 0,
                                           "bytes": 0, "mark": none, "place": 0 });
                said.extend([dropped, dropped_after, at_the_start]);
            }
            (entries, said)
        });
        let places: Vec<Value> = six.iter().map(|relay| place(relay, 3)).collect();
        assert_eq!(
            asked,
            [
                (None, vec![]),
                (asked_of(&six), places),
                (asked_of(&["six"]), vec![place("six", 6)]),
            ]
        );
        assert_eq!(entries.len(), 9);
        let read_as = |relay: &str| {
            let of = said.iter().find(|of| of["relay"] == relay).unwrap();
            (read_as(of), entries_handed(of))
        };
        for relay in ["one", "two", "four", "five"] {
            assert_eq!(read_as(relay), (ReadAs::Part, 3), "{relay}");
        }
        // What it handed in the round that ended so is counted.
        assert_eq!(read_as("three"), (ReadAs::Part, 4));
        assert_eq!(read_as("six"), (ReadAs::Whole, 9));
        assert_eq!(read_as("seven"), (ReadAs::NotHeld, 0));
        assert_eq!(read_as("eight"), (ReadAs::Part, 2));
        assert_eq!(read_as("nine"), (ReadAs::Nothing, 0));
        for line in [
            "  Could not read the list of devices and names at eight to its end (part).",
            "  Could not read the list of devices and names at nine to its end (part).",
            "  one: read in part, 4.0 MiB, because it was not reached.",
            "  two: read in part, 4.0 MiB, because it has none of it now.",
            "  three: read in part, 5.3 MiB, because it has none of it now.",
            "  four: read in part, 4.0 MiB, because it sent nothing more.",
            "  five: read in part, 4.0 MiB, because the node said nothing of it.",
            "  six: read to its end, 12.0 MiB.",
        ] {
            assert!(lines.contains(&line.to_string()), "{line}: {lines:#?}");
        }
        assert!(
            !lines.iter().any(|line| line.contains("seven")),
            "{lines:#?}"
        );
    }

    /// **A recovery says before its yes each relay at which it could not
    /// read the phrase's own channel to its end** (decision 2026-10-17
    /// §3.2, §3.3; §1, property 11), where another relay held a change:
    /// it may hold a later one. A relay that holds none of it, and one
    /// that handed it whole, are not said. Where the change recovered
    /// from is not the latest that was read (two were made apart, and the
    /// other was chosen), that is not said to be the latest.
    #[test]
    fn test_a_phrase_channel_not_read_to_its_end_is_said_again_before_the_yes() {
        let phrase = [
            json!({ "relay": "relay-one", "read": "whole", "entries": 1 }),
            json!({ "relay": "relay-two", "read": "part", "entries": 0 }),
            json!({ "relay": "relay-three", "read": "not held", "entries": 0 }),
            json!({ "relay": "relay-four", "read": "not reached", "entries": 0 }),
        ];
        let personal = read_whole().personal;
        let was_read = WasRead::of(3, personal.clone(), &phrase, 3);
        let said = "Cordelia could not read the recovery phrase's own channel to its end at \
                    relay-two, relay-four. A later change is possibly there. Cordelia makes this \
                    recovery from change 3, the latest change in what Cordelia read. Only the \
                    recovery phrase writes in that channel.";
        let relays = left_out(&["relay-two", "relay-four"]);
        assert_eq!(was_read.lines(), [said, &relays]);
        assert_eq!(
            relays,
            "To read it with this recovery, answer no. Then run `cordelia recover` again when \
             relay-two, relay-four answers as it should. relay-two, relay-four did not answer, or \
             sent too little. If relay-two, relay-four stay so, take them out of \
             `[[network.bootnodes]]` in the configuration of this machine. Then restart the node."
        );
        let generation = Generation {
            rows: rows(),
            ..Default::default()
        };
        let names = recover::Names::default();
        let all = will_do_lines(
            &generation,
            &[Answer::Have; 4],
            &names,
            &[1; 32],
            &was_read,
            None,
        );
        assert!(all.contains(&said.to_string()), "{all:#?}");
        // From a change that is not the latest read.
        let apart = WasRead::of(3, personal.clone(), &phrase, 4);
        assert!(
            apart.lines()[0].contains("Cordelia makes this recovery from change 3. Only"),
            "{:?}",
            apart.lines()
        );
        // Read whole, or held by none, at every relay: nothing is said.
        let whole = WasRead::of(3, personal, &[phrase[0].clone(), phrase[2].clone()], 3);
        assert!(whole.lines().is_empty(), "{:?}", whole.lines());
    }

    /// **A relay whose connection keeps changing costs no other relay a
    /// reading, and no round after the first is longer than one reading**
    /// (decision 2026-10-17 §3.2; §1, property 10). The read on, a round
    /// of it and the asking of only some relays, on a clock of the test's
    /// own where each reading takes CARRY_READ_MAX_SECS. Relay a hands ten
    /// entries of a hundred in a reading; b says at every reading that its
    /// connection changed. b is read again twice in the first round, as
    /// the read of today reads it, and then asked in the next round each
    /// time, each as one of its own readings; a gets its five readings,
    /// each from where the last ended; and the whole read ends within
    /// RECOVERY_READ_ON_READS readings and the CARRY_PROOFS_MADE_AGAIN of
    /// the first round. b handed nothing, and is said so, with why: its
    /// five reads were made, the last as its connection changed.
    #[test]
    fn test_a_relay_whose_connection_keeps_changing_costs_no_reading_beyond_the_bound() {
        use crate::carry_cmd::one_reading;
        use std::cell::{Cell, RefCell};
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let a = channel_of(100);
        let clock = Cell::new(0u64);
        let a_from: RefCell<Vec<u64>> = RefCell::new(Vec::new());
        let b_asked = Cell::new(0);
        let set_up: Sessions = vec![("a".into(), [1; 32]), ("b".into(), [2; 32])];
        let mut sessions = set_up.clone();
        let mut lines = Vec::new();
        let (_, said) = read_on(
            3,
            |asked, from| {
                let read = |of_those: &Sessions, places: &[Value]| {
                    clock.set(clock.get() + CARRY_READ_MAX_SECS);
                    let (mut entries, mut said) = (Vec::new(), Vec::new());
                    for (relay, _) in of_those {
                        if relay == "b" {
                            b_asked.set(b_asked.get() + 1);
                            said.push(json!({ "relay": "b", "read": changed, "entries": 0 }));
                            continue;
                        }
                        let at = places.iter().find(|place| place["relay"] == "a");
                        let at = at.map_or(0, |place| place["place"].as_u64().unwrap());
                        a_from.borrow_mut().push(at);
                        let (handed, of) = hands(relay, &a, places, 10);
                        entries.extend(handed);
                        said.push(of);
                    }
                    Ok((entries, said))
                };
                let ask = || Ok(set_up.clone());
                one_reading(&mut sessions, asked, from, read, ask)
            },
            |line| lines.push(line),
        )
        .unwrap();
        let readings = RECOVERY_READ_ON_READS + CARRY_PROOFS_MADE_AGAIN as u64;
        assert_eq!(clock.get(), readings * CARRY_READ_MAX_SECS);
        assert_eq!(*a_from.borrow(), [0, 10, 20, 30, 40]);
        assert_eq!(b_asked.get(), 5);
        let read_as = |relay: &str| {
            let of = said.iter().find(|of| of["relay"] == relay).unwrap();
            (read_as(of), entries_handed(of), of["why"].clone())
        };
        let made = "Cordelia made all 5 reads";
        let made_changed = format!("{made}, and its connection changed at the last read");
        assert_eq!(read_as("a"), (ReadAs::Part, 50, json!(made)));
        assert_eq!(read_as("b"), (ReadAs::Nothing, 0, json!(made_changed)));
        let b = format!("  b: Cordelia read none of it, because {made_changed}.");
        assert!(lines.contains(&b), "{lines:#?}");
        assert!(
            !lines
                .iter()
                .any(|line| line.starts_with("  b: read in part"))
        );
        // Before the yes, b is named with why.
        let was = WasRead::of(3, PersonalRead::of(&said), &[], 3);
        let line = &was.lines()[0];
        assert!(
            line.contains(&format!(
                "in part at a ({made}), and not at all at b ({made_changed})."
            )),
            "{line}"
        );
    }

    /// **What is said before the yes of a channel read in part says, for
    /// each relay read on, why its reading stopped, and nothing of how
    /// long it was read** (decision 2026-10-17 §3.3). Relay a is read in
    /// all its five readings and not to the end; b hands part of it in
    /// the first round and then says at every reading that its
    /// connection changed; c holds none of it at the second round. Each
    /// is named with its reason.
    #[test]
    fn test_what_is_said_of_a_read_in_part_says_why_each_relay_stopped() {
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let held = channel_of(100);
        let (_, said, _, _) = reads_on(|round, from| {
            let mut entries = Vec::new();
            let mut said = Vec::new();
            for relay in ["a", "b", "c"] {
                let (handed, mut of) = hands(relay, &held, from, 1);
                match (round, relay) {
                    (0, _) | (_, "a") => entries.extend(handed),
                    (_, "b") => of = json!({ "relay": "b", "read": changed, "entries": 0 }),
                    (_, _) => of = json!({ "relay": "c", "read": "not held", "entries": 0 }),
                }
                said.push(of);
            }
            (entries, said)
        });
        let read = PersonalRead::of(&said);
        let was = WasRead::of(3, read, &[], 3);
        let line = &was.lines()[0];
        assert!(
            line.starts_with(
                "Cordelia read the list of devices and names of change 3 to its end at no relay. \
                 It read it in part at a (Cordelia made all 5 reads), b (Cordelia made all 5 \
                 reads, and its connection changed at the last read), c (it has none of it now). \
                 Devices added since that change, and names, are possibly not in what Cordelia \
                 read. A relay that sends it too slowly for a full list, or stops, leaves it in \
                 part."
            ),
            "{line}"
        );
        assert!(!line.contains("minutes"), "{line}");
    }

    /// **A relay whose connection changed in the first round, and that
    /// holds none of the channel, is said to hold none of it** (decision
    /// 2026-10-17 §3.2, §3.3; §1, properties 10 and 11). Relay a holds two
    /// entries and hands them whole at the first reading; b says that its
    /// connection changed.
    ///
    /// - **b is read again within the first round,** alone and from the
    ///   start, as the read of today reads it, and holds none of it: no
    ///   line is said, nothing is read on, and nothing is said before the
    ///   yes. Every name not listed is then listed nowhere.
    /// - **Where its connection changes at every reading of the first
    ///   round,** it is read in the next, and only it is said to be read
    ///   again: the channel is not said to be larger than one read. There
    ///   it holds none of it, and is said to: it handed nothing.
    /// - **Where it is then not reached,** nothing of it was read, and it
    ///   is named before the yes with why.
    #[test]
    fn test_a_relay_whose_connection_changed_and_that_holds_none_is_said_to_hold_none() {
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let held = channel_of(2);
        let personal = |said: &[Value]| WasRead::of(3, PersonalRead::of(said), &[], 3);
        let b_said = |read: &str| json!({ "relay": "b", "read": read, "entries": 0 });
        // b's connection changed at the readings before `changes`, and it
        // says `then` at the reading after.
        let reads = |changes: usize, then: &'static str| {
            let held = held.clone();
            reads_on(move |round, from| match round {
                0 => {
                    let (handed, a) = hands("a", &held, from, 2);
                    (handed, vec![a, b_said(changed)])
                }
                n if n < changes => (Vec::new(), vec![b_said(changed)]),
                _ => (Vec::new(), vec![b_said(then)]),
            })
        };

        let (entries, said, asked, lines) = reads(1, "not held");
        assert_eq!(entries.len(), 2);
        assert_eq!(asked, [(None, vec![]), (asked_of(&["b"]), vec![])]);
        assert!(lines.is_empty(), "{lines:#?}");
        assert_eq!(
            said,
            [
                json!({ "relay": "a", "read": "whole", "entries": 2 }),
                json!({ "relay": "b", "read": "not held", "entries": 0 }),
            ]
        );
        let was = personal(&said);
        assert!(was.lines().is_empty(), "{:?}", was.lines());
        assert!(was.to_the_end());

        // Its connection changed at the three readings of the first round.
        let (_, said, asked, lines) = reads(3, "not held");
        assert_eq!(asked.len(), 4);
        assert_eq!(asked[3], (asked_of(&["b"]), vec![]));
        assert_eq!(
            lines,
            [
                "  b: its connection changed. Cordelia reads it again from the same place.",
                "  b: it has none of it.",
            ]
        );
        assert_eq!(
            said[1],
            json!({ "relay": "b", "read": "not held", "entries": 0 })
        );
        let was = personal(&said);
        assert!(was.lines().is_empty(), "{:?}", was.lines());
        assert!(was.to_the_end());

        // And then it was not reached.
        let (_, said, _, lines) = reads(3, "not reached");
        assert_eq!(
            lines[1..],
            ["  b: Cordelia read none of it, because it was not reached."]
        );
        let was = personal(&said);
        assert_eq!(
            was.lines(),
            [
                "Cordelia could not read the list of devices and names of change 3 to its end at \
                 b (it was not reached). Devices added since that change, and names, are \
                 possibly not shown here.",
                &left_out(&["b"]),
            ]
        );
        assert!(!was.to_the_end());
    }

    // ── A relay out of reach (decision 2026-10-19 §4, rules 9 and 10) ──

    /// Two keys of relays, as a key is written.
    fn keys_ab() -> (String, String) {
        let written = |n: u8| cordelia_crypto::bech32::encode_public_key(&[n; 32]).unwrap();
        (written(0xa1), written(0xa2))
    }

    /// **The relays that a recovery read are those at which it read the
    /// personal channel to its end, each by the key of the connection
    /// that it read on** (decision 2026-10-19 §4, rule 10): a relay read
    /// in part, or that holds none of it, or not reached, is none of them,
    /// whatever its key. Read on, the key is that of the reading that
    /// reached the end.
    #[test]
    fn the_relays_that_a_recovery_read_are_those_read_to_their_end_by_their_keys() {
        let (a, b) = keys_ab();
        let read = PersonalRead::of(&[
            json!({ "relay": "one", "read": "whole", "entries": 2, "key": a }),
            json!({ "relay": "two", "read": "part", "entries": 1, "key": b }),
            json!({ "relay": "three", "read": "not held", "entries": 0, "key": b }),
            json!({ "relay": "four", "read": "whole", "entries": 2 }),
            json!({ "relay": "five", "read": "not reached", "entries": 0 }),
        ]);
        assert_eq!(read.read_by(), std::slice::from_ref(&a));
        // Each relay that the node said a key of is known by it.
        let asked = json!({ "relays": [
            { "relay": "one", "key": null },
            { "relay": "two", "key": null },
            { "relay": "four", "key": b },
            { "relay": "six", "key": null },
        ]});
        assert_eq!(
            relays_known(&asked, &read),
            [
                ("one".to_string(), Some(a.clone())),
                ("two".to_string(), Some(b.clone())),
                ("four".to_string(), Some(b.clone())),
                ("six".to_string(), None),
            ]
        );

        // Read on: in part on one connection, and then to its end on
        // another. The key is that of the reading that reached the end.
        let held = channel_of(4);
        let (_, said, _, _) = reads_on(|number, from| {
            let (handed, mut said) = hands("relay-one", &held, from, 2);
            said["key"] = if number == 0 { a.clone() } else { b.clone() }.into();
            (handed, vec![said])
        });
        assert_eq!(said[0]["read"], "whole");
        assert_eq!(said[0]["key"], b.as_str());
        assert_eq!(PersonalRead::of(&said).read_by(), std::slice::from_ref(&b));
        // Read to its end in the first round: by the key it was read on.
        let (_, said, _, _) = reads_on(|_, from| {
            let (handed, mut said) = hands("relay-one", &held, from, 4);
            said["key"] = a.clone().into();
            (handed, vec![said])
        });
        assert_eq!(PersonalRead::of(&said).read_by(), std::slice::from_ref(&a));
        // A relay read in part to the last keeps no key that it was read.
        let (_, said, _, _) = reads_on(|_, _| {
            let said = json!({ "relay": "relay-one", "read": "part", "entries": 0, "key": a });
            (Vec::new(), vec![said])
        });
        assert!(PersonalRead::of(&said).read_by().is_empty(), "{said:?}");
    }

    /// The one device of a recovery is judged by its words and the relays
    /// that the recovery read (decision 2026-10-19 §4, rule 10): where its
    /// carried word names a relay that was read, nothing is said of it,
    /// as for `sent`; where it names none, R3 is said in the place of the
    /// sentence that says that it was cut short, and handed on as that.
    #[test]
    fn a_recovery_says_nothing_of_a_device_whose_carried_word_names_a_relay_it_read() {
        let (a, b) = keys_ab();
        let word = CarriedWordLook {
            keys: vec![a.clone()],
            more: 0,
            not_yet: 1,
        };
        let generation = Generation {
            rows: rows(),
            cut_short: Some([1; 32]),
            carried_word: Some(word),
            ..Default::default()
        };
        let read_at = |key: &str| {
            was_read(&[json!({ "relay": "one", "read": "whole", "entries": 4, "key": key })])
        };
        let known = [("one".to_string(), Some(b.clone()))];
        // Read at the relay that the word names: not cut short.
        assert_eq!(CutShort::of(&generation, &read_at(&a), &[]), None);
        // Read at another: R3, by the name that this machine knows.
        let elsewhere = CutShort::of(&generation, &read_at(&b), &known).unwrap();
        let to = elsewhere.carried_to.clone().unwrap();
        assert_eq!(to.relays, 1);
        assert_eq!(to.held, format!("the relay with key {a}"));
        let says = elsewhere.says();
        assert!(says.starts_with("This recovery used"), "{says}");
        assert!(!says.contains("cut short"), "{says}");
        let mut args = elsewhere.args();
        assert_eq!(
            args.split_off(4),
            [
                format!("--carried-to=the relay with key {a}"),
                "--carried-relays".to_string(),
                "1".to_string()
            ]
        );
        // A relay that this machine is set up with is named as it is.
        let known = [("relay-a.example:9474".to_string(), Some(a.clone()))];
        let named = CutShort::of(&generation, &read_at(&b), &known).unwrap();
        assert_eq!(named.carried_to.unwrap().held, "relay-a.example:9474");
        // The count of relays goes with the more that the word counts.
        let eight = CarriedWordLook {
            keys: (1..=8)
                .map(|n| cordelia_crypto::bech32::encode_public_key(&[n; 32]).unwrap())
                .collect(),
            more: 2,
            not_yet: 0,
        };
        assert_eq!(CarriedTo::of(&eight, &[]).relays, 10);
        // What is judged before the yes, of what the node said: R2 where
        // no relay that the word names was read, and nothing where one was.
        let asked = json!({ "relays": [{ "relay": "one", "key": null }] });
        let (cut, r2) = judged_before_the_yes(&generation, &read_at(&b), &asked);
        assert_eq!(cut, Some(elsewhere.clone()));
        let r2 = r2.unwrap();
        assert!(
            r2.starts_with(&format!("{} wrote that it sent", elsewhere.device)),
            "{r2}"
        );
        assert!(
            r2.contains(&format!("set up the relay with key {a}")),
            "{r2}"
        );
        assert_eq!(
            judged_before_the_yes(&generation, &read_at(&a), &asked),
            (None, None)
        );
        // With no word, the sentences of today.
        let no_word = Generation {
            carried_word: None,
            ..generation.clone()
        };
        let cut = CutShort::of(&no_word, &read_at(&b), &known).unwrap();
        assert_eq!(cut.carried_to, None);
        assert!(cut.says().contains("was cut short"), "{}", cut.says());
        let (cut, r2) = judged_before_the_yes(&no_word, &read_at(&b), &asked);
        assert!(cut.is_some() && r2.is_none());
    }

    /// R0 to R3, word for word (decision 2026-10-19 §5), R2 with both of
    /// its endings, and R2 said with the lines that say how the personal
    /// channel was read, before the yes.
    #[test]
    fn r0_to_r3_word_for_word() {
        let (a, b) = keys_ab();
        assert_eq!(
            wait::recovery_first_line(),
            "This command stays until every relay has the change. It ends sooner, with status \
             3, in one case. That is when each relay that possibly does not have it cannot be \
             reached, or refuses it, for five minutes. If you stop this command, nothing else \
             stops. The node continues, and the recovery stays made. Until the wait ends, each \
             line below starts with its time, in UTC."
        );
        assert_eq!(
            wait::recovery_end_lines(RecoveryEnd::Recovered, &[], 0),
            ["Every relay has the change."]
        );

        let laptop = "(w1 w2 w3 w4) \"laptop\"";
        let one = CarriedWordLook {
            keys: vec![a.clone()],
            more: 0,
            not_yet: 1,
        };
        // R2, where this machine is set up with the relay that the word
        // names, and did not read it.
        let set_up = [
            ("a.example:9474".to_string(), Some(a.clone())),
            ("b.example:9474".to_string(), Some(b.clone())),
        ];
        assert_eq!(
            carried_elsewhere_says(laptop, &one, &set_up),
            "(w1 w2 w3 w4) \"laptop\" wrote that it sent what it copied over to a.example:9474. \
             It had not yet sent it to 1 other relay that it was set up with. This machine has \
             read none of it. This recovery copies in only once, so what that device copied over \
             is possibly only there. To bring it in with this recovery, answer no. Make sure \
             that this machine can reach a.example:9474. Then run `cordelia recover` again. If \
             you answer yes, it comes in later only with `cordelia sync carry <name> --from \
             <device>` and the recovery phrase. That works once this machine reaches \
             a.example:9474."
        );
        // R2, where it is not set up with any relay that the word names.
        let two = CarriedWordLook {
            keys: vec![a.clone(), b.clone()],
            more: 0,
            not_yet: 0,
        };
        let c = cordelia_crypto::bech32::encode_public_key(&[9; 32]).unwrap();
        let elsewhere = [("c.example:9474".to_string(), Some(c))];
        assert_eq!(
            carried_elsewhere_says(laptop, &two, &elsewhere),
            format!(
                "(w1 w2 w3 w4) \"laptop\" wrote that it sent what it copied over to the relay \
                 with key {a} and the relay with key {b}. This machine has read none of them. \
                 This recovery copies in only once, so what that device copied over is possibly \
                 only there. To bring it in with this recovery, answer no. On this machine, set \
                 up the relay with key {a}. The configuration of that device names it, in its \
                 `[[network.bootnodes]]`. Then run `cordelia recover` again. If you answer yes, \
                 it comes in later only with `cordelia sync carry <name> --from <device>` and \
                 the recovery phrase. That works once this machine reaches that relay."
            )
        );
        // R2, where it is set up with a relay that it is given no key for
        // and did not reach: that may be the relay the word names.
        let keyless = [
            ("c.example:9474".to_string(), None),
            ("d.example:9474".to_string(), None),
        ];
        for (relays, may_be) in [(&keyless[..1], "that one"), (&keyless[..], "one of them")] {
            let names = match relays.len() {
                1 => "c.example:9474",
                _ => "c.example:9474 and d.example:9474",
            };
            assert_eq!(
                carried_elsewhere_says(laptop, &one, relays),
                format!(
                    "(w1 w2 w3 w4) \"laptop\" wrote that it sent what it copied over to the \
                     relay with key {a}. It had not yet sent it to 1 other relay that it was set \
                     up with. This machine has read none of it. This recovery copies in only \
                     once, so what that device copied over is possibly only there. To bring it \
                     in with this recovery, answer no. Make sure that this machine can reach \
                     {names}. The relay with key {a} is possibly {may_be}. If it is not, set it \
                     up on this machine. The configuration of that device names it, in its \
                     `[[network.bootnodes]]`. Then run `cordelia recover` again. If you answer \
                     yes, it comes in later only with `cordelia sync carry <name> --from \
                     <device>` and the recovery phrase. That works once this machine reaches \
                     that relay."
                )
            );
        }
        // Two relays not yet, and more relays counted.
        let more = CarriedWordLook {
            keys: (1..=8)
                .map(|n| cordelia_crypto::bech32::encode_public_key(&[n; 32]).unwrap())
                .collect(),
            more: 2,
            not_yet: 2,
        };
        let said = carried_elsewhere_says(laptop, &more, &elsewhere);
        assert!(said.contains(" and 2 more."), "{said}");
        assert!(
            said.contains("It had not yet sent it to 2 other relays that it was set up with."),
            "{said}"
        );
        assert!(
            said.contains("This machine has read none of them."),
            "{said}"
        );

        // R3, of one relay and of two.
        let r3 = |held: &str, relays: u64| {
            let carried_to = Some(CarriedTo {
                held: held.into(),
                relays,
            });
            let device = laptop.to_string();
            let read = ChannelRead::Whole;
            CutShort {
                device,
                read,
                carried_to,
            }
            .says()
        };
        assert_eq!(
            r3("a.example:9474", 1),
            "This recovery used (w1 w2 w3 w4) \"laptop\". That device wrote that it sent what it \
             copied over to a.example:9474. This recovery did not read it. What it copied over \
             and is not here is there. When this machine reaches it, run `cordelia sync carry \
             <name> --from <device>` with the recovery phrase to bring it in."
        );
        assert_eq!(
            r3("a.example:9474 and b.example:9474", 2),
            "This recovery used (w1 w2 w3 w4) \"laptop\". That device wrote that it sent what it \
             copied over to a.example:9474 and b.example:9474. This recovery did not read them. \
             What it copied over and is not here is there. When this machine reaches them, run \
             `cordelia sync carry <name> --from <device>` with the recovery phrase to bring it \
             in."
        );

        // R2 comes with the lines that say how the personal channel was
        // read, after them and how a relay is left out: nearer to the yes
        // than every line of names (decision 2026-10-17 (recovery), rule
        // 14.7).
        let generation = Generation {
            rows: rows(),
            ..Default::default()
        };
        let names = recover::Names {
            carried: vec!["lab".into()],
            over_the_bound: vec!["beyond".into()],
            ..Default::default()
        };
        let read = was_read(&[
            json!({ "relay": "one", "read": "whole", "entries": 4 }),
            json!({ "relay": "two", "read": "not reached", "entries": 0 }),
        ]);
        let r2 = carried_elsewhere_says(laptop, &one, &set_up);
        let lines = will_do_lines(&generation, &[], &names, &[9; 32], &read, Some(&r2));
        let at = |says: &str| lines.iter().position(|line| line.contains(says)).unwrap();
        let was = at("to its end at two");
        assert_eq!(lines[was + 1], left_out(&["two"]), "{lines:?}");
        assert_eq!(at(&r2), was + 2, "{lines:?}");
        assert!(at("beyond the") < was, "{lines:?}");
        let without = will_do_lines(&generation, &[], &names, &[9; 32], &read, None);
        assert_eq!(without.len() + 1, lines.len());
    }

    /// What stands in for the node once a recovery's change is made: the
    /// progress of its look, and the looks it gives, one after another,
    /// the last again.
    struct Stands {
        progress: Value,
        looks: std::cell::RefCell<Vec<Value>>,
        fails: bool,
        asked: std::cell::Cell<usize>,
        version: Option<String>,
        /// The time of day that the wait goes by, which each pause moves on
        /// by `step` seconds.
        clock: std::cell::Cell<i64>,
        step: i64,
    }

    /// 10:53:00 UTC on 2026-10-19, in seconds: when the stand-in's clock
    /// starts.
    const AT_10_53: i64 = 1_792_407_180;

    impl Stands {
        fn of(progress: Value, looks: Vec<Value>) -> Self {
            Self {
                progress,
                looks: std::cell::RefCell::new(looks),
                fails: false,
                asked: std::cell::Cell::new(0),
                version: None,
                clock: std::cell::Cell::new(AT_10_53),
                step: 1,
            }
        }
    }

    impl AfterTheChange for Stands {
        fn progress(&self) -> anyhow::Result<Value> {
            Ok(self.progress.clone())
        }
        fn sync_status(&self) -> Option<Value> {
            None
        }
        fn another_version(&self) -> anyhow::Result<Option<String>> {
            Ok(self.version.clone())
        }
        fn look(&self) -> anyhow::Result<Value> {
            // A wait that would never end fails the test at once.
            self.asked.set(self.asked.get() + 1);
            if self.asked.get() > 100 {
                anyhow::bail!("the wait did not end");
            }
            let mut looks = self.looks.borrow_mut();
            if self.fails && looks.len() == 1 {
                anyhow::bail!("the node did not answer");
            }
            match looks.len() {
                1 => Ok(looks[0].clone()),
                _ => Ok(looks.remove(0)),
            }
        }
        fn pause(&self) {
            self.clock.set(self.clock.get() + self.step);
        }
        fn now(&self) -> i64 {
            self.clock.get()
        }
    }

    /// A look after change 3 whose relays met the events of each scenario,
    /// built by the node's own functions, with this machine's own word
    /// none and no word to come: a look that stays pending.
    fn looked(scenarios: &[wait::tests::Scenario]) -> Value {
        use wait::tests::{look_at, reached};
        let relays: Vec<_> = scenarios.iter().map(|s| (*s, reached(*s))).collect();
        look_at(&relays, wait::OwnWord::None, false)
    }

    /// The look of change 3 has ended.
    fn finished() -> Value {
        json!({ "look": {
            "change": 3, "finished": true,
            "names": 1, "carried": 1, "carried_names": 1,
        }})
    }

    /// What a recovery's command says once its change is made, and how it
    /// ends, where the node is `node`.
    fn after(node: &Stands) -> (anyhow::Result<Recovered>, Vec<String>) {
        let mut said = Vec::new();
        let ended = after_the_recovery(3, None, node, |line| said.push(line));
        (ended, said)
    }

    /// A line of a recovery's wait by its words: where it starts with its
    /// time (decision 2026-10-24, rule 3), as it would be said without it.
    fn without_its_time(line: &str) -> String {
        let b = line.as_bytes();
        let digit = |at: usize| b.get(at).is_some_and(u8::is_ascii_digit);
        let timed = line.starts_with("  ")
            && [2, 3, 5, 6, 8, 9].into_iter().all(digit)
            && b.get(4) == Some(&b':')
            && b.get(7) == Some(&b':')
            && line.get(10..12) == Some("  ");
        match timed {
            true => format!("  {}", &line[12..]),
            false => line.to_string(),
        }
    }

    /// **A recovery whose machine never writes that it sent what it carried
    /// ends at 3** (decision 2026-10-19 §4, rule 9; its first review,
    /// finding 6): neither `sent` nor the carried word is written. One
    /// relay is out of reach, and lacks the change: the wait ends, with S8,
    /// S9 and S10, and status 3, and never says that the machine may be
    /// closed. Where every relay holds the change, it ends at R1, with
    /// status 0: there is no condition on the word.
    #[test]
    fn a_recovery_whose_word_is_not_written_ends_at_3() {
        use wait::tests::Scenario::{Ok as Reached, OutHolding, OutLacking};
        let node = Stands::of(finished(), vec![looked(&[Reached, OutLacking])]);
        let (ended, said) = after(&node);
        let all = said.join("\n");
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::NotDone));
        assert_eq!(recovered_status(&after(&node).0), 3);
        assert!(all.contains(&wait::recovery_first_line()), "{all}");
        assert!(
            all.contains(
                "  relay-1.example:9474 cannot be reached from here. It possibly does not have the \
                 change. It has not"
            ),
            "{all}"
        );
        assert!(
            all.contains(
                "A device of yours that reaches only relay-1.example:9474 possibly does not know"
            ),
            "{all}"
        );
        assert!(
            said.last().unwrap().starts_with(
                "The change is not known to be at relay-1.example:9474. This command ends here, \
                 with status 3."
            ),
            "{all}"
        );
        // S8 only of the relay that lacks it.
        assert!(!all.contains("relay-0.example:9474 holds"), "{all}");
        assert!(!all.contains("may be closed"), "{all}");
        assert!(!all.contains("You can close"), "{all}");

        // Every relay has the change, one out of reach: R1, status 0,
        // and no R0.
        let node = Stands::of(finished(), vec![looked(&[Reached, OutHolding])]);
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::Recovered));
        assert_eq!(said.last().unwrap(), "Every relay has the change.");
        assert!(!said.contains(&format!("\n{}", wait::recovery_first_line())));
    }

    /// **A recovery waits for the change at each relay** (decision
    /// 2026-10-19 §4, rule 9). Where a relay does not hold it when the
    /// look has ended, it says R0, then S2 and S3 as they come, and ends
    /// at the first of its two ends: every relay holds the change (R1); or
    /// each relay that lacks it is OUT and lacking, or REFUSING. A relay
    /// that lacks it and is in no class yet holds the wait; one that holds
    /// it is asked nothing, whatever waits there.
    #[test]
    fn a_recovery_waits_for_the_change_at_each_relay() {
        use wait::tests::Scenario::{
            Dialling, LacksForAMoment, Moving, Ok as Reached, OutHolding, OutLacking, Refusing,
            Stuck,
        };
        // A relay that is dialled, and then out of reach: R0, then S3 and
        // S2 as they come, each once, then the end, with S8 only of the
        // relay that lacks the change.
        let node = Stands::of(
            finished(),
            vec![
                looked(&[Reached, Dialling]),
                looked(&[OutHolding, Dialling]),
                looked(&[OutHolding, Dialling]),
                looked(&[OutHolding, OutLacking]),
            ],
        );
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::NotDone));
        // Each line of the wait by its words, without its time.
        let words: Vec<String> = said.iter().map(|line| without_its_time(line)).collect();
        let at = |says: &str| {
            let at = words.iter().position(|line| line.starts_with(says));
            at.unwrap_or_else(|| panic!("{says}: {said:?}"))
        };
        let r0 = at("\nThis command stays until every relay has");
        let s3 = at("  relay-0.example:9474 has the change, but cannot be reached from here. It ");
        let s2 = at(
            "  keep this machine on, because relay-1.example:9474 cannot be reached from here. It \
             possibly does not have the change yet. It ",
        );
        assert!(r0 < s3 && s3 < s2, "{said:?}");
        let once = |says: &str| words.iter().filter(|line| line.starts_with(says)).count();
        assert_eq!(once("  relay-0.example:9474 has the change"), 1, "{said:?}");
        assert_eq!(
            once("  keep this machine on, because relay-1"),
            1,
            "{said:?}"
        );
        assert_eq!(
            once(
                "  relay-1.example:9474 cannot be reached from here. It possibly does not have the \
                 change. It"
            ),
            1
        );
        // No S8 of the relay that holds the change: S3 alone, which has its
        // time.
        let s8 = |line: &&String| {
            line.starts_with("  relay-0.example:9474 has the change, but cannot be reached")
                && line.ends_with('.')
        };
        assert_eq!(said.iter().filter(s8).count(), 0, "{said:?}");
        // A relay that refuses the change, beside one that holds it and
        // refuses what waits: not done, S8 of the one that refuses.
        let node = Stands::of(finished(), vec![looked(&[Stuck, Refusing])]);
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::NotDone));
        let all = said.join("\n");
        assert!(
            all.contains("relay-1.example:9474 is reached, but has not stored the change"),
            "{all}"
        );
        assert!(
            !all.contains("relay-0.example:9474 has the change, but has had no room"),
            "{all}"
        );
        // Every relay has the change, whatever waits: R1.
        for holding in [[Reached, Stuck], [Moving, OutHolding]] {
            let node = Stands::of(finished(), vec![looked(&holding)]);
            let (ended, said) = after(&node);
            assert_eq!(
                ended.unwrap(),
                Recovered::Ended(RecoveryEnd::Recovered),
                "{said:?}"
            );
        }
        // A relay that lacks it for a moment, and then holds it: R0, then
        // R1.
        let node = Stands::of(
            finished(),
            vec![
                looked(&[Reached, LacksForAMoment]),
                looked(&[Reached, Reached]),
            ],
        );
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::Recovered));
        assert!(
            said.iter()
                .any(|line| line.contains("This command stays until")),
            "{said:?}"
        );
        assert_eq!(said.last().unwrap(), "Every relay has the change.");
        // No relay reached, none holding: S11, with its second part.
        let node = Stands::of(finished(), vec![looked(&[OutLacking])]);
        let (_, said) = after(&node);
        assert!(
            said.last().unwrap().starts_with(
                "No relay can be reached from here. None is known to have the change."
            ),
            "{said:?}"
        );
    }

    /// **Each line of a recovery's wait starts with its time, and is said
    /// once** (decision 2026-10-24, rule 3): R0 says that the times are in
    /// UTC, and every line after it, to the line that the end begins with,
    /// starts with its time; S3 and S2 are each said once, at the time of
    /// the look that first had them.
    #[test]
    fn each_line_of_a_recoverys_wait_starts_with_its_time_and_is_said_once() {
        use wait::tests::Scenario::{Dialling, Ok as Reached, OutHolding, OutLacking};
        let node = Stands::of(
            finished(),
            vec![
                looked(&[Reached, Dialling]),
                looked(&[OutHolding, Dialling]),
                looked(&[OutHolding, Dialling]),
                looked(&[OutHolding, OutLacking]),
            ],
        );
        let (_, said) = after(&node);
        let r0 = said
            .iter()
            .position(|line| line == &format!("\n{}", wait::recovery_first_line()))
            .unwrap_or_else(|| panic!("{said:?}"));
        assert!(
            said[r0]
                .ends_with("Until the wait ends, each line below starts with its time, in UTC."),
            "{said:?}"
        );
        let ended = said
            .iter()
            .position(|line| line.ends_with("  The wait has ended."))
            .unwrap_or_else(|| panic!("{said:?}"));
        assert!(r0 + 1 < ended, "{said:?}");
        for line in &said[r0 + 1..=ended] {
            assert_ne!(without_its_time(line), *line, "{line}: {said:?}");
        }
        // R0 at 10:53:01, after the look's first pause; the next look a
        // second later.
        let s3 =
            "  10:53:02  relay-0.example:9474 has the change, but cannot be reached from here. It ";
        assert_eq!(
            said.iter().filter(|line| line.starts_with(s3)).count(),
            1,
            "{said:?}"
        );
        assert_eq!(said[ended], "  10:53:04  The wait has ended.");
    }

    /// **Where no line has come for a minute, a recovery's wait says that
    /// it is still waiting** (decision 2026-10-24, rule 3), naming the time
    /// of R0, the last line that was not that, and again a minute later.
    /// R0 is said at 10:53:10, after the look's first pause.
    #[test]
    fn a_recoverys_wait_says_it_is_still_waiting_after_a_minute_with_no_new_line() {
        use wait::tests::Scenario::{Dialling, Ok as Reached};
        let mut node = Stands::of(finished(), vec![looked(&[Reached, Dialling])]);
        node.step = 10;
        let (ended, said) = after(&node);
        assert!(ended.is_err(), "the stand-in's bound: {said:?}");
        let still: Vec<&String> = said
            .iter()
            .filter(|line| line.contains("the wait continues"))
            .collect();
        assert_eq!(
            still[..2],
            [
                "  10:54:10  the wait continues, with no new line since 10:53:10",
                "  10:55:10  the wait continues, with no new line since 10:53:10",
            ],
            "{said:?}"
        );
        // Once a minute, and at no other time.
        let minutes = (node.clock.get() - AT_10_53 - 10) / 60;
        assert_eq!(still.len() as i64, minutes, "{said:?}");
    }

    /// **Each end of a recovery's wait begins with the line that the wait
    /// has ended** (decision 2026-10-24, rule 3), with its time, and the
    /// lines of the end come under it with none: not done, and R1 after
    /// R0. Where every relay holds the change at once, there is no wait,
    /// and R1 is said alone.
    #[test]
    fn each_end_of_a_recoverys_wait_begins_with_the_wait_has_ended() {
        use wait::tests::Scenario::{
            Dialling, LacksForAMoment, Ok as Reached, OutHolding, OutLacking,
        };
        for (looks, end) in [
            (
                vec![looked(&[Reached, Dialling]), looked(&[Reached, OutLacking])],
                RecoveryEnd::NotDone,
            ),
            (
                vec![
                    looked(&[Reached, LacksForAMoment]),
                    looked(&[Reached, Reached]),
                ],
                RecoveryEnd::Recovered,
            ),
        ] {
            let last = looks.last().unwrap().clone();
            let node = Stands::of(finished(), looks);
            let (ended, said) = after(&node);
            assert_eq!(ended.unwrap(), Recovered::Ended(end));
            let at = said
                .iter()
                .position(|line| line == "  10:53:02  The wait has ended.")
                .unwrap_or_else(|| panic!("{said:?}"));
            let (relays, _) = wait::recovery_end_of_look(&last).unwrap();
            let lines = wait::recovery_end_lines(end, &relays, AT_10_53 + 2);
            assert_eq!(said[at + 1..], lines, "{said:?}");
        }
        let node = Stands::of(finished(), vec![looked(&[Reached, OutHolding])]);
        let (_, said) = after(&node);
        assert_eq!(said.last().unwrap(), "Every relay has the change.");
        assert!(
            !said.iter().any(|line| line.contains("The wait has ended.")),
            "{said:?}"
        );
        // S3 of the relay that holds the change and cannot be reached is
        // said before R1 as it was, with no time: R0, which says that the
        // lines have their times in UTC, is not said.
        assert!(
            said.iter().any(|line| line.starts_with(
                "  relay-1.example:9474 has the change, but cannot be reached from here"
            )),
            "{said:?}"
        );
        assert!(
            !said.iter().any(|line| without_its_time(line) != *line),
            "{said:?}"
        );
    }

    /// **No line says that a recovery's wait is still waiting at a look
    /// that ends it** (decision 2026-10-24, rule 3): a minute after R0, the
    /// look that ends the wait, with no new line, says the line that it has
    /// ended, and not that it is still waiting.
    #[test]
    fn no_still_waiting_line_comes_beside_the_end_of_a_recoverys_wait() {
        use wait::tests::Scenario::{LacksForAMoment, Ok as Reached};
        // Neither look has a line of its own: the relay that lacks the
        // change is reached, and has refused it for no minute yet.
        let mut node = Stands::of(
            finished(),
            vec![
                looked(&[Reached, LacksForAMoment]),
                looked(&[Reached, Reached]),
            ],
        );
        node.step = 60;
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::Recovered));
        assert!(
            !said.iter().any(|line| line.contains("the wait continues")),
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.ends_with("  The wait has ended.")),
            "{said:?}"
        );
    }

    /// **A recovery's wait counts the minutes of each relay that lacks the
    /// change while it is waited out** (decision 2026-10-24, rule 4), as
    /// the wait after a change does: a recovery waits for no other relay,
    /// so one that holds the change and is not reached has no count.
    #[test]
    fn a_recoverys_wait_counts_the_minutes_of_a_relay_that_lacks_the_change() {
        use wait::tests::Scenario::{Dialling, Ok as Reached};
        // Relay 1 lacks the change, and relay 2 holds it; neither is
        // reached, both since 190 seconds before the clock starts.
        let mut seen = looked(&[Reached, Dialling, Dialling]);
        for at in [1, 2] {
            seen["relays"][at]["reach"]["reference"] = json!(AT_10_53 - 190);
        }
        seen["relays"][2]["reach"]["holds"] = json!("holds");
        let node = Stands::of(finished(), vec![seen]);
        let (ended, said) = after(&node);
        assert!(ended.is_err(), "the stand-in's bound: {said:?}");
        let count = "relay-1.example:9474 has not been reached for 3 of the 5 minutes that this \
                     command waits for it";
        assert_eq!(
            said.iter().filter(|line| line.ends_with(count)).count(),
            1,
            "{said:?}"
        );
        assert!(
            said.iter()
                .any(|line| line.starts_with("  10:53:01  ") && line.ends_with(count)),
            "{said:?}"
        );
        // A minute on, the next minute.
        assert!(
            said.iter().any(|line| line.ends_with(
                "relay-1.example:9474 has not been reached for 4 of the 5 minutes that this \
                 command waits for it"
            )),
            "{said:?}"
        );
        assert!(
            !said
                .iter()
                .any(|line| line.contains("relay-2.example:9474 has not been reached")),
            "a relay that holds the change has no count: {said:?}"
        );
    }

    /// The statuses of a recovery once its change is made (decision
    /// 2026-10-19 §4, rule 9): 0 only where every relay holds the change;
    /// 3 where its wait ends not done, where the device has since applied
    /// another change, where the look cannot be waited for, and on an
    /// error during the wait.
    #[test]
    fn the_statuses_of_a_recovery() {
        use wait::tests::Scenario::{Ok as Reached, OutLacking};
        assert_eq!(
            recovered_status(&Ok(Recovered::Ended(RecoveryEnd::Recovered))),
            0
        );
        assert_eq!(
            recovered_status(&Ok(Recovered::Ended(RecoveryEnd::NotDone))),
            3
        );
        assert_eq!(recovered_status(&Ok(Recovered::Another)), 3);
        assert_eq!(recovered_status(&Ok(Recovered::NoLongerStands)), 3);
        assert_eq!(recovered_status(&Err(anyhow::anyhow!("no node"))), 3);
        let (said, status) = look_not_waited_for(&"it was moved");
        assert_eq!(status, 3);
        assert!(said.contains("(it was moved)"), "{said}");
        // Another change since.
        let mut another = looked(&[Reached, Reached]);
        another["change"] = 4.into();
        let node = Stands::of(finished(), vec![another]);
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Another);
        assert!(said.last().unwrap().contains("is on another change now"));
        // The device no longer stands in its phrase: its node shows the
        // change to no relay, and no end would hold.
        let mut removed = looked(&[Reached, OutLacking]);
        removed["state"] = "removed".into();
        removed["cannot_go_on"] = "this device was removed".into();
        let node = Stands::of(finished(), vec![removed]);
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::NoLongerStands);
        assert!(
            said.last().unwrap().starts_with(
                "This device is no longer under its recovery phrase (this device was removed)"
            ),
            "{said:?}"
        );
        // The node stops answering during the wait.
        let mut node = Stands::of(
            finished(),
            vec![
                looked(&[Reached, OutLacking]),
                looked(&[Reached, OutLacking]),
            ],
        );
        node.looks.borrow_mut()[0] = looked(&[Reached, wait::tests::Scenario::Dialling]);
        node.fails = true;
        let (ended, _) = after(&node);
        assert!(ended.is_err());
        assert_eq!(recovered_status(&ended), 3);
        // The error is said apart, with that the change is made.
        node.looks = std::cell::RefCell::new(vec![
            looked(&[Reached, wait::tests::Scenario::Dialling]),
            looked(&[Reached, OutLacking]),
        ]);
        let mut errors = Vec::new();
        let status = recovery_status(3, None, &node, |_| {}, |line| errors.push(line));
        assert_eq!(status, 3);
        assert_eq!(
            errors,
            [
                wait::could_not_go_on(3, &anyhow::anyhow!("the node did not answer")),
                SEE_IT_AGAIN.to_string(),
            ]
        );
        // And nothing is said apart where the wait ends.
        let node = Stands::of(finished(), vec![looked(&[Reached, OutLacking])]);
        let mut errors = Vec::new();
        assert_eq!(
            recovery_status(3, None, &node, |_| {}, |line| errors.push(line)),
            3
        );
        assert!(errors.is_empty(), "{errors:?}");
    }

    /// **A recovery gives no R1 and no status 0 on classes that are not of
    /// its change** (decision 2026-10-19 §4, rule 9, as rule 8 has it):
    /// where every look's relays are about the entry kept before, the wait
    /// never says R1, and ends at the stand-in's bound as an error; where
    /// one look is stale and the next is of the change, it says R0 and then
    /// R1. **A look that cannot be read, or a node of another version,
    /// ends it with status 3,** with the error said apart.
    #[test]
    fn a_recovery_ends_only_on_classes_of_its_change_and_with_3_on_what_it_cannot_read() {
        use wait::tests::Scenario::{Ok as Reached, OutHolding, OutLacking};
        let stale = || {
            let mut seen = looked(&[Reached, OutHolding]);
            seen["latest"] = hex::encode([2u8; 32]).into();
            seen
        };
        let node = Stands::of(finished(), vec![stale()]);
        let (ended, said) = after(&node);
        assert!(ended.is_err(), "{said:?}");
        assert!(
            !said
                .iter()
                .any(|line| line == "Every relay has the change."),
            "{said:?}"
        );
        let node = Stands::of(
            finished(),
            vec![stale(), stale(), looked(&[Reached, OutHolding])],
        );
        let (ended, said) = after(&node);
        assert_eq!(ended.unwrap(), Recovered::Ended(RecoveryEnd::Recovered));
        assert!(
            said.iter()
                .any(|line| line.contains("This command stays until")),
            "{said:?}"
        );
        assert_eq!(said.last().unwrap(), "Every relay has the change.");
        // S2 and S3 are not said of a reach about the entry before: there
        // the relay held the entry kept before, and is out of reach.
        let mut one = looked(&[Reached, OutHolding]);
        one["relays"][1]["reach"]["about"] = hex::encode([2u8; 32]).into();
        let node = Stands::of(
            finished(),
            vec![one.clone(), looked(&[Reached, OutLacking])],
        );
        let (_, said) = after(&node);
        let said: Vec<String> = said.iter().map(|line| without_its_time(line)).collect();
        let s3 = "  relay-1.example:9474 has the change, but ";
        assert!(!said.iter().any(|line| line.starts_with(s3)), "{said:?}");
        let s2 = "  keep this machine on, because relay-1.example:9474 cannot be reached from \
                  here. It possibly does not have";
        assert_eq!(
            said.iter().filter(|line| line.starts_with(s2)).count(),
            1,
            "{said:?}"
        );
        // A look whose relay cannot be read: status 3, with the error.
        let mut unread = looked(&[Reached, OutLacking]);
        unread["relays"][1]["reach"] = "what this command cannot read".into();
        let node = Stands::of(finished(), vec![unread]);
        let mut errors = Vec::new();
        let status = recovery_status(3, None, &node, |_| {}, |line| errors.push(line));
        assert_eq!(status, 3);
        assert_eq!(errors.len(), 2, "{errors:?}");
        assert!(errors[0].contains("relay-1.example:9474"), "{errors:?}");
        // A node of another version: status 3, whatever its look says.
        let mut node = Stands::of(finished(), vec![looked(&[Reached, Reached])]);
        node.version = Some("the node is of another version".into());
        let mut errors = Vec::new();
        let status = recovery_status(3, None, &node, |_| {}, |line| errors.push(line));
        assert_eq!(status, 3);
        assert!(
            errors[0].contains("the node is of another version"),
            "{errors:?}"
        );
    }
}
