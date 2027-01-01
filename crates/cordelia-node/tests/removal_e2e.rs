//! A removal fails safe (decision 2026-10-24 (removal)): real processes,
//! set up with the commands a person types, with a relay of the test's
//! own on this machine.
//!
//! This file grows with the record's build, slice by slice (its section
//! 14). Its first slice makes a device fail closed: it seals nothing under
//! a secret that a key it knows to be removed holds, and takes nothing that
//! such a key signs (rules 2 to 6). Slice 5 moves a device to a clear
//! change (rule 9); slice 6 has relays keep every head, hand each before
//! they say "held", and pass each on until it is taken (rules 14 to 17);
//! slice 7 has a device show every head at a relay that names the role
//! `heads`, and none above the change it follows at one that does not
//! (rule 18), and bounds the window before a device reads a removal
//! (rule 5, section 8).

mod common;

use std::collections::HashSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

use common::*;

use cordelia_crypto::addition::Addition;
use cordelia_crypto::bech32::decode_public_key;
use cordelia_crypto::change_entry::{self, DeviceSecret};
use cordelia_crypto::derive;
use cordelia_crypto::entry::{Entry, Inside, Value};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::slots::slot_id;
use cordelia_crypto::statement::Device;

fn path(p: &Path) -> String {
    p.to_str().unwrap().to_string()
}

fn read(p: &Path) -> Option<String> {
    std::fs::read_to_string(p).ok()
}

/// A folder `notes` in `n`'s home, with the memory folder that Claude
/// Code keeps for it.
fn notes_of(n: &Node) -> (PathBuf, PathBuf) {
    let notes = n.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let memory = claude_folder(&n.home(), &notes);
    (notes, memory)
}

/// Turn sync on for `n`, and map its folder `notes` to the name `lab`.
fn syncs_lab(n: &Node, notes: &Path) {
    let out = n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    let out = n.cli(&["sync", "map", &path(notes), "lab"]);
    assert!(out.contains("Mapped ~/notes to lab."), "{out}");
}

fn key_bytes(n: &Node) -> [u8; 32] {
    decode_public_key(&key_of(n)).expect("a node prints its key")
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

/// The highest place in `relay`'s store of any entry that the key
/// `author` signed: an entry stored later has a higher one.
fn last_stored_by(relay: &Node, author: &[u8; 32]) -> i64 {
    store_of(relay)
        .query_row(
            "SELECT COALESCE(MAX(seq), 0) FROM entries WHERE author = ?1",
            [author.as_slice()],
            |row| row.get(0),
        )
        .unwrap()
}

/// What `n` says of where it stands, and why it cannot go on.
fn stands(n: &Node) -> (String, String) {
    let seen = person_of(n);
    (
        seen["state"].as_str().unwrap_or_default().to_string(),
        seen["cannot_go_on"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
    )
}

/// On `adder`, which is stopped, write into its store a record of an
/// addition under the change it follows that adds the key `added`, as its
/// own entry in the personal channel: what `cordelia add-device` writes,
/// and refuses to write for a removed key. Only a key that counts writes
/// a record that another device keeps, so this stands for a device that
/// counts and does not keep the rules: a stolen one, before its removal is
/// known, or one of a branch that never heard of the removal (decision
/// 2026-10-24 (removal), section 4, case 3). Its node sends it as anything
/// of its own that waits.
fn writes_a_record_adding(adder: &Node, added: &[u8; 32], label: &str) {
    writes_records_adding(adder, &identity_of(adder), &[*added], label);
}

/// [`writes_a_record_adding`], of each key in `added`, signed by `by`,
/// which may be another key than the device's: the device's node sends what
/// its store holds of its personal channel, whoever signed it.
fn writes_records_adding(on: &Node, by: &NodeIdentity, added: &[[u8; 32]], label: &str) {
    let db = cordelia_storage::db::open(&on.data_dir().join("cordelia.db")).unwrap();
    let held = cordelia_api::person::held(&db).unwrap().unwrap();
    let statement = held.statement.statement;
    let secret = cordelia_storage::person::applied_secret(&db)
        .unwrap()
        .unwrap()
        .secret;
    let personal = derive::personal_secret(&secret).unwrap();
    let channel = derive::channel_id(&personal).unwrap();
    let now = chrono::Utc::now().timestamp();
    for key in added {
        let name = cordelia_api::person::added_name(key).unwrap();
        let slot = slot_id(&derive::slot_key(&personal).unwrap(), &name);
        let own = cordelia_storage::entries::author_entry(&db, &channel, &slot, &by.public_key())
            .unwrap()
            .map(|held| held.entry.rev);
        let rev = cordelia_core::revision::next_under(own, statement.number).unwrap();
        let record = Addition::under(
            &statement,
            Device::new(*key, label).unwrap(),
            by.public_key(),
            now as u64,
        )
        .unwrap()
        .sign(by)
        .unwrap();
        let inside = Inside {
            name,
            value: Value::Other(record.to_bytes().unwrap()),
            chain: Some(Vec::new()),
        };
        let entry = Entry::seal(&personal, by, rev, &inside)
            .unwrap()
            .check()
            .unwrap();
        cordelia_storage::entries::store(&db, &entry, now).unwrap();
    }
}

/// How many keys `n` knows to be removed, as its database holds them.
fn known_removed(n: &Node) -> i64 {
    store_of(n)
        .query_row("SELECT COUNT(*) FROM person_removed_keys", [], |row| {
            row.get(0)
        })
        .unwrap()
}

/// **A device that signed hundreds of records stops no later change**
/// (decision 2026-10-24 (removal), rules 6 and 20). The laptop, the desktop,
/// the tablet and the phone share a relay. The tablet adds a key of its own,
/// and that key signs records of 256 more, none of which counts, as a chain
/// is two long at most; the tablet's node sends them all.
///
/// It asserts:
///
/// - the laptop removes the tablet (change 2), and the key that counted
///   with it, and no more: the change lists two removed devices, and the
///   laptop and the desktop, which applied it, each know of those two;
/// - the desktop then removes the phone (change 3), which lists three, and
///   the laptop applies it; and the laptop renews (change 4), which the
///   desktop applies;
/// - `cordelia add-device` refuses the key that counted, on both.
#[test]
fn a_device_that_signed_hundreds_of_records_stops_no_later_change() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let mut tablet = device_started("tablet", &relay);
    let phone = device_started("phone", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    adds(&laptop, &phone, "phone");
    let all = [&relay, &laptop, &desktop, &phone];

    tablet.stop();
    let nobodys = |n: u16| {
        let mut seed = [0x5a; 32];
        seed[..2].copy_from_slice(&n.to_be_bytes());
        NodeIdentity::from_seed(seed).unwrap()
    };
    let counts = nobodys(0);
    let others: Vec<[u8; 32]> = (1..=256).map(|n| nobodys(n).public_key()).collect();
    writes_a_record_adding(&tablet, &counts.public_key(), "a key of the tablet's");
    writes_records_adding(&tablet, &counts, &others, "one more");
    tablet.start();
    for n in [&laptop, &desktop] {
        wait_for("each record is taken", &all, 180, || {
            let kept: i64 = store_of(n)
                .query_row(
                    "SELECT COUNT(*) FROM person_additions WHERE adder = ?1 AND NOT counted",
                    [counts.public_key().as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            (kept == 256).then_some(())
        });
    }

    let removed_by = |n: &Node| person_of(n)["removed"].as_array().unwrap().len();
    let mut at = removes(&laptop, &key_of(&tablet), &["stays", "stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &all);
    has_applied(&phone, 2, &all);
    for n in [&laptop, &desktop] {
        assert_eq!((removed_by(n), known_removed(n)), (2, 2), "{}", n.name);
        let key = cordelia_crypto::bech32::encode_public_key(&counts.public_key()).unwrap();
        let at = n.at_terminal(&["add-device", &key, "--name", "one more"]);
        let said = at.refused();
        assert!(said.contains("removed"), "{said}");
    }

    let mut at = removes(&desktop, &key_of(&phone), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    has_applied(&laptop, 3, &all);
    wait_for("the phone reads that it was removed", &all, 120, || {
        (stands(&phone).0 == "removed").then_some(())
    });
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 4).");
    drop(at);
    has_applied(&desktop, 4, &all);
    for n in [&laptop, &desktop] {
        assert_eq!((removed_by(n), known_removed(n)), (3, 3), "{}", n.name);
        assert_eq!(stands(n).0, "applied");
    }
}

/// Whether the list of shared channels that `n` last wrote holds `label`.
fn lists_the_name(n: &Node, label: &str) -> Option<()> {
    let list: Vec<u8> = store_of(n)
        .query_row("SELECT list FROM shared_lists WHERE one = 1", [], |row| {
            row.get(0)
        })
        .ok()?;
    let held = list.windows(label.len()).any(|at| at == label.as_bytes());
    held.then_some(())
}

/// **A friend whom a stolen device added is named before the removal, and
/// stays a friend** (decision 2026-10-24 (removal), rule 6). The laptop
/// named Alice, and never named Carol. The tablet takes Alice's name away,
/// and adds the device of each as one of the person's. The laptop's
/// `remove-device` says so before its yes, with each device ID and what to
/// do. The person stops there, names both, and runs it again: neither is
/// removed, on the laptop or on the desktop, and the desktop can name one
/// again.
#[test]
fn a_friend_named_before_the_removal_is_not_removed_with_the_device() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let tablet = device_started("tablet", &relay);
    let alice = device_started("alice", &relay);
    let carol = device_started("carol", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    for n in [&laptop, &desktop, &tablet] {
        let out = n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
        assert!(out.starts_with("Sync turned on.\n"), "{out}");
    }
    let all = [&relay, &laptop, &desktop, &tablet];
    let names = |n: &Node, args: &[&str]| {
        let mut at = n.at_terminal(args);
        at.says("Type yes to go on").types("yes");
        at.done()
    };
    let (alice_key, carol_key) = (key_of(&alice), key_of(&carol));
    names(&laptop, &["label", &alice_key, "alice"]);
    wait_for("the tablet has Alice's name", &all, 120, || {
        lists_the_name(&tablet, "alice")
    });
    names(&tablet, &["label", &alice_key, "--none"]);
    names(&tablet, &["add-device", &alice_key, "--name", "tv"]);
    names(&tablet, &["add-device", &carol_key, "--name", "tv two"]);
    for n in [&laptop, &desktop] {
        wait_for("each counts as a device", &all, 120, || {
            let added: i64 = store_of(n)
                .query_row(
                    "SELECT COUNT(*) FROM person_additions WHERE adder = ?1 AND counted",
                    [key_bytes(&tablet).as_slice()],
                    |row| row.get(0),
                )
                .unwrap();
            (added == 2).then_some(())
        });
    }

    let tablet_key = key_of(&tablet);
    let mut at = laptop.at_terminal(&["remove-device", &tablet_key]);
    at.says("It added these devices since the last change, which go with it:");
    at.says("It chose these names, and they can be false.");
    let said = at.says("then run this again.").said.clone();
    for key in [&alice_key, &carol_key] {
        assert!(said.contains(key.as_str()), "{said}");
    }
    assert!(said.contains("cordelia label <device ID> <name>"), "{said}");
    at.says("Type stays or removed").types("stays");
    at.says("Type yes to go on").types("no");
    at.done();

    for (key, name) in [(&alice_key, "alice"), (&carol_key, "carol")] {
        let mut at = laptop.at_terminal(&["label", key, name]);
        at.says("added this device ID as one of yours, and gave it the name \"tv")
            .says("Compare the device ID with the one that the person reads to you.")
            .says("Type yes to go on")
            .types("yes");
        at.done();
        wait_for("the desktop has the name", &all, 120, || {
            lists_the_name(&desktop, name)
        });
    }
    let mut at = laptop.at_terminal(&["remove-device", &tablet_key]);
    at.says("It added these devices too:");
    at.says("So they are not yours, and they do not go.");
    at.says("Type stays or removed").types("stays");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &all);
    for n in [&laptop, &desktop] {
        let listed = person_of(n)["removed"].as_array().unwrap().len();
        assert_eq!((listed, known_removed(n)), (1, 1), "{}", n.name);
    }
    names(&desktop, &["label", &carol_key, "carol k"]);
}

/// A record of an addition that hands a removed key the secret of the
/// change that a device follows closes that device (decision 2026-10-24
/// (removal), section 4, case 3, its second variant; rules 3, 4, 5 and
/// 10). The laptop, the desktop and the tablet share relay A. The laptop
/// removes the tablet (change 2). The desktop then writes a record under
/// change 2 that adds the tablet's key again, as no command of this
/// version writes.
///
/// It asserts:
///
/// - (a) the laptop takes the record and is closed, with no person's act:
///   stored as `fork` by rule 8 (rules 3 and 10, slice 3), its status says
///   so, in red, and the change it follows is change 2 still;
/// - (b) a file that the laptop edits while it is closed stays in its
///   folder, and no entry that the laptop signs reaches the relay;
/// - (c) a change made with the phrase on the laptop (`cordelia renew`),
///   which lists no removed device, is the way on: the laptop applies it
///   and goes on, and the file it edited while closed reaches the desktop.
///
/// Taken out: rule 3's keys of records, both those kept apart and those of
/// the records kept (the laptop goes on: (a) fails); rule 4's gate in
/// `Standing::to_write` and `stands` (it publishes: (b) fails). The
/// holders kept apart alone, taken out, are not caught here: the laptop
/// keeps the one record, and reads its key from it. Only a record dropped
/// by the bound of 256 is read from the holders alone, and the unit test
/// `test_a_record_that_adds_a_removed_key_makes_the_change_not_clear_past_the_bound`
/// (`cordelia-api`, `person.rs`) takes the record past it.
#[test]
fn a_record_that_hands_a_removed_device_the_secret_closes_a_device() {
    let relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let mut desktop = device_started("desktop", &relay);
    let tablet = device_started("tablet", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    let (l_notes, l_mem) = notes_of(&laptop);
    let (d_notes, d_mem) = notes_of(&desktop);
    std::fs::write(l_mem.join("first.md"), "what both hold\n").unwrap();
    syncs_lab(&laptop, &l_notes);
    syncs_lab(&desktop, &d_notes);
    let all = [&relay, &laptop, &desktop, &tablet];
    wait_for("the desktop has the laptop's file", &all, 120, || {
        (read(&d_mem.join("first.md"))?.as_str() == "what both hold\n").then_some(())
    });

    // The laptop removes the tablet: change 2.
    let mut at = removes(&laptop, &key_of(&tablet), &["stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &all);
    wait_for("the tablet reads that it was removed", &all, 120, || {
        (stands(&tablet).0 == "removed").then_some(())
    });
    assert_eq!(stands(&laptop).0, "applied");

    // The desktop, stopped, has a record under change 2 that adds the
    // tablet again, and sends it once it starts.
    desktop.stop();
    writes_a_record_adding(&desktop, &key_bytes(&tablet), "tablet");
    desktop.start();

    // (a) The laptop takes it, and is closed.
    let all = [&relay, &laptop, &desktop];
    wait_for("the laptop is closed", &all, 120, || {
        (stands(&laptop).0 == "fork").then_some(())
    });
    let (_, why) = stands(&laptop);
    assert!(
        why.contains("a device that you removed still has the secret that this device uses. So"),
        "{why}"
    );
    assert_eq!(person_of(&laptop)["change"].as_u64(), Some(2));
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("a device you removed still has the secret this device uses"),
        "{status}"
    );

    // (b) What was on its way when it closed has had its ten seconds; from
    // here nothing the laptop signs reaches the relay.
    std::thread::sleep(Duration::from_secs(12));
    let laptop_key = key_bytes(&laptop);
    let closed_at = last_stored_by(&relay, &laptop_key);
    std::fs::write(l_mem.join("while-closed.md"), "written while closed\n").unwrap();
    // Several passes, and several cycles of the adapter.
    std::thread::sleep(Duration::from_secs(30));
    assert_eq!(
        last_stored_by(&relay, &laptop_key),
        closed_at,
        "an entry the laptop signed reached the relay while it was closed"
    );
    assert_eq!(stands(&laptop).0, "fork");
    assert_eq!(
        read(&l_mem.join("while-closed.md")).as_deref(),
        Some("written while closed\n"),
        "the folder keeps what was written there"
    );
    assert_eq!(read(&d_mem.join("while-closed.md")), None);

    // (c) A change made with the phrase is the way on.
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    assert_eq!(stands(&laptop).0, "applied");
    has_applied(&desktop, 3, &all);
    wait_for(
        "the desktop has the file written while closed",
        &all,
        180,
        || {
            (read(&d_mem.join("while-closed.md"))?.as_str() == "written while closed\n")
                .then_some(())
        },
    );
    assert!(last_stored_by(&relay, &laptop_key) > closed_at);
}

// ── Slice 5: a move (rule 9) ─────────────────────────────────────────

/// The secret of the change that `node` follows, as its database holds it.
fn applied_secret_of(node: &Node) -> [u8; 32] {
    store_of(node)
        .query_row(
            "SELECT secret FROM person_secrets WHERE left_at IS NULL",
            [],
            |row| row.get(0),
        )
        .unwrap()
}

/// Every secret that `node`'s database holds of its person: the one it
/// follows, and those it left and keeps.
fn secrets_of(node: &Node) -> Vec<[u8; 32]> {
    let db = store_of(node);
    let mut stmt = db.prepare("SELECT secret FROM person_secrets").unwrap();
    stmt.query_map([], |row| row.get(0))
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap()
}

/// The channels of the generation of `secret` that a device of this test
/// writes in: the personal channel, the messages channel, and the channel
/// of the name `lab`.
fn channels_of(secret: &[u8; 32]) -> Vec<[u8; 32]> {
    [
        derive::personal_secret(secret).unwrap(),
        derive::messages_secret(secret).unwrap(),
        derive::own_secret(secret, "lab").unwrap(),
    ]
    .iter()
    .map(|channel| derive::channel_id(channel).unwrap())
    .collect()
}

/// The channel of each entry in `relay`'s store that the key `author`
/// signed, stored after the place `after`.
fn channels_stored_by(relay: &Node, author: &[u8; 32], after: i64) -> Vec<[u8; 32]> {
    let db = store_of(relay);
    let mut stmt = db
        .prepare("SELECT channel_id FROM entries WHERE author = ?1 AND seq > ?2")
        .unwrap();
    stmt.query_map(rusqlite::params![author.as_slice(), after], |row| {
        row.get(0)
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Set `node` up with the relay at `to` in place of the one at `from`, and
/// start it again.
fn moves_relay(node: &mut Node, from: &Node, to: &Node) {
    node.stop();
    let config = std::fs::read_to_string(node.config()).unwrap();
    let (was, is) = (
        format!("127.0.0.1:{}", from.p2p),
        format!("127.0.0.1:{}", to.p2p),
    );
    assert!(config.contains(&was), "{config}");
    std::fs::write(node.config(), config.replace(&was, &is)).unwrap();
    node.start();
    wait_for("the device reaches its relay", &[node, to], 60, || {
        has_hot_peer(node)
    });
}

/// The desktop is applied, and never says that two changes were made
/// apart (rule 11; test 1's point (c)). From slice 6 a relay keeps the
/// laptop's change 3 beside the removal and hands it to the desktop, which
/// sets it aside, as it is not clear, and goes on: its status line says so
/// in amber ("a change to your devices was made separately, and put
/// aside"), and never says the words of a closed device (rule 10). Every
/// head it sets aside is not clear.
fn desktop_applied(desktop: &Node) {
    let seen = person_of(desktop);
    assert_eq!(seen["state"], "applied", "(c): {seen}");
    for head in seen["set_aside"].as_array().cloned().unwrap_or_default() {
        assert_eq!(head["clear"], false, "(c): {seen}");
    }
    let status = desktop.cli(&["status"]);
    assert!(
        !status.contains("two changes to your devices were made separately"),
        "(c): {status}"
    );
}

/// The change entries that `relay` holds, as their bytes on the wire: each
/// entry of a change entry's size.
fn change_entries_at(relay: &Node) -> Vec<Vec<u8>> {
    let db = store_of(relay);
    let mut stmt = db
        .prepare(
            "SELECT channel_id, slot, author, rev, is_delete, content, author_sig, channel_sig
             FROM entries WHERE length(content) = ?1 ORDER BY seq",
        )
        .unwrap();
    stmt.query_map(
        [cordelia_core::protocol::CHANGE_ENTRY_BYTES as i64],
        |row| {
            Ok(Entry {
                channel: row.get(0)?,
                slot: row.get(1)?,
                author: row.get(2)?,
                rev: row.get::<_, i64>(3)? as u64,
                delete: row.get(4)?,
                content: row.get(5)?,
                author_signature: row.get(6)?,
                channel_signature: row.get(7)?,
            }
            .to_wire())
        },
    )
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// Whether `relay` holds the change entry whose ID is `id`, as the node
/// says it (`person_of`'s `latest`): hex of the entry's ID.
fn holds_change(relay: &Node, id: &str) -> bool {
    change_entries_at(relay)
        .iter()
        .any(|bytes| hex::encode(Entry::from_wire(bytes).unwrap().id()) == id)
}

/// The signatures of the entries in `relay`'s store that the key `author`
/// signed, each with its channel and its place in the store's order.
fn signed_at(relay: &Node, author: &[u8; 32]) -> Vec<(Vec<u8>, [u8; 32], i64)> {
    let db = store_of(relay);
    let mut stmt = db
        .prepare("SELECT author_sig, channel_id, seq FROM entries WHERE author = ?1")
        .unwrap();
    stmt.query_map([author.as_slice()], |row| {
        Ok((row.get(0)?, row.get(1)?, row.get(2)?))
    })
    .unwrap()
    .collect::<Result<_, _>>()
    .unwrap()
}

/// The fault of the record's section 0, set up as test 1 sets it up, up to
/// where the laptop and the desktop have made their changes apart: the
/// laptop and the tablet use relay A; the desktop uses relay B; the relays
/// are not listed together; all three were on change 2. The desktop
/// removes the tablet (its change 3). The laptop, which reaches relay A
/// alone, renews `renewals` times (its own changes 3 and on, made apart,
/// which list the tablet), and the tablet applies the last.
struct Fault {
    relay_a: Node,
    relay_b: Node,
    laptop: Node,
    desktop: Node,
    tablet: Node,
    /// A phone on change 2, stopped, where the test has one.
    phone: Option<Node>,
    l_mem: PathBuf,
    d_mem: PathBuf,
    /// The ID of the desktop's change 3, which removes the tablet.
    removal: String,
    /// The secrets of the laptop's own changes.
    own_secrets: Vec<[u8; 32]>,
    /// Every change entry that relay A held along the way: each that the
    /// tablet was handed, change 2 and the laptop's own among them.
    handed: Vec<Vec<u8>>,
}

impl Fault {
    fn nodes(&self) -> [&Node; 5] {
        [
            &self.relay_a,
            &self.relay_b,
            &self.laptop,
            &self.desktop,
            &self.tablet,
        ]
    }
}

fn the_fault(renewals: u64) -> Fault {
    the_fault_with(renewals, false)
}

/// [`the_fault`], with a phone where `phone` says so: it uses relay A, is
/// on change 2 with the others, and is stopped before the desktop removes
/// the tablet.
fn the_fault_with(renewals: u64, phone: bool) -> Fault {
    let relay_a = relay_started();
    let relay_b = relay_started();
    let laptop = device_started("laptop", &relay_a);
    let mut desktop = device_started("desktop", &relay_a);
    let tablet = device_started("tablet", &relay_a);
    let mut phone = phone.then(|| device_started("phone", &relay_a));
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    if let Some(phone) = &phone {
        adds(&laptop, phone, "phone");
    }
    let (l_notes, l_mem) = notes_of(&laptop);
    let (d_notes, d_mem) = notes_of(&desktop);
    std::fs::write(l_mem.join("first.md"), "what both hold\n").unwrap();
    syncs_lab(&laptop, &l_notes);
    syncs_lab(&desktop, &d_notes);
    let all = [&relay_a, &relay_b, &laptop, &desktop, &tablet];
    wait_for("the desktop has the laptop's file", &all, 120, || {
        (read(&d_mem.join("first.md"))?.as_str() == "what both hold\n").then_some(())
    });
    // All on change 2, which lists each.
    let stays: &[&str] = match phone {
        Some(_) => &["stays", "stays", "stays"],
        None => &["stays", "stays"],
    };
    let mut at = renews(&laptop, stays, &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &all);
    has_applied(&tablet, 2, &all);
    if let Some(phone) = &mut phone {
        has_applied(phone, 2, &all);
        phone.stop();
    }
    let mut handed = change_entries_at(&relay_a);

    // The desktop uses relay B alone from here.
    moves_relay(&mut desktop, &relay_a, &relay_b);
    desktop_applied(&desktop);

    // The desktop removes the tablet: its change 3, through relay B.
    let mut at = removes(&desktop, &key_of(&tablet), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let removal = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    desktop_applied(&desktop);

    // The laptop, which reaches relay A alone, renews: its own changes,
    // made apart, which list the tablet. The tablet applies each.
    let mut own_secrets = Vec::new();
    for n in 3..3 + renewals {
        let mut at = renews(&laptop, &[], &words);
        at.says(&format!("The change is made (change {n})."));
        drop(at);
        let own_change = person_of(&laptop)["latest"].as_str().unwrap().to_string();
        assert_ne!(own_change, removal);
        own_secrets.push(applied_secret_of(&laptop));
        has_applied(
            &tablet,
            n,
            &[&relay_a, &relay_b, &laptop, &desktop, &tablet],
        );
        assert_eq!(
            person_of(&tablet)["latest"].as_str(),
            Some(own_change.as_str())
        );
        handed.extend(change_entries_at(&relay_a));
    }
    desktop_applied(&desktop);
    assert!(!holds_change(&relay_a, &removal));
    Fault {
        relay_a,
        relay_b,
        laptop,
        desktop,
        tablet,
        phone,
        l_mem,
        d_mem,
        removal,
        own_secrets,
        handed,
    }
}

/// (a) The laptop follows the desktop's change 3, by its ID, with its own
/// set aside, and no phrase was typed (rules 8 and 9). Returns the secret
/// it follows.
fn follows_the_removal(f: &Fault, within: u64) -> [u8; 32] {
    wait_for(
        "the laptop follows the desktop's change",
        &f.nodes(),
        within,
        || {
            let seen = person_of(&f.laptop);
            (seen["latest"].as_str() == Some(f.removal.as_str())).then_some(())
        },
    );
    let seen = person_of(&f.laptop);
    assert_eq!(seen["state"], "applied", "(a): {seen}");
    assert_eq!(seen["change"].as_u64(), Some(3), "(a): {seen}");
    let set_aside = seen["set_aside"].as_array().cloned().unwrap_or_default();
    assert_eq!(set_aside.len(), 1, "(a): {seen}");
    assert_eq!(set_aside[0]["clear"], false, "(a): {seen}");
    let moved_to = applied_secret_of(&f.laptop);
    assert_eq!(moved_to, applied_secret_of(&f.desktop), "(a)");
    desktop_applied(&f.desktop);
    moved_to
}

/// (b) The tablet's status says that it was removed, with no `settle`: it
/// was handed the desktop's change at relay A, which it reaches alone
/// (rules 8, step 3, and 14 to 16).
fn the_tablet_reads_its_removal(f: &Fault) {
    wait_for(
        "the tablet reads that it was removed",
        &f.nodes(),
        120,
        || (stands(&f.tablet).0 == "removed").then_some(()),
    );
    let status = f.tablet.cli(&["status"]);
    assert!(status.contains("this device was removed"), "(b): {status}");
}

/// Test 1 of decision 2026-10-24 (removal), section 7: the fault, kept for
/// good. As [`the_fault`], with one renewal; the laptop is then set up with
/// relay B too, and started again.
///
/// It asserts:
///
/// - (a) the laptop follows the desktop's change 3, by its ID, with its
///   own set aside, and no phrase was typed (rules 8 and 9);
/// - (b) the tablet's status says "this device was removed", with no
///   `settle`, once the laptop has shown the desktop's change at relay A
///   (rules 14 to 16, slice 6);
/// - (c) the desktop's state is applied at every look through the test,
///   and it never says that two changes were made apart (rule 11);
/// - (d) a file that the laptop edits after (a) reaches the desktop;
/// - (e) every entry that the laptop pushed to either relay after (a) is
///   in a channel of the desktop's change 3, but for its own public key in
///   its key channel, and none is in a channel of any secret that the
///   tablet's database holds;
/// - (f) no entry that the laptop signed reaches either relay in a channel
///   of its own change 3 once it is started with relay B, before the move
///   as after it: at relay A from then, and at relay B, none ever.
///
/// Taken out: rule 9 (the laptop is closed: (a) and (d) fail); rule 4 or
/// 5 (it goes on under its own change: (e) and (f) fail); rules 14 to 16
/// (relay A never hands the desktop's change: (b) fails); rule 11 (the
/// desktop stops: (c) fails).
#[test]
fn a_removal_made_apart_from_a_renewal_takes_effect_without_settle() {
    let mut f = the_fault(1);
    let own_secret = f.own_secrets[0];

    // The laptop is set up with relay B too, and started again. What relay
    // A holds of it is marked while it is stopped: from its start to the
    // move, it learns of the removal, and rule 5's window is there.
    f.laptop.stop();
    let laptop_key = key_bytes(&f.laptop);
    let before_the_move = last_stored_by(&f.relay_a, &laptop_key);
    f.laptop
        .add_relay(&format!("127.0.0.1:{}", f.relay_b.p2p), None);
    f.laptop.start();
    wait_for("the laptop is healthy", &f.nodes(), 30, || {
        healthy(&f.laptop)
    });

    // (a)
    let moved_to = follows_the_removal(&f, 180);
    let marks = (
        last_stored_by(&f.relay_a, &laptop_key),
        last_stored_by(&f.relay_b, &laptop_key),
    );

    // (b) The laptop shows the desktop's change at relay A, which keeps it
    // beside the laptop's own and hands it to the tablet.
    the_tablet_reads_its_removal(&f);
    assert!(holds_change(&f.relay_a, &f.removal));
    desktop_applied(&f.desktop);

    // (d) A file that the laptop edits now reaches the desktop.
    std::fs::write(f.l_mem.join("after.md"), "written after the move\n").unwrap();
    wait_for(
        "the desktop has the file written after the move",
        &f.nodes(),
        180,
        || (read(&f.d_mem.join("after.md"))?.as_str() == "written after the move\n").then_some(()),
    );
    desktop_applied(&f.desktop);
    // A few passes more, for whatever the laptop has still to send.
    std::thread::sleep(Duration::from_secs(15));

    // (e) Every entry it pushed after (a) is in a channel of the desktop's
    // change 3, and none in a channel of the tablet's secrets.
    let desktop_channels = channels_of(&moved_to);
    let tablet_channels: Vec<[u8; 32]> =
        secrets_of(&f.tablet).iter().flat_map(channels_of).collect();
    //
    // But for the laptop's own key channel, where a device gives each relay
    // its public ML-KEM key (decision 2026-12-16 (post-quantum seals), rule
    // 7): it comes from the laptop's key and from no secret, and anyone may
    // read it. Relay B is new to the laptop, which gives it that key some 20
    // milliseconds after the move: now and then after the mark.
    let own_channels = channels_of(&own_secret);
    let key_channel = cordelia_crypto::key_channel::id(&laptop_key).unwrap();
    let pushed = |relay: &Node, mark: i64| {
        let mut channels = channels_stored_by(relay, &laptop_key, mark);
        channels.retain(|channel| *channel != key_channel);
        channels
    };
    let pushed_a = pushed(&f.relay_a, marks.0);
    let pushed_b = pushed(&f.relay_b, marks.1);
    assert!(!pushed_b.is_empty(), "the laptop pushed nothing to relay B");
    for channel in pushed_a.iter().chain(&pushed_b) {
        assert!(
            desktop_channels.contains(channel),
            "(e): {}",
            hex::encode(channel)
        );
        assert!(
            !tablet_channels.contains(channel),
            "(e): {}",
            hex::encode(channel)
        );
    }
    // (f) None in a channel of its own change 3 from when it was started
    // with relay B, at relay A, before the move as after it; at relay B,
    // none ever.
    for channel in channels_stored_by(&f.relay_a, &laptop_key, before_the_move)
        .iter()
        .chain(&channels_stored_by(&f.relay_b, &laptop_key, 0))
    {
        assert!(
            !own_channels.contains(channel),
            "(f): {}",
            hex::encode(channel)
        );
    }
    desktop_applied(&f.desktop);
}

/// List relays A and B together, each with the other's key, and start
/// them again: from then they pass entries between them (decision
/// 2026-10-04 §2.4 item 6).
fn lists_together(f: &mut Fault) {
    relays_listed_together(&mut f.relay_a, &mut f.relay_b);
}

/// [`lists_together`], for any two relays.
fn relays_listed_together(relay_a: &mut Node, relay_b: &mut Node) {
    let (key_a, key_b) = (key_of(relay_a), key_of(relay_b));
    let (port_a, port_b) = (relay_a.p2p, relay_b.p2p);
    relay_a.stop();
    relay_b.stop();
    relay_a.add_relay(&format!("127.0.0.1:{port_b}"), Some(&key_b));
    relay_b.add_relay(&format!("127.0.0.1:{port_a}"), Some(&key_a));
    relay_a.start();
    relay_b.start();
    wait_for(
        "both relays are healthy",
        &[&*relay_a, &*relay_b],
        30,
        || {
            healthy(relay_a)?;
            healthy(relay_b)
        },
    );
}

/// Test 2 of decision 2026-10-24 (removal), section 7: as test 1, with
/// relays A and B listed together and no device set up with both. The
/// relays are listed together once the tablet has applied the laptop's
/// change: listed from the start, they would pass the desktop's change to
/// relay A before the laptop renewed, and the laptop would apply it, with
/// no fault to show.
///
/// It asserts (a), (b), (e) and (f) of test 1: the laptop, which reaches
/// relay A alone, follows the desktop's change; the tablet reads that it
/// was removed; and nothing that the laptop signs after (a) is in a
/// channel but the desktop's change 3's, at either relay. What either
/// relay held of the laptop's own change 3 by then, the other may take
/// from it: (e) and (f) are of what neither held at (a), and a push
/// already on its way at (a) has its ten seconds first (rule 5).
///
/// Taken out: rule 14 (relay A does not keep the desktop's change beside
/// the laptop's: (a) times out). Rule 17 taken out alone is not caught
/// here: the relays' pull, which reads every channel a relay tells of after
/// a start, takes the head as well; the unit test
/// `a_head_is_offered_again_until_each_relay_it_works_with_has_answered_for_it`
/// (`relay_entries.rs`) catches it.
#[test]
fn relays_that_work_together_spread_a_removal_made_apart() {
    let mut f = the_fault(1);
    let own_secret = f.own_secrets[0];
    let laptop_key = key_bytes(&f.laptop);
    lists_together(&mut f);

    // (a), and relay A holds the desktop's change, which it was passed.
    let moved_to = follows_the_removal(&f, 180);
    assert!(holds_change(&f.relay_a, &f.removal));
    // Until it read the removal the laptop could send under its own change
    // 3 (section 8's window), and a push already on its way has its ten
    // seconds (rule 5; its reset is slice 7's). What either relay holds of
    // the laptop's then, the other may take from it: (e) and (f) are of
    // what neither held then.
    std::thread::sleep(Duration::from_secs(12));
    let held_before: HashSet<Vec<u8>> = signed_at(&f.relay_a, &laptop_key)
        .into_iter()
        .chain(signed_at(&f.relay_b, &laptop_key))
        .map(|(signature, _, _)| signature)
        .collect();
    let marks = (
        last_stored_by(&f.relay_a, &laptop_key),
        last_stored_by(&f.relay_b, &laptop_key),
    );
    // (b)
    the_tablet_reads_its_removal(&f);

    // What the laptop writes now reaches the desktop, through the relays.
    std::fs::write(f.l_mem.join("after.md"), "written after the move\n").unwrap();
    wait_for(
        "the desktop has the file written after the move",
        &f.nodes(),
        180,
        || (read(&f.d_mem.join("after.md"))?.as_str() == "written after the move\n").then_some(()),
    );
    std::thread::sleep(Duration::from_secs(15));

    // (e) Every entry it signed that either relay stored after (a), and
    // that neither held before they were listed together, is in a channel
    // of the desktop's change 3, and in none of the tablet's secrets.
    let desktop_channels = channels_of(&moved_to);
    let tablet_channels: Vec<[u8; 32]> =
        secrets_of(&f.tablet).iter().flat_map(channels_of).collect();
    let own_channels = channels_of(&own_secret);
    let new = |relay: &Node, after: i64| -> Vec<[u8; 32]> {
        signed_at(relay, &laptop_key)
            .into_iter()
            .filter(|(signature, _, seq)| *seq > after && !held_before.contains(signature))
            .map(|(_, channel, _)| channel)
            .collect()
    };
    let after_a = new(&f.relay_a, marks.0);
    assert!(!after_a.is_empty(), "the laptop pushed nothing to relay A");
    for channel in after_a.iter().chain(&new(&f.relay_b, marks.1)) {
        assert!(
            desktop_channels.contains(channel),
            "(e): {}",
            hex::encode(channel)
        );
        assert!(
            !tablet_channels.contains(channel),
            "(e): {}",
            hex::encode(channel)
        );
    }
    // (f) None that neither relay held before is in a channel of the
    // laptop's own change 3, at either relay, at any time.
    for channel in new(&f.relay_a, 0).iter().chain(&new(&f.relay_b, 0)) {
        assert!(
            !own_channels.contains(channel),
            "(f): {}",
            hex::encode(channel)
        );
    }
    desktop_applied(&f.desktop);
}

// ── Test 3: two removals made apart ──────────────────────────────────

/// `n` is closed among heads set aside (rule 10): stored as `fork`, the
/// change it follows still `followed`, the change made apart set aside and
/// not clear, as it lists the key `listed` that `followed` removes; and it
/// says the words of rule 10, in red, with `cordelia settle` as its way on,
/// since it keeps a change made apart to join (look.rs; a closed device
/// that keeps none is told `cordelia renew`).
fn closed_among_heads(n: &Node, followed: &str, listed: &[u8; 32]) {
    let seen = person_of(n);
    assert_eq!(seen["state"], "fork", "{seen}");
    assert_eq!(seen["latest"].as_str(), Some(followed), "{seen}");
    assert_eq!(seen["change"].as_u64(), Some(3), "{seen}");
    let set_aside = seen["set_aside"].as_array().cloned().unwrap_or_default();
    assert_eq!(set_aside.len(), 1, "{seen}");
    assert_eq!(set_aside[0]["number"].as_u64(), Some(3), "{seen}");
    assert_eq!(set_aside[0]["clear"], false, "{seen}");
    let listed = cordelia_crypto::bech32::encode_public_key(listed).unwrap();
    assert!(
        set_aside[0]["devices"]
            .as_array()
            .unwrap()
            .iter()
            .any(|device| device["key"] == listed.as_str()),
        "{seen}"
    );
    let why = "two changes to your devices were made separately, and neither knew of the other. \
               A device that you removed has the secret of each change that includes this \
               device. To go on, run `cordelia settle` here. It asks for your recovery phrase";
    assert_eq!(seen["cannot_go_on"].as_str(), Some(why), "{seen}");
    let status: serde_json::Value = serde_json::from_str(&n.cli(&["status", "--json"])).unwrap();
    assert_eq!(status["level"], "red", "{status}");
    let listed = n.cli(&["devices"]);
    assert!(listed.contains(why), "{listed}");
}

/// The signatures of every entry that `author` signed and either relay
/// holds.
fn held_at_either(relays: [&Node; 2], author: &[u8; 32]) -> HashSet<Vec<u8>> {
    relays
        .iter()
        .flat_map(|relay| signed_at(relay, author))
        .map(|(signature, _, _)| signature)
        .collect()
}

/// The channel of each entry that `author` signed, at either relay, that
/// neither held when `before` was read.
fn new_at_either(
    relays: [&Node; 2],
    author: &[u8; 32],
    before: &HashSet<Vec<u8>>,
) -> Vec<[u8; 32]> {
    relays
        .iter()
        .flat_map(|relay| signed_at(relay, author))
        .filter(|(signature, _, _)| !before.contains(signature))
        .map(|(_, channel, _)| channel)
        .collect()
}

/// Test 3 of decision 2026-10-24 (removal), section 7: two removals made
/// apart close both sides until `settle`. Four devices: the laptop and the
/// tablet use relay A, the desktop and the phone use relay B. All four are
/// on change 2. While the relays are not yet listed together, the laptop
/// removes the phone (its change 3, which the tablet applies), and the
/// desktop removes the tablet (its change 3, which the phone applies). The
/// relays are then listed together: listed from the start, they would pass
/// the first removal to the other side before the second was made, and the
/// two would not be made apart.
///
/// It asserts:
///
/// - (a) the laptop and the desktop are each closed (rule 8, step 8, and
///   rule 10): each change 3 lists a key that the other removes, so none
///   that lists either is clear; each says the words of rule 10 in red,
///   with `cordelia settle`;
/// - (b) a file edited on each while closed stays in its folder and
///   reaches no relay: no entry that either signed, and that neither relay
///   held once it was closed, arrives at either relay, in a channel of
///   either change 3 or any other;
/// - (c) the tablet and the phone are each removed: each reads the change
///   that removes it, at the relay it uses alone (rule 8, step 3, and rules
///   14 to 17);
/// - (d) `cordelia settle` on the laptop makes change 4, which lists the
///   laptop and the desktop, and both the tablet and the phone as removed
///   (rules 20 and 21); the prompt asks of the desktop alone, and shows the
///   tablet as removed by the change made apart;
/// - (e) the desktop applies change 4, with no phrase typed there;
/// - (f) the file edited on each while closed arrives on the other;
/// - (g) change 4's entry, as relay A holds it, gives neither the tablet's
///   key nor the phone's its secret: not as a device reads it
///   (`open_for_device`), and not at any place of its list of sealed
///   secrets (`opens_at_any_place`), as a device taken over could read it
///   (T20); and neither device's database holds the secret. A removed
///   device asks for no change, so the database alone would hold nothing
///   whatever change 4 sealed. The entry is checked as soon as change 4 is
///   made, before (e).
///
/// Not checked here: rule 5's reset of a push open at the commit. (b)
/// counts what either relay holds 15 seconds after both devices closed, so
/// what was sent in those seconds is counted as held before. It catches
/// rule 10 undone, as the files are written after the count.
///
/// Taken out, each run once by hand when the test was built:
///
/// - rule 10 (no device closes, and every gate takes the change followed
///   as clear): (a) fails, as no device is closed; with (a)'s checks set
///   aside for the run, (b) fails, as the laptop sends in a channel of its
///   change 3;
/// - rule 10's gates of a seal and a send alone (`Standing::to_write` and
///   `at_relays::stands` taking a closed device as applied): (a) fails, as
///   its status is no longer red; with (a)'s checks set aside, nothing is
///   sent all the same, since other gates read the stored state;
/// - rule 20 (the command lists no key that the node hands, and the node
///   does not refuse a change that leaves one out): not caught here, since
///   a settlement lists every key that a head it joins removes (the record
///   of 2026-10-04, 4.5, "undoes no removal"), and here both removals are
///   on a head; with that union taken out of `Statement::settle` too,
///   change 4 lacks a removal, the command is refused by the check that no
///   change undoes a removal, and (d) fails; with that check taken out of
///   `statement::judge` as well, `person::judged` refuses it for the head
///   set aside that it joins, and (d) fails;
/// - rule 8, step 3 (a change made apart that removes a device is a fork
///   there, as on the version before): (c) fails;
/// - change 4 sealed to the tablet's key, its statement's lists unchanged
///   (`change_entry::build` sealing the desktop's place to it: a list has
///   one place for each device listed, and one more is no list): (g)
///   fails, at `opens_at_any_place`. `open_for_device` alone does not catch
///   it, as it tries only the place of a device the statement lists, nor
///   does the database check. The laptop's own place sealed so is refused
///   by `cordelia settle` itself.
#[test]
fn two_removals_made_apart_close_both_sides_until_settle() {
    let mut relay_a = relay_started();
    let mut relay_b = relay_started();
    let laptop = device_started("laptop", &relay_a);
    let tablet = device_started("tablet", &relay_a);
    let mut desktop = device_started("desktop", &relay_a);
    let mut phone = device_started("phone", &relay_a);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    adds(&laptop, &phone, "phone");
    let (l_notes, l_mem) = notes_of(&laptop);
    let (d_notes, d_mem) = notes_of(&desktop);
    std::fs::write(l_mem.join("first.md"), "what both hold\n").unwrap();
    syncs_lab(&laptop, &l_notes);
    syncs_lab(&desktop, &d_notes);
    // The nodes whose logs a wait prints, as they are when it waits.
    macro_rules! all {
        () => {
            [&relay_a, &relay_b, &laptop, &desktop, &tablet, &phone]
        };
    }
    wait_for("the desktop has the laptop's file", &all!(), 120, || {
        (read(&d_mem.join("first.md"))?.as_str() == "what both hold\n").then_some(())
    });
    // All on change 2, which lists each.
    let mut at = renews(&laptop, &["stays"; 3], &words);
    at.says("The change is made (change 2).");
    drop(at);
    for device in [&desktop, &tablet, &phone] {
        has_applied(device, 2, &all!());
    }

    // The desktop and the phone use relay B alone from here.
    moves_relay(&mut desktop, &relay_a, &relay_b);
    moves_relay(&mut phone, &relay_a, &relay_b);
    let (laptop_key, desktop_key) = (key_bytes(&laptop), key_bytes(&desktop));
    let (tablet_key, phone_key) = (key_bytes(&tablet), key_bytes(&phone));

    // The laptop removes the phone, through relay A: its change 3, which
    // the tablet applies.
    let mut at = removes(&laptop, &key_of(&phone), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let laptops_3 = person_of(&laptop)["latest"].as_str().unwrap().to_string();
    has_applied(&tablet, 3, &all!());
    assert_eq!(
        person_of(&tablet)["latest"].as_str(),
        Some(laptops_3.as_str())
    );
    // The desktop removes the tablet, through relay B: its change 3, which
    // the phone applies.
    let mut at = removes(&desktop, &key_of(&tablet), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let desktops_3 = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    assert_ne!(laptops_3, desktops_3);
    has_applied(&phone, 3, &all!());
    assert_eq!(
        person_of(&phone)["latest"].as_str(),
        Some(desktops_3.as_str())
    );
    let threes = [applied_secret_of(&laptop), applied_secret_of(&desktop)];
    assert!(secrets_of(&tablet).contains(&threes[0]));
    assert!(secrets_of(&phone).contains(&threes[1]));

    // The relays are listed together: each passes the other its change 3.
    relays_listed_together(&mut relay_a, &mut relay_b);

    // (a) Both are closed, with the words of rule 10 in red.
    wait_for(
        "the laptop and the desktop are closed",
        &all!(),
        180,
        || (stands(&laptop).0 == "fork" && stands(&desktop).0 == "fork").then_some(()),
    );
    closed_among_heads(&laptop, &laptops_3, &phone_key);
    closed_among_heads(&desktop, &desktops_3, &tablet_key);

    // (c) The tablet and the phone are each removed.
    wait_for("the tablet and the phone are removed", &all!(), 180, || {
        (stands(&tablet).0 == "removed" && stands(&phone).0 == "removed").then_some(())
    });
    for removed in [&tablet, &phone] {
        let status = removed.cli(&["status"]);
        assert!(status.contains("this device was removed"), "(c): {status}");
    }

    // (b) What was on its way when each closed has had its ten seconds,
    // and the relays have passed each other what they held of it.
    std::thread::sleep(Duration::from_secs(15));
    let relays = [&relay_a, &relay_b];
    let held = (
        held_at_either(relays, &laptop_key),
        held_at_either(relays, &desktop_key),
    );
    std::fs::write(
        l_mem.join("laptop-closed.md"),
        "written on the laptop, closed\n",
    )
    .unwrap();
    std::fs::write(
        d_mem.join("desktop-closed.md"),
        "written on the desktop, closed\n",
    )
    .unwrap();
    // Several passes, and several cycles of the adapter.
    std::thread::sleep(Duration::from_secs(30));
    let threes_channels: Vec<[u8; 32]> = threes.iter().flat_map(channels_of).collect();
    for (who, key, before) in [
        ("laptop", &laptop_key, &held.0),
        ("desktop", &desktop_key, &held.1),
    ] {
        let new = new_at_either(relays, key, before);
        for channel in &new {
            assert!(
                !threes_channels.contains(channel),
                "(b): the {who} sent in a channel of a change 3 while closed: {}",
                hex::encode(channel)
            );
        }
        assert!(
            new.is_empty(),
            "(b): the {who} sent {} entries while closed",
            new.len()
        );
    }
    for device in [&laptop, &desktop] {
        assert_eq!(stands(device).0, "fork", "(b)");
    }
    assert_eq!(
        read(&l_mem.join("laptop-closed.md")).as_deref(),
        Some("written on the laptop, closed\n"),
        "(b): the folder keeps what was written there"
    );
    assert_eq!(
        read(&d_mem.join("desktop-closed.md")).as_deref(),
        Some("written on the desktop, closed\n"),
        "(b): the folder keeps what was written there"
    );
    assert_eq!(read(&d_mem.join("laptop-closed.md")), None, "(b)");
    assert_eq!(read(&l_mem.join("desktop-closed.md")), None, "(b)");

    // (d) `cordelia settle` on the laptop: the prompt asks of the desktop
    // alone; the tablet and the phone are removed, and asked of by no one.
    let mut at = laptop.at_terminal(&["settle"]);
    at.says("This device knows that a change made separately removed 1 device");
    at.says("2 changes were made separately. This shows each from its signed bytes.");
    at.says("undoes no removal");
    at.says(&format!(
        "({}) {:?}, a device of every change shown:",
        cordelia_crypto::fingerprint::shown(&desktop_key),
        desktop.name
    ));
    at.says("Type stays or removed").types("stays");
    at.says("The change that the recovery phrase will sign (change 4):");
    at.says("Make this change?")
        .says("Type yes to go on")
        .types("yes");
    at.says(ASKS_THE_PHRASE).types(&words);
    at.says("The change is made (change 4).");
    drop(at);
    let seen = person_of(&laptop);
    assert_eq!(seen["state"], "applied", "(d): {seen}");
    assert_eq!(seen["change"].as_u64(), Some(4), "(d): {seen}");
    let keys = |field: &str, seen: &serde_json::Value| -> HashSet<[u8; 32]> {
        seen[field]
            .as_array()
            .unwrap()
            .iter()
            .map(|shown| decode_public_key(shown["key"].as_str().unwrap()).unwrap())
            .collect()
    };
    assert_eq!(
        keys("removed", &seen),
        HashSet::from([tablet_key, phone_key]),
        "(d): change 4 lists both as removed: {seen}"
    );
    assert_eq!(
        keys("devices", &seen),
        HashSet::from([laptop_key, desktop_key]),
        "(d): {seen}"
    );
    assert!(
        seen["set_aside"]
            .as_array()
            .is_none_or(|heads| heads.is_empty()),
        "(d): {seen}"
    );
    let change_4 = seen["latest"].as_str().unwrap().to_string();
    let four = applied_secret_of(&laptop);

    // (g) Change 4's entry gives neither removed key its secret, at any
    // place: a device taken over reads what it likes, and a removed device
    // that keeps the rules asks for no change at all.
    wait_for("relay A holds change 4", &all!(), 120, || {
        holds_change(&relay_a, &change_4).then_some(())
    });
    let entry = change_entries_at(&relay_a)
        .iter()
        .map(|bytes| Entry::from_wire(bytes).unwrap())
        .find(|entry| hex::encode(entry.id()) == change_4)
        .unwrap()
        .check()
        .unwrap();
    let following = cordelia_storage::person::person(&store_of(&laptop))
        .unwrap()
        .unwrap()
        .following;
    for (who, removed) in [("tablet", &tablet), ("phone", &phone)] {
        let identity = NodeIdentity::from_file(&removed.data_dir().join("identity.key")).unwrap();
        let opened = change_entry::open_for_device(
            &entry,
            &following.phrase_key,
            &following.phrase_channel,
            &following.statement_key,
            &identity,
            change_entry::StandsOn::Hybrid,
        )
        .unwrap();
        assert!(
            !matches!(opened.secret, DeviceSecret::Opened(_)),
            "(g): change 4 opens for the {who}"
        );
        assert_eq!(
            change_entry::opens_at_any_place(
                &entry,
                &following.phrase_key,
                &following.phrase_channel,
                &following.statement_key,
                &identity,
            )
            .unwrap(),
            None,
            "(g): change 4 seals its secret to the {who}'s key"
        );
    }

    // (e) The desktop applies it, with no phrase.
    wait_for("the desktop applies change 4", &all!(), 180, || {
        let seen = person_of(&desktop);
        (seen["latest"].as_str() == Some(change_4.as_str())).then_some(())
    });
    let seen = person_of(&desktop);
    assert_eq!(seen["state"], "applied", "(e): {seen}");
    assert_eq!(seen["change"].as_u64(), Some(4), "(e): {seen}");
    assert_eq!(applied_secret_of(&desktop), four, "(e)");

    // (f) What each wrote while closed arrives on the other.
    wait_for(
        "each has the file the other wrote while closed",
        &all!(),
        180,
        || {
            let on_desktop = read(&d_mem.join("laptop-closed.md"))?;
            let on_laptop = read(&l_mem.join("desktop-closed.md"))?;
            (on_desktop == "written on the laptop, closed\n"
                && on_laptop == "written on the desktop, closed\n")
                .then_some(())
        },
    );

    // (g), as the databases hold it: neither removed device holds change
    // 4's secret, and each is still removed.
    for (who, removed) in [("tablet", &tablet), ("phone", &phone)] {
        assert!(
            !secrets_of(removed).contains(&four),
            "(g): the {who} holds change 4's secret"
        );
        assert_eq!(stands(removed).0, "removed", "(g): the {who}");
    }
}

/// A client of a relay that is not a node: it connects as any node may,
/// with a key of its own, and shows what the test has it show.
struct Client {
    conn: quinn::Connection,
    _manager: cordelia_network::connection::ConnectionManager,
}

/// Where a relay listens on this machine, and the key it answers with.
struct RelayAt {
    p2p: u16,
    key: String,
}

impl Client {
    async fn to_relay(relay: &RelayAt) -> Result<Self, String> {
        let identity = Arc::new(NodeIdentity::generate().unwrap());
        let endpoint =
            cordelia_network::transport::create_endpoint(&identity, "127.0.0.1:0".parse().unwrap())
                .map_err(|e| e.to_string())?;
        let port = endpoint.local_addr().unwrap().port();
        let mut manager = cordelia_network::connection::ConnectionManager::new(
            identity,
            endpoint,
            vec!["personal".into()],
            port,
        );
        let relay_id = manager
            .connect_to(format!("127.0.0.1:{}", relay.p2p).parse().unwrap())
            .await
            .map_err(|e| e.to_string())?;
        if relay_id.0 != decode_public_key(&relay.key).map_err(|e| e.to_string())? {
            manager.shutdown();
            return Err("another key answered at the relay's port".into());
        }
        let conn = manager.get_connection(&relay_id).unwrap().clone();
        Ok(Self {
            conn,
            _manager: manager,
        })
    }

    /// Push `entries`, each as it is on the wire, and read the answer.
    async fn push(&self, entries: Vec<Vec<u8>>) -> Result<(), String> {
        use cordelia_network::messages::{EntryPush, Protocol, WireMessage};
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(|e| e.to_string())?;
        let mut stream = tokio::io::join(&mut recv, &mut send);
        let request = WireMessage::EntryPush(EntryPush {
            entries: entries.into_iter().map(Into::into).collect(),
        });
        let answer =
            cordelia_network::codec::send_request(&mut stream, Protocol::EntryPush, &request)
                .await
                .map_err(|e| e.to_string());
        let _ = send.finish();
        answer.map(|_| ())
    }

    /// Show `entry` whole, and read the answer.
    async fn show(&self, entry: &[u8]) -> Result<(), String> {
        use cordelia_network::messages::{EntryShow, Protocol, WireMessage};
        let (mut send, mut recv) = self.conn.open_bi().await.map_err(|e| e.to_string())?;
        let mut stream = tokio::io::join(&mut recv, &mut send);
        let request = WireMessage::EntryShow(EntryShow {
            entry: entry.to_vec(),
        });
        let answer =
            cordelia_network::codec::send_request(&mut stream, Protocol::EntryShow, &request)
                .await
                .map_err(|e| e.to_string());
        let _ = send.finish();
        answer.map(|_| ())
    }
}

/// Test 5 of decision 2026-10-24 (removal), section 7: a removed device
/// that shows old changes again pushes no head out. As test 2, but that the
/// laptop renews twice (its changes 3 and 4), so that the desktop's removal
/// is at a number below the laptop's branch: a relay that kept change
/// entries by their numbers would keep the laptop's change 4 and drop the
/// removal for it. Once relay A holds the desktop's change, a client of
/// the test's own shows relay A, again and again, every change entry that
/// the tablet was handed, change 2 and the laptop's own among them, while
/// the laptop is still to learn of the removal.
///
/// It asserts that the laptop still learns of the desktop's change (it
/// moves to it, at the lower number), and that relay A holds the desktop's
/// change throughout.
///
/// Taken out: rule 14's test of lineage (kept by number alone: the
/// desktop's change is behind the laptop's change 4 by its number, and
/// relay A never keeps it, or drops it: the second assertion fails, or the
/// wait for it).
#[test]
fn a_removed_device_that_shows_old_changes_pushes_no_head_out() {
    let mut f = the_fault(2);
    assert!(f.handed.len() >= 3, "{}", f.handed.len());
    // The laptop is stopped while relay A comes to hold the removal, so
    // that the client shows its old changes while the laptop is still to
    // learn of it.
    f.laptop.stop();
    lists_together(&mut f);
    wait_for(
        "relay A holds the desktop's change",
        &f.nodes(),
        120,
        || holds_change(&f.relay_a, &f.removal).then_some(()),
    );

    // The client shows every change entry the tablet was handed, a round
    // every few seconds: few enough that what it shows from 127.0.0.1,
    // which every node of the test shares, stays within an address's
    // allowance.
    let stop = Arc::new(AtomicBool::new(false));
    let rounds = {
        let (stop, handed, relay) = (stop.clone(), f.handed.clone(), f.relay_a.p2p);
        let relay_key = key_of(&f.relay_a);
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Runtime::new().unwrap();
            runtime.block_on(async move {
                let relay = RelayAt {
                    p2p: relay,
                    key: relay_key,
                };
                let client = Client::to_relay(&relay).await.expect("the client connects");
                // Each show is counted where the relay answered it: a
                // client whose shows were all refused would push nothing
                // out, and prove nothing (the review of the whole build,
                // its L5).
                let (mut rounds, mut answered) = (0, 0);
                while !stop.load(Ordering::SeqCst) {
                    for entry in &handed {
                        if client.show(entry).await.is_ok() {
                            answered += 1;
                        }
                    }
                    rounds += 1;
                    tokio::time::sleep(Duration::from_secs(6)).await;
                }
                (rounds, answered, handed.len())
            })
        })
    };
    // A few rounds before the laptop is started, and relay A keeps the
    // removal through each.
    for _ in 0..4 {
        std::thread::sleep(Duration::from_secs(6));
        assert!(
            holds_change(&f.relay_a, &f.removal),
            "the removal was pushed out"
        );
    }
    f.laptop.start();
    wait_for("the laptop is healthy", &f.nodes(), 30, || {
        healthy(&f.laptop)
    });
    wait_for(
        "the laptop follows the desktop's change",
        &f.nodes(),
        180,
        || {
            assert!(
                holds_change(&f.relay_a, &f.removal),
                "the removal was pushed out"
            );
            let seen = person_of(&f.laptop);
            (seen["latest"].as_str() == Some(f.removal.as_str())).then_some(())
        },
    );
    assert_eq!(person_of(&f.laptop)["change"].as_u64(), Some(3));
    stop.store(true, Ordering::SeqCst);
    let (rounds, answered, each) = rounds.join().unwrap();
    assert!(rounds >= 4, "the client showed {rounds} rounds");
    // The relay answered every show of at least four rounds' worth.
    assert!(
        answered >= 4 * each,
        "the relay answered {answered} of the client's shows, of {each} each round"
    );
    assert!(
        holds_change(&f.relay_a, &f.removal),
        "the removal was pushed out"
    );
    desktop_applied(&f.desktop);
}

// ── Slice 7: a device shows every head (rule 18) ─────────────────────

/// Test 4 of decision 2026-10-24 (removal), section 7: a device that slept
/// through changes made apart follows the clear one. As test 2, with a
/// phone that uses relay A and is stopped on change 2. The laptop renews
/// twice (changes 3 and 4) while the desktop removes the tablet; the relays
/// are then listed together, and relay A comes to keep the desktop's change
/// beside the laptop's change 4. The phone is started.
///
/// It asserts: the phone follows the desktop's change 3, with the laptop's
/// change 4 set aside, not clear; and no entry that it signed reaches
/// either relay in a channel of the laptop's change 3 or 4.
///
/// Taken out: rule 16's order with rule 9 (it applies change 4, and is then
/// closed: the first assertion fails); rule 9's move to a lower number
/// (closed: the same).
#[test]
fn a_device_that_slept_through_changes_made_apart_follows_the_clear_one() {
    let mut f = the_fault_with(2, true);
    lists_together(&mut f);
    wait_for(
        "relay A holds the desktop's change",
        &f.nodes(),
        120,
        || holds_change(&f.relay_a, &f.removal).then_some(()),
    );
    let mut phone = f.phone.take().unwrap();
    let phone_key = key_bytes(&phone);
    phone.start();
    wait_for("the phone is healthy", &[&phone], 30, || healthy(&phone));
    // It is handed the lower first, applies it, and is then handed the
    // laptop's change 4, which it sets aside.
    wait_for(
        "the phone follows the desktop's change, with the laptop's set aside",
        &[&phone, &f.relay_a, &f.relay_b],
        180,
        || {
            let seen = person_of(&phone);
            let follows = seen["latest"].as_str() == Some(f.removal.as_str());
            let set_aside = seen["set_aside"]
                .as_array()
                .is_some_and(|heads| !heads.is_empty());
            (follows && set_aside).then_some(())
        },
    );
    let seen = person_of(&phone);
    assert_eq!(seen["state"], "applied", "{seen}");
    assert_eq!(seen["change"].as_u64(), Some(3), "{seen}");
    let set_aside = seen["set_aside"].as_array().cloned().unwrap_or_default();
    assert_eq!(set_aside.len(), 1, "{seen}");
    assert_eq!(set_aside[0]["number"].as_u64(), Some(4), "{seen}");
    assert_eq!(set_aside[0]["clear"], false, "{seen}");
    // A few passes more, for whatever the phone has to send.
    std::thread::sleep(Duration::from_secs(15));
    let laptops: Vec<[u8; 32]> = f.own_secrets.iter().flat_map(channels_of).collect();
    for relay in [&f.relay_a, &f.relay_b] {
        for channel in channels_stored_by(relay, &phone_key, 0) {
            assert!(!laptops.contains(&channel), "{}", hex::encode(channel));
        }
    }
    assert_eq!(
        person_of(&phone)["latest"].as_str(),
        Some(f.removal.as_str())
    );
}

/// A stand-in for a relay of the version before, at a port of this
/// machine: it says "relay" alone among its roles, and names no role
/// `heads` (decision 2026-10-24 (removal), rule 18). It answers each show
/// "held", and keeps what it was shown, each change entry by its ID; it
/// resets every other stream.
struct RelayBefore {
    shown: Arc<std::sync::Mutex<Vec<[u8; 32]>>>,
    _runtime: tokio::runtime::Runtime,
}

impl RelayBefore {
    fn at(port: u16) -> Self {
        use cordelia_network::messages::{EntryShown, ShowAnswer, WireMessage};
        use cordelia_network::{codec, connection, transport};
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let shown = Arc::new(std::sync::Mutex::new(Vec::new()));
        let kept = shown.clone();
        runtime.block_on(async {
            let identity = Arc::new(NodeIdentity::generate().unwrap());
            let here: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let endpoint = transport::create_endpoint(&identity, here).unwrap();
            let manager = connection::ConnectionManager::new(
                identity,
                endpoint.clone(),
                vec!["relay".into()],
                port,
            );
            let ctx = manager.connect_context();
            tokio::spawn(async move {
                let _manager = manager;
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                        continue;
                    };
                    let (conn, kept) = (outcome.conn, kept.clone());
                    tokio::spawn(async move {
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let kept = kept.clone();
                            tokio::spawn(async move {
                                let Ok(protocol) = codec::read_protocol_byte(&mut recv).await
                                else {
                                    return;
                                };
                                let Ok(request) = codec::read_frame(&mut recv, protocol).await
                                else {
                                    return;
                                };
                                let id = match &request {
                                    WireMessage::EntryShow(show) => {
                                        Entry::from_wire(&show.entry).ok().map(|e| e.id())
                                    }
                                    WireMessage::EntryShowShort(show) => Some(show.id),
                                    _ => None,
                                };
                                let Some(id) = id else {
                                    let _ = send.reset(0u32.into());
                                    return;
                                };
                                kept.lock().unwrap().push(id);
                                let answer = WireMessage::EntryShown(EntryShown {
                                    answer: ShowAnswer::Held,
                                });
                                let _ = codec::write_frame(&mut send, &answer).await;
                                let _ = send.finish();
                            });
                        }
                    });
                }
            });
        });
        Self {
            shown,
            _runtime: runtime,
        }
    }

    /// The change entries it was shown, by their IDs, in their order.
    fn shown(&self) -> Vec<[u8; 32]> {
        self.shown.lock().unwrap().clone()
    }
}

/// The change entry's ID that `person_of` names as `latest`: hex.
fn id_of(hex_id: &str) -> [u8; 32] {
    hex::decode(hex_id).unwrap().try_into().unwrap()
}

/// Test 18 of decision 2026-10-24 (removal), section 7: a closed device
/// shows every head at a relay that keeps heads. The laptop uses relays A
/// and B; a work laptop uses relay A alone; the desktop uses relay B; the
/// relays are not listed together. The laptop removes the phone (its
/// change 3), while it reaches relay A alone; the desktop removes the
/// tablet (its change 3), and then renews (change 4). The laptop is then
/// set up with relay B too.
///
/// It asserts: the laptop is closed (each change lists a key the other
/// removes); the work laptop is handed the desktop's change 4 at relay A,
/// which the laptop showed there, and closes; no entry that the work laptop
/// signed reaches relay A after that. Then relay A is replaced by a
/// stand-in that names no role `heads`: the laptop shows it the change it
/// follows, and never the desktop's change 4, which is above it.
///
/// Taken out: rule 18's showing at a relay that names the role (the work
/// laptop is never handed change 4, and goes on: its close times out); its
/// bar at one that does not (the laptop shows the stand-in change 4: the
/// last assertion fails).
#[test]
fn a_closed_device_shows_every_head_at_a_relay_that_keeps_heads() {
    let relay_a = relay_started();
    let relay_b = relay_started();
    let mut laptop = device_started("laptop", &relay_a);
    let work = device_started("work", &relay_a);
    let mut desktop = device_started("desktop", &relay_a);
    let mut phone = device_started("phone", &relay_a);
    let mut tablet = device_started("tablet", &relay_a);
    let words = makes_a_phrase(&laptop, "laptop");
    for (device, label) in [
        (&work, "work-laptop"),
        (&desktop, "desktop"),
        (&phone, "phone"),
        (&tablet, "tablet"),
    ] {
        adds(&laptop, device, label);
    }
    // The nodes whose logs a wait prints, as they are when it waits.
    macro_rules! all {
        () => {
            [&relay_a, &relay_b, &laptop, &work, &desktop]
        };
    }
    let mut at = renews(&laptop, &["stays"; 4], &words);
    at.says("The change is made (change 2).");
    drop(at);
    for device in [&work, &desktop, &phone, &tablet] {
        has_applied(device, 2, &all!());
    }
    // The phone and the tablet are needed no more.
    phone.stop();
    tablet.stop();
    let (w_notes, w_mem) = notes_of(&work);
    syncs_lab(&work, &w_notes);

    // The desktop uses relay B alone from here, and the laptop relay A.
    moves_relay(&mut desktop, &relay_a, &relay_b);
    let mut at = removes(&laptop, &key_of(&phone), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    has_applied(&work, 3, &all!());
    let mut at = removes(&desktop, &key_of(&tablet), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let mut at = renews(&desktop, &[], &words);
    at.says("The change is made (change 4).");
    drop(at);
    let change_4 = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    let laptops_3 = person_of(&laptop)["latest"].as_str().unwrap().to_string();

    // The laptop is set up with relay B too: it is handed change 4 there,
    // and is closed.
    laptop.stop();
    laptop.add_relay(&format!("127.0.0.1:{}", relay_b.p2p), None);
    laptop.start();
    wait_for("the laptop is healthy", &all!(), 30, || healthy(&laptop));
    wait_for("the laptop is closed", &all!(), 120, || {
        (stands(&laptop).0 == "fork").then_some(())
    });
    assert_eq!(
        person_of(&laptop)["latest"].as_str(),
        Some(laptops_3.as_str())
    );

    // It shows change 4 at relay A, which keeps heads, and the work laptop
    // is handed it there, and closes.
    wait_for("relay A holds change 4", &all!(), 120, || {
        holds_change(&relay_a, &change_4).then_some(())
    });
    wait_for("the work laptop is closed", &all!(), 120, || {
        (stands(&work).0 == "fork").then_some(())
    });
    // What was on its way when it closed has had its ten seconds; from
    // here nothing the work laptop signs reaches relay A.
    std::thread::sleep(Duration::from_secs(12));
    let work_key = key_bytes(&work);
    let closed_at = last_stored_by(&relay_a, &work_key);
    std::fs::write(w_mem.join("while-closed.md"), "written while closed\n").unwrap();
    std::thread::sleep(Duration::from_secs(30));
    assert_eq!(
        last_stored_by(&relay_a, &work_key),
        closed_at,
        "an entry the work laptop signed reached relay A while it was closed"
    );

    // Relay A is replaced by a stand-in that names no role `heads`.
    let port_a = relay_a.p2p;
    let mut relay_a = relay_a;
    relay_a.stop();
    let before = RelayBefore::at(port_a);
    let (followed, above) = (id_of(&laptops_3), id_of(&change_4));
    wait_for(
        "the laptop shows the stand-in what it follows, a few times",
        &[&laptop, &relay_b],
        180,
        || {
            let shown = before.shown();
            (shown.iter().filter(|id| **id == followed).count() >= 3).then_some(())
        },
    );
    let shown = before.shown();
    assert!(
        !shown.contains(&above),
        "the laptop showed change 4 at a relay that does not keep heads"
    );
    assert_eq!(stands(&laptop).0, "fork");
}

// ── Slice 7: the window, bounded (section 8, rule 5) ─────────────────

/// How long the stand-in of test 6 holds back each stage of a stream: just
/// under STREAM_TIMEOUT_SECS, so that each stage runs near its limit and
/// none is given up.
const HELD_BACK: Duration = Duration::from_secs(cordelia_core::protocol::STREAM_TIMEOUT_SECS - 1);

/// What the stand-in of test 6 keeps.
#[derive(Default)]
struct Held {
    /// The removal's change entry, as it is on the wire.
    removal: Vec<u8>,
    /// From when it holds the removal: the time the test set.
    from: Option<std::time::Instant>,
    /// Each entry pushed to it, with when it arrived whole, and its channel.
    pushed: Vec<(std::time::Instant, [u8; 32])>,
}

/// A stand-in for relay A in test 6, at a port of this machine, that
/// answers as the test says (`relay.says`). It names the role `heads`.
/// Until the test says that it holds the removal, it answers each show
/// "held", a proof as one for a channel it does not hold, a pull with a
/// page of nothing, and each entry of a push "stored", keeping what was
/// pushed. From then it answers each show with the removal, whole, and
/// holds back each stage of each stream for just under the stream's
/// timeout ([`HELD_BACK`]): its opening, by stream credit (it takes one
/// stream at a time, and lets one go only that long after it answered);
/// its reading, where the request does not fit in the stream's window;
/// and its answer.
struct HeldBackRelay {
    held: Arc<std::sync::Mutex<Held>>,
    _runtime: tokio::runtime::Runtime,
}

impl HeldBackRelay {
    fn at(port: u16, removal: Vec<u8>) -> Self {
        use cordelia_network::messages::{
            ChannelProved, EntryPulled, EntryPushed, EntryShown, PushAnswer, ShowAnswer,
            WireMessage,
        };
        use cordelia_network::{codec, connection, transport};
        let runtime = tokio::runtime::Runtime::new().unwrap();
        let held = Arc::new(std::sync::Mutex::new(Held {
            removal,
            ..Held::default()
        }));
        let kept = held.clone();
        runtime.block_on(async {
            let identity = Arc::new(NodeIdentity::generate().unwrap());
            let here: std::net::SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
            let endpoint = transport::create_endpoint(&identity, here).unwrap();
            // One stream at a time: the next waits for credit.
            let mut server = transport::server_config(&identity).unwrap();
            let mut limits = quinn::TransportConfig::default();
            limits.max_concurrent_bidi_streams(1u32.into());
            limits.max_idle_timeout(Some(Duration::from_secs(60).try_into().unwrap()));
            limits.keep_alive_interval(Some(Duration::from_secs(15)));
            server.transport_config(Arc::new(limits));
            endpoint.set_server_config(Some(server));
            let manager = connection::ConnectionManager::new(
                identity,
                endpoint.clone(),
                vec!["relay".into(), "heads".into()],
                port,
            );
            let ctx = manager.connect_context();
            tokio::spawn(async move {
                let _manager = manager;
                while let Some(incoming) = endpoint.accept().await {
                    let Ok(outcome) = connection::inbound_accept(&ctx, incoming).await else {
                        continue;
                    };
                    let (conn, kept) = (outcome.conn, kept.clone());
                    tokio::spawn(async move {
                        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
                            let kept = kept.clone();
                            // One at a time: the stream is answered and
                            // held before the next is accepted.
                            let holding = kept.lock().unwrap().from.is_some();
                            let Ok(protocol) = codec::read_protocol_byte(&mut recv).await else {
                                continue;
                            };
                            let Ok(len) = codec::read_frame_len(&mut recv).await else {
                                continue;
                            };
                            // A request larger than the stream's window waits
                            // for its reading.
                            if holding && len > cordelia_core::protocol::QUIC_STREAM_RECEIVE_WINDOW
                            {
                                tokio::time::sleep(HELD_BACK).await;
                            }
                            let Ok(body) = codec::read_frame_body(&mut recv, len).await else {
                                continue;
                            };
                            let Ok(request) = codec::decode_message(protocol, &body) else {
                                let _ = send.reset(0u32.into());
                                continue;
                            };
                            let arrived = std::time::Instant::now();
                            let answer = {
                                let mut held = kept.lock().unwrap();
                                match request {
                                    WireMessage::EntryShow(_) | WireMessage::EntryShowShort(_) => {
                                        let answer = match held.from.is_some() {
                                            true => ShowAnswer::Another(held.removal.clone()),
                                            false => ShowAnswer::Held,
                                        };
                                        Some(WireMessage::EntryShown(EntryShown { answer }))
                                    }
                                    WireMessage::ChannelProve(_) => {
                                        Some(WireMessage::ChannelProved(ChannelProved {
                                            proved: false,
                                        }))
                                    }
                                    WireMessage::EntryPull(pull) => {
                                        Some(WireMessage::EntryPulled(EntryPulled {
                                            entries: Vec::new(),
                                            next: pull.after,
                                            mark: pull.mark,
                                        }))
                                    }
                                    WireMessage::EntryPush(push) => {
                                        for bytes in &push.entries {
                                            if let Ok(entry) = Entry::from_wire(bytes) {
                                                held.pushed.push((arrived, entry.channel));
                                            }
                                        }
                                        Some(WireMessage::EntryPushed(EntryPushed {
                                            answers: vec![PushAnswer::Stored; push.entries.len()],
                                        }))
                                    }
                                    _ => None,
                                }
                            };
                            if holding {
                                tokio::time::sleep(HELD_BACK).await;
                            }
                            match answer {
                                Some(answer) => {
                                    let _ = codec::write_frame(&mut send, &answer).await;
                                    let _ = send.finish();
                                }
                                None => {
                                    let _ = send.reset(0u32.into());
                                }
                            }
                            // The stream's credit comes back that long after.
                            if holding {
                                tokio::time::sleep(HELD_BACK).await;
                            }
                            drop((send, recv));
                        }
                    });
                }
            });
        });
        Self {
            held,
            _runtime: runtime,
        }
    }

    /// From now on it holds the removal, and holds back each stage.
    fn holds_the_removal(&self) -> std::time::Instant {
        let now = std::time::Instant::now();
        self.held.lock().unwrap().from = Some(now);
        now
    }

    /// Each entry pushed to it, with when it arrived and its channel.
    fn pushed(&self) -> Vec<(std::time::Instant, [u8; 32])> {
        self.held.lock().unwrap().pushed.clone()
    }
}

/// Test 6 of decision 2026-10-24 (removal), section 7: the window before a
/// device reads a removal is bounded. As test 1, but that the laptop uses a
/// stand-in for relay A that answers as the test says, and a third relay,
/// C; neither holds the removal at first, and the laptop's edits reach both
/// under the secret of its own change 3, which the tablet holds (the
/// window, shown). At a time the test sets, relay A comes to hold the
/// removal, and from then holds back each stage of each stream for just
/// under STREAM_TIMEOUT_SECS (its opening, by stream credit; its reading;
/// its answer), so that each stage of section 8 runs near its limit.
///
/// It asserts: the last entry that the laptop pushes under the old secret,
/// at either relay, arrives no more than 90 seconds after relay A first
/// holds the removal (section 8); and none reaches relay C more than 10
/// seconds after the laptop has read the removal (rule 5: only a push whose
/// last byte was already sent), when it is closed, or has moved.
///
/// Taken out, by hand (the slice's mutation check): none of the three that
/// the record names is caught here. A leave ten times SHOW_LEAVE_SECS long
/// is not, since every whole pass shows at each relay whatever its leave,
/// so the device reads the removal at its next pass all the same; nor is
/// rule 5's reset, since relay C answers a push at once, and none is open
/// at the commit. Rule 5's moment is held by slice 5's tests of a move that
/// waits for the cycle, and the reset by
/// `a_push_open_at_the_commit_that_closes_the_device_is_reset`
/// (`device_entries_e2e.rs`). What this test holds is the bound itself.
#[test]
#[ignore = "waits out the window of section 8, each stage held near its limit: some minutes"]
fn the_window_before_a_device_reads_a_removal_is_bounded() {
    let relay_c = relay_started();
    let relay_b = relay_started();
    let mut laptop = device_started("laptop", &relay_c);
    let mut desktop = device_started("desktop", &relay_c);
    let mut tablet = device_started("tablet", &relay_c);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    let (l_notes, l_mem) = notes_of(&laptop);
    syncs_lab(&laptop, &l_notes);
    let mut at = renews(&laptop, &["stays", "stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &[&relay_c, &laptop, &desktop, &tablet]);
    has_applied(&tablet, 2, &[&relay_c, &laptop, &desktop, &tablet]);
    tablet.stop();

    // The desktop removes the tablet through relay B: its change 3. The
    // laptop renews through relay C: its own change 3, which lists the
    // tablet.
    moves_relay(&mut desktop, &relay_c, &relay_b);
    let mut at = removes(&desktop, &key_of(&tablet), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let removal = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    wait_for(
        "relay B holds the removal",
        &[&relay_b, &desktop],
        60,
        || holds_change(&relay_b, &removal).then_some(()),
    );
    let removal_bytes = change_entries_at(&relay_b)
        .into_iter()
        .find(|bytes| hex::encode(Entry::from_wire(bytes).unwrap().id()) == removal)
        .expect("relay B holds the removal");
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let old = channels_of(&applied_secret_of(&laptop));
    let laptop_key = key_bytes(&laptop);

    // The laptop is set up with relay A too, the stand-in.
    let port_a = free_port();
    let relay_a = HeldBackRelay::at(port_a, removal_bytes);
    laptop.stop();
    laptop.add_relay(&format!("127.0.0.1:{port_a}"), None);
    laptop.start();
    wait_for("the laptop is healthy", &[&laptop], 30, || healthy(&laptop));
    let nodes = [&relay_b, &relay_c, &laptop, &desktop];

    // It edits a file every two seconds, through the test.
    let stop = Arc::new(AtomicBool::new(false));
    let writer = {
        let (stop, l_mem) = (stop.clone(), l_mem.clone());
        std::thread::spawn(move || {
            let mut n = 0;
            while !stop.load(Ordering::SeqCst) {
                n += 1;
                let _ = std::fs::write(l_mem.join("edited.md"), format!("edit {n}\n"));
                std::thread::sleep(Duration::from_secs(2));
            }
        })
    };
    // The window, shown: its edits reach both relays under the old secret.
    let mut seen_at_c: std::collections::BTreeMap<i64, std::time::Instant> = Default::default();
    let old_at_c = |seen: &mut std::collections::BTreeMap<i64, std::time::Instant>| {
        let now = std::time::Instant::now();
        let db = store_of(&relay_c);
        let mut stmt = db
            .prepare("SELECT seq, channel_id FROM entries WHERE author = ?1")
            .unwrap();
        let rows: Vec<(i64, [u8; 32])> = stmt
            .query_map([laptop_key.as_slice()], |row| {
                Ok((row.get(0)?, row.get(1)?))
            })
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap();
        for (seq, channel) in rows {
            if old.contains(&channel) {
                seen.entry(seq).or_insert(now);
            }
        }
    };
    old_at_c(&mut seen_at_c);
    let before_window = seen_at_c.len();
    wait_for("the laptop's edits reach both relays", &nodes, 120, || {
        old_at_c(&mut seen_at_c);
        let at_a = relay_a
            .pushed()
            .iter()
            .any(|(_, channel)| old.contains(channel));
        (at_a && seen_at_c.len() > before_window).then_some(())
    });

    // Relay A comes to hold the removal.
    let held_from = relay_a.holds_the_removal();
    let mut read_at: Option<std::time::Instant> = None;
    let began = std::time::Instant::now();
    loop {
        assert!(
            began.elapsed() < Duration::from_secs(300),
            "the laptop never read the removal"
        );
        old_at_c(&mut seen_at_c);
        let seen = person_of(&laptop);
        let latest = seen["latest"].as_str() == Some(removal.as_str());
        if read_at.is_none() && (seen["state"] == "fork" || latest) {
            read_at = Some(std::time::Instant::now());
        }
        if latest && read_at.is_some_and(|at| at.elapsed() > Duration::from_secs(20)) {
            break;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    stop.store(true, Ordering::SeqCst);
    writer.join().unwrap();
    let read_at = read_at.unwrap();

    // The last entry under the old secret, at either relay, arrived within
    // 90 seconds of relay A's holding the removal.
    let last_at_a = relay_a
        .pushed()
        .into_iter()
        .filter(|(_, channel)| old.contains(channel))
        .map(|(at, _)| at)
        .max();
    let last_at_c = seen_at_c.values().copied().max();
    let last = last_at_a.into_iter().chain(last_at_c).max().unwrap();
    let after = last.saturating_duration_since(held_from);
    assert!(
        after <= Duration::from_secs(90),
        "the last entry under the old secret arrived {after:?} after relay A held the removal"
    );
    // None reached relay C more than 10 seconds after the laptop read it.
    for at in seen_at_c.values() {
        let after_read = at.saturating_duration_since(read_at);
        assert!(
            after_read <= Duration::from_secs(10),
            "an entry under the old secret reached relay C {after_read:?} after the laptop read the removal"
        );
    }
    eprintln!(
        "read the removal {:?} after relay A held it; last under the old secret {after:?} after",
        read_at.saturating_duration_since(held_from)
    );
}

// ── Slice 8: what a device took before it knew (rules 6 and 7) ───────

/// The key pair that `node` runs under, read from its key file.
fn identity_of(node: &Node) -> NodeIdentity {
    NodeIdentity::from_file(&node.data_dir().join("identity.key")).unwrap()
}

/// An entry that `author` signs, in the channel of the name `lab` in the
/// generation of `secret`, holding `text` under `file`, written over nothing
/// at the first revision of the statement numbered `number`.
fn a_new_file(
    author: &NodeIdentity,
    secret: &[u8; 32],
    number: u64,
    file: &str,
    text: &str,
) -> Entry {
    let lab = derive::own_secret(secret, "lab").unwrap();
    let rev = cordelia_core::revision::next_under(None, number).unwrap();
    let inside = Inside {
        name: file.into(),
        value: Value::Text(text.into()),
        chain: Some(Vec::new()),
    };
    Entry::seal(&lab, author, rev, &inside).unwrap()
}

/// Push `entries` to `relay`, as a client of the test's own, which holds
/// no secret: a relay checks only the two signatures of an entry.
fn pushes(relay: &Node, entries: &[Entry]) {
    let wire: Vec<Vec<u8>> = entries.iter().map(Entry::to_wire).collect();
    let at = RelayAt {
        p2p: relay.p2p,
        key: key_of(relay),
    };
    let runtime = tokio::runtime::Runtime::new().unwrap();
    runtime.block_on(async move {
        let client = Client::to_relay(&at).await.expect("the client connects");
        client.push(wire).await.expect("the relay answers the push");
        // Closed at once: a relay takes so many connections from one
        // address, and every node of the test shares this one.
        client.conn.close(0u32.into(), b"done");
    });
}

/// Every text of the channel of `lab` in the generation of `secret` that
/// `node`'s store holds, opened with that secret.
fn texts_held(node: &Node, secret: &[u8; 32]) -> Vec<String> {
    let lab = derive::own_secret(secret, "lab").unwrap();
    let channel = derive::channel_id(&lab).unwrap();
    let db = store_of(node);
    let mut stmt = db
        .prepare(
            "SELECT channel_id, slot, author, rev, is_delete, content, author_sig, channel_sig
             FROM entries WHERE channel_id = ?1",
        )
        .unwrap();
    let entries: Vec<Entry> = stmt
        .query_map([channel.as_slice()], |row| {
            Ok(Entry {
                channel: row.get(0)?,
                slot: row.get(1)?,
                author: row.get(2)?,
                rev: row.get::<_, i64>(3)? as u64,
                delete: row.get(4)?,
                content: row.get(5)?,
                author_signature: row.get(6)?,
                channel_signature: row.get(7)?,
            })
        })
        .unwrap()
        .collect::<Result<_, _>>()
        .unwrap();
    entries
        .iter()
        .filter_map(
            |entry| match entry.clone().check().ok()?.open(&lab).ok()?.value {
                Value::Text(text) => Some(text),
                _ => None,
            },
        )
        .collect()
}

/// Every text in the files of a memory folder, conflict files among them.
fn folder_texts(memory: &Path) -> Vec<String> {
    std::fs::read_dir(memory)
        .map(|dir| {
            dir.filter_map(Result::ok)
                .filter_map(|file| std::fs::read_to_string(file.path()).ok())
                .collect()
        })
        .unwrap_or_default()
}

/// The highest place in `node`'s own store of an entry that `author`
/// signed.
fn last_taken_from(node: &Node, author: &[u8; 32]) -> i64 {
    last_stored_by(node, author)
}

/// `cordelia msg <args>` on `node`, run in `dir`, its input a pipe that
/// gives `input` and ends.
fn msg_given(node: &Node, dir: &Path, args: &[&str], input: &[u8]) -> std::process::Output {
    use std::io::Write;
    use std::process::Stdio;
    let mut command = node.command_for(&[], &[&["msg"], args].concat());
    command
        .current_dir(dir)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().unwrap();
    let mut stdin = child.stdin.take().unwrap();
    // A command that refuses before it reads may have closed its end.
    let _ = stdin.write_all(input);
    drop(stdin);
    child.wait_with_output().unwrap()
}

/// [`msg_given`], with nothing on its input.
fn msg_in(node: &Node, dir: &Path, args: &[&str]) -> std::process::Output {
    msg_given(node, dir, args, b"")
}

/// What the laptop's folder must not hold, nor the desktop's, nor any
/// channel of the desktop's change: the words of each text the tablet wrote
/// after its removal, or a key it added wrote.
const LATE: [&str; 4] = [
    "the tablet, late, under change 2",
    "the tablet, late, carried by the phone",
    "the tablet's text, made apart",
    "written by a key the tablet added",
];

/// Test 7 of decision 2026-10-24 (removal), section 7: nothing a removed
/// device sends after its removal is taken by a device that knows
/// (property 5, the owner's ruling). As test 1, with the tablet's folder
/// mapped and a phone that uses relay A and is stopped on change 2.
///
/// - **In the generation the removal was made after:** once the desktop
///   has removed the tablet, and before the laptop renews, the tablet
///   edits `h.md` under change 2; the laptop takes it, and carries it into
///   its own change 3 when it renews. Once the laptop has moved: (h) its
///   folder and every channel of the desktop's change 3, at either relay,
///   hold none of that edit, which is in the laptop's local history.
/// - **A carry of a carry:** the phone, still on change 2, takes a second
///   late edit of the tablet's (`i.md`; given to its door while it is
///   stopped, as relay A would have handed it), and carries it into the
///   laptop's change 3 when it applies it; the laptop takes only the
///   phone's version. (i) After the move, neither the laptop's folder nor
///   any channel of the desktop's change 3 holds it.
/// - **In a branch made apart:** once the tablet has applied the laptop's
///   change 3, it writes `a.md` and sends a message to the laptop's agent;
///   the laptop takes both, and its agent appends a line to that file. After
///   the move: (a) the laptop's folder holds neither the tablet's text nor
///   the line over it, which are in its local history (`cordelia history`),
///   and its status says edits were set aside; (b) no channel of the
///   desktop's change 3, at either relay, holds that text; (c) the desktop's
///   folder never holds it, nor a conflict file beside a file; (d) `cordelia
///   msg summary` and `msg read` on the laptop no longer show the message,
///   and `msg log` shows it as from a device that is no longer one of
///   yours.
/// - **A key that the tablet adds:** the tablet adds a key of the test's
///   own under the laptop's change 3, and that key writes `x.md`; the
///   laptop takes the record and the file before it knows. After the move:
///   (j) no folder of the laptop's or the desktop's, and no channel of the
///   desktop's change 3, holds it; (k) the laptop keeps that key as removed,
///   and the next change it makes is to list it as removed.
/// - **After the laptop knows:** a client of the test's own that holds the
///   tablet's key writes in every channel the tablet holds, of the laptop's
///   change 3 and of change 2, its messages channels among them. (e)
///   Neither the laptop nor the desktop stores any of it; (f) no folder of
///   either holds that text; (g) neither shows a message from the tablet.
///
/// Taken out: rule 7's cut of a branch made apart ((a) to (c) fail);
/// rule 7's cut of what is stored after an arrival cut (the appended line
/// carries the text: (a) and (b) fail); rule 7's cut by time, or the
/// arrivals kept across a carry ((h) or (i) fails); rule 6's judging again
/// of records ((j) and (k) fail); rule 6 in the messages' check of who
/// counts ((d) fails); a move that still reads the generation it left
/// ((e) to (g) fail).
#[test]
fn nothing_a_removed_device_sends_after_its_removal_is_taken_by_a_device_that_knows() {
    let relay_a = relay_started();
    let relay_b = relay_started();
    let mut laptop = device_started("laptop", &relay_a);
    let mut desktop = device_started("desktop", &relay_a);
    let mut tablet = device_started("tablet", &relay_a);
    let mut phone = device_started("phone", &relay_a);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    adds(&laptop, &tablet, "tablet");
    adds(&laptop, &phone, "phone");
    let (l_notes, l_mem) = notes_of(&laptop);
    let (d_notes, d_mem) = notes_of(&desktop);
    let (t_notes, t_mem) = notes_of(&tablet);
    let (p_notes, p_mem) = notes_of(&phone);
    std::fs::write(l_mem.join("h.md"), "h one\n").unwrap();
    for (n, notes) in [
        (&laptop, &l_notes),
        (&desktop, &d_notes),
        (&tablet, &t_notes),
        (&phone, &p_notes),
    ] {
        syncs_lab(n, notes);
    }
    // The tablet's agent of another folder, to send a message from.
    let t_plan = tablet.home().join("plan");
    std::fs::create_dir_all(&t_plan).unwrap();
    tablet.cli(&["sync", "map", &path(&t_plan), "plan"]);
    let everyone = [&relay_a, &relay_b, &laptop, &desktop, &tablet, &phone];
    for mem in [&d_mem, &t_mem, &p_mem] {
        wait_for("each device has h.md", &everyone, 180, || {
            (read(&mem.join("h.md"))?.as_str() == "h one\n").then_some(())
        });
    }
    // All on change 2, which lists each.
    let mut at = renews(&laptop, &["stays", "stays", "stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    for n in [&desktop, &tablet, &phone] {
        has_applied(n, 2, &everyone);
    }
    let two = applied_secret_of(&laptop);
    phone.stop();

    // The desktop uses relay B alone, and removes the tablet: its change 3.
    moves_relay(&mut desktop, &relay_a, &relay_b);
    let mut at = removes(&desktop, &key_of(&tablet), &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let removal = person_of(&desktop)["latest"].as_str().unwrap().to_string();
    let moved_to = applied_secret_of(&desktop);

    // (h) The tablet edits h.md under change 2, after its removal; the
    // laptop, which has not heard, takes it.
    let late_h = "h one\nthe tablet, late, under change 2\n";
    std::fs::write(t_mem.join("h.md"), late_h).unwrap();
    let all = [&relay_a, &relay_b, &laptop, &desktop, &tablet];
    wait_for("the laptop takes the tablet's late edit", &all, 120, || {
        (read(&l_mem.join("h.md"))?.as_str() == late_h).then_some(())
    });

    // (i) The phone, stopped on change 2, holds a second late edit of the
    // tablet's, which the tablet never held.
    let tablet_id = identity_of(&tablet);
    let late_i = a_new_file(&tablet_id, &two, 2, "i.md", &format!("{}\n", LATE[1]));
    {
        // Through the phone's own door, as a relay hands it: the phone
        // keeps its arrival.
        let db = cordelia_storage::db::open(&phone.data_dir().join("cordelia.db")).unwrap();
        let entry = late_i.clone().check().unwrap();
        let taken = cordelia_api::take::take(
            &db,
            &identity_of(&phone),
            &entry,
            chrono::Utc::now().timestamp(),
        )
        .unwrap();
        assert!(
            matches!(taken, cordelia_api::take::Taken::Own { .. }),
            "{taken:?}"
        );
    }

    // The laptop renews, apart from the removal, and carries h.md; the
    // tablet applies its change.
    let mut at = renews(&laptop, &[], &words);
    at.says("The change is made (change 3).");
    drop(at);
    let own = applied_secret_of(&laptop);
    has_applied(&tablet, 3, &all);
    assert_eq!(person_of(&tablet)["latest"], person_of(&laptop)["latest"]);

    // The phone applies the laptop's change, carrying i.md; the laptop
    // takes the phone's version alone.
    phone.start();
    let all = [&relay_a, &relay_b, &laptop, &desktop, &tablet, &phone];
    wait_for("the phone is healthy", &all, 30, || healthy(&phone));
    has_applied(&phone, 3, &all);
    wait_for("the laptop takes the phone's carry", &all, 180, || {
        read(&l_mem.join("i.md"))?.contains(LATE[1]).then_some(())
    });

    // (a) In the branch made apart, the tablet writes a.md, and its agent
    // sends the laptop's a message.
    let made_apart = format!("{}\n", LATE[2]);
    std::fs::write(t_mem.join("a.md"), &made_apart).unwrap();
    wait_for("the laptop takes the tablet's file", &all, 120, || {
        (read(&l_mem.join("a.md"))? == made_apart).then_some(())
    });
    let appended = format!("{made_apart}the laptop's line\n");
    std::fs::write(l_mem.join("a.md"), &appended).unwrap();
    wait_for("the tablet takes the laptop's line", &all, 120, || {
        (read(&t_mem.join("a.md"))? == appended).then_some(())
    });
    let said = wait_for("the tablet's message is sent", &all, 120, || {
        let said = msg_given(
            &tablet,
            &t_plan,
            &["send", "--to", "lab"],
            b"from the tablet, made apart\n",
        );
        let refused = String::from_utf8_lossy(&said.stderr).into_owned();
        match said.status.success() {
            true => Some(said),
            false if refused.contains("has not yet read its own messages back") => None,
            false if refused.contains("No device of yours syncs") => None,
            false => panic!("the tablet's send was refused: {refused}"),
        }
    });
    let sent = String::from_utf8_lossy(&said.stdout).into_owned();
    let id = sent
        .strip_prefix("Sent ")
        .and_then(|rest| rest.split_whitespace().next())
        .unwrap_or_else(|| panic!("{sent}"))
        .to_string();
    wait_for("the laptop's agent is shown the message", &all, 120, || {
        let said = msg_in(&laptop, &l_notes, &["summary"]);
        String::from_utf8_lossy(&said.stdout)
            .contains(&id)
            .then_some(())
    });

    // (j) The tablet adds a key of the test's own under the laptop's
    // change 3, and that key writes x.md; the laptop takes both.
    let added = NodeIdentity::generate().unwrap();
    tablet.stop();
    writes_a_record_adding(&tablet, &added.public_key(), "added late");
    tablet.start();
    let all = [&relay_a, &relay_b, &laptop, &desktop, &tablet, &phone];
    wait_for("the tablet is healthy", &all, 30, || healthy(&tablet));
    let by_added = a_new_file(&added, &own, 3, "x.md", &format!("{}\n", LATE[3]));
    // Pushed once: once the record makes the key count, the laptop reads
    // the channel at its relays again from the start, and takes it.
    pushes(&relay_a, std::slice::from_ref(&by_added));
    wait_for("the laptop takes the key's file", &all, 180, || {
        read(&l_mem.join("x.md"))?.contains(LATE[3]).then_some(())
    });

    // The laptop is set up with relay B too, and moves.
    laptop.stop();
    laptop.add_relay(&format!("127.0.0.1:{}", relay_b.p2p), None);
    laptop.start();
    let all = [&relay_a, &relay_b, &laptop, &desktop, &tablet, &phone];
    wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
    wait_for("the laptop follows the desktop's change", &all, 180, || {
        (person_of(&laptop)["latest"].as_str() == Some(removal.as_str())).then_some(())
    });
    assert_eq!(applied_secret_of(&laptop), moved_to);
    let tablet_key = key_bytes(&tablet);
    let marks = (
        last_taken_from(&laptop, &tablet_key),
        last_taken_from(&desktop, &tablet_key),
    );

    // The laptop's folder goes back.
    wait_for("the laptop's folder goes back", &all, 120, || {
        let back = read(&l_mem.join("h.md"))?.as_str() == "h one\n"
            && read(&l_mem.join("a.md")).is_none()
            && read(&l_mem.join("i.md")).is_none()
            && read(&l_mem.join("x.md")).is_none();
        back.then_some(())
    });
    // (a) In its local history, and the status says so.
    let history = laptop.cli(&["history", "lab"]);
    assert!(
        history.contains("put aside at a change of your devices"),
        "(a): {history}"
    );
    assert!(
        history.contains("a.md") && history.contains("h.md"),
        "(a): {history}"
    );
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("put aside when you removed a device"),
        "(a): {status}"
    );
    // (h), (i), (a), (j): the laptop's folder holds none of it.
    for text in folder_texts(&l_mem) {
        for late in LATE {
            assert!(!text.contains(late), "the laptop's folder: {text}");
        }
    }

    // Some passes and cycles, for what the laptop sends after the move.
    std::fs::write(l_mem.join("after.md"), "written after the move\n").unwrap();
    wait_for("the desktop has the file written after", &all, 180, || {
        (read(&d_mem.join("after.md"))?.as_str() == "written after the move\n").then_some(())
    });

    // (b), (h), (i), (j): no channel of the desktop's change 3, at either
    // relay, holds any of it, whoever signed it; (c) nor the desktop's
    // folder, conflict files among them.
    for relay in [&relay_a, &relay_b] {
        for text in texts_held(relay, &moved_to) {
            for late in LATE {
                assert!(!text.contains(late), "a relay: {text}");
            }
        }
    }
    for text in folder_texts(&d_mem) {
        for late in LATE {
            assert!(!text.contains(late), "(c) the desktop's folder: {text}");
        }
    }

    // (d) The message is shown by `msg log` alone.
    let summary = msg_in(&laptop, &l_notes, &["summary"]);
    assert!(
        !String::from_utf8_lossy(&summary.stdout).contains(&id),
        "(d): {}",
        String::from_utf8_lossy(&summary.stdout)
    );
    let read_it = msg_in(&laptop, &l_notes, &["read", &id]);
    assert!(!read_it.status.success(), "(d)");
    assert!(
        String::from_utf8_lossy(&read_it.stderr).contains("no longer one of yours"),
        "(d): {}",
        String::from_utf8_lossy(&read_it.stderr)
    );
    let logged = msg_in(&laptop, &l_notes, &["log"]);
    let printed = String::from_utf8_lossy(&logged.stdout).into_owned();
    assert!(printed.contains(&format!("Message {id}")), "(d): {printed}");
    assert!(
        printed.contains("From a device that is no longer one of yours."),
        "(d): {printed}"
    );

    // (k) The key the tablet added is kept as removed, and the next change
    // made here is to list it as removed (rule 20).
    let removed: Vec<[u8; 32]> = {
        let db = store_of(&laptop);
        let mut stmt = db.prepare("SELECT key FROM person_removed_keys").unwrap();
        stmt.query_map([], |row| row.get(0))
            .unwrap()
            .collect::<Result<_, _>>()
            .unwrap()
    };
    assert!(removed.contains(&added.public_key()), "(k)");
    let prepared = laptop.post("/api/v1/change/prepare", serde_json::json!({}));
    let added_key = cordelia_crypto::bech32::encode_public_key(&added.public_key()).unwrap();
    assert!(
        prepared["removed"].as_array().is_some_and(|keys| keys
            .iter()
            .any(|key| key.as_str() == Some(added_key.as_str()))),
        "(k): {prepared}"
    );

    // After the laptop knows: a client with the tablet's key writes in every
    // channel the tablet holds, and sends a message in each messages
    // channel it holds: a message of the ring, at a live number (the review
    // of the whole build, its M2), whose ID (g) looks for.
    use cordelia_crypto::message::{self, Message, To};
    let late_message = Message {
        asks: false,
        sent: std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs(),
        nonce: [0x5a; 16],
        thread: [0; 16],
        answers: [0; 16],
        from: "plan".into(),
        to: To::All,
        link: None,
        body: "the tablet, after the laptop knew".into(),
    }
    .to_value(|_| true)
    .unwrap();
    let late_id = hex::encode(message::message_id(&tablet_key, &late_message));
    // Number 2: above every number of the tablet's a device holds less the
    // ring, so live at each.
    let late_number = 2;
    let late_name = message::message_name(&tablet_key, late_number).unwrap();
    let late_rev = message::message_rev(late_number).unwrap();
    // It is a message as every reader takes one: in the tablet's ring.
    assert!(matches!(
        message::take(
            &late_name,
            &tablet_key,
            late_rev,
            &Value::Other(late_message.clone()),
            |_| true
        ),
        Ok(message::Taken::Message { number: 2, .. })
    ));
    let mut late = Vec::new();
    for secret in secrets_of(&tablet) {
        let number = 3;
        late.push(a_new_file(
            &tablet_id,
            &secret,
            number,
            "late.md",
            "the tablet, after the laptop knew\n",
        ));
        let inside = Inside {
            name: "late/word".into(),
            value: Value::Text("the tablet, after the laptop knew".into()),
            chain: Some(Vec::new()),
        };
        let rev = cordelia_core::revision::next_under(None, number).unwrap();
        let personal = derive::personal_secret(&secret).unwrap();
        late.push(Entry::seal(&personal, &tablet_id, rev, &inside).unwrap());
        let messages = derive::messages_secret(&secret).unwrap();
        let inside = message::inside(late_name.clone(), late_message.clone());
        late.push(Entry::seal(&messages, &tablet_id, late_rev, &inside).unwrap());
    }
    pushes(&relay_a, &late);
    pushes(&relay_b, &late);
    std::thread::sleep(Duration::from_secs(30));
    // (e)
    assert_eq!(
        last_taken_from(&laptop, &tablet_key),
        marks.0,
        "(e) the laptop"
    );
    assert_eq!(
        last_taken_from(&desktop, &tablet_key),
        marks.1,
        "(e) the desktop"
    );
    // (f)
    for mem in [&l_mem, &d_mem] {
        for text in folder_texts(mem) {
            assert!(!text.contains("after the laptop knew"), "(f): {text}");
        }
    }
    // (g) Neither shows the message, by its ID, in any command: not even
    // `msg log`, which shows what a device held of a removed key's before
    // it knew, since this was sent after.
    let shown_id = &late_id[..8];
    for (n, notes) in [(&laptop, &l_notes), (&desktop, &d_notes)] {
        for args in [&["summary"][..], &["log"][..]] {
            let said = msg_in(n, notes, args);
            let said = String::from_utf8_lossy(&said.stdout).into_owned();
            assert!(!said.contains(shown_id), "(g) {args:?}: {said}");
            assert!(
                !said.contains("after the laptop knew"),
                "(g) {args:?}: {said}"
            );
        }
        let read_it = msg_in(n, notes, &["read", &late_id]);
        assert!(!read_it.status.success(), "(g) read");
    }
    let _ = p_notes;
}

/// Leave `node`'s database, which is stopped, as schema step 22 left a
/// device in a fork (decision 2026-10-24 (removal), rule 12): its state
/// `fork`, the mark that it is to judge what it kept, and no time of any
/// change. The step is in alpha.19's baseline, and alpha.19 judged at its
/// first start; a device that it had not judged is judged at its next
/// start on this version.
fn as_a_fork_to_judge(node: &Node) {
    let conn = rusqlite::Connection::open(node.data_dir().join("cordelia.db")).unwrap();
    conn.execute_batch(
        "UPDATE person SET state = 'fork';
         DELETE FROM person_change_times;
         INSERT INTO node_meta (key, value) VALUES ('person.judge_kept', '1');",
    )
    .unwrap();
}

/// A device marked to judge the change entries it kept judges them when
/// it starts (decision 2026-10-24 (removal), rule 12; decision 2026-11-10
/// (older kind), rule 9): the node calls `person::judge_kept` at every
/// start that is not held. The laptop and the desktop each make a change
/// while the relay is out of reach; neither removes a device, so each is
/// clear. The one that sees both is stopped, and its database is put in a
/// fork, marked to judge. Started again, the device judges the entry it
/// kept apart by rule 8: the change it follows is clear, so it goes on,
/// with the other set aside (rule 11). The time of each change it keeps
/// is noted, the mark is gone, and a second start judges nothing again.
#[test]
fn a_device_in_a_fork_judges_what_it_kept_when_it_starts() {
    let mut relay = relay_started();
    let mut laptop = device_started("laptop", &relay);
    let mut desktop = device_started("desktop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    let mut at = renews(&laptop, &["stays"], &words);
    at.says("The change is made (change 2).");
    drop(at);
    has_applied(&desktop, 2, &[&relay, &laptop, &desktop]);

    // Each makes a change while the relay is out of reach.
    relay.stop();
    for device in [&laptop, &desktop] {
        let mut at = renews(device, &[], &words);
        at.says("The change is made (change 3).");
        drop(at);
    }
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    let sets_aside = |device: &Node| {
        person_of(device)["set_aside"]
            .as_array()
            .is_some_and(|heads| !heads.is_empty())
    };
    wait_for(
        "one device sees both changes",
        &[&relay, &laptop, &desktop],
        180,
        || (sets_aside(&laptop) || sets_aside(&desktop)).then_some(()),
    );
    let forked = match sets_aside(&laptop) {
        true => &mut laptop,
        false => &mut desktop,
    };
    let kept_before = person_of(forked);
    assert_eq!(kept_before["state"], "applied");

    // In a fork, marked to judge.
    forked.stop();
    as_a_fork_to_judge(forked);
    forked.start();
    wait_for("the device answers again", &[&relay], 60, || {
        answers(forked)
    });

    // It judged the entry it kept apart, and goes on.
    let seen = person_of(forked);
    assert_eq!(seen["state"], "applied", "{seen}");
    assert_eq!(seen["cannot_go_on"], serde_json::Value::Null, "{seen}");
    assert_eq!(seen["latest"], kept_before["latest"]);
    let heads = seen["set_aside"].as_array().unwrap();
    assert_eq!(heads.len(), 1);
    assert_eq!(heads[0]["number"], 3);
    assert_eq!(heads[0]["clear"], true);
    let log = std::fs::read_to_string(forked.log()).unwrap();
    assert!(
        log.contains("the change kept apart is judged by what this device knows of removals"),
        "{}",
        forked.log_tail()
    );
    let db = rusqlite::Connection::open_with_flags(
        forked.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    db.busy_timeout(Duration::from_secs(10)).unwrap();
    let marked: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM node_meta WHERE key = 'person.judge_kept'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(marked, 0);
    let times: i64 = db
        .query_row(
            "SELECT COUNT(*) FROM person_change_times WHERE made_at IS NOT NULL",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert!(times >= 2, "{times}");
    drop(db);

    // A second start judges nothing again.
    forked.stop();
    forked.start();
    wait_for("the device answers again", &[&relay], 60, || {
        answers(forked)
    });
    // (The harness begins a node's log afresh at each start.)
    let log = std::fs::read_to_string(forked.log()).unwrap();
    assert!(
        !log.contains("the change kept apart is judged"),
        "{}",
        forked.log_tail()
    );
    assert_eq!(person_of(forked)["state"], "applied");
    assert_eq!(
        person_of(forked)["set_aside"].as_array().map(Vec::len),
        Some(1)
    );
}
