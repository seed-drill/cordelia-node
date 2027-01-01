//! Memory syncing between a person's devices, in channels from the
//! person's secret (decision 2026-10-04 §5.2, §6, §7, §10): real
//! processes, set up with the commands a person types, with a relay of
//! the test's own on this machine.

mod common;

use std::path::{Path, PathBuf};

use common::*;
use serde_json::{Value, json};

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
/// Returns what `map` said.
fn syncs_notes_as_lab(n: &Node, notes: &Path) -> String {
    let out = n.cli(&["sync", "claude", "--dir", &path(&n.home().join(".claude"))]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    let out = n.cli(&["sync", "map", &path(notes), "lab"]);
    assert!(out.contains("Mapped ~/notes to lab."), "{out}");
    out
}

/// The files of a memory folder, by name, with their texts: hidden files
/// are none of them.
fn files(memory: &Path) -> Vec<(String, String)> {
    let mut all: Vec<(String, String)> = std::fs::read_dir(memory)
        .into_iter()
        .flatten()
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            let text = std::fs::read_to_string(entry.path()).ok()?;
            (!name.starts_with('.')).then_some((name, text))
        })
        .collect();
    all.sort();
    all
}

/// The conflict files of a memory folder, by name.
fn conflict_files(memory: &Path) -> Vec<String> {
    files(memory)
        .into_iter()
        .map(|(name, _)| name)
        .filter(|name| name.contains(".conflict-"))
        .collect()
}

/// What `n` holds under the name `lab`, by key: each key's revision, and
/// its text (`None` for a key that is deleted).
fn held(n: &Node) -> Vec<(String, u64, Option<String>)> {
    let answer = n.post("/api/v1/channels/entries", json!({ "channel": "lab" }));
    answer["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap_or_default().to_string(),
                entry["rev"].as_u64().unwrap_or(0),
                entry["content"].as_str().map(str::to_string),
            )
        })
        .collect()
}

fn state(n: &Node) -> Value {
    serde_json::from_str(&n.cli(&["status", "--json"])).unwrap()
}

/// Whether `n` has sent every name it holds to the relays it reaches,
/// and each of them holds the change it keeps.
fn has_sent_everything(n: &Node) -> Option<()> {
    let seen = person_of(n);
    let relays = seen["relays"].as_array()?;
    let sent = seen["names"]["to_go"].as_array()?.is_empty()
        && seen["waiting"]
            .as_array()?
            .iter()
            .all(|relay| relay["waits"] == 0);
    (!relays.is_empty() && relays.iter().all(|relay| relay["holds_latest"] == true) && sent)
        .then_some(())
}

/// Whether `n` has sent to `relay` all that waits there, and no name is
/// still to go at the relays it reaches. It must list `relay` among
/// the relays it is connected to. Just after a connection is made it
/// lists none until its next tick, and nothing waits at none of them.
fn has_sent_everything_to(n: &Node, relay: &Node) -> Option<()> {
    let address = format!("127.0.0.1:{}", relay.p2p);
    let seen = person_of(n);
    let waiting = seen["waiting"].as_array()?;
    let there = waiting.iter().find(|at| at["relay"] == address.as_str())?;
    (there["waits"] == 0 && seen["names"]["to_go"].as_array()?.is_empty()).then_some(())
}

/// A person's memory, end to end (decision 2026-10-04 §5.2, §6, §10):
///
/// - a device that follows no recovery phrase publishes nothing, and
///   says so: what is in its folders stays on the machine;
/// - `cordelia phrase` on it, and its folders are published;
/// - a second device is added with the two commands, and its folder
///   meets the name's channel as on any first sync, in each of the four
///   ways: a file with the same text on both is agreed, with nothing
///   kept; a file that differs takes the channel's text, and this
///   device's is kept beside it; a file only here is published; and the
///   index is merged;
/// - an edit on one then reaches the other, and so does a delete.
#[test]
fn a_phrase_is_made_its_folders_are_published_and_a_second_devices_folders_meet_them() {
    let relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];

    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    for (name, text) in [
        ("same.md", "the same on both\n"),
        ("differs.md", "as the desktop has it\n"),
        ("only_a.md", "only on the desktop\n"),
        ("MEMORY.md", "- [same](same.md)\n- [a](only_a.md)\n"),
    ] {
        std::fs::write(a_mem.join(name), text).unwrap();
    }
    for (name, text) in [
        ("same.md", "the same on both\n"),
        ("differs.md", "as the laptop has it\n"),
        ("only_b.md", "only on the laptop\n"),
        ("MEMORY.md", "- [same](same.md)\n- [b](only_b.md)\n"),
    ] {
        std::fs::write(b_mem.join(name), text).unwrap();
    }

    // Before there is a phrase: sync can be turned on and a folder
    // mapped, and nothing is published. `map` says so, and the status
    // says why.
    let mapped = syncs_notes_as_lab(&a, &a_notes);
    assert!(
        mapped.contains("Nothing is sent from this device: no recovery phrase yet"),
        "{mapped}"
    );
    let said = wait_for("a says that nothing is sent", &all, 60, || {
        let out = a.cli(&["sync", "status"]);
        out.contains("Nothing is sent from this device")
            .then_some(out)
    });
    assert!(said.contains("no recovery phrase yet"), "{said}");
    assert!(said.contains("stays on this machine"), "{said}");
    // With no phrase the state asks for the person: nothing that the
    // device holds syncs until one is made (decision 2026-10-04 §10.1).
    let s = state(&a);
    assert_eq!(s["state"], "attention", "{s}");
    assert_eq!(
        s["summary"], "memory stays here because this device has no recovery phrase yet",
        "{s}"
    );
    // It holds no name, and its local API publishes nothing either.
    assert!(
        person_of(&a)["names"]["sent"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert_eq!(files(&a_mem).len(), 4);

    // The phrase is made: the device's folders are published.
    let words = makes_a_phrase(&a, "desktop");
    assert_eq!(words.split_whitespace().count(), 12);
    wait_for("a has published its folder", &all, 90, || {
        (held(&a).len() == 4).then_some(())
    });
    wait_for("a has sent what it holds", &all, 90, || {
        has_sent_everything(&a)
    });
    let published = held(&a);
    assert!(
        published
            .iter()
            .all(|(_, rev, text)| *rev == 1 && text.is_some()),
        "{published:?}"
    );
    assert!(conflict_files(&a_mem).is_empty());

    // The second device maps the same name before it is added: nothing
    // of it is published. Then it is added, with the two commands.
    syncs_notes_as_lab(&b, &b_notes);
    adds(&a, &b, "laptop");
    has_applied(&b, 1, &all);

    // Its folder meets the channel as on any first sync.
    wait_for("the two folders hold the same files", &all, 120, || {
        let (on_a, on_b) = (files(&a_mem), files(&b_mem));
        (on_a.len() == 6 && on_a == on_b).then_some(())
    });
    let on_b = files(&b_mem);
    let text_of = |name: &str| {
        on_b.iter()
            .find(|(file, _)| file == name)
            .map(|(_, text)| text.as_str())
    };
    // The same on both: agreed.
    assert_eq!(text_of("same.md"), Some("the same on both\n"));
    // It differs: the file takes the channel's, and this device's text
    // is kept beside it, in one copy, which every device then has.
    assert_eq!(text_of("differs.md"), Some("as the desktop has it\n"));
    let copies = conflict_files(&b_mem);
    assert_eq!(copies.len(), 1, "{copies:?}");
    assert!(copies[0].starts_with("differs.conflict-"), "{copies:?}");
    assert_eq!(text_of(&copies[0]), Some("as the laptop has it\n"));
    // Only here: published.
    assert_eq!(
        read(&a_mem.join("only_b.md")).as_deref(),
        Some("only on the laptop\n")
    );
    assert_eq!(text_of("only_a.md"), Some("only on the desktop\n"));
    // The index: merged.
    let index = text_of("MEMORY.md").unwrap();
    for line in ["- [same](same.md)", "- [a](only_a.md)", "- [b](only_b.md)"] {
        assert_eq!(index.lines().filter(|l| *l == line).count(), 1, "{index}");
    }
    // Nothing that both held the same was published a second time: the
    // file that was the same on both is still the first version of it.
    let same = held(&b).into_iter().find(|(key, _, _)| key == "same.md");
    assert_eq!(same.map(|(_, rev, _)| rev), Some(1));

    // An edit on one reaches the other, and nothing is kept beside it.
    std::fs::write(a_mem.join("same.md"), "edited on the desktop\n").unwrap();
    wait_for("the edit reaches b", &all, 90, || {
        (read(&b_mem.join("same.md")).as_deref() == Some("edited on the desktop\n")).then_some(())
    });
    // And one the other way.
    std::fs::write(b_mem.join("only_a.md"), "edited on the laptop\n").unwrap();
    wait_for("the edit reaches a", &all, 90, || {
        (read(&a_mem.join("only_a.md")).as_deref() == Some("edited on the laptop\n")).then_some(())
    });
    assert_eq!(conflict_files(&a_mem), copies);
    assert_eq!(conflict_files(&b_mem), copies);

    // A delete on one removes the file on the other.
    std::fs::remove_file(b_mem.join("only_b.md")).unwrap();
    wait_for("the delete reaches a", &all, 90, || {
        (!a_mem.join("only_b.md").exists()).then_some(())
    });
    wait_for(
        "the two folders hold the same files again",
        &all,
        90,
        || (files(&a_mem) == files(&b_mem)).then_some(()),
    );
    assert_eq!(files(&a_mem).len(), 5);

    // The status is of a device that syncs, and has one thing for the
    // person: the copy that was kept, to merge.
    for n in [&a, &b] {
        wait_for("the device says what it has to merge", &all, 90, || {
            let s = state(n);
            (s["summary"] == "memory: 1 conflict").then_some(())
        });
    }
    // With the copy merged away on one device, both are synced. Each
    // still tells of the device that was added, which nobody has
    // cleared: that is amber, and says so (decision 2026-10-04 §10.1).
    std::fs::remove_file(a_mem.join(&copies[0])).unwrap();
    let b_named = named_in_a_line(&b, "laptop");
    for (n, added) in [(&a, Some(b_named.as_str())), (&b, None)] {
        wait_for("the device is synced", &all, 90, || {
            let s = state(n);
            (s["state"] == "synced" && s["level"] == "amber").then_some(())
        });
        assert_eq!(state(n)["summary"], added_says(added));
        clears_what_it_tells(n);
        let s = state(n);
        assert!(s["level"].is_null(), "{s}");
        assert_eq!(s["summary"], "memory synced", "{s}");
    }
    assert_eq!(files(&a_mem), files(&b_mem));
    assert_eq!(files(&a_mem).len(), 4);
}

/// While a new device reads a folder for the first time, `cordelia status`
/// says how many files came so far, before what is to send, and says nothing
/// that sounds as if the memory were all here (#489). `cordelia sync status`
/// says how long it takes, and the menu's first row says the line.
///
/// The laptop is added at a relay. Then it has two stand-ins for relays in the
/// place of that one. The first holds the read half way: it gives one file a
/// second, and never says that there are no more. The second answers no push,
/// so what the first gave waits to go there.
#[test]
fn a_first_read_held_half_way_says_how_far_it_is() {
    const FILES: usize = 40;
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (slow, mute) = rt.block_on(async { (stand_in_relay(), stand_in_relay()) });
    let relay = relay_started();
    let desktop = device_started("desktop", &relay);
    let mut laptop = device_started("laptop", &relay);
    let (there, memory_there) = notes_of(&desktop);
    for n in 0..FILES {
        let text = format!("the file {n}\n");
        std::fs::write(memory_there.join(format!("{n}.md")), text).unwrap();
    }
    makes_a_phrase(&desktop, "desktop");
    syncs_notes_as_lab(&desktop, &there);
    let (_, accepted) = adds(&desktop, &laptop, "laptop");
    assert!(accepted.contains("his device joined"), "{accepted}");
    has_applied(&laptop, 1, &[&relay, &desktop, &laptop]);
    // That it was added is amber until then, and takes the line.
    clears_what_it_tells(&laptop);
    wait_for("the desktop holds its files", &[&desktop], 90, || {
        (held(&desktop).len() == FILES).then_some(())
    });

    let db = rusqlite::Connection::open_with_flags(
        desktop.data_dir().join("cordelia.db"),
        rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
    )
    .unwrap();
    let lab = cordelia_storage::person::channel_of_name(&db, "lab");
    let lab = lab.unwrap().unwrap();
    let entries = cordelia_storage::entries::channel_stored(&db, &lab).unwrap();
    let entries: Vec<_> = entries.into_iter().map(|held| held.entry).collect();
    slow.serves(lab, &entries);
    slow.script.lock().unwrap().stalls = Some(std::time::Duration::from_secs(1));
    mute.script.lock().unwrap().says_nothing_of = usize::MAX;
    laptop.stop();
    let config = std::fs::read_to_string(laptop.config()).unwrap();
    let at = |port: u16| format!("\"127.0.0.1:{port}\"");
    assert!(config.contains(&at(relay.p2p)), "{config}");
    let config = config.replace(&at(relay.p2p), &at(slow.port));
    std::fs::write(laptop.config(), config).unwrap();
    laptop.add_relay(&format!("127.0.0.1:{}", mute.port), None);
    laptop.start();
    wait_for("the laptop is healthy", &[&laptop], 30, || healthy(&laptop));
    let (here, memory_here) = notes_of(&laptop);
    syncs_notes_as_lab(&laptop, &here);

    // How many files the line says came so far, where it says it.
    let files_so_far = |status: &str| -> Option<usize> {
        let line = status.lines().find(|line| line.contains("Memory:"))?;
        let says = line.split_once("1 folder to fetch, ")?.1;
        let (files, rest) = says.split_once(' ')?;
        assert!(["file so far", "files so far"].contains(&rest), "{line}");
        files.parse().ok()
    };
    let mut before = 0;
    for _ in 0..2 {
        let (files, status) = wait_for("the line says how far it is", &[&laptop], 60, || {
            let status = laptop.cli(&["status"]);
            let files = files_so_far(&status).filter(|files| *files > before)?;
            Some((files, status))
        });
        assert!(files <= FILES, "{status}");
        assert!(status.contains(": this device joined\n"), "{status}");
        assert!(!status.contains("up to date"), "{status}");
        before = files;
    }
    // Something waits to go to the other relay, and the line says what is to
    // fetch.
    let s = wait_for("something is to send", &[&laptop], 30, || {
        let s = state(&laptop);
        (s["outbox_waiting"].as_u64() > Some(0)).then_some(s)
    });
    let summary = s["summary"].as_str().unwrap().to_string();
    assert!(summary.starts_with("memory: 1 folder to fetch, "), "{s}");
    assert_eq!(s["state"], "syncing", "{s}");
    let menu: Value = serde_json::from_str(&laptop.cli(&["menu", "--json"])).unwrap();
    let title = menu["rows"][0]["title"].as_str().unwrap();
    assert!(title.starts_with("Memory: 1 folder to fetch, "), "{menu}");
    let said = laptop.cli(&["sync", "status"]);
    // The folder's row says it too: a notice can have the line.
    let row = said.lines().find(|line| line.contains("waits for its"));
    let row = row.expect("the folder's row");
    assert!(
        row.contains("waits for its channel from a relay, ") && row.contains(" so far"),
        "{said}"
    );
    const TAKES: &str = "\n  It takes about a minute to fetch 2 MB of memory. A folder gets its \
                         files when all of them are here.\n";
    assert!(said.contains(TAKES), "{said}");
    let said = laptop.cli(&["devices"]);
    assert!(said.contains(": received: this device joined\n"), "{said}");
    // None of it is in the folder before the whole channel was read.
    assert!(files(&memory_here).is_empty());

    slow.script.lock().unwrap().stalls = None;
    mute.script.lock().unwrap().says_nothing_of = 0;
    wait_for("the files are in the folder", &[&laptop], 120, || {
        (files(&memory_here) == files(&memory_there)).then_some(())
    });
    wait_for(
        "the line says that memory is synced",
        &[&laptop],
        90,
        || (state(&laptop)["summary"] == "memory synced").then_some(()),
    );
    assert!(!laptop.cli(&["sync", "status"]).contains("It takes about"));
}

/// Three devices of one person, each syncing its folder `notes` under
/// the name `lab`, with the files of `texts` on the first: the first
/// makes the phrase and adds the two others. It comes back once the
/// three folders hold the same files. Returns the twelve words.
fn three_that_sync(
    nodes: [&Node; 3],
    memories: [&Path; 3],
    notes: [&Path; 3],
    texts: &[(&str, &str)],
    all: &[&Node],
) -> String {
    for (name, text) in texts {
        std::fs::write(memories[0].join(name), text).unwrap();
    }
    for (n, notes) in nodes.iter().zip(notes) {
        syncs_notes_as_lab(n, notes);
    }
    let words = makes_a_phrase(nodes[0], "desktop");
    adds(nodes[0], nodes[1], "laptop");
    adds(nodes[0], nodes[2], "tablet");
    for n in &nodes[1..] {
        has_applied(n, 1, all);
    }
    wait_for("the three folders hold the same files", all, 150, || {
        let first = files(memories[0]);
        (first.len() == texts.len() && memories.iter().all(|memory| files(memory) == first))
            .then_some(())
    });
    words
}

/// A removal (decision 2026-10-04 §7.1 to §7.4). What the removed device
/// wrote, and the others had taken, stays as it was on each of them:
/// every file is as it was. The removed device's later edit reaches
/// nobody, and nothing that the others write reaches it. The others go
/// on syncing. The command that made the change stays until every relay
/// holds it and the device has sent what it carried, by name, and
/// `cordelia devices` says of the device that remains that it has
/// applied the change and sent what it held.
#[test]
fn a_removed_devices_later_edit_reaches_nobody_and_the_others_go_on_syncing() {
    let relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let c = device_started("c", &relay);
    let all = [&relay, &a, &b, &c];
    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    let (c_notes, c_mem) = notes_of(&c);
    let words = three_that_sync(
        [&a, &b, &c],
        [&a_mem, &b_mem, &c_mem],
        [&a_notes, &b_notes, &c_notes],
        &[
            ("first.md", "the first, as the desktop wrote it\n"),
            ("second.md", "the second, as the desktop wrote it\n"),
            ("MEMORY.md", "- [first](first.md)\n- [second](second.md)\n"),
        ],
        &all,
    );

    // The tablet writes, and the others take it, before it is removed.
    let by_the_tablet = "the first, as the tablet wrote it before it was removed\n";
    std::fs::write(c_mem.join("first.md"), by_the_tablet).unwrap();
    for memory in [&a_mem, &b_mem] {
        wait_for("the tablet's edit reaches the others", &all, 90, || {
            (read(&memory.join("first.md")).as_deref() == Some(by_the_tablet)).then_some(())
        });
    }
    let before = files(&a_mem);
    assert_eq!(files(&b_mem), before);

    // The desktop removes the tablet, with the phrase. Of the laptop,
    // which was added since the phrase was made, it is asked whether it
    // stays.
    let mut at = removes(&a, &key_of(&c), &["stays"], &words);
    at.says("The change is made (change 2)");
    has_applied(&b, 2, &all);
    wait_for("the tablet hears that it was removed", &all, 90, || {
        (person_of(&c)["state"] == "removed").then_some(())
    });
    // The command stays until every relay holds the change and this
    // device has sent what it carried, and says so by name.
    let said = at.done();
    assert!(said.contains("1 name sent"), "{said}");
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    wait_for(
        "the laptop is said to have sent what it held",
        &all,
        120,
        || {
            let listed = a.cli(&["devices"]);
            listed.contains("is up to date").then_some(())
        },
    );

    // The tablet's edit reached the others within ten minutes of the
    // removal, after its cut time (decision 2026-10-24 (removal), rules 2
    // and 7: the stated cost of the margin): at the carry each leaves it
    // out, and the file goes back to the version before it, the edit in
    // local history alone. Nothing is kept beside the file.
    let put_back: Vec<(String, String)> = before
        .iter()
        .map(|(file, text)| {
            if file == "first.md" {
                (
                    file.clone(),
                    "the first, as the desktop wrote it\n".to_string(),
                )
            } else {
                (file.clone(), text.clone())
            }
        })
        .collect();
    for memory in [&a_mem, &b_mem] {
        wait_for("the tablet's edit is put back", &all, 90, || {
            (files(memory) == put_back).then_some(())
        });
        assert!(conflict_files(memory).is_empty());
    }
    let history = a.cli(&["history", "lab"]);
    assert!(
        history.contains("put aside at a change of your devices"),
        "{history}"
    );
    let before = put_back;

    // The removed device edits a file, and writes a new one.
    std::fs::write(
        c_mem.join("second.md"),
        "written on the tablet after it was removed\n",
    )
    .unwrap();
    std::fs::write(
        c_mem.join("late.md"),
        "new on the tablet after it was removed\n",
    )
    .unwrap();

    // The others go on syncing, in both directions.
    let by_the_desktop = "the first, as the desktop wrote it after the removal\n";
    std::fs::write(a_mem.join("first.md"), by_the_desktop).unwrap();
    wait_for("the desktop's edit reaches the laptop", &all, 90, || {
        (read(&b_mem.join("first.md")).as_deref() == Some(by_the_desktop)).then_some(())
    });
    std::fs::write(
        b_mem.join("new.md"),
        "new on the laptop after the removal\n",
    )
    .unwrap();
    wait_for(
        "the laptop's new file reaches the desktop",
        &all,
        90,
        || a_mem.join("new.md").exists().then_some(()),
    );
    wait_for("the two folders hold the same files", &all, 90, || {
        (files(&a_mem) == files(&b_mem)).then_some(())
    });

    // In all that time, what the removed device wrote since reached
    // nobody: each other file is as it was, and nothing is beside one.
    let after = files(&a_mem);
    let text_of = |name: &str| after.iter().find(|(file, _)| file == name).cloned();
    assert_eq!(
        text_of("second.md").map(|(_, text)| text).as_deref(),
        Some("the second, as the desktop wrote it\n")
    );
    assert_eq!(text_of("late.md"), None);
    assert!(conflict_files(&a_mem).is_empty() && conflict_files(&b_mem).is_empty());
    assert_eq!(after.len(), before.len() + 1);
    // And nothing that the others wrote since reached it: it reads
    // nothing in the channels they moved to.
    assert_eq!(
        read(&c_mem.join("first.md")).as_deref(),
        Some(by_the_tablet)
    );
    assert!(!c_mem.join("new.md").exists());
    // Its own files are as it left them: nothing of it is removed.
    assert!(c_mem.join("late.md").exists());
}

/// An edit made on a device after another device made a change, and
/// before this one heard of it (decision 2026-10-04 §7.3, §7.4): the
/// device carries the edit when it applies the change, as an edit of the
/// version it was made on. The other device takes it as that: one
/// revision above the version it carried, with nothing kept beside the
/// file on either.
#[test]
fn an_edit_made_before_a_device_heard_of_a_change_arrives_as_an_edit_of_the_carried_version() {
    let relay = relay_started();
    let a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    std::fs::write(a_mem.join("notes.md"), "as both had it\n").unwrap();
    syncs_notes_as_lab(&a, &a_notes);
    syncs_notes_as_lab(&b, &b_notes);
    let words = makes_a_phrase(&a, "desktop");
    adds(&a, &b, "laptop");
    has_applied(&b, 1, &[&relay, &a, &b]);
    wait_for(
        "the file reaches the laptop",
        &[&relay, &a, &b],
        120,
        || (read(&b_mem.join("notes.md")).as_deref() == Some("as both had it\n")).then_some(()),
    );
    wait_for(
        "the laptop has sent what it holds",
        &[&relay, &a, &b],
        90,
        || has_sent_everything(&b),
    );
    let rev_of = |n: &Node| {
        let held = held(n);
        let notes = held.iter().find(|(key, _, _)| key == "notes.md");
        notes.map(|(_, rev, text)| (*rev, text.clone()))
    };
    assert_eq!(rev_of(&a), Some((1, Some("as both had it\n".to_string()))));

    // The laptop is off while the desktop makes a change: a renewal, in
    // which the laptop stays.
    b.stop();
    let mut at = renews(&a, &["stays"], &words);
    at.says("The change is made (change 2)");
    let said = at.done();
    assert!(
        said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    // The desktop has carried the version: it is the same, at its
    // revision.
    assert_eq!(rev_of(&a), Some((1, Some("as both had it\n".to_string()))));

    // The laptop, which has not heard, is edited, and then comes back.
    let edited = "edited on the laptop before it heard of the change\n";
    std::fs::write(b_mem.join("notes.md"), edited).unwrap();
    b.start();
    let all = [&relay, &a, &b];
    wait_for("the laptop is healthy", &all, 30, || healthy(&b));
    has_applied(&b, 2, &all);

    // The edit arrives on the desktop as an edit of the version it
    // carried: one revision above it, and nothing is kept beside the
    // file, there or on the laptop.
    wait_for("the edit reaches the desktop", &all, 120, || {
        (read(&a_mem.join("notes.md")).as_deref() == Some(edited)).then_some(())
    });
    assert_eq!(rev_of(&a), Some((2, Some(edited.to_string()))));
    assert_eq!(read(&b_mem.join("notes.md")).as_deref(), Some(edited));
    assert!(conflict_files(&a_mem).is_empty(), "{:?}", files(&a_mem));
    assert!(conflict_files(&b_mem).is_empty(), "{:?}", files(&b_mem));
    assert_eq!(files(&a_mem), files(&b_mem));
}

/// A relay of the test's own, under a name of its own, started.
fn relay_named(name: &'static str) -> Node {
    let mut relay = node(name, "relay", None);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    relay
}

/// A device that is set up with each of `relays`, started, and connected
/// to each of them.
fn device_at(name: &'static str, relays: &[&Node]) -> Node {
    let at: Vec<(String, Option<String>)> = relays
        .iter()
        .map(|relay| (format!("127.0.0.1:{}", relay.p2p), None))
        .collect();
    let mut device = node_with_relays(name, "personal", &at);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    connected_to_each(&device, relays.len());
    device
}

/// Wait until `device` is connected to each of the `relays` relays that
/// it is set up with.
fn connected_to_each(device: &Node, relays: usize) {
    wait_for("the device reaches its relays", &[device], 90, || {
        let set_up = relays_of(device);
        (set_up.len() == relays && set_up.iter().all(|relay| relay["state"] == "connected"))
            .then_some(())
    });
}

/// Whether the store of `relay` holds the change entry numbered `number`
/// of the phrase that `device` follows: the two databases are read
/// beside their nodes. The change entry is the one entry of the phrase's
/// channel, and its revision is the statement's number (decision
/// 2026-10-04 §4.6).
fn holds_the_change(relay: &Node, device: &Node, number: u64) -> bool {
    let beside = |node: &Node| {
        let conn = rusqlite::Connection::open_with_flags(
            node.data_dir().join("cordelia.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        conn
    };
    let channel: Vec<u8> = beside(device)
        .query_row("SELECT phrase_channel FROM person", [], |row| row.get(0))
        .unwrap();
    beside(relay)
        .query_row(
            "SELECT EXISTS(SELECT 1 FROM entries WHERE channel_id = ?1 AND rev = ?2)",
            rusqlite::params![channel, number as i64],
            |row| row.get(0),
        )
        .unwrap()
}

/// **A removal cut short straight after its transaction** (decision
/// 2026-10-04 §7.2, §8). A device is removed with no relay in reach, and
/// the node is killed as soon as the command says that the change is
/// made: nothing of it has been shown to a relay, and nothing that the
/// device carried has been sent.
///
/// The node is started again, and no command is run. It shows the change
/// entry to its relay, and sends what it carried: the relay holds the
/// change and the name's new channel, and the device says that it has
/// applied the change and sent what it held.
#[test]
fn a_removal_cut_short_after_its_transaction_is_shown_and_sent_when_the_node_starts_again() {
    let beside = |node: &Node| {
        let conn = rusqlite::Connection::open_with_flags(
            node.data_dir().join("cordelia.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        conn
    };
    let mut relay = relay_started();
    let mut a = device_started("a", &relay);
    let mut b = device_started("b", &relay);
    let words = pair(&a, &b, "laptop", &[&relay, &a, &b]).unwrap();
    let (notes, memory) = notes_of(&a);
    std::fs::write(memory.join("first.md"), "kept through the change\n").unwrap();
    syncs_notes_as_lab(&a, &notes);
    wait_for("a has sent its folder", &[&relay, &a], 90, || {
        (held(&a).len() == 1)
            .then_some(())
            .and(has_sent_everything(&a))
    });
    assert!(holds_the_change(&relay, &a, 1));
    let lab_before = cordelia_storage::person::channel_of_name(&beside(&a), "lab")
        .unwrap()
        .unwrap();
    let b_key = key_of(&b);
    b.stop();

    // No relay is in reach. The laptop is removed, and the node is
    // killed as soon as the change is made.
    relay.stop();
    let mut at = removes(&a, &b_key, &[], &words);
    at.says("The change is made (change 2)");
    a.crash();
    drop(at);

    // The relay comes back: it holds the change from before, and
    // nothing of the new one.
    relay.start();
    wait_for("relay healthy again", &[&relay], 30, || healthy(&relay));
    assert!(!holds_the_change(&relay, &a, 2));

    // The node is started again. Nothing is run but what asks how the
    // device stands.
    a.start();
    wait_for("device healthy again", &[&a], 30, || healthy(&a));
    wait_for("the relay holds the change", &[&relay, &a], 120, || {
        holds_the_change(&relay, &a, 2).then_some(())
    });
    wait_for(
        "the device has sent what it carried",
        &[&relay, &a],
        180,
        || {
            let seen = person_of(&a);
            (seen["change"] == 2 && seen["devices"][0]["sent"] == true)
                .then_some(())
                .and(has_sent_everything(&a))
        },
    );
    // The file is as it was, in the name's new channel, and the relay
    // holds what the device carried there.
    let texts: Vec<Option<String>> = held(&a).into_iter().map(|(_, _, text)| text).collect();
    assert_eq!(texts, [Some("kept through the change\n".to_string())]);
    let lab_now = cordelia_storage::person::channel_of_name(&beside(&a), "lab")
        .unwrap()
        .unwrap();
    assert_ne!(lab_now, lab_before);
    let at_the_relay: i64 = beside(&relay)
        .query_row(
            "SELECT COUNT(*) FROM entries WHERE channel_id = ?1",
            [lab_now.as_slice()],
            |row| row.get(0),
        )
        .unwrap();
    assert_eq!(at_the_relay, 1);
    assert_eq!(
        read(&memory.join("first.md")).as_deref(),
        Some("kept through the change\n")
    );
}

/// What a remaining device, a removed device and two relays are before
/// the remaining device comes back (decision 2026-10-04 §4.6, §7.4).
struct LateWrite {
    /// The relay that holds the change, and the relay that the change
    /// has not reached: it holds what the removed device wrote since.
    has: Node,
    lacks: Node,
    /// The device that made the removal, stopped; the one that remains,
    /// stopped since before the removal; and the removed one, running,
    /// which has not heard.
    desktop: Node,
    laptop: Node,
    tablet: Node,
    desktop_memory: PathBuf,
    laptop_memory: PathBuf,
    /// The files that the devices held when they were last in step.
    before: Vec<(String, String)>,
}

/// What the removed device wrote after its removal: an edit of a file
/// that every device has, and a new file.
const LATE_EDIT: &str = "the second, as the tablet wrote it after it was removed\n";
const LATE_FILE: &str = "new on the tablet after it was removed\n";
const AS_THE_DESKTOP_WROTE_IT: &str = "the second, as the desktop wrote it\n";

/// Three devices of one person sync the name `lab`. The desktop and the
/// laptop are set up with two relays, and the tablet with one of them.
/// The laptop is turned off. The tablet's relay is stopped, and the
/// desktop removes the tablet: the change, and what the desktop carried
/// to it, reach the other relay, and the desktop is then turned off, so
/// that it tells the tablet's relay nothing. That relay comes back. The
/// tablet, which has not heard and cannot, edits a file and writes a new
/// one, in the channel that the desktop has left, and its relay holds
/// both.
fn a_removed_device_writes_late_while_another_is_off() -> LateWrite {
    let has = relay_named("has");
    let mut lacks = relay_named("lacks");
    let mut desktop = device_at("a", &[&has, &lacks]);
    let mut laptop = device_at("b", &[&has, &lacks]);
    let tablet = device_at("c", &[&lacks]);
    let (a_notes, a_mem) = notes_of(&desktop);
    let (b_notes, b_mem) = notes_of(&laptop);
    let (c_notes, c_mem) = notes_of(&tablet);
    let words = {
        let all = [&has, &lacks, &desktop, &laptop, &tablet];
        let words = three_that_sync(
            [&desktop, &laptop, &tablet],
            [&a_mem, &b_mem, &c_mem],
            [&a_notes, &b_notes, &c_notes],
            &[
                ("first.md", "the first, as the desktop wrote it\n"),
                ("second.md", AS_THE_DESKTOP_WROTE_IT),
                ("MEMORY.md", "- [first](first.md)\n- [second](second.md)\n"),
            ],
            &all,
        );
        for device in [&desktop, &laptop, &tablet] {
            wait_for("each device has sent what it holds", &all, 120, || {
                has_sent_everything(device)
            });
        }
        words
    };
    let before = files(&a_mem);

    // The laptop is off, and the tablet's relay is down, while the
    // desktop removes the tablet: the change reaches one relay.
    laptop.stop();
    lacks.stop();
    {
        let mut at = removes(&desktop, &key_of(&tablet), &["stays"], &words);
        at.says("The change is made (change 2)");
        // The relay's own store is asked, and not the desktop's status:
        // what a device says of a relay is what the relay last answered.
        wait_for("the relay holds the change", &[&has, &desktop], 90, || {
            holds_the_change(&has, &desktop, 2).then_some(())
        });
        // And the relay holds what the desktop carried. The laptop's own
        // carry cuts the index, which it took after the cut time: every
        // chain of the index names every removed key (decision 2026-10-24
        // (removal), rule 7). Its file then takes what the new channel
        // holds, the index as the desktop carried it. With the desktop off
        // before it sent that, the file went back to none.
        wait_for(
            "the desktop has sent what it carried",
            &[&has, &desktop],
            90,
            || has_sent_everything_to(&desktop, &has),
        );
    }
    desktop.stop();

    // The tablet's relay is back, and has not heard of the change. Nor
    // has the tablet: it writes on, in the channel that was left.
    lacks.start();
    wait_for("relay healthy", &[&lacks], 30, || healthy(&lacks));
    connected_to_each(&tablet, 1);
    std::fs::write(c_mem.join("second.md"), LATE_EDIT).unwrap();
    std::fs::write(c_mem.join("late.md"), LATE_FILE).unwrap();
    let all = [&lacks, &tablet];
    wait_for("the tablet has published what it wrote", &all, 90, || {
        let held = held(&tablet);
        let late = held.iter().any(|(key, _, _)| key == "late.md");
        let edit = held
            .iter()
            .any(|(key, _, text)| key == "second.md" && text.as_deref() == Some(LATE_EDIT));
        (late && edit).then_some(())
    });
    wait_for("the tablet has sent what it wrote", &all, 90, || {
        has_sent_everything(&tablet)
    });
    assert_eq!(person_of(&tablet)["state"], "applied");
    LateWrite {
        has,
        lacks,
        desktop,
        laptop,
        tablet,
        desktop_memory: a_mem,
        laptop_memory: b_mem,
        before,
    }
}

/// A device that was off during a removal comes back, and reaches a relay
/// that holds the change and a relay that holds what the removed device
/// wrote since, in the channel that was left (decision 2026-10-04 §4.6).
/// Its first act at each relay is the show, and it takes nothing until
/// each has answered: so it applies the change, and never takes what the
/// removed device wrote late. Its files are as they were, and nothing is
/// beside them.
#[test]
fn a_device_that_was_off_during_a_removal_applies_it_before_it_takes_a_late_write() {
    let LateWrite {
        has,
        lacks,
        mut desktop,
        mut laptop,
        tablet,
        desktop_memory,
        laptop_memory,
        before,
    } = a_removed_device_writes_late_while_another_is_off();

    laptop.start();
    let all = [&has, &lacks, &laptop, &tablet];
    wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
    has_applied(&laptop, 2, &all);
    // It shows the change to the other relay, which hands it to the
    // tablet: the tablet hears that it was removed. So the laptop has
    // been at the relay that holds what the tablet wrote late.
    wait_for("the tablet hears that it was removed", &all, 120, || {
        (person_of(&tablet)["state"] == "removed").then_some(())
    });
    wait_for("the laptop has sent what it holds", &all, 120, || {
        has_sent_everything(&laptop)
    });
    assert_eq!(files(&laptop_memory), before);

    // The desktop comes back, and the two go on syncing. In all that
    // time nothing of what the tablet wrote late has reached either.
    desktop.start();
    let all = [&has, &lacks, &desktop, &laptop, &tablet];
    wait_for("the desktop is healthy", &all, 30, || healthy(&desktop));
    std::fs::write(
        desktop_memory.join("after.md"),
        "new on the desktop after the removal\n",
    )
    .unwrap();
    wait_for(
        "the desktop's new file reaches the laptop",
        &all,
        120,
        || laptop_memory.join("after.md").exists().then_some(()),
    );
    for memory in [&desktop_memory, &laptop_memory] {
        let now = files(memory);
        assert_eq!(now.len(), before.len() + 1, "{now:?}");
        assert!(!memory.join("late.md").exists());
        assert_eq!(
            read(&memory.join("second.md")).as_deref(),
            Some(AS_THE_DESKTOP_WROTE_IT)
        );
        assert!(conflict_files(memory).is_empty(), "{now:?}");
    }
}

/// The same device, where the only relay it reaches when it comes back is
/// one that the change has not reached (decision 2026-10-04 §7.4, and
/// property 2): it cannot tell "nothing has changed" from "this relay
/// has not been told". It takes what the removed device wrote late, as
/// it takes any device's. When it hears of the removal it carries none
/// of it (decision 2026-10-24 (removal), rule 7): each file goes back to
/// the version before, the late writing in local history alone, and the
/// status says edits were set aside. A device that had applied the
/// removal takes none of it.
#[test]
fn a_device_that_reaches_only_a_relay_without_the_change_takes_a_late_write_and_sets_it_aside() {
    let LateWrite {
        mut has,
        lacks,
        mut desktop,
        mut laptop,
        tablet,
        desktop_memory,
        laptop_memory,
        before,
    } = a_removed_device_writes_late_while_another_is_off();

    // The relay that holds the change is out of reach when the laptop
    // comes back. Once it has waited for that relay as long as a device
    // that wakes waits, it goes on at the other, and takes what is there.
    has.stop();
    laptop.start();
    {
        let all = [&lacks, &laptop, &tablet];
        wait_for("the laptop is healthy", &all, 30, || healthy(&laptop));
        wait_for(
            "the laptop takes what the tablet wrote late",
            &all,
            180,
            || {
                let edit = read(&laptop_memory.join("second.md"));
                let late = read(&laptop_memory.join("late.md"));
                (edit.as_deref() == Some(LATE_EDIT) && late.as_deref() == Some(LATE_FILE))
                    .then_some(())
            },
        );
        assert_eq!(person_of(&laptop)["change"], 1);
        // It took each as an edit of what it held: nothing is beside it.
        assert!(conflict_files(&laptop_memory).is_empty());
    }

    // The other relay is back: the laptop hears of the removal, applies
    // it, and at the carry leaves out what the tablet wrote after the
    // removal was made (decision 2026-10-24 (removal), rules 2 and 7):
    // each file goes back to the version before it, and what it took is
    // in its local history alone.
    has.start();
    {
        let all = [&has, &lacks, &laptop, &tablet];
        wait_for("relay healthy", &all, 30, || healthy(&has));
        has_applied(&laptop, 2, &all);
        wait_for("the laptop has sent what it carried", &all, 150, || {
            has_sent_everything(&laptop)
        });
        wait_for("the late writing is put back", &all, 90, || {
            (files(&laptop_memory) == before).then_some(())
        });
    }
    let carried = held(&laptop);
    let text_of = |name: &str| {
        let entry = carried.iter().find(|(key, _, _)| key == name);
        entry.and_then(|(_, _, text)| text.clone())
    };
    assert_eq!(
        text_of("second.md").as_deref(),
        Some(AS_THE_DESKTOP_WROTE_IT)
    );
    assert_eq!(text_of("late.md"), None);
    assert!(conflict_files(&laptop_memory).is_empty());
    let history = laptop.cli(&["history", "lab"]);
    assert!(
        history.contains("put aside at a change of your devices"),
        "{history}"
    );
    let status = laptop.cli(&["status"]);
    assert!(
        status.contains("put aside when you removed a device"),
        "{status}"
    );

    // The desktop, which had applied the removal and never took what the
    // tablet wrote late, takes none of it from the laptop's carry: the two
    // go on syncing, and nothing is beside a file.
    desktop.start();
    let all = [&has, &lacks, &desktop, &laptop, &tablet];
    wait_for("the desktop is healthy", &all, 30, || healthy(&desktop));
    std::fs::write(
        laptop_memory.join("after.md"),
        "new on the laptop after the removal\n",
    )
    .unwrap();
    wait_for(
        "the laptop's new file reaches the desktop",
        &all,
        180,
        || desktop_memory.join("after.md").exists().then_some(()),
    );
    wait_for("the two folders hold the same files", &all, 150, || {
        (files(&desktop_memory) == files(&laptop_memory)).then_some(())
    });
    for memory in [&desktop_memory, &laptop_memory] {
        assert!(!memory.join("late.md").exists());
        assert_eq!(
            read(&memory.join("second.md")).as_deref(),
            Some(AS_THE_DESKTOP_WROTE_IT)
        );
        assert!(conflict_files(memory).is_empty());
    }
    assert_eq!(files(&desktop_memory).len(), before.len() + 1);
}

/// After a change, the command says that this machine may be closed only
/// once the device's own word says that it has sent what it carried, and
/// every relay it is set up with is connected and holds the change
/// (decision 2026-10-04 §7.1, step 4; §8).
///
/// Here a device carries more than it sends one relay in a minute. A
/// device is removed: the relay takes the change, and is stopped before
/// the names have gone. The command does not say that the machine may be
/// closed, and says what is missing. Five minutes after the relay was
/// lost it is out of reach, and no relay is reached: the command ends at
/// end 3 (decision 2026-10-19 §4, rule 8), with S8 and S11, and status 3.
/// The relay is given no key, so it holds the change only while the device
/// is connected to it (§1): out of reach, it is not known to hold it.
#[test]
#[ignore = "it waits out a relay's five minutes out of reach: about seven minutes"]
fn a_relay_lost_before_the_names_went_does_not_end_the_wait_after_a_change() {
    use cordelia_core::protocol::OUTBOX_BYTES_PER_MINUTE;
    let mut relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let words = pair(&a, &b, "laptop", &[&relay, &a, &b]).unwrap();

    // More than a device sends one relay in a minute: each file's entry
    // is counted at more than its text.
    let (notes, memory) = notes_of(&a);
    let files = 40;
    let text = "a memory that is kept. ".repeat(2000);
    assert!((files * text.len()) as u64 > OUTBOX_BYTES_PER_MINUTE);
    for n in 0..files {
        std::fs::write(
            memory.join(format!("note-{n:02}.md")),
            format!("{n}\n{text}"),
        )
        .unwrap();
    }
    syncs_notes_as_lab(&a, &notes);
    wait_for("a has published its folder", &[&relay, &a], 90, || {
        (held(&a).len() == files).then_some(())
    });

    // The laptop is removed. The relay takes the change, which is shown
    // to it before anything else; of what the device carried, the names
    // have not gone.
    let mut at = removes(&a, &key_of(&b), &[], &words);
    at.says("The change is made (change 2)");
    wait_for("the relay holds the change", &[&relay, &a], 30, || {
        let seen = person_of(&a);
        let relays = seen["relays"].as_array()?;
        (seen["change"] == 2
            && !relays.is_empty()
            && relays.iter().all(|relay| relay["holds_latest"] == true))
        .then_some(())
    });
    let seen = person_of(&a);
    assert_eq!(seen["names"]["to_go"], json!(["lab"]), "{seen}");
    relay.stop();

    // The node sees that the relay is gone, and no row says any more
    // what waits there. The command stays, and says what is missing.
    wait_for("the device sees that its relay is gone", &[&a], 60, || {
        let seen = person_of(&a);
        (seen["not_reached"].as_array()?.len() == 1 && seen["waiting"].as_array()?.is_empty())
            .then_some(())
    });
    let said = at.hears_for(std::time::Duration::from_secs(8)).to_string();
    assert!(
        !said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    // Nor that a name is sent: with the relay gone, that is not known.
    assert!(!said.contains("1 name sent"), "{said}");
    assert!(
        said.contains(
            "is not connected. Until it is, this device does not know what is still to \
                       send there"
        ),
        "{said}"
    );
    assert!(
        said.contains(
            "keep this machine on, because this device has not yet sent every relay what it \
             copied over"
        ),
        "{said}"
    );
    let name = person_of(&a)["relays"][0]["relay"]
        .as_str()
        .unwrap()
        .to_string();
    let (status, said) = at.ends_with_status_within(std::time::Duration::from_secs(600));
    assert_eq!(status, Some(3), "{said}");
    assert!(
        said.contains(&format!(
            "  {name} cannot be reached from here. It possibly does not have the change. It has \
             not been reached since"
        )),
        "{said}"
    );
    assert!(
        said.contains(
            "No relay can be reached from here. None is known to have the change. No other \
             device of yours can hear of it until one does. This command ends here, with status \
             3. It does not say that you can close this machine. Keep it on, on a network from \
             which a relay can be reached. `cordelia devices` says what is not done yet."
        ),
        "{said}"
    );
    assert!(
        !said.contains("has sent all that it has to send. You can close this machine"),
        "{said}"
    );
    assert!(!said.contains("You can close this machine."), "{said}");
}

/// A relay that is set up with no key, by a name, is one line in
/// `cordelia devices`, whatever waits to be sent there (decision
/// 2026-10-04 §8). The node gives the row of what waits there the name of
/// the configuration, from the connection that the dial loop made to it
/// (decision 2026-10-24, rule 2), and the command says it on the relay's
/// line, never by the address it reached the relay at. Here
/// the relay has too little room for the folder, so something of it
/// waits there for as long as the test looks, once the relay has refused
/// it. The test looks only then: before it, what waits may be only what
/// is not yet offered, such as the entries of the phrase, and be sent a
/// moment later. The refusal is said under the relay's line, by what it
/// was for (decision 2026-10-19, names at the limit, rule 6).
#[test]
fn a_relay_set_up_with_no_key_is_one_line_in_devices() {
    let mut relay = node("relay", "relay", None);
    relay.max_storage_bytes(200_000);
    relay.start();
    wait_for("relay healthy", &[&relay], 30, || healthy(&relay));
    let name = format!("localhost:{}", relay.p2p);
    let mut device = node_with_relays("laptop", "personal", &[(name.clone(), None)]);
    device.start();
    wait_for("device healthy", &[&device], 30, || healthy(&device));
    wait_for("device reaches its relay", &[&device, &relay], 60, || {
        has_hot_peer(&device)
    });
    makes_a_phrase(&device, "laptop");

    let (notes, memory) = notes_of(&device);
    std::fs::create_dir_all(&memory).unwrap();
    let text = "a memory that does not fit. ".repeat(1400);
    for n in 0..6 {
        std::fs::write(memory.join(format!("note-{n}.md")), format!("{n}\n{text}")).unwrap();
    }
    syncs_notes_as_lab(&device, &notes);
    // The relay has refused something for room, the name is still to
    // send, and the row of the relay's name says that something waits
    // there.
    // Each holds from then on: the relay never has room for the folder.
    wait_for(
        "the relay refuses for room what waits there",
        &[&device, &relay],
        120,
        || {
            let seen = person_of(&device);
            let refused = seen["relays"]
                .as_array()?
                .iter()
                .any(|at| at["relay"] == name.as_str() && at["no_room"].is_string());
            let to_go = seen["names"]["to_go"]
                .as_array()?
                .iter()
                .any(|to_go| to_go == "lab");
            let waits = seen["waiting"].as_array()?.iter().any(|row| {
                row["name"] == name.as_str() && row["waits"].as_u64().is_some_and(|n| n > 0)
            });
            (refused && to_go && waits).then_some(())
        },
    );

    let said = device.cli(&["devices"]);
    let relays: Vec<&str> = said
        .lines()
        .skip_while(|line| *line != "Relays:")
        .skip(1)
        .take_while(|line| !line.is_empty())
        .collect();
    let block: Vec<&str> = relays
        .iter()
        .copied()
        .filter(|line| !line.starts_with("      "))
        .collect();
    let port = format!(":{}", relay.p2p);
    let of_it: Vec<&&str> = block.iter().filter(|line| line.contains(&port)).collect();
    assert_eq!(of_it.len(), 1, "{said}");
    assert!(of_it[0].starts_with(&format!("  {name}: ")), "{said}");
    assert!(of_it[0].contains("to send there"), "{said}");
    // Under it, what the relay had no room for.
    let under: Vec<&str> = relays
        .iter()
        .copied()
        .skip_while(|line| !line.starts_with(&format!("  {name}: ")))
        .skip(1)
        .take_while(|line| line.starts_with("      "))
        .collect();
    let refusal = format!("      {name} had no room for what you sent at ");
    assert!(
        under.iter().any(|line| line.starts_with(&refusal)),
        "{said}"
    );
    for address in [format!("127.0.0.1{port}"), format!("[::1]{port}")] {
        assert!(!said.contains(&address), "{address}: {said}");
    }
}

/// What `n` holds under the name `name`, as [`held`] gives it for `lab`.
fn held_under(n: &Node, name: &str) -> Vec<(String, u64, Option<String>)> {
    let answer = n.post("/api/v1/channels/entries", json!({ "channel": name }));
    answer["entries"]
        .as_array()
        .into_iter()
        .flatten()
        .map(|entry| {
            (
                entry["key"].as_str().unwrap_or_default().to_string(),
                entry["rev"].as_u64().unwrap_or(0),
                entry["content"].as_str().map(str::to_string),
            )
        })
        .collect()
}

/// The revision and the text that `n` holds of `key` under `name`.
fn version_of(n: &Node, name: &str, key: &str) -> Option<(u64, Option<String>)> {
    held_under(n, name)
        .into_iter()
        .find(|(held, _, _)| held == key)
        .map(|(_, rev, text)| (rev, text))
}

/// **Sync turned off and on again is a node stopped and started**
/// (decision 2026-09-30 §4.5). A device maps home memory, which no other
/// device maps, and a project folder, which another device maps too.
/// `cordelia sync off`; then a large file of home memory is replaced by
/// a new one with a line added, as `sed -i` replaces a file, and the
/// index and a file of the project are written over. `cordelia sync
/// claude`: each edit is sent, over this device's own last version, and
/// no conflict file is made anywhere. The other device takes the
/// project's edit.
#[test]
fn an_edit_made_while_sync_was_off_is_sent_when_it_comes_back_with_no_conflict_file() {
    let relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];

    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    let home_mem = claude_folder(&a.home(), &a.home());
    let large = "a line of notes, as Claude Code writes them\n".repeat(900);
    let index = "- [Notes](notes.md)\n";
    std::fs::write(home_mem.join("notes.md"), &large).unwrap();
    std::fs::write(home_mem.join("MEMORY.md"), index).unwrap();
    std::fs::write(a_mem.join("plan.md"), "the plan\n").unwrap();

    syncs_notes_as_lab(&a, &a_notes);
    let out = a.cli(&["sync", "map", &path(&a.home()), "--home"]);
    assert!(out.contains("Mapped ~ to home memory."), "{out}");
    makes_a_phrase(&a, "desktop");
    wait_for("a has published its folders", &all, 90, || {
        (held_under(&a, "~").len() == 2 && held(&a).len() == 1).then_some(())
    });
    syncs_notes_as_lab(&b, &b_notes);
    adds(&a, &b, "laptop");
    has_applied(&b, 1, &all);
    wait_for("b has the project's file", &all, 120, || {
        (read(&b_mem.join("plan.md")).as_deref() == Some("the plan\n")).then_some(())
    });
    wait_for("a has sent what it holds", &all, 90, || {
        has_sent_everything(&a)
    });

    // Sync off, and the edits.
    let said = a.cli(&["sync", "off"]);
    assert!(
        said.contains(
            "When you turn sync on again, what you changed or deleted here meanwhile goes to \
             your other devices."
        ),
        "{said}"
    );
    let added = format!("{large}and a line added while sync was off\n");
    let beside = home_mem.join("notes.md.sed-tmp");
    std::fs::write(&beside, &added).unwrap();
    std::fs::rename(&beside, home_mem.join("notes.md")).unwrap();
    let index_added = format!("{index}- [Plan](plan.md)\n");
    std::fs::write(home_mem.join("MEMORY.md"), &index_added).unwrap();
    std::fs::write(
        a_mem.join("plan.md"),
        "the plan, changed while sync was off\n",
    )
    .unwrap();

    // Sync on again: a cycle meets each file, and either sends it or
    // keeps it beside the channel's version.
    let out = a.cli(&["sync", "claude"]);
    assert!(out.starts_with("Sync turned on.\n"), "{out}");
    wait_for("a's first cycle after sync is on again", &all, 120, || {
        let met = |name: &str, key: &str, mem: &Path| {
            version_of(&a, name, key).is_some_and(|(rev, _)| rev >= 2)
                || !conflict_files(mem).is_empty()
        };
        (met("~", "notes.md", &home_mem) && met("lab", "plan.md", &a_mem)).then_some(())
    });
    for mem in [&home_mem, &a_mem] {
        assert_eq!(
            conflict_files(mem),
            Vec::<String>::new(),
            "{}",
            mem.display()
        );
    }
    assert_eq!(read(&home_mem.join("notes.md")), Some(added.clone()));
    assert_eq!(read(&home_mem.join("MEMORY.md")), Some(index_added.clone()));
    let plan = "the plan, changed while sync was off\n".to_string();
    assert_eq!(read(&a_mem.join("plan.md")), Some(plan.clone()));
    wait_for("a has sent the index", &all, 60, || {
        version_of(&a, "~", "MEMORY.md")
            .is_some_and(|(rev, _)| rev >= 2)
            .then_some(())
    });
    assert_eq!(version_of(&a, "~", "notes.md"), Some((2, Some(added))));
    assert_eq!(
        version_of(&a, "~", "MEMORY.md"),
        Some((2, Some(index_added)))
    );
    assert_eq!(
        version_of(&a, "lab", "plan.md"),
        Some((2, Some(plan.clone())))
    );

    // Sent: the relay holds it, and the other device takes it.
    wait_for("a has sent its edits", &all, 90, || has_sent_everything(&a));
    wait_for("b takes the project's edit", &all, 120, || {
        (read(&b_mem.join("plan.md")).as_ref() == Some(&plan)).then_some(())
    });
    assert_eq!(conflict_files(&b_mem), Vec::<String>::new());
}

/// **An edit written just before a clean stop is sent when the device runs
/// again** (the property bar 3 of the scale test leaves to this test,
/// decision 2026-10-22 §3, bar 3). A device writes a file of a name, a
/// new one and one over an earlier file, and is told to stop cleanly soon
/// after; started again, it sends both, and the other device takes each,
/// with nothing kept beside it. Two ways:
///
/// - stopped at once, 0, 25 and 50 ms after the writes, as at stage 190,
///   seed 2: its cycle has most likely not read the files yet (each round
///   says whether it had), so the files are read after the start;
/// - stopped once its store holds the edits and before it can have pushed
///   them: the relay is stopped first, the files written, the store
///   watched until it holds the new file, the device stopped, the relay
///   started, and the device started. This round asserts that the store
///   held the edit before the stop: what the device sends after its start
///   is what it stored, not what it reads again.
#[test]
fn an_edit_written_just_before_a_clean_stop_is_sent_when_the_device_runs_again() {
    let mut relay = relay_started();
    let mut a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    std::fs::write(a_mem.join("notes.md"), "as both had it\n").unwrap();
    syncs_notes_as_lab(&a, &a_notes);
    syncs_notes_as_lab(&b, &b_notes);
    makes_a_phrase(&a, "desktop");
    adds(&a, &b, "laptop");
    has_applied(&b, 1, &[&relay, &a, &b]);
    wait_for(
        "the file reaches the laptop",
        &[&relay, &a, &b],
        120,
        || (read(&b_mem.join("notes.md")).as_deref() == Some("as both had it\n")).then_some(()),
    );
    wait_for(
        "the desktop has sent what it holds",
        &[&relay, &a, &b],
        90,
        || has_sent_everything(&a),
    );

    // The slots `n` holds entries in under `lab`, read from its store.
    let slots_of = |n: &Node| {
        let conn = rusqlite::Connection::open_with_flags(
            n.data_dir().join("cordelia.db"),
            rusqlite::OpenFlags::SQLITE_OPEN_READ_ONLY,
        )
        .unwrap();
        conn.busy_timeout(std::time::Duration::from_secs(10))
            .unwrap();
        let lab = cordelia_storage::person::channel_of_name(&conn, "lab")
            .unwrap()
            .unwrap();
        cordelia_storage::entries::channel_slots(&conn, &lab)
            .unwrap()
            .len()
    };
    for (round, wait_ms) in [0u64, 25, 50].into_iter().enumerate() {
        let before = slots_of(&a);
        let edited = format!("edited just before a stop, round {round}\n");
        let new = format!("new.{round}.md");
        let made = format!("made just before a stop, round {round}\n");
        std::fs::write(a_mem.join("notes.md"), &edited).unwrap();
        std::fs::write(a_mem.join(&new), &made).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(wait_ms));
        // Told to stop with SIGTERM: `stop` fails the test where the node
        // does not exit with success.
        a.stop();
        // Whether its cycle had read the new file before the stop: its slot
        // is then in the store. Said, not asserted: a cycle every 5 s may
        // fall within the 50 ms; the edits must arrive either way.
        eprintln!(
            "round {round}: stopped {wait_ms} ms after the writes; the new file {} in the store",
            match slots_of(&a) > before {
                true => "was already",
                false => "was not yet",
            }
        );
        // Off for a few seconds, as a device turned off is.
        std::thread::sleep(std::time::Duration::from_secs(3));
        a.start();
        let all = [&relay, &a, &b];
        wait_for("the desktop is healthy again", &all, 30, || healthy(&a));
        wait_for("both edits reach the laptop", &all, 120, || {
            (read(&b_mem.join("notes.md")).as_ref() == Some(&edited)
                && read(&b_mem.join(&new)).as_ref() == Some(&made))
            .then_some(())
        });
        assert!(conflict_files(&a_mem).is_empty(), "{:?}", files(&a_mem));
        assert!(conflict_files(&b_mem).is_empty(), "{:?}", files(&b_mem));
        assert_eq!(files(&a_mem), files(&b_mem));
        wait_for("the desktop has sent what it holds", &all, 90, || {
            has_sent_everything(&a)
        });
    }
    // In the store, not yet pushed: the relay is stopped, so nothing the
    // device stores can leave it.
    let round = 3;
    let before = slots_of(&a);
    relay.stop();
    let edited = format!("edited just before a stop, round {round}\n");
    let new = format!("new.{round}.md");
    let made = format!("made just before a stop, round {round}\n");
    std::fs::write(a_mem.join("notes.md"), &edited).unwrap();
    std::fs::write(a_mem.join(&new), &made).unwrap();
    wait_for("the desktop stores the new file", &[&a, &b], 60, || {
        (slots_of(&a) > before).then_some(())
    });
    a.stop();
    let stored = slots_of(&a);
    assert!(
        stored > before,
        "round {round}: the store held {stored} slots at the stop, {before} before the writes"
    );
    eprintln!("round {round}: the new file was in the store at the stop, and not yet pushed");
    relay.start();
    wait_for("the relay is healthy again", &[&relay], 30, || {
        healthy(&relay)
    });
    a.start();
    let all = [&relay, &a, &b];
    wait_for("the desktop is healthy again", &all, 30, || healthy(&a));
    wait_for("both edits reach the laptop", &all, 120, || {
        (read(&b_mem.join("notes.md")).as_ref() == Some(&edited)
            && read(&b_mem.join(&new)).as_ref() == Some(&made))
        .then_some(())
    });
    assert!(conflict_files(&a_mem).is_empty(), "{:?}", files(&a_mem));
    assert!(conflict_files(&b_mem).is_empty(), "{:?}", files(&b_mem));
    assert_eq!(files(&a_mem), files(&b_mem));
}

/// How long an edit took: from its writing to its arrival in the other
/// device's file, and from the moment that device's store held it to that
/// arrival.
struct Took {
    whole: std::time::Duration,
    store_to_file: std::time::Duration,
}

/// Time `edits` edits written on `from`, each to the file `edit.md` of
/// its folder `from_mem`, until `to` holds the same text in its folder
/// `to_mem`. The next edit is written a varying while after each arrival,
/// so that the writes fall at every point of the reader's pass of ten
/// seconds and not always just after it. `nodes` are the nodes whose logs
/// a failure shows.
fn edit_times(
    (from_mem, to): (&Path, &Node),
    to_mem: &Path,
    tag: &str,
    edits: usize,
    nodes: &[&Node],
) -> Vec<Took> {
    use std::time::{Duration, Instant};
    let mut times = Vec::new();
    for n in 0..edits {
        // 0 to 9.1 s, by steps of 1.3 s that are spread over the pass.
        std::thread::sleep(Duration::from_millis(((n * 1300) % 10_400) as u64));
        let text = format!("{tag} edit {n}\n");
        std::fs::write(from_mem.join("edit.md"), &text).unwrap();
        let written = Instant::now();
        let mut in_store = None;
        let whole = loop {
            let arrived = read(&to_mem.join("edit.md")).as_ref() == Some(&text);
            let now = written.elapsed();
            if in_store.is_none()
                && (arrived
                    || held(to)
                        .iter()
                        .any(|(key, _, held)| key == "edit.md" && held.as_ref() == Some(&text)))
            {
                in_store = Some(now);
            }
            if arrived {
                break now;
            }
            if now > Duration::from_secs(120) {
                let logs: String = nodes
                    .iter()
                    .map(|n| format!("\n===== {} =====\n{}", n.name, n.log_tail()))
                    .collect();
                panic!("{tag} edit {n} did not arrive within 120 s{logs}");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let store_to_file = whole - in_store.unwrap_or(whole);
        eprintln!(
            "{tag} edit {n}: {:.1} s, {:.1} s of it from the reader's store to its file",
            whole.as_secs_f64(),
            store_to_file.as_secs_f64(),
        );
        times.push(Took {
            whole,
            store_to_file,
        });
    }
    times
}

/// The median of `times`.
fn median(mut times: Vec<std::time::Duration>) -> std::time::Duration {
    times.sort();
    let middle = times.len() / 2;
    if times.len().is_multiple_of(2) {
        (times[middle - 1] + times[middle]) / 2
    } else {
        times[middle]
    }
}

/// **A relay that is down holds up nothing at the relay that is up, and
/// an edit taken is written at once** (decision 2026-10-22, bar 2, and
/// bar 15: a person set up with both relays keeps bar 2 through the
/// outage). Two devices of one person, each set up with two relays. Edits
/// are timed from one to the other with both relays up, and then with the
/// second stopped as the scale test stops it, before a device would take
/// it for out of reach (OUT_OF_REACH_SECS).
///
/// - Each edit, with both up and with one down, waits for one cycle of the
///   writer and one pass of the reader at most: a pass waits on nothing at the
///   relay that is down. The two medians are not compared. Where the edits
///   just miss the reader's pass or just make it, by how the two timers
///   stand, moves a median by more than a cycle.
/// - Through the outage the median is within bar 2's 12 s.
/// - Each edit is written to the reader's file within half a cycle of its
///   store taking it: the pass that took it wakes the sync cycle. Without
///   that the cycle's timer, which runs in step with the pass's, had every
///   edit wait the whole of a cycle there.
///
/// The last two catch the wake undone: without it the median through the
/// outage was about 14 s, above 12 s, and every edit waited about 5 s in
/// the reader's store.
#[test]
fn edits_arrive_as_fast_while_one_of_two_relays_is_down() {
    use cordelia_core::protocol::{OUT_OF_REACH_SECS, REALTIME_SYNC_INTERVAL_SECS};
    use cordelia_sync::claude::CYCLE_SECS;
    use std::time::Duration;
    const EDITS: usize = 8;
    let first = relay_named("first");
    let mut second = relay_named("second");
    let a = device_at("a", &[&first, &second]);
    let b = device_at("b", &[&first, &second]);
    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, b_mem) = notes_of(&b);
    std::fs::write(a_mem.join("edit.md"), "the first text\n").unwrap();
    let both = {
        let all = [&first, &second, &a, &b];
        syncs_notes_as_lab(&a, &a_notes);
        syncs_notes_as_lab(&b, &b_notes);
        makes_a_phrase(&a, "desktop");
        adds(&a, &b, "laptop");
        has_applied(&b, 1, &all);
        wait_for("the two folders hold the same files", &all, 150, || {
            (read(&b_mem.join("edit.md")).as_deref() == Some("the first text\n")).then_some(())
        });
        for device in [&a, &b] {
            wait_for("each device has sent what it holds", &all, 120, || {
                has_sent_everything(device)
            });
        }
        edit_times((&a_mem, &b), &b_mem, "both up", EDITS, &all)
    };

    second.stop();
    let stopped = std::time::Instant::now();
    let all = [&first, &a, &b];
    for device in [&a, &b] {
        wait_for("the device sees the second relay gone", &all, 60, || {
            let relays = relays_of(device);
            let connected = relays.iter().filter(|r| r["state"] == "connected");
            (relays.len() == 2 && connected.count() == 1).then_some(())
        });
    }
    let one = edit_times((&a_mem, &b), &b_mem, "one down", EDITS, &all);
    let outage = stopped.elapsed();

    let whole = |times: &[Took]| median(times.iter().map(|t| t.whole).collect());
    let (with_both, with_one) = (whole(&both), whole(&one));
    eprintln!(
        "median with both relays up {:.1} s, with one down {:.1} s; the outage lasted {:.0} s",
        with_both.as_secs_f64(),
        with_one.as_secs_f64(),
        outage.as_secs_f64(),
    );
    // The outage was timed before either device would take the relay for
    // out of reach: it was still a relay to try throughout.
    assert!(outage.as_secs() < OUT_OF_REACH_SECS, "{outage:?}");
    let cycle = Duration::from_secs(CYCLE_SECS);
    // The waits of bar 2's reason, without the last, which the wake takes
    // away, and two seconds for the work itself.
    let at_most = cycle + Duration::from_secs(REALTIME_SYNC_INTERVAL_SECS + 2);
    for took in both.iter().chain(&one) {
        assert!(
            took.whole <= at_most,
            "an edit took {:?}, above a cycle and a pass",
            took.whole
        );
    }
    assert!(
        with_one <= Duration::from_secs(12),
        "through the outage the median was {with_one:?}, above bar 2's 12 s"
    );
    for took in both.iter().chain(&one) {
        assert!(
            took.store_to_file < cycle / 2,
            "an edit waited {:?} in the reader's store before its file",
            took.store_to_file
        );
    }
}

/// **A device whose relay closed its connection, while its other relay
/// is down, takes what waits for it as soon as its wake is over**
/// (decision 2026-10-04 §4.6; decision 2026-10-22, bars 2, 9 and 15).
/// Two devices of one person ([`closed_by_its_relay`]): the reader is set
/// up with two relays, the second stopped as the scale test stops it, and
/// the writer with the first alone.
///
/// The reader reached no relay, and reaches one again: it wakes, and
/// takes nothing until every relay has answered or WAKE_WAIT_SECS have
/// gone by, **but for a relay whose dial has failed since the wake
/// began** (decision 2026-10-24 (removal), section 8). The wake has the
/// second relay dialled at once. That dial times out (STREAM_TIMEOUT_SECS:
/// a stopped relay gives no answer), the wake is over, and a whole pass
/// is made at once. Where a dial of the second relay is in flight as the
/// reader wakes, begun before the wake, the reader waits for it to time
/// out, and for the wake's own dial after it.
///
/// **The claim is held by what the reader's node says, not by the
/// machine's clock.** In each round the reader's log says that its wake
/// began, and that the wake is over by failed dials and not by the wait.
/// The edit is taken in the whole pass made then, or in one going on as
/// the wake ended: before a second whole pass begins. The edit was
/// written while neither device reached a relay. The writer's own wake is
/// over at the first relay's answer, so the edit waits at the relay
/// before the reader's wake is over.
///
/// By the clock a round takes some 12 s, and some 19 to 22 s where a dial
/// was in flight: the send pass that begins the wake (up to 2 s), what is
/// left of a dial from before it (up to 10 s), the dial loop's tick (1 s),
/// and the wake's own dial (10 s). A loaded machine stretches each. When
/// the writer had the second relay too, its own wake could end after the
/// reader's: the edit then waited for the reader's next whole pass, up to
/// REALTIME_SYNC_INTERVAL_SECS more, and a round ran over 30 s.
///
/// The connections were closed by the first relay's warm churn, as the
/// scale test saw. A relay's warm churn closes none now (decision
/// 2026-10-22 §7.6, change A; issue #68), so the first relay is started
/// again instead, which closes them as it stops.
#[test]
fn a_device_closed_by_its_relay_takes_what_waits_as_soon_as_its_wake_is_over() {
    for (n, round) in closed_by_its_relay().iter().enumerate() {
        let lines: Vec<&str> = round.said.lines().collect();
        let first_after =
            |what: &str, after: usize| (after..lines.len()).find(|&i| lines[i].contains(what));
        let shown = || {
            format!(
                "\n===== the reader's log in round {n} =====\n{}",
                round.said
            )
        };
        let began = first_after("the wake begins", 0)
            .unwrap_or_else(|| panic!("round {n}: the reader did not wake{}", shown()));
        let over = first_after("the wake is over", began)
            .unwrap_or_else(|| panic!("round {n}: the reader's wake is not over{}", shown()));
        assert!(
            lines[over].contains("by=\"failed_dials\""),
            "round {n}: the reader's wake was not over by the failed dials of the second \
             relay: {}{}",
            lines[over],
            shown()
        );
        // Taken in the whole pass made at once, or in one that was going
        // on as the wake ended: before a second whole pass began.
        let pass = first_after("a whole pass begins", over).unwrap_or_else(|| {
            panic!(
                "round {n}: no whole pass began after the reader's wake{}",
                shown()
            )
        });
        let next = first_after("a whole pass begins", pass + 1).unwrap_or(lines.len());
        assert!(
            lines[over..next]
                .iter()
                .any(|line| line.contains("a page was taken") && line.contains("stored=true")),
            "round {n}: the first whole pass after the reader's wake took nothing{}",
            shown()
        );
        eprintln!(
            "round {n}: {}; the edit arrived {:.1} s after the reader connected again",
            lines[over]
                .split("the wake is over")
                .nth(1)
                .unwrap_or("")
                .trim(),
            round.after.as_secs_f64(),
        );
    }
}

/// What a round of [`closed_by_its_relay`] saw of the reader.
struct Round {
    /// What the reader's log said in the round, up to the edit's arrival.
    said: String,
    /// The time from its connection made again to the edit in its folder:
    /// said, and not held to a bar.
    after: std::time::Duration,
}

/// Two devices of one person: the reader, set up with a first relay and a
/// second that is stopped, and the writer, set up with the first alone. In
/// each of three rounds the first relay stops, which closes both devices'
/// connections, and the writer's folder is edited. Once the reader's log
/// says that it reaches no relay, the first relay starts again. The
/// round ends when the edit is in the reader's folder.
fn closed_by_its_relay() -> Vec<Round> {
    use std::time::{Duration, Instant};
    // Each round begins 64 s after the one before, as a churn of 63 s on
    // the relay's 2 s tick did: 4 s later in the devices' 10 s fetch
    // timer, so the three rounds do not all find the pass just begun.
    const ROUND_SECS: u64 = 64;
    const ROUNDS: usize = 3;

    let mut first = node("first", "relay", None);
    first.start();
    wait_for("relay healthy", &[&first], 30, || healthy(&first));
    let mut second = relay_named("second");
    let reader = device_at("b", &[&first, &second]);
    let writer = device_at("a", &[&first]);
    let (writer_notes, writer_mem) = notes_of(&writer);
    let (reader_notes, reader_mem) = notes_of(&reader);
    std::fs::write(writer_mem.join("edit.md"), "the first text\n").unwrap();
    {
        let all = [&first, &second, &writer, &reader];
        syncs_notes_as_lab(&writer, &writer_notes);
        syncs_notes_as_lab(&reader, &reader_notes);
        makes_a_phrase(&writer, "desktop");
        adds(&writer, &reader, "laptop");
        has_applied(&reader, 1, &all);
        wait_for("the two folders hold the same files", &all, 150, || {
            (read(&reader_mem.join("edit.md")).as_deref() == Some("the first text\n")).then_some(())
        });
    }
    second.stop();
    wait_for(
        "the reader sees the second relay gone",
        &[&first, &writer, &reader],
        60,
        || {
            let relays = relays_of(&reader);
            let connected = relays.iter().filter(|r| r["state"] == "connected");
            (relays.len() == 2 && connected.count() == 1).then_some(())
        },
    );

    let log = |n: &Node| std::fs::read_to_string(n.log()).unwrap_or_default();
    let mut rounds = Vec::new();
    let began = Instant::now();
    for round in 0..ROUNDS {
        let at = began + Duration::from_secs(ROUND_SECS * round as u64);
        std::thread::sleep(at.saturating_duration_since(Instant::now()));
        let from = log(&reader).len();
        let since = |n: &Node| log(n).get(from..).unwrap_or_default().to_string();
        let logs = |all: &[&Node]| -> String {
            all.iter()
                .map(|n| format!("\n===== {} =====\n{}", n.name, n.log_tail()))
                .collect()
        };
        first.stop();
        // Written while neither device reaches a relay: it waits in the
        // writer's store until the writer reaches the first relay again.
        let text = format!("written while the relay was down, round {round}\n");
        std::fs::write(writer_mem.join("edit.md"), &text).unwrap();
        // The reader has seen that it reaches no relay, so that reaching
        // one again is a wake.
        let stopped = Instant::now();
        while !since(&reader).contains("no relay is reached") {
            assert!(
                stopped.elapsed() < Duration::from_secs(60),
                "round {round}: the reader did not see that it reaches no relay{}",
                logs(&[&first, &writer, &reader])
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        first.start();
        let connected = |n: &Node| since(n).contains("handshake complete (outbound)");
        let restarted = Instant::now();
        while !connected(&reader) {
            assert!(
                restarted.elapsed() < Duration::from_secs(120),
                "round {round}: the reader did not connect to the first relay again{}",
                logs(&[&first, &writer, &reader])
            );
            std::thread::sleep(Duration::from_millis(20));
        }
        let reconnected = Instant::now();
        while read(&reader_mem.join("edit.md")).as_ref() != Some(&text) {
            assert!(
                reconnected.elapsed() < Duration::from_secs(120),
                "round {round}: the edit did not reach the reader within 120 s{}",
                logs(&[&first, &writer, &reader])
            );
            std::thread::sleep(Duration::from_millis(50));
        }
        rounds.push(Round {
            said: since(&reader),
            after: reconnected.elapsed(),
        });
    }
    rounds
}

/// A file's name that another device chose is shown safely wherever a
/// command prints it (decision 2026-10-04 §16): an escape sequence in it
/// hides no line, a line end in it makes no line of its own, and JSON
/// holds the name as it is.
#[test]
fn a_file_name_from_another_device_acts_on_no_terminal() {
    const HIDES: &str = "hides\u{1b}[8m\u{9b}2K.conflict-00000000.md";
    const FORGES: &str = "forges\nerror: a line of its own.conflict-00000001.md";
    let relay = relay_started();
    let a = device_started("a", &relay);
    let b = device_started("b", &relay);
    let all = [&relay, &a, &b];
    let (a_notes, a_mem) = notes_of(&a);
    let (b_notes, _) = notes_of(&b);
    makes_a_phrase(&a, "desktop");
    adds(&a, &b, "laptop");
    has_applied(&b, 1, &all);
    syncs_notes_as_lab(&a, &a_notes);
    syncs_notes_as_lab(&b, &b_notes);
    for name in [HIDES, FORGES] {
        std::fs::write(a_mem.join(name), "the other version\n").unwrap();
    }
    wait_for("b lists both conflicts", &all, 120, || {
        let listed = state(&b)["sync"]["conflicts"].as_array()?.len();
        (listed == 2).then_some(())
    });

    for args in [
        &["status"][..],
        &["status", "-v"],
        &["status", "--line"],
        &["status", "--waybar"],
        &["status", "--json"],
        &["sync", "status"],
        &["devices"],
        &["history", "lab"],
    ] {
        // The line's own colour is not of a name.
        let out = b.command_given(&[("NO_COLOR", "1")], args);
        let said = String::from_utf8(out.stdout).unwrap() + &String::from_utf8_lossy(&out.stderr);
        assert!(
            !said.chars().any(|c| c.is_control() && c != '\n'),
            "{args:?}: {said:?}"
        );
        assert!(
            !said.lines().any(|line| line.starts_with("error: a line")),
            "{args:?}: {said:?}"
        );
    }
    // What a bar reads is JSON, and each name is one line of its tooltip.
    let bar: Value = serde_json::from_str(&b.cli(&["status", "--waybar"])).unwrap();
    let tooltip = bar["tooltip"].as_str().unwrap();
    assert!(tooltip.contains(r"/hides\u{1b}[8m\u{9b}2K."), "{tooltip}");
    assert!(tooltip.contains(r"/forges\nerror: a line"), "{tooltip}");
    // A person still sees which file it is.
    let said = b.cli(&["status"]);
    assert!(said.contains(r"hides\u{1b}[8m\u{9b}2K.conflict-"), "{said}");
    assert!(said.contains(r"forges\nerror: a line"), "{said}");
    // Nor does a path that a command says back, an error, or the log.
    let hostile = b.home().join("plans\u{1b}[8m");
    std::fs::create_dir_all(&hostile).unwrap();
    let mapped = b.cli(&["sync", "map", &path(&hostile), "plans"]);
    let refused = b.refused(&["sync", "unmap", "none\u{1b}[8m"]);
    for said in [mapped, refused, read(&b.log()).unwrap()] {
        assert!(!said.contains('\u{1b}'), "{said:?}");
        assert!(said.contains(r"\u{1b}[8m"), "{said:?}");
    }
    // Nor what the command line's parser says back. (It drops an escape
    // sequence itself, and what is left is escaped.)
    let not_a_command = b.command(&["none\u{1b}[8m\u{202e}"]);
    assert_eq!(not_a_command.status.code(), Some(2));
    let said = String::from_utf8(not_a_command.stderr).unwrap();
    assert!(!said.contains(['\u{1b}', '\u{202e}']), "{said:?}");
    assert!(said.contains(r"none\u{202e}"), "{said:?}");
    // A program is given the name itself.
    let listed = state(&b)["sync"]["conflicts"].to_string();
    let as_json = |name: &str| json!(name).to_string().trim_matches('"').to_string();
    for name in [HIDES, FORGES] {
        assert!(listed.contains(&as_json(name)), "{listed}");
    }
}

/// "Never" means it (cordelia-node#50): a folder syncs between two devices,
/// and is put on the never-sync list of one of them. From then on nothing of
/// it passes either way: not what was sealed before while no relay was there,
/// not what is written since, by its folder or by the local API, and nor what
/// the other device sends. A new secret for the devices sends none of it
/// either, and `renew` names the folder as not sent. It stays mapped, nothing
/// in it is touched, and the other device is told nothing. A person takes it
/// off at a terminal, and what each wrote meanwhile arrives.
#[test]
fn a_folder_on_the_never_sync_list_is_held_until_it_is_taken_off() {
    let mut relay = relay_started();
    let laptop = device_started("laptop", &relay);
    let desktop = device_started("desktop", &relay);
    let words = makes_a_phrase(&laptop, "laptop");
    adds(&laptop, &desktop, "desktop");
    let (notes_there, there) = notes_of(&laptop);
    let (notes_here, here) = notes_of(&desktop);
    std::fs::write(there.join("shared.md"), "from both\n").unwrap();
    syncs_notes_as_lab(&laptop, &notes_there);
    syncs_notes_as_lab(&desktop, &notes_here);
    let nodes = [&laptop, &desktop];
    wait_for("the first file arrives", &nodes, 120, || {
        read(&here.join("shared.md"))
    });
    wait_for("the laptop has sent it", &nodes, 60, || {
        has_sent_everything(&laptop)
    });

    // Sealed while no relay is there, and then put on the list.
    relay.stop();
    std::fs::write(there.join("late.md"), "sealed before the list\n").unwrap();
    let keys = |of: &Node| -> Vec<String> {
        let held = held(of).into_iter();
        held.map(|(key, _, _)| key).collect()
    };
    wait_for("the laptop has sealed it", &nodes, 60, || {
        keys(&laptop).contains(&"late.md".to_string()).then_some(())
    });
    let said = laptop.cli(&["sync", "never", "~/notes"]);
    relay.start();
    assert!(said.contains("~/notes does not sync from now on"), "{said}");
    std::fs::write(there.join("laptop.md"), "written while it was held\n").unwrap();
    std::fs::write(here.join("desktop.md"), "sent while it was held\n").unwrap();
    let publish = json!({ "channel": "lab", "key": "api.md", "content": "by the API\n" });
    let (status, answer) = laptop.post_told("/api/v1/channels/publish", &publish);
    assert_eq!(status, 409, "{answer}");
    assert!(answer.to_string().contains("never-sync list"), "{answer}");
    wait_for("the desktop has sent its file", &nodes, 60, || {
        has_sent_everything(&desktop)
    });
    // Several cycles and passes of each, before a new secret and after it.
    let names = |memory: &Path| -> Vec<String> {
        let files = files(memory).into_iter();
        files.map(|(name, _)| name).collect()
    };
    let nothing_passed = || {
        std::thread::sleep(std::time::Duration::from_secs(15));
        assert_eq!(names(&there), ["laptop.md", "late.md", "shared.md"]);
        assert_eq!(names(&here), ["desktop.md", "shared.md"]);
        assert_eq!(keys(&desktop), ["desktop.md", "shared.md"]);
    };
    nothing_passed();
    let mut at = renews(&laptop, &["stays"], &words);
    at.says("this device has sent all that it has to send.");
    at.says("~/notes was not sent: your never-sync list has ~/notes.");
    at.done();
    has_applied(&desktop, 2, &nodes);
    nothing_passed();
    let s = state(&laptop);
    assert_eq!(s["level"], "red", "{s}");
    assert_eq!(s["outbox_waiting"], 0, "{s}");
    assert_eq!(s["sync"]["mappings"].as_array().unwrap().len(), 1, "{s}");

    let mut at = laptop.at_terminal(&["sync", "never", "--not", "~/notes"]);
    at.says("goes to your other devices at once:")
        .says("~/notes");
    at.says("Type yes to go on").types("yes");
    at.done();
    let all = ["desktop.md", "laptop.md", "late.md", "shared.md"];
    wait_for("what each wrote arrives", &nodes, 120, || {
        (names(&there) == all && names(&here) == all).then_some(())
    });
    let arrived = read(&here.join("laptop.md"));
    assert_eq!(arrived.unwrap(), "written while it was held\n");
    assert!(conflict_files(&there).is_empty() && conflict_files(&here).is_empty());
}
