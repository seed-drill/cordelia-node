//! `cordelia secret set` and `rm` of a value that Cordelia keeps itself (decision 2026-12-22
//! (native lock), rule 5), and the two questions of the short process that they and a run ask
//! (rule 2), as whole processes with real nodes. The chip is a stand-in in the place of systemd's
//! service ([`common::chip`]).
//!
//! Every value here is invented. No test prints one: a test that fails says that it was there.
#![cfg(target_os = "linux")]

mod common;

use std::os::unix::process::ExitStatusExt;
use std::process::{Command, Output, Stdio};
use std::time::{Duration, Instant};

use common::chip::{Does, StandInChip};
use common::lock::*;
use common::*;
use cordelia_api::native_lock::{Kept, When, keep, openers, record};
use cordelia_core::protocol::SECRET_CHIP_TIMEOUT_SECS;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::{Native, Opener};
use cordelia_crypto::phrase::Phrase;

// ── set, at a terminal ───────────────────────────────────────────────

/// **A value that is typed stands in Cordelia to the byte, and nowhere else** (rule 5): with its
/// letter that is not ASCII and its tab. It is in no file of the laptop's, in no log, and not in
/// what the command said, nor is the seed. The command and the short process are guarded while
/// they have it. Over it the command asks for a yes first, with its day and its device.
#[test]
fn a_value_that_is_typed_stands_in_cordelia_alone() {
    let person = Person::with_a_laptop();
    let set = ["secret", "set", NAME];
    let mut at = person.at(&set);
    at.says(ASKS);
    person.chip.holds_its_answers();
    let asked_before = person.chip.was_asked(0).len();
    at.types(VALUE);
    person.chip.was_asked(asked_before + 1);
    let short = started_by(at.pid());
    assert_eq!(short.len(), 1, "{short:?}");
    assert_eq!(short[0].1, "cordelia secret seed");
    assert!(guarded(at.pid()).0 && guarded(short[0].0).0);
    person.chip.goes_on();
    let said = at.done();
    assert!(!has(said.as_bytes(), VALUE.as_bytes()), "it was shown");
    for says in [
        "Set the secret github-token.",
        "Only your recovery phrase and these devices can open it:\n  this device\nThey get it once a \
         relay has it. Until then this machine has the only copy. cordelia secret list says when.\n",
        "--env <VAR>=github-token --",
        "cordelia secret names --session",
        "Keep the value where you got it from, too.",
    ] {
        assert!(said.replace('\r', "").contains(says), "{says}: {said}");
    }
    person.has(VALUE.as_bytes());
    assert!(
        has(VALUE.as_bytes(), VALUE.as_bytes()),
        "the search finds it"
    );
    let seed = person.chip.seeds().last().unwrap().clone();
    for (file, bytes) in files_under(person.laptop.dir.path()) {
        for secret in [VALUE.as_bytes(), &seed] {
            assert!(!has(&bytes, secret), "{}", file.display());
        }
    }

    // Over it: a no, and a yes.
    for (answer, value) in [("no", VALUE), ("yes", "another invented value")] {
        let mut at = person.at(&set);
        at.says("There is a secret github-token already, set at ")
            .says(" by this device.")
            .says("Nobody can get it back.")
            .says("Type yes to go on")
            .types(answer);
        match answer {
            "yes" => {
                at.says(ASKS).types(value);
                at.done();
            }
            _ => assert!(at.refused().contains("Nothing was changed.")),
        }
        person.has(value.as_bytes());
    }
}

/// **A value that was set reaches no other device by a memory file, and the check's tables on the
/// disk have nothing of it** (rule 5; decision 2026-12-22 (secrets), rule 7): no row, and no hash
/// where it stops a file or where a person lets one go. The laptop knows it from the `set` on,
/// with no run. After a restart it does not know the value, and a file that was stopped waits
/// for the person.
#[test]
fn a_value_that_was_set_stays_out_of_memory_and_the_check_out_of_the_disk() {
    let mut person = Person::with_a_laptop();
    let laptop = &person.laptop;
    let notes = laptop.home().join("notes");
    std::fs::create_dir_all(&notes).unwrap();
    let memory = claude_folder(&laptop.home(), &notes);
    let claude = laptop.home().join(".claude").display().to_string();
    laptop.cli(&["sync", "claude", "--dir", &claude]);
    laptop.cli(&["sync", "map", notes.to_str().unwrap(), "lab"]);
    let hashes = |laptop: &Node| {
        ["secret_rows", "secret_refused", "secret_cleared"].map(|table| -> i64 {
            let asked = format!("SELECT COUNT(hash) FROM {table}");
            let db = db_of(laptop);
            db.query_row(&asked, [], |row| row.get(0)).unwrap()
        })
    };
    let published = |laptop: &Node, all: &[&str]| {
        let asked = serde_json::json!({ "channel": "lab" });
        let answer = laptop.post("/api/v1/channels/entries", asked);
        let each = answer["entries"].as_array().into_iter().flatten();
        let named: Vec<&str> = each.map(|one| one["key"].as_str().unwrap()).collect();
        (named == all).then_some(())
    };

    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    for file in ["cleared.md", "stopped.md"] {
        std::fs::write(memory.join(file), format!("the token is {VALUE}\n")).unwrap();
    }
    std::fs::write(memory.join("ordinary.md"), "ordinary\n").unwrap();
    wait_for("both are stopped", &[laptop], 60, || {
        let said = laptop.cli(&["sync", "status"]);
        let its = "(it has the value of the secret github-token in it)";
        (said.matches(its).count() == 2).then_some(())
    });
    wait_for("the rest syncs", &[laptop], 60, || {
        published(laptop, &["ordinary.md"])
    });
    let file = memory.join("cleared.md").display().to_string();
    let mut at = laptop.at_terminal(&["secret", "clear", &file]);
    at.says("Type yes to go on").types("yes");
    at.done();
    let both = ["cleared.md", "ordinary.md"];
    wait_for("it syncs again", &[laptop], 60, || published(laptop, &both));
    assert_eq!(hashes(laptop), [0; 3]);

    person.laptop.stop();
    person.laptop.start();
    let laptop = &person.laptop;
    wait_for("healthy", &[laptop], 30, || healthy(laptop));
    std::fs::write(memory.join("stopped.md"), "it is out\n").unwrap();
    std::fs::write(memory.join("ordinary.md"), "ordinary, and more\n").unwrap();
    wait_for("the check has been made", &[laptop], 60, || {
        let said = laptop.cli(&["sync", "status"]);
        said.contains("(it had the value of the secret github-token in it)")
            .then_some(())
    });
    assert!(published(laptop, &both).is_some());
}

/// **At the prompt a value is one line of at most 4,000 bytes** (rule 5). A longer one is not
/// cut, and a paste of several lines does not set the first of them. Nothing is kept then, and
/// nothing of it is left for the shell, which would run it as a command.
#[test]
fn a_long_value_and_a_paste_of_several_lines_are_refused_whole() {
    let person = Person::with_a_laptop();
    let set = || {
        let mut at = person.at(&["secret", "set", NAME]);
        at.says(ASKS);
        at
    };
    let of = |bytes: usize| "x".repeat(bytes);
    let lines = "-----BEGIN KEY-----\nline two\nline three\n";
    let in_pieces = [lines.to_string(), "echo of the shell\n".into()];
    for paste in [
        vec![of(4_001) + "\n"],
        vec![of(4_096) + "\n"],
        vec![of(5_000) + "\n"],
        vec![of(3_000), of(3_000) + "\n"],
        vec![lines.to_string()],
        // A terminal can hand on a long paste in pieces.
        in_pieces.to_vec(),
        vec!["one\r\ntwo\r\n".to_string()],
    ] {
        let mut at = set();
        for piece in &paste {
            at.presses(piece.as_bytes());
        }
        let (done, said, left) = at.ends_and_leaves();
        assert!(!done);
        assert!(
            said.contains(
                "That is more than one line, or too long. Set it from a file: cordelia secret set \
                 github-token < <file>."
            ),
            "{said}"
        );
        assert!(!said.contains("xxx") && !said.contains("line t"), "{said}");
        assert_eq!(left, "");
        assert_eq!(person.value_on(&person.laptop, NAME), None);
    }

    // The most, and then more Enters than one, which are no second line.
    let most = of(4_000);
    let mut at = set();
    at.presses(format!("{most}\n\n\n").as_bytes());
    let (done, said, left) = at.ends_and_leaves();
    assert!(done, "{said}");
    assert_eq!(left, "");
    person.has(most.as_bytes());
}

/// What a person takes back as they type is not in the value: a letter of two bytes with one
/// key, a word, the line. Ctrl-C and an empty line set nothing, and the terminal is as it was.
#[test]
fn what_is_taken_back_is_not_in_the_value() {
    let person = Person::with_a_laptop();
    for (typed, kept) in [
        (&b"\n"[..], None),
        (b"\x04", None),
        (b"it\x03", None),
        (
            "wrong\x15 ab c\u{e9}\u{e9}\x7f\x08d word \x17e\n".as_bytes(),
            Some(&b" ab cd e"[..]),
        ),
    ] {
        let mut at = person.at(&["secret", "set", NAME]);
        at.says(ASKS).presses(typed);
        let (done, said) = at.ends();
        assert_eq!(done, kept.is_some(), "{said}");
        let why = match typed {
            b"it\x03" => "Interrupted: the terminal is as it was",
            _ if kept.is_none() => "That value is empty. Nothing was changed.",
            _ => "Set the secret",
        };
        assert!(said.contains(why), "{said}");
        match kept {
            Some(value) => person.has(value),
            None => assert_eq!(person.value_on(&person.laptop, NAME), None),
        }
    }
}

/// **A key that is no letter is refused, and nothing is kept** (rule 5): nothing is shown, so the
/// person cannot see that Ctrl-Z, an arrow or Delete put its bytes into the value, nor the
/// brackets that a terminal puts around a paste. A tab is part of a value. From a pipe each byte
/// is meant, and is kept.
#[test]
fn a_key_that_is_no_letter_is_not_in_the_value() {
    let person = Person::with_a_laptop();
    for typed in [
        &b"ghx_1b9Z\x1ak3vQ\n"[..],
        b"ghx_1b9Z\x1b[Dk3vQ\n",
        b"ghx_1b9Z\x1b[3~k3vQ\n",
        b"\x1b[200~ghx_1b9Zk3vQ\x1b[201~\n",
    ] {
        let mut at = person.at(&["secret", "set", NAME]);
        at.says(ASKS).presses(typed);
        let said = at.refused();
        assert!(
            said.contains(
                "A key that is no letter was pressed, such as an arrow. Nothing was changed. Run \
                 the same command again."
            ),
            "{said}"
        );
        assert!(!said.contains("k3vQ"), "it shows what was typed");
        assert!(person.value_on(&person.laptop, NAME).is_none());
    }
    let mut at = person.at(&["secret", "set", NAME]);
    at.says(ASKS).presses(b"ghx_1b9Z\tk3vQ\n");
    at.done();
    person.has(b"ghx_1b9Z\tk3vQ");
    assert_done(&person.sets_from_a_pipe("with-colours", b"\x1b[31mred\x1b[0m\x1a"));
    let kept = person.value_on(&person.laptop, "with-colours").unwrap();
    assert!(kept == b"\x1b[31mred\x1b[0m\x1a");
}

/// **A value is dated once it is typed, and not when it was asked for** (rule 5). A prompt can stay
/// open for an hour. Dated from its start, the value would lose to one that another device set
/// meanwhile, and a person's list would say a wrong time.
#[test]
fn a_value_is_dated_once_it_is_typed() {
    let person = Person::with_a_laptop();
    let mut at = person.at(&["secret", "set", NAME]);
    at.says(ASKS);
    std::thread::sleep(Duration::from_secs(3));
    let typed_at = chrono::Utc::now().timestamp();
    at.types("typed late");
    at.done();
    let listed = person
        .laptop
        .post("/api/v1/secrets/list", serde_json::json!({}));
    let date = listed["kept"][0]["date"].as_i64().unwrap();
    assert!(date >= typed_at, "{} seconds before", typed_at - date);
}

/// **A value that came while the person typed is not written over** (rule 5). At the prompt for
/// a new name a script sets it by a pipe. What is typed then is refused, and the script's stays.
/// And of two scripts at once that set one new name, one is told that it did not.
#[test]
fn what_came_during_the_prompt_is_not_written_over() {
    let person = Person::with_a_laptop();
    let mut at = person.at(&["secret", "set", NAME]);
    at.says(ASKS);
    assert_done(&person.sets_from_a_pipe(NAME, b"of a script"));
    at.types("typed");
    let said = at.refused();
    assert!(
        said.contains("The secret changed while this command ran, so nothing was changed."),
        "{said}"
    );
    person.has(b"of a script");

    let values = ["of the first", "of the second"];
    let ended: Vec<Output> = std::thread::scope(|all| {
        let sets = values
            .map(|value| all.spawn(|| person.sets_from_a_pipe("deploy-token", value.as_bytes())));
        sets.into_iter().map(|one| one.join().unwrap()).collect()
    });
    let done: Vec<usize> = (0..2).filter(|n| ended[*n].status.success()).collect();
    assert_eq!(done.len(), 1, "one of them set it");
    let kept = person.value_on(&person.laptop, "deploy-token").unwrap();
    assert!(kept == values[done[0]].as_bytes());
}

/// Where the node's answer to the last call is lost, the command says that it does not know what
/// became of it: the node has done it. Run again, it shows what is there.
#[test]
fn a_set_whose_answer_is_lost_says_that_it_does_not_know() {
    let person = Person::with_a_laptop();
    let lost = Answers::losing(
        &person.laptop,
        |_, _| {},
        |path| path.ends_with("/value/set").then_some(true),
    );
    // The check's folder is no link, or the command reads nothing in it: a copy of it.
    let (link, own) = (lost.data_dir.join("secrets"), person.laptop.data_dir());
    std::fs::remove_file(&link).unwrap();
    let copied = Command::new("cp")
        .arg("-a")
        .arg(own.join("secrets"))
        .arg(&link)
        .status();
    assert!(copied.unwrap().success());
    let through = [("CORDELIA_DATA_DIR", lost.data_dir.to_str().unwrap())];
    let set = ["secret", "set", NAME];
    let command = with_the_chip(&person.laptop, &person.chip, BIN, &through, &set);
    let said = refusal(&asked(command, b"it").wait_with_output().unwrap());
    assert!(
        said.contains("does not know if anything was changed. Run the same command again."),
        "{said}"
    );
    person.has(b"it");
    let mut at = person.at(&set);
    at.says("There is a secret github-token already")
        .types("no");
    at.refused();
}

// ── set, from a pipe ─────────────────────────────────────────────────

/// **From a pipe a line loses its line end, and a private key keeps every byte** (rule 5). A
/// pipe sets only a name that is new: the refusal has both commands of the way for a key.
#[test]
fn a_pipe_sets_a_new_name() {
    let person = Person::with_a_laptop();
    let file = "-----BEGIN\n\tit\r\nis\n-----END\n";
    for (name, given, kept) in [
        (NAME, &b"token\n"[..], &b"token"[..]),
        ("deploy", file.as_bytes(), file.as_bytes()),
        ("most", &[b'x'; 4_096], &[b'x'; 4_096]),
    ] {
        let said = assert_done(&person.sets_from_a_pipe(name, given));
        assert!(said.contains(&format!("Set the secret {name}.")), "{said}");
        assert_eq!(said.contains("too short to hide"), name == NAME, "{said}");
        assert!(person.value_on(&person.laptop, name).unwrap() == kept);
    }
    let over = refusal(&person.sets_from_a_pipe(NAME, b"another"));
    for command in [
        "  cordelia secret rm github-token\n",
        "  cordelia secret set github-token < <file>",
    ] {
        assert!(over.contains(command), "{over}");
    }
    person.has(b"token");
    for (given, why) in [
        (&b"to\0ken"[..], "a zero byte"),
        (&[b'x'; 4_097], "4096 bytes at most"),
        (b"\n", "That value is empty."),
        (b"", "No value came"),
    ] {
        let said = refusal(&person.sets_from_a_pipe("none", given));
        assert!(said.contains(why), "{said}");
        assert_eq!(person.value_on(&person.laptop, "none"), None);
    }
}

// ── rm ───────────────────────────────────────────────────────────────

/// **`rm` says that it ends the only copy, and a name that is both loses both** (rule 5), on
/// every device, with secrets off too. With a no nothing goes. The laptop then has nothing to
/// look for under the name.
#[test]
fn a_name_that_is_both_is_shown_as_both_and_goes_from_every_device() {
    let person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the desktop has the value", &all, 90, || {
        person.value_on(&desktop, NAME)
    });
    // As another device, or a thief, has the name point to a vault.
    let db = db_of(&person.laptop);
    let own = NodeIdentity::from_file(&person.laptop.data_dir().join("identity.key")).unwrap();
    let to = cordelia_core::secrets::Reference::of("work", "secret", "github", "token").unwrap();
    let name = cordelia_core::secrets::SecretName::of(NAME).unwrap();
    let now = chrono::Utc::now().timestamp();
    cordelia_api::secret_names::add(&db, &own, &name, &to, None, false, now).unwrap();
    drop(db);

    // `set` takes no name that points to a vault.
    let said = person.at(&["secret", "set", NAME]).refused();
    assert!(said.contains("The name github-token points to a vault"));

    let config = std::fs::read_to_string(person.laptop.config()).unwrap();
    let off = config.replace("enabled = true", "enabled = false");
    assert_ne!(config, off);
    std::fs::write(person.laptop.config(), off).unwrap();
    for answer in ["no", "yes"] {
        let mut at = person.at(&["secret", "rm", NAME]);
        at.says("Cordelia has the only copy. Nobody can get it back.")
            .says("If somebody saw the value, change it where it is from.")
            .says("vault work, mount secret, path github, field token")
            .says("Type yes to go on")
            .types(answer);
        let (done, said) = at.ends();
        assert_eq!(done, answer == "yes", "{said}");
        let held = person.laptop.post(
            "/api/v1/secrets/value/held",
            serde_json::json!({ "name": NAME }),
        );
        for part in ["value", "reference"] {
            assert_eq!(held[part].is_null(), done, "{part}: {answer}");
        }
        assert_eq!(held["looked_for"], !done);
    }
    wait_for("it goes from the desktop", &all, 90, || {
        person.value_on(&desktop, NAME).is_none().then_some(())
    });
}

/// `set` and `rm` are refused on `device` before they ask for anything, for this reason, and
/// what is there stays. A run starts nothing for it, and the list says that it is not set up.
fn opens_nothing(person: &Person, device: &Node, why: &str) {
    for args in [
        ["secret", "set", "another"],
        ["secret", "set", NAME],
        ["secret", "rm", NAME],
    ] {
        let said = at(device, &person.chip, &args).refused_within(Duration::from_secs(60));
        assert!(said.contains(why), "{args:?}: {said}");
        assert!(!said.contains("Type yes") && !said.contains(ASKS), "{said}");
    }
    assert!(person.value_on(device, NAME).unwrap() == VALUE.as_bytes());
    let env = format!("T={NAME}");
    let ran = refusal(&runs(device, &person.chip, &[&env], &["true"]));
    let why = why.replace('\r', "");
    assert!(
        ran.contains("so it started nothing.") && ran.contains(&why),
        "{ran}"
    );
    let list = device.cli(&["secret", "list"]);
    let is_the_ninth = why.contains("no place");
    let says = match is_the_ninth {
        true => "! Seven other devices open your secrets, and there is no place for this one.",
        false => "! This device is not set up to open the secrets",
    };
    assert!(list.starts_with(says), "{list}");
}

/// **A device that does not open the secrets is told so before anything is asked** (rule 3), by
/// `set` and by `rm`, with what to do: one that was never set up, one whose block is of an older
/// opener than the record, and the ninth. What is there stays.
#[test]
fn a_device_that_opens_nothing_sets_and_removes_nothing() {
    let mut person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the desktop has the value", &all, 90, || {
        person.value_on(&desktop, NAME)
    });
    let to_setup = "set it up at a terminal:\r\n  cordelia secret setup";
    opens_nothing(&person, &desktop, to_setup);

    // The block from before a second `setup`, as an older database has it.
    let older = cordelia_storage::meta::get(
        &db_of(&person.laptop),
        cordelia_storage::meta::SECRET_OPENER,
    );
    let older = older.unwrap().unwrap();
    is_set_up(&person.laptop, &person.chip, &person.words);
    let puts = |block: &str| {
        let db = db_of(&person.laptop);
        cordelia_storage::meta::set(&db, cordelia_storage::meta::SECRET_OPENER, block).unwrap();
    };
    let newer = cordelia_storage::meta::get(
        &db_of(&person.laptop),
        cordelia_storage::meta::SECRET_OPENER,
    );
    puts(&older);
    opens_nothing(&person, &person.laptop, to_setup);
    puts(&newer.unwrap().unwrap());

    // Seven others that were before it.
    let signs = person.phrase().signing_key().unwrap();
    person.laptop.stop();
    let (db, now) = (db_of(&person.laptop), chrono::Utc::now().timestamp());
    let own = NodeIdentity::from_file(&person.laptop.data_dir().join("identity.key")).unwrap();
    for n in 1..=7 {
        let (name, record) = of_the_persons_own(&signs, n);
        let agreed = Some(now);
        let kept = match n {
            7 => plants(&db, &own, &name, record, now),
            _ => keep(&db, &own, &name, record, When { now, agreed }).unwrap() == Kept::Yes,
        };
        assert!(kept, "{n}");
    }
    drop(db);
    person.laptop.start();
    wait_for("healthy", &[&person.laptop], 30, || healthy(&person.laptop));
    opens_nothing(&person, &person.laptop, "there is no place for this one");
}

/// **The node dates a value by a clock that a relay checked** (rule 5). Where none has since the
/// node started, `set` says so before it asks for the value.
#[test]
fn with_no_relay_since_the_start_nothing_is_set() {
    let mut person = Person::with_a_laptop();
    person.laptop.stop();
    person.relay.stop();
    person.laptop.start();
    wait_for("healthy", &[&person.laptop], 30, || healthy(&person.laptop));
    let set = ["secret", "set", NAME];
    let said = person.at(&set).refused_within(Duration::from_secs(60));
    let why = "No relay has checked the clock of this machine since it started or woke. Run \
               cordelia status.";
    assert!(said.contains(why), "{said}");
    assert!(!said.contains(ASKS), "{said}");
    assert!(refusal(&person.sets_from_a_pipe(NAME, b"it")).contains(why));
    assert_eq!(person.value_on(&person.laptop, NAME), None);
}

// ── The chip, and the two questions ──────────────────────────────────

/// **A chip that is busy is asked again, and until the alarm** (rule 2). One that never takes the
/// connection is said to be busy, and not to need the twelve words of a `setup`. One that works
/// and opens nothing of this device's is what `setup` is for.
#[test]
fn a_busy_chip_is_asked_again_and_sends_nobody_to_setup() {
    let person = Person::with_a_laptop();
    let sets = |chip: &StandInChip| sets_from_a_pipe(&person.laptop, chip, NAME, b"it");
    let busy = StandInChip::that(Does::Closes);
    let began = Instant::now();
    let said = refusal(&sets(&busy));
    assert!(
        said.contains("The chip is busy. Run the same command again."),
        "{said}"
    );
    assert!(!said.contains("setup"), "{said}");
    assert!(began.elapsed() >= Duration::from_secs(SECRET_CHIP_TIMEOUT_SECS - 1));
    // Each quarter of a second until then, and on a slow machine less often.
    let (asked, most) = (
        busy.connections(),
        4 * SECRET_CHIP_TIMEOUT_SECS as usize + 1,
    );
    assert!((most / 2..=most).contains(&asked), "{asked}");

    let another = StandInChip::that(Does::as_a_chip());
    let said = refusal(&sets(&another));
    assert!(said.contains("does not open what this device keeps"));
    assert!(said.contains("cordelia secret setup"), "{said}");
    assert_eq!(person.value_on(&person.laptop, NAME), None);
    assert_done(&sets(&person.chip));
    person.has(b"it");
}

/// A question to open `records`, by the opener whose block is `block`.
fn opens(block: &[u8], phrase: &Phrase, records: &[&[u8]]) -> Vec<u8> {
    let phrase = phrase.public_key().unwrap();
    let mut question = [
        &b"open"[..],
        &part(block),
        &part(&phrase),
        &part(&[records.len() as u8]),
    ]
    .concat();
    for record in records {
        question.extend([part(TOKEN.as_bytes()), part(record)].concat());
    }
    question
}

/// A device's opener whose seed a stand-in has, with a value that is sealed to it.
struct Opens {
    chip: StandInChip,
    question: Vec<u8>,
}

impl Opens {
    fn that(does: Does) -> Self {
        let chip = StandInChip::that(does);
        let made = chip.in_the_place_of_the_service(BIN, &["secret", "seed"]);
        let made = asked(made, b"make").wait_with_output().unwrap();
        let [block, key, kem] = &parts_of(&made.stdout)[..] else {
            panic!("no opener was made");
        };
        use cordelia_crypto::identity::SignedKemKey;
        use cordelia_crypto::native_lock::{Whose, Word};
        let phrase = Phrase::parse(&a_phrase_of_words_that_nothing_else_says()).unwrap();
        let (signs, recovery) = (phrase.signing_key().unwrap(), phrase.opener().unwrap());
        let whose = Whose::Device {
            key: [5; 32],
            keeper: 1,
            asks: 1,
        };
        let of_the_phrase = Word::by(&signs, 1, Whose::ThePhrase, &recovery.public_key());
        let its = Word::by(&signs, 1, whose, key[..].try_into().unwrap());
        let public = signs.public_key();
        let read = |word: &Word, kem: &SignedKemKey| {
            let name = word.entry_name(&public).unwrap();
            Opener::read(&public, &name, &Opener::record(word, kem).unwrap()).unwrap()
        };
        let to = [
            read(&of_the_phrase, &recovery.signed_kem_key().unwrap()),
            read(&its, &SignedKemKey::from_bytes(kem).unwrap()),
        ];
        let seed: [u8; 32] = chip.seeds()[0][..].try_into().unwrap();
        let signer = NodeIdentity::from_seed(seed).unwrap();
        let record = Native::set(&signer, &its, TOKEN, 9, VALUE.as_bytes(), &to).unwrap();
        let question = opens(block, &phrase, &[&record]);
        Self { chip, question }
    }

    fn seed(&self) -> Command {
        let arguments = ["secret", "seed"];
        self.chip.in_the_place_of_the_service(BIN, &arguments)
    }
}

/// **Many runs at once all get their values** (rule 2): the service takes 16 connections of one
/// user, and cuts the others. Each is asked again, and all of them open within the alarm.
#[test]
fn many_short_processes_at_once_all_open() {
    let it = Opens::that(Does::TakesAtOnce(16));
    let started: Vec<_> = (0..40).map(|_| asked(it.seed(), &it.question)).collect();
    for one in started {
        let ended = one.wait_with_output().unwrap();
        assert!(ended.status.success(), "{:?}", ended.status.signal());
        let answer = parts_of(&ended.stdout);
        assert!(answer.len() == 2 && answer[1] == VALUE.as_bytes());
    }
    assert!(it.chip.connections() > 42, "some were cut");
}

/// **No value is written to a terminal** (rule 2): the same question that is answered to a pipe
/// gets no answer there, and the chip is not asked. And the process is guarded while it has the
/// value's seed.
#[test]
fn the_question_to_open_is_not_answered_at_a_terminal() {
    let it = Opens::that(Does::as_a_chip());
    it.chip.holds_its_answers();
    let before = it.chip.was_asked(2).len();
    let process = asked(it.seed(), &it.question);
    it.chip.was_asked(before + 1);
    assert_eq!(guarded(process.id()), (true, "1 1".to_string()));
    it.chip.goes_on();
    let ended = process.wait_with_output().unwrap();
    assert!(has(&ended.stdout, VALUE.as_bytes()), "the search finds it");
    assert_eq!(ended.stderr, b"");

    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("question");
    std::fs::write(&file, &it.question).unwrap();
    let asks = format!("exec \"$0\" secret seed < '{}'", file.display());
    let mut command = it
        .chip
        .in_the_place_of_the_service("/bin/sh", &["-c", &asks, BIN]);
    command.stdin(Stdio::null());
    let connections = it.chip.connections();
    let (done, said) = AtTerminal::running("laptop", command, &[], None).ends();
    assert!(!has(said.as_bytes(), VALUE.as_bytes()), "it was shown");
    assert!(!done && said.contains("This command is for Cordelia itself."));
    assert_eq!(it.chip.connections(), connections);
}

/// The openers that a value is sealed to are those that the node has as it is set: a second
/// laptop that is set up after has a copy by its own `setup`, and of what is set from then on
/// by the first one's `set`, which names it.
#[test]
fn what_is_set_has_a_copy_for_each_device_that_is_set_up() {
    let person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let chip = StandInChip::that(Does::as_a_chip());
    is_set_up(&desktop, &chip, &person.words);
    let its = NodeIdentity::from_seed(chip.seeds()[0][..].try_into().unwrap()).unwrap();
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the laptop knows the desktop's opener", &all, 90, || {
        (openers(&db_of(&person.laptop)).unwrap().len() == 3).then_some(())
    });
    let said = assert_done(&person.sets_from_a_pipe("later", b"set after"));
    assert!(said.contains("\"desktop\""), "{said}");
    let key = person.phrase().public_key().unwrap();
    for (name, value) in [(NAME, VALUE), ("later", "set after")] {
        let entry = format!("value/{name}");
        let value_there = wait_for("the desktop has a copy", &all, 90, || {
            let held = record(&db_of(&desktop), &entry).unwrap()?;
            let read = Native::read(&key, &entry, &held).unwrap();
            read.open(&its).ok().map(|value| value.to_vec())
        });
        assert!(value_there == value.as_bytes(), "{name}");
    }
    // The desktop's own goes the same way, over the laptop's.
    let mut at = at(&desktop, &chip, &["secret", "set", NAME]);
    at.says("Type yes to go on").types("yes");
    at.says(ASKS).types("rotated on the desktop");
    at.done();
    wait_for("the laptop has it", &all, 90, || {
        let value = person.value_on(&person.laptop, NAME)?;
        (value == b"rotated on the desktop").then_some(())
    });
}
