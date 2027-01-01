//! How an agent uses a secret that Cordelia keeps itself (decision 2026-12-22 (native lock),
//! rule 5), as whole processes with real nodes and a relay: a run, on the laptop that set the
//! value and on another, the list, the yes to one that was a vault's, and what a new recovery
//! phrase takes away. The chip is a stand-in in the place of systemd's service
//! ([`common::chip`]), and so is the vault's program ([`common::vault`]).
//!
//! Every value here is invented. No test prints one: a test that fails says that it was there.
#![cfg(target_os = "linux")]

mod common;

use std::process::Output;

use common::chip::{Does, StandInChip};
use common::lock::*;
use common::vault::{StandIn, configured, logs_in, on_with};
use common::*;
use cordelia_api::native_lock::{Kept, When, keep, openers, record};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::Native;

/// What a run printed of itself: its one line on the standard error.
fn line_of(ran: &Output) -> String {
    let said = String::from_utf8(ran.stderr.clone()).unwrap();
    let mut lines = said.lines().filter(|line| line.starts_with("cordelia: "));
    lines.next().unwrap_or_default().to_string()
}

fn why_not(ran: &Output) -> String {
    assert!(!ran.status.success());
    assert_eq!(ran.stdout, b"", "nothing was started");
    String::from_utf8(ran.stderr.clone()).unwrap()
}

/// A program that writes its whole environment to the file `$1`, prints the variable `T`, and
/// ends with 7.
const TELLS: &str = "cat /proc/$$/environ > \"$1\"; printf 'it is %s\\n' \"$T\"; exit 7";

/// **A person with no vault, from the first step to the last** (the path of the third slice's
/// review): the empty list and an unknown name say `set` first, `set` keeps the value, and an
/// agent uses it by name. The program has it to the byte. Nothing else does: not the output,
/// which is cleaned, not the line of the run, and no file of the laptop's. The run works with no
/// relay, and leaves no word of it but the check's row, in memory. A session starts with the name.
#[test]
fn a_person_with_no_vault_sets_a_secret_and_an_agent_uses_it() {
    let mut person = Person::with_a_laptop();
    let list = person.laptop.cli(&["secret", "list"]);
    let first = list
        .find("cordelia secret set <name>")
        .expect("it says how");
    assert!(
        first < list.find("cordelia secret add <name>").unwrap(),
        "{list}"
    );
    let session = ["secret", "names", "--session"];
    assert_eq!(person.laptop.cli(&session), "");
    let env = format!("T={NAME}");
    let none = why_not(&runs(&person.laptop, &person.chip, &[&env], &["true"]));
    let first = none
        .find("cordelia secret set github-token")
        .expect("it says how");
    assert!(first < none.find("cordelia secret add github-token").unwrap());

    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    person.relay.stop();
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("environment");
    let program = ["/bin/sh", "-c", TELLS, "sh", file.to_str().unwrap()];
    let asked_before = person.chip.connections();
    let ran = runs(&person.laptop, &person.chip, &[&env], &program);
    assert_eq!(
        ran.status.code(),
        Some(7),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(person.chip.connections(), asked_before + 1);
    let environment = std::fs::read(&file).unwrap();
    let variable = format!("T={VALUE}\0");
    assert!(
        has(&environment, variable.as_bytes()),
        "the program did not get it"
    );
    assert!(!has(&ran.stdout, VALUE.as_bytes()) && !has(&ran.stderr, VALUE.as_bytes()));
    let out = String::from_utf8(ran.stdout.clone()).unwrap();
    assert!(out.starts_with("it is ") && out.contains(NAME), "{out}");
    let day = chrono::Utc::now().format("%-d %b");
    let line =
        format!("cordelia: /bin/sh gets the secret github-token (set {day} on this device).");
    assert_eq!(line_of(&ran), line);

    let db = db_of(&person.laptop);
    let count = |table: &str| -> i64 {
        let asked = format!("SELECT COUNT(*) FROM {table}");
        db.query_row(&asked, [], |row| row.get(0)).unwrap()
    };
    assert_eq!(count("secret_rows"), 0);
    let ran_here = "secrets_here WHERE ran_at IS NOT NULL";
    assert_eq!(count(ran_here), 0);
    for (file, bytes) in files_under(person.laptop.dir.path()) {
        assert!(!has(&bytes, VALUE.as_bytes()), "{}", file.display());
    }
    let session = person.laptop.cli(&session);
    assert!(
        session.contains("without their values: github-token."),
        "{session}"
    );
    let list = person.laptop.cli(&["secret", "list"]);
    assert!(
        list.starts_with("github-token\n  kept by Cordelia, set at "),
        "{list}"
    );
    assert!(
        list.contains(" by this device, has a copy for this device\n"),
        "{list}"
    );
}

/// **Two laptops, and both ways to get a copy** (rule 3): the second is set up after one value was
/// set, and before another. A run there takes both by one question to its chip, and says which
/// device set them. What the second sets, the first runs. A third device that is not set up runs
/// none, and its list says what to do.
#[test]
fn a_second_laptop_runs_what_the_first_one_set() {
    let person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe("before", b"an invented value, set before"));
    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let chip = StandInChip::that(Does::as_a_chip());
    is_set_up(&desktop, &chip, &person.words);
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the laptop knows the desktop's opener", &all, 90, || {
        (openers(&db_of(&person.laptop)).unwrap().len() == 3).then_some(())
    });
    assert_done(&person.sets_from_a_pipe("after", b"an invented value, set after"));
    wait_for("the desktop has it", &all, 90, || {
        person.value_on(&desktop, "after")
    });

    let dir = tempfile::tempdir().unwrap();
    let is = dir.path().join("is");
    std::fs::write(
        &is,
        "an invented value, set before|an invented value, set after",
    )
    .unwrap();
    let same = "[ \"$A|$B\" = \"$(cat \"$1\")\" ]";
    let program = ["/bin/sh", "-c", same, "sh", is.to_str().unwrap()];
    let asked_before = chip.connections();
    let ran = runs(&desktop, &chip, &["A=before", "B=after"], &program);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert_eq!(
        chip.connections(),
        asked_before + 1,
        "one question for both"
    );
    let day = chrono::Utc::now().format("%-d %b");
    let of = format!("(set {day} on \"laptop\")");
    let line = format!("cordelia: /bin/sh gets the secrets after {of} and before {of}.");
    assert_eq!(line_of(&ran), line);

    // And back: the desktop puts another in the place of the laptop's.
    let mut at = at(&desktop, &chip, &["secret", "set", "after"]);
    at.says("Type yes to go on").types("yes");
    at.says(ASKS).types("rotated on the desktop");
    at.done();
    wait_for("the laptop has it", &all, 90, || {
        let value = person.value_on(&person.laptop, "after")?;
        (value == b"rotated on the desktop").then_some(())
    });
    let same = ["/bin/sh", "-c", "[ \"$B\" = 'rotated on the desktop' ]"];
    let ran = runs(&person.laptop, &person.chip, &["B=after"], &same);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    assert!(line_of(&ran).ends_with(&format!("after (set {day} on \"desktop\").")));

    let tablet = with_secrets_on("tablet", &person.relay, &[]);
    adds(&person.laptop, &tablet, "tablet");
    wait_for("the tablet has it", &[&person.relay, &tablet], 90, || {
        person.value_on(&tablet, "after")
    });
    let why = why_not(&runs(&tablet, &chip, &["A=after"], &["true"]));
    for says in [
        "could not read the secret after, so it started nothing.",
        "cordelia secret setup",
        "Or run this command on a device that is set up.",
    ] {
        assert!(why.contains(says), "{says}: {why}");
    }
    let list = tablet.cli(&["secret", "list"]);
    assert!(
        list.starts_with("! This device is not set up to open the secrets"),
        "{list}"
    );
    assert!(list.contains(", has no copy for this device\n"), "{list}");
}

/// **One run takes a secret of a vault and one that Cordelia keeps** (rule 5), and its line says of
/// each where it is from. A vault's name that another laptop gives a value waits for a yes: until
/// then nothing runs with it, and no session has it (rule 8 of the other record). After the yes the
/// value counts over the place. `add` takes no name that has a value.
#[test]
fn a_vaults_name_that_gets_a_value_waits_for_a_yes() {
    let mut person = Person::with_a_laptop();
    let vault = StandIn::new();
    vault.has(
        "secret/db",
        serde_json::json!({ "token": "invented, in the vault" }),
    );
    vault.has(
        "secret/github",
        serde_json::json!({ "token": "invented, of the vault" }),
    );
    person.laptop.stop();
    configured(&person.laptop, &on_with(&vault, ""));
    logs_in(&person.laptop);
    person.laptop.start();
    wait_for("healthy", &[&person.laptop], 30, || healthy(&person.laptop));
    let adds_to = |name: &'static str, path: &'static str| {
        [
            "secret", "add", name, "--vault", "work", "--path", path, "--field", "token",
        ]
    };
    person.laptop.at_terminal(&adds_to("db", "db")).done();
    person.laptop.at_terminal(&adds_to(NAME, "github")).done();
    wait_for(
        "a relay checked the clock",
        &[&person.relay, &person.laptop],
        60,
        || {
            let held = serde_json::json!({ "name": NAME });
            let held = person.laptop.post("/api/v1/secrets/value/held", held);
            held["date"].as_u64()
        },
    );
    assert_done(&person.sets_from_a_pipe("own", b"invented, kept"));
    let both = [
        "/bin/sh",
        "-c",
        "[ \"$A|$B\" = 'invented, in the vault|invented, kept' ]",
    ];
    let ran = runs(&person.laptop, &person.chip, &["A=db", "B=own"], &both);
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );
    let day = chrono::Utc::now().format("%-d %b");
    let line = line_of(&ran);
    assert!(
        line.contains("the secrets db (vault work at https://vault.example.org:8200) and own"),
        "{line}"
    );
    assert!(
        line.ends_with(&format!("own (set {day} on this device).")),
        "{line}"
    );

    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let chip = StandInChip::that(Does::as_a_chip());
    is_set_up(&desktop, &chip, &person.words);
    let all = [&person.relay, &person.laptop, &desktop];
    // By hand, as a program of somebody who has the desktop: `set` would refuse the name.
    wait_for("the desktop has the name", &all, 90, || {
        desktop
            .cli(&["secret", "list"])
            .contains(NAME)
            .then_some(())
    });
    let (db, now) = (db_of(&desktop), chrono::Utc::now().timestamp());
    let to = openers(&db).unwrap();
    let its = opener_of(&chip);
    let word = to.iter().map(|one| one.word());
    let word = { word }
        .find(|word| *word.opener() == its.public_key())
        .unwrap();
    let record = Native::set(&its, word, TOKEN, now as u64, b"invented, of a thief", &to).unwrap();
    let own = NodeIdentity::from_file(&desktop.data_dir().join("identity.key")).unwrap();
    let agreed = Some(now);
    let kept = keep(&db, &own, TOKEN, record, When { now, agreed }).unwrap();
    assert_eq!(kept, Kept::Yes);
    drop(db);
    // The node sends what another program wrote with what it writes itself.
    assert_done(&sets_from_a_pipe(
        &desktop,
        &chip,
        "another",
        b"invented, another",
    ));
    wait_for("the laptop has both", &all, 120, || {
        person.value_on(&person.laptop, NAME)?;
        person.value_on(&person.laptop, "another")
    });

    let env = format!("T={NAME}");
    let why = why_not(&runs(&person.laptop, &person.chip, &[&env], &["true"]));
    assert!(why.contains("cordelia secret accept github-token"), "{why}");
    let session = person.laptop.cli(&["secret", "names", "--session"]);
    assert!(
        session.contains("another") && !session.contains(NAME),
        "{session}"
    );
    let list = person.laptop.cli(&["secret", "list"]);
    assert!(
        list.contains("No agent here gets it until you say yes: cordelia secret accept"),
        "{list}"
    );
    assert!(list.contains("The name points to a vault too."), "{list}");
    let said = person
        .laptop
        .at_terminal(&adds_to(NAME, "github"))
        .refused();
    assert!(
        said.contains("Cordelia keeps the value of the secret github-token itself"),
        "{said}"
    );
    for (answer, runs_now) in [("no", false), ("yes", true)] {
        let mut at = person.laptop.at_terminal(&["secret", "accept", NAME]);
        at.says("vault work, mount secret, path github, field token")
            .says("Cordelia keeps a value under this name itself now, set at ")
            .says("\"desktop\"")
            .says("Type yes to go on")
            .types(answer);
        assert_eq!(at.ends().0, runs_now);
        let gets = ["/bin/sh", "-c", "[ \"$T\" = 'invented, of a thief' ]"];
        let ran = runs(&person.laptop, &person.chip, &[&env], &gets);
        assert_eq!(ran.status.success(), runs_now, "{answer}");
    }
}

/// **Each refusal of a run has its next step** (rule 5): no copy for this device, a value that no
/// program can take, a chip that is busy, and one that does not open what this device keeps. And
/// twenty runs at once all get their value.
#[test]
fn a_run_says_why_it_started_nothing_and_twenty_at_once_all_start() {
    let person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe(NAME, VALUE.as_bytes()));
    let env = format!("T={NAME}");
    let why =
        |chip: &StandInChip, env: &str| why_not(&runs(&person.laptop, chip, &[env], &["true"]));

    // By other programs: a value with a zero byte, and one that is sealed to the phrase alone.
    let (db, now) = (db_of(&person.laptop), chrono::Utc::now().timestamp());
    let to = openers(&db).unwrap();
    let its = opener_of(&person.chip);
    let (phrases, own) = (
        &to[..1],
        to.iter().find(|one| !one.is_the_phrase()).unwrap(),
    );
    let own_key = NodeIdentity::from_file(&person.laptop.data_dir().join("identity.key")).unwrap();
    let plants = |name: &str, value: &[u8], to: &[cordelia_crypto::native_lock::Opener]| {
        let record = Native::set(&its, own.word(), name, now as u64, value, to).unwrap();
        let agreed = Some(now);
        let kept = keep(&db, &own_key, name, record, When { now, agreed }).unwrap();
        assert_eq!(kept, Kept::Yes);
    };
    plants("value/zero", b"to\0ken", &to);
    plants("value/none", b"token", phrases);
    let said = why(&person.chip, "T=zero");
    assert!(
        said.contains("secret zero") && said.contains("a zero byte"),
        "{said}"
    );
    let said = why(&person.chip, "T=none");
    let set = said
        .find("cordelia secret set none")
        .expect("the way with no twelve words");
    assert!(set < said.find("cordelia secret setup").unwrap(), "{said}");
    let list = person.laptop.cli(&["secret", "list"]);
    assert!(list.contains(", has no copy for this device\n"), "{list}");

    let busy = why(&StandInChip::that(Does::Closes), &env);
    assert!(
        busy.contains("The chip is busy. Run the same command again."),
        "{busy}"
    );
    assert!(!busy.contains("setup"), "{busy}");
    let another = why(&StandInChip::that(Does::as_a_chip()), &env);
    assert!(another.contains("cordelia secret setup"), "{another}");

    // **One asks the chip at a time** (rule 2). A real one takes four seconds for each, and none
    // of three that asked together had an answer in ten.
    let gets = ["/bin/sh", "-c", "[ -n \"$T\" ]"];
    person.chip.takes(std::time::Duration::from_millis(100));
    std::thread::scope(|all| {
        let run = || runs(&person.laptop, &person.chip, &[&env], &gets);
        let started: Vec<_> = (0..20).map(|_| all.spawn(run)).collect();
        for ran in started {
            let ran = ran.join().unwrap();
            assert!(
                ran.status.success(),
                "{}",
                String::from_utf8_lossy(&ran.stderr)
            );
        }
    });
    assert_eq!(person.chip.most_at_once(), 1);
}

/// **A command asks its node once it has its turn at the chip, and not before** (rule 2). As one
/// waits, a value is replaced, and another device is set up. The run gets the new value, and what
/// is set has a copy for that device.
#[test]
fn what_came_as_a_command_waited_for_the_chip_is_what_it_uses() {
    let person = Person::with_a_laptop();
    assert_done(&person.sets_from_a_pipe(NAME, b"the value of before"));
    let (db, now) = (db_of(&person.laptop), chrono::Utc::now().timestamp());
    let own_key = NodeIdentity::from_file(&person.laptop.data_dir().join("identity.key")).unwrap();
    let keeps = |name: &str, record: Vec<u8>| {
        let agreed = Some(now);
        let kept = keep(&db, &own_key, name, record, When { now, agreed }).unwrap();
        assert_eq!(kept, Kept::Yes);
    };
    let env = format!("T={NAME}");
    // `waits` while another run has the turn. Then something `comes`, and the chip goes on.
    let as_it_waits = |waits: &(dyn Fn() -> std::process::Output + Sync), comes: &dyn Fn()| {
        let asked = person.chip.was_asked(0).len();
        person.chip.holds_its_answers();
        std::thread::scope(|all| {
            let has_the_turn = all.spawn(|| runs(&person.laptop, &person.chip, &[&env], &["true"]));
            person.chip.was_asked(asked + 1);
            let second = all.spawn(waits);
            std::thread::sleep(std::time::Duration::from_secs(3));
            assert_eq!(person.chip.was_asked(0).len(), asked + 1, "it waits");
            comes();
            person.chip.goes_on();
            assert!(has_the_turn.join().unwrap().status.success());
            second.join().unwrap()
        })
    };

    let to = openers(&db).unwrap();
    let its = opener_of(&person.chip);
    let word = to.iter().find(|one| !one.is_the_phrase()).unwrap().word();
    let entry = format!("value/{NAME}");
    let gets = ["/bin/sh", "-c", "[ \"$T\" = 'the value of now' ]"];
    let ran = as_it_waits(
        &|| runs(&person.laptop, &person.chip, &[&env], &gets),
        &|| {
            let later = now as u64 + 60;
            let record = Native::set(&its, word, &entry, later, b"the value of now", &to);
            keeps(&entry, record.unwrap());
        },
    );
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stderr)
    );

    let signs = person.phrase().signing_key().unwrap();
    let set = as_it_waits(&|| person.sets_from_a_pipe("another", b"it"), &|| {
        let (name, record) = of_the_persons_own(&signs, 1);
        keeps(&name, record);
    });
    assert_done(&set);
    let held = record(&db, "value/another").unwrap().unwrap();
    let value = Native::read(&signs.public_key(), "value/another", &held).unwrap();
    let others = NodeIdentity::from_seed([101; 32]).unwrap();
    assert_eq!(value.open(&others).unwrap().to_vec(), b"it");
}

/// **A device that is one of several, or alone, is told which kept secrets go before it says yes**
/// (rule 6): at `cordelia phrase`, at `accept`, and at `cordelia init --new-key`. Alone, nobody else
/// has them. The sentences that say what the device keeps name no secret that it does not.
#[test]
fn a_new_phrase_names_the_kept_secrets_that_go() {
    let person = Person::with_a_laptop();
    for name in [NAME, "deploy-token"] {
        assert_done(&person.sets_from_a_pipe(name, b"an invented value"));
    }
    let goes = "This device then has none of the secrets that Cordelia keeps itself: ";
    let nobody = "Nobody can get them back without the old phrase.";
    let asks = |device: &Node, args: &[&str]| {
        let mut at = device.at_terminal(args);
        at.says(goes).says("Type yes to go on").types("no");
        let said = at.ends().1.replace('\r', "");
        assert!(said.contains("github-token, deploy-token."), "{said}");
        said
    };
    let commands = [&["phrase", "--name", "laptop"][..], &["init", "--new-key"]];
    for args in commands {
        let said = asks(&person.laptop, args);
        assert!(said.contains(nobody), "{said}");
    }

    // To join another person's devices.
    let desktop = device_started("desktop", &person.relay);
    makes_a_phrase(&desktop, "desktop");
    let key = key_of(&person.laptop);
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the desktop can add the laptop", &all, 300, || {
        let mut at = desktop.at_terminal(&["add-device", &key, "--name", "laptop"]);
        let may = at.says_one_of(&["Type yes to go on", "is not updated. Nothing was done."]) == 0;
        may.then(|| {
            at.types("yes");
            at.done()
        })
    });
    let said = asks(&person.laptop, &["accept", &key_of(&desktop)]);
    assert!(said.contains(nobody), "{said}");

    // One of several: the other has them still.
    let tablet = device_started("tablet", &person.relay);
    adds(&person.laptop, &tablet, "tablet");
    wait_for("the tablet has them", &[&person.relay, &tablet], 90, || {
        person.value_on(&tablet, NAME)?;
        person.value_on(&tablet, "deploy-token")
    });
    for args in commands {
        let mut at = tablet.at_terminal(args);
        at.says(goes).says("Type yes to go on").types("no");
        let said = at.ends().1;
        assert!(!said.contains(nobody), "{said}");
        assert!(said.contains("It still has your memory files"), "{said}");
        assert!(!said.contains("It still has what it had"), "{said}");
        assert!(
            !said.contains("what you set up with cordelia secret"),
            "{said}"
        );
    }
}

// ── An old laptop goes ───────────────────────────────────────────────

/// What the removal of an old laptop says of two secrets that came here with it a moment ago.
const GO_WITH_IT: &str = "in the last ten minutes: github-token, npm-token.";

/// The names that `device` lists as kept by Cordelia, in the order of its list.
fn kept_on(device: &Node) -> Vec<String> {
    let list = device.cli(&["secret", "list"]);
    let mut lines = list.lines().peekable();
    let mut names = Vec::new();
    while let Some(line) = lines.next() {
        let is_kept = |next: &&str| next.starts_with("  kept by Cordelia");
        if lines.peek().is_some_and(is_kept) {
            names.push(line.to_string());
        }
    }
    names
}

/// A person with an old laptop that has two secrets, and a new one that was just added and set up
/// by its chip.
fn a_new_laptop() -> (Person, Node, StandInChip) {
    let person = Person::with_a_laptop();
    for name in [NAME, "npm-token"] {
        assert_done(&person.sets_from_a_pipe(name, b"an invented value"));
    }
    let new = with_secrets_on("new", &person.relay, &[]);
    adds(&person.laptop, &new, "new");
    let chip = StandInChip::that(Does::as_a_chip());
    is_set_up(&new, &chip, &person.words);
    assert_eq!(kept_on(&new).len(), 2);
    (person, new, chip)
}

/// `cordelia remove-device` of the old laptop on the new one, started with `vars`, up to its yes.
fn removes_the_old(person: &Person, new: &Node, vars: &[(&str, &str)]) -> AtTerminal {
    let mut at = new.at_terminal_given(vars, &["remove-device", &key_of(&person.laptop)]);
    at.says("Type list to list this machine").types("list");
    at.says("Make this change?").says("Type yes to go on");
    at
}

/// **A person replaces a laptop, and is told before the yes that its secrets go** (rule 4). They add
/// the new one, set it up and remove the old one at once. What came here in those minutes goes back
/// with the old one, and for a new laptop that is everything. It names them, and says to wait.
/// Where they answer no, nothing is changed. Where they answer yes, the secrets are gone, and the
/// line that it prints brings them back: the new laptop runs them again.
#[test]
fn a_removal_names_the_secrets_that_go_and_the_line_that_brings_them_back() {
    let (person, new, chip) = a_new_laptop();
    let mut at = removes_the_old(&person, &new, &[]);
    at.types("no");
    let said = at.done();
    for says in [
        "In the last week this device received 2 versions that it wrote, 2 of them in the last day.",
        GO_WITH_IT,
        "If you remove it now, this device loses them.",
        "If nobody else has it: answer no, and run this again in ten minutes.",
        "Change each of these secrets where it is from, and set it again.",
        "Nothing was done.",
    ] {
        assert!(said.contains(says), "{says}: {said}");
    }
    assert!(
        said.find(GO_WITH_IT) < said.find("The change that the recovery phrase will sign"),
        "{said}"
    );
    assert_eq!(kept_on(&new).len(), 2);

    let mut at = removes_the_old(&person, &new, &[]);
    at.types("yes");
    at.says(ASKS_THE_PHRASE).types(&person.words);
    at.says("The change is made").says(" --from \"").says("\"");
    let said = at.said.replace('\r', "");
    println!("{said}");
    assert!(
        said.contains("\"laptop\" set: github-token, npm-token."),
        "{said}"
    );
    let until = chrono::Utc::now() + chrono::Duration::days(90);
    let until = until.format("It works until %-d %B %Y,").to_string();
    assert!(said.contains(&until), "{said}");
    let line = said.lines().find(|line| line.contains("sync carry"));
    let line = line.unwrap().trim();
    assert!(kept_on(&new).is_empty());
    let ran = runs(&new, &chip, &["T=github-token"], &["true"]);
    assert!(why_not(&ran).contains("No secret has the name github-token"));

    // As the person types it from there.
    let (args, device) = line.split_once(" \"").unwrap();
    let mut args: Vec<&str> = args.split(' ').skip(1).collect();
    args.push(device.trim_end_matches('"'));
    let mut carries = new.at_terminal(&args);
    carries.says("Type yes to go on").types("yes");
    carries.says(ASKS_THE_PHRASE).types(&person.words);
    let said = carries.done();
    println!("{said}");
    assert_eq!(kept_on(&new).len(), 2, "{said}");
    for of in ["T=github-token", "T=npm-token"] {
        let program = ["/bin/sh", "-c", "[ \"$T\" = 'an invented value' ]"];
        let ran = runs(&new, &chip, &[of], &program);
        let said = String::from_utf8_lossy(&ran.stderr);
        assert!(ran.status.success(), "{of}: {said}");
    }
    drop(at);
}

/// **Ten minutes later nothing goes** (rule 4), and the removal says nothing of it. The relay and the
/// new laptop start again with a clock of the test's own, which is eleven minutes ahead. The old
/// laptop is off by then.
#[test]
fn ten_minutes_later_a_removal_takes_no_secret() {
    let (mut person, mut new, chip) = a_new_laptop();
    let dir = tempfile::tempdir().unwrap();
    let clock = clock_behind(dir.path(), -660);
    let later = [("LD_PRELOAD", clock.as_str())];
    person.laptop.stop();
    for node in [&mut person.relay, &mut new] {
        node.stop();
        node.start_given(&later);
        wait_for("healthy", &[node], 30, || healthy(node));
    }
    // A value is set below, and that needs a clock that the relay checked.
    wait_for("connected", &[&person.relay, &new], 60, || {
        has_hot_peer(&new)
    });
    let mut at = removes_the_old(&person, &new, &later);
    at.types("yes");
    at.says(ASKS_THE_PHRASE).types(&person.words);
    let said = at.says("The change is made").said.clone();
    assert!(!said.contains("ten minutes"), "{said}");
    has_applied(&new, 2, &[&person.relay, &new]);
    assert_eq!(kept_on(&new).len(), 2);
    let ran = runs(&new, &chip, &["T=github-token"], &["true"]);
    let why = String::from_utf8_lossy(&ran.stderr);
    assert!(ran.status.success(), "{why}");

    // Whoever has the old laptop can have read both. The removal ends with that, the status
    // holds it, and the list is there until each is set again and the person says so.
    let words = "\"laptop\" could open your secrets until you removed it. To see which to change, \
                 run cordelia secret removed.";
    at.says(words);
    let holds = |new: &Node| -> Option<serde_json::Value> {
        let status = new.cli(&["status", "--json"]);
        let status: serde_json::Value = serde_json::from_str(&status).unwrap();
        let mut holds = status["holds"].as_array().unwrap().iter();
        holds
            .find(|one| one["what"] == "secrets_removed_device")
            .cloned()
    };
    let held = holds(&new).unwrap();
    assert!(held["says"].as_str().unwrap().ends_with(words), "{held}");
    assert_eq!(held["command"], "cordelia secret removed");
    let list = new.cli(&["secret", "removed"]);
    println!("{list}");
    for line in ["     github-token\n", "     npm-token\n"] {
        assert!(list.contains(line), "{line}: {list}");
    }
    let mut sets = self::at(&new, &chip, &["secret", "set", NAME]);
    sets.says("Type yes to go on").types("yes");
    sets.says(ASKS).types("a new value");
    sets.done();
    let mut asks = new.at_terminal_given(&later, &["secret", "removed"]);
    asks.says("npm-token")
        .says("can nobody else have it?")
        .types("yes");
    let said = asks.done();
    assert!(!said.contains("github-token"), "{said}");
    assert!(
        said.contains("This device reminds you of it no more."),
        "{said}"
    );
    assert_eq!(holds(&new), None);
    let said = new.cli(&["secret", "removed"]);
    assert!(said.contains("knows of nothing to do"), "{said}");
    drop(at);
}

/// **A renewal that leaves a device out says the same** (rule 4): of what that device set a moment
/// ago, of a value that it put in the place of another, and of one that it removed. What was there
/// before comes back.
#[test]
fn a_renewal_that_removes_a_device_names_what_goes_back() {
    let person = Person::with_a_laptop();
    for name in [NAME, "npm-token"] {
        assert_done(&person.sets_from_a_pipe(name, b"of the laptop"));
    }
    let desktop = with_secrets_on("desktop", &person.relay, &[]);
    adds(&person.laptop, &desktop, "desktop");
    let chip = StandInChip::that(Does::as_a_chip());
    is_set_up(&desktop, &chip, &person.words);
    let on = |args: &[&str]| at(&desktop, &chip, args);
    let mut over = on(&["secret", "set", NAME]);
    over.says("Type yes to go on").types("yes");
    over.says(ASKS).types("of the desktop");
    over.done();
    let mut gone = on(&["secret", "rm", "npm-token"]);
    gone.says("Type yes to go on").types("yes");
    gone.done();
    assert_done(&sets_from_a_pipe(
        &desktop,
        &chip,
        "new-token",
        b"of the desktop",
    ));
    let all = [&person.relay, &person.laptop, &desktop];
    wait_for("the laptop has all three", &all, 90, || {
        let is_new = person.value_on(&person.laptop, "new-token").is_some();
        let is_over = person.value_on(&person.laptop, NAME)? == b"of the desktop";
        let is_gone = !kept_on(&person.laptop).contains(&"npm-token".to_string());
        (is_new && is_over && is_gone).then_some(())
    });

    let mut at = renews(&person.laptop, &["removed"], &person.words);
    at.says("The change is made")
        .says("These secrets have an older value now: github-token.");
    let said = at.said.replace('\r', "");
    println!("{said}");
    for says in [
        "in the last ten minutes: ",
        "github-token (an older value comes back)",
        "Somebody removed these secrets on ",
        "a short time ago: npm-token.",
        "\"desktop\" set: new-token.",
    ] {
        assert!(said.contains(says), "{says}: {said}");
    }
    let mut kept = kept_on(&person.laptop);
    kept.sort();
    assert_eq!(kept, ["github-token", "npm-token"]);
    person.has(b"of the laptop");
    drop(at);
}
