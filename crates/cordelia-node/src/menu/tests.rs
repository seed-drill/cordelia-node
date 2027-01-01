//! The menu against statuses that were saved, and against what nobody
//! should be able to put in one (cordelia-node#50).

use super::acts::{ACTS, By, Word, act_of};
use super::*;
use serde_json::json;
use std::path::PathBuf;

/// The home directory of every saved status, and the time that every saved
/// menu was made at: 21 December 2026, 12:00 UTC.
const HOME: &str = "/home/alex";
const NOW: i64 = 1_797_854_400;

/// Where the saved statuses and their menus are published, for each bar to
/// test its drawing against.
fn saved() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/reference/menus")
}

fn read(path: &Path) -> Option<Value> {
    let text = std::fs::read_to_string(path).ok()?;
    Some(serde_json::from_str(&text).unwrap_or_else(|e| panic!("{}: {e}", path.display())))
}

/// The name of each saved status.
fn saved_names() -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(saved())
        .unwrap()
        .filter_map(|entry| entry.unwrap().file_name().into_string().ok())
        .filter_map(|file| file.strip_suffix(".status.json").map(str::to_string))
        .collect();
    names.sort();
    names
}

/// A saved status, and what the node says of its never-sync list beside it.
fn saved_status(name: &str) -> (Value, Value) {
    let status = read(&saved().join(format!("{name}.status.json"))).unwrap();
    let never = read(&saved().join(format!("{name}.never.json"))).unwrap_or_default();
    (status, never)
}

fn made(status: &Value, never: &Value) -> Menu {
    menu(&Seen {
        status,
        never,
        home: Path::new(HOME),
        now: NOW,
    })
}

fn menu_of(status: &Value, never: &Value) -> Value {
    serde_json::to_value(made(status, never)).unwrap()
}

/// The menu of the saved status `name`, with `edit` made to the status.
fn edited(name: &str, edit: impl Fn(&mut Value)) -> Value {
    let (mut status, never) = saved_status(name);
    edit(&mut status);
    menu_of(&status, &never)
}

/// Every row of `rows`, with how deep it is, those that a row opens after
/// it.
fn all_rows(rows: &Value) -> Vec<(usize, Value)> {
    let mut out = Vec::new();
    for row in rows.as_array().into_iter().flatten() {
        out.push((0, row.clone()));
        let within = all_rows(&row["rows"]).into_iter();
        out.extend(within.map(|(deep, row)| (deep + 1, row)));
    }
    out
}

fn rows_of(menu: &Value) -> Vec<Value> {
    let rows = all_rows(&menu["rows"]);
    rows.into_iter().map(|(_, row)| row).collect()
}

/// The one row whose title is `title`.
fn row(menu: &Value, title: &str) -> Value {
    let rows: Vec<Value> = rows_of(menu)
        .into_iter()
        .filter(|row| row["title"] == title)
        .collect();
    assert_eq!(rows.len(), 1, "{title}: {menu:#}");
    rows[0].clone()
}

/// The titles of the rows that `row` opens.
fn titles(row: &Value) -> Vec<String> {
    let rows = row["rows"].as_array().into_iter().flatten();
    rows.map(|row| row["title"].as_str().unwrap_or("-").to_string())
        .collect()
}

fn words(list: &Value) -> Vec<String> {
    let words = list.as_array().unwrap().iter();
    words.map(|word| word.as_str().unwrap().into()).collect()
}

/// The most letters of the button that goes on (`ask.yes`): what fits in
/// the narrowest of the bars.
const YES_LETTERS: usize = 14;

/// Hold `menu` to the form and to the table of what a row may do: what a
/// row runs or opens in a terminal is in the table, and is asked about
/// first where the table says so. Every saved menu, and every one that a
/// test here makes, is held to it.
fn is_in_its_form(menu: &Value, of: &str) {
    const ICONS: [&str; 7] = [
        "red", "amber", "message", "syncing", "offline", "stopped", "synced",
    ];
    assert_eq!(menu["schema"], 1, "{of}");
    assert!(ICONS.contains(&menu["icon"].as_str().unwrap()), "{of}");
    let of_menu = ["schema", "icon", "tip", "in_part", "rows"];
    let mut fields = menu.as_object().unwrap().keys();
    assert!(fields.all(|f| of_menu.contains(&f.as_str())), "{of}");
    let mut texts = vec![menu["tip"].clone()];
    let mut ids = std::collections::HashSet::new();
    for (deep, row) in all_rows(&menu["rows"]) {
        assert!(deep <= 2, "{of}: {row}");
        let fields: Vec<&str> = row
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        if row["line"] == true {
            assert_eq!(fields, ["line"], "{of}");
            continue;
        }
        const FIELDS: [&str; 9] = [
            "id", "title", "detail", "heading", "checked", "level", "icon", "do", "rows",
        ];
        assert!(fields.iter().all(|f| FIELDS.contains(f)), "{of}: {row}");
        assert!(row["title"].is_string(), "{of}: {row}");
        if row["heading"] == true {
            assert_eq!(fields, ["heading", "title"], "{of}");
        }
        if let Some(rows) = row["rows"].as_array() {
            assert!(!rows.is_empty() && row["do"].is_null(), "{of}: {row}");
        }
        // Each row that opens others has a name to a bar, and no other has.
        assert_eq!(row["id"].is_string(), row["rows"].is_array(), "{of}: {row}");
        if let Some(id) = row["id"].as_str() {
            assert!(ids.insert(id.to_string()), "{of}: two rows are {id}");
        }
        texts.extend(["id", "title", "detail"].map(|field| row[field].clone()));
        let Some(does) = row["do"].as_object() else {
            continue;
        };
        let kinds: Vec<&str> = does.keys().map(String::as_str).collect();
        match kinds.as_slice() {
            ["run"] | ["ask", "run"] => {
                let run = words(&does["run"]);
                let act = act_of(By::Run, &run).unwrap_or_else(|| panic!("{of}: {run:?}"));
                assert_eq!(act.asks_first, does.contains_key("ask"), "{of}: {run:?}");
                if let Some(ask) = does.get("ask") {
                    for part in ["question", "detail", "yes"] {
                        assert!(ask[part].as_str().is_some_and(|p| !p.is_empty()), "{of}");
                        texts.push(ask[part].clone());
                    }
                    let yes = ask["yes"].as_str().unwrap();
                    assert!(yes.chars().count() <= YES_LETTERS, "{of}: {yes}");
                }
            }
            ["terminal"] => {
                let command = words(&does["terminal"]);
                assert!(
                    act_of(By::Terminal, &command).is_some(),
                    "{of}: {command:?}"
                );
            }
            ["copy"] => {
                let copy = does["copy"].as_str().unwrap();
                let is_a_key = copy.starts_with("cordelia_pk1") && !copy.contains(' ');
                assert!(copy.starts_with("cordelia ") || is_a_key, "{of}: {copy}");
            }
            ["open"] => {
                let open = does["open"].as_str().unwrap();
                assert!(
                    open.contains("/memory/") && open.contains(".conflict-"),
                    "{of}"
                );
            }
            ["start"] | ["messages"] => assert_eq!(does[kinds[0]], true, "{of}"),
            other => panic!("{of}: {other:?}"),
        }
    }
    for text in texts.iter().filter_map(Value::as_str) {
        assert_eq!(cleaned(text), text, "{of}");
        assert!(
            !text.contains('\n') && !text.contains(".."),
            "{of}: {text:?}"
        );
    }
}

/// Each saved status has the menu that is saved beside it, and no menu is
/// saved without its status. Each bar tests its drawing against the same
/// files. `CORDELIA_WRITE_MENUS=1` writes them again after a change that
/// was meant: read the difference before you commit it.
#[test]
fn each_saved_status_has_the_menu_saved_beside_it() {
    let names = saved_names();
    assert!(names.len() >= 37, "{names:?}");
    let writes = std::env::var_os("CORDELIA_WRITE_MENUS").is_some();
    let mut yes = std::collections::BTreeSet::new();
    for name in &names {
        let (status, never) = saved_status(name);
        let menu = menu_of(&status, &never);
        is_in_its_form(&menu, name);
        let at = saved().join(format!("{name}.menu.json"));
        if writes {
            let text = serde_json::to_string_pretty(&made(&status, &never)).unwrap();
            std::fs::write(&at, format!("{text}\n")).unwrap();
        }
        let kept = read(&at).unwrap_or_default();
        assert_eq!(kept, menu, "{name}: its menu is {menu:#}");
        let of_row = |row: &Value| row["do"]["ask"]["yes"].as_str().map(str::to_string);
        yes.extend(rows_of(&menu).iter().filter_map(of_row));
    }
    // Every button that goes on is in one of them, so each was held to
    // YES_LETTERS.
    let every = ["Stop the sync", "Sync it", "Unmap it"].map(str::to_string);
    assert_eq!(yes.into_iter().collect::<Vec<_>>(), every);
    for entry in std::fs::read_dir(saved()).unwrap() {
        let file = entry.unwrap().file_name().into_string().unwrap();
        let (name, _) = file.split_once('.').unwrap();
        assert!(names.iter().any(|n| n == name), "{file} has no status");
    }
}

/// The table names commands that `cordelia` takes, by the names they have
/// now: one that is renamed fails here. And its lists are those that were
/// agreed: `run` for five acts of `sync` alone, and in a terminal six
/// commands that show something. A command that asks for the phrase or adds a device is only
/// ever copied.
#[test]
fn the_table_names_commands_that_cordelia_takes() {
    use clap::Parser;
    let given = |word: &Word| match word {
        Word::Is(word) => *word,
        Word::Folder => "/home/alex/a folder",
        Word::Name => "github.com/example/app",
        Word::Gap(_) => "put-in",
    };
    for act in ACTS {
        let words: Vec<&str> = act.command.iter().map(given).collect();
        let command = ["cordelia"].iter().chain(&words);
        let parsed = crate::Cli::try_parse_from(command);
        assert!(parsed.is_ok(), "{words:?}: {:?}", parsed.err());
        // A gap is for a person to fill: never in what a click starts.
        let has_a_gap = act.command.iter().any(|w| matches!(w, Word::Gap(_)));
        assert!(!has_a_gap || act.by == By::Copy, "{words:?}");
        assert!(!act.asks_first || act.by == By::Run, "{words:?}");
    }
    let first_two = |by: By| -> Vec<String> {
        let acts = ACTS.iter().filter(|act| act.by == by);
        let mut firsts: Vec<String> = acts
            .map(|act| {
                let words: Vec<&str> = act.command.iter().take(2).map(given).collect();
                words.join(" ")
            })
            .collect();
        firsts.dedup();
        firsts
    };
    assert_eq!(
        first_two(By::Run),
        [
            "sync claude",
            "sync off",
            "sync home",
            "sync map",
            "sync unmap"
        ]
    );
    assert_eq!(
        first_two(By::Terminal),
        [
            "msg log",
            "status",
            "sync status",
            "devices",
            "peers",
            "shared list"
        ]
    );
}

/// What is not in the table is no act, whatever it asks: neither a command
/// with one word more, nor one of the others, nor an option in the place
/// of a folder or a name.
#[test]
fn what_is_not_in_the_table_is_no_act() {
    let ask = || Ask {
        question: "?".into(),
        detail: "?".into(),
        yes: "?".into(),
    };
    for command in [
        &["msg", "mark", "x"][..],
        &["msg", "log"],
        &["phrase"],
        &["remove-device", "k"],
        &["sync", "never", "--clear"],
        &["sync", "claude", "--no-home"],
        &["sync", "unmap", "--help"],
        &["sync", "unmap", "../x"],
        &["sync", "unmap", "/home/alex/a\u{202e}b"],
        &["sync", "unmap", "/home/alex/a\u{a0}b"],
        &["sync", "map", "/home/alex/a", "--home"],
        &["sync", "map", "/home/alex/a", "~"],
        &["sync", "map", "/home/alex/a", "A Name"],
        &["sync", "map", "/home/alex/a", "name", "--home"],
        &[],
    ] {
        assert_eq!(Do::run(command), None, "{command:?}");
        assert_eq!(Do::run_after(command, ask()), None, "{command:?}");
    }
    // One that asks first is not run without, and the other way round.
    assert_eq!(Do::run(&["sync", "unmap", "/home/alex/a"]), None);
    assert_eq!(Do::run_after(&["sync", "off"], ask()), None);
    for command in [
        &["phrase"][..],
        &["recover"],
        &["sync", "off"],
        &["devices", "--clear"],
        &["sync", "never", "--not", "lab"],
        &["shared", "list", "--keys"],
    ] {
        assert_eq!(Do::terminal(command), None, "{command:?}");
    }
    for command in [
        &["sync", "off"][..],
        &["remove-device", "<key>"],
        &["shared", "reset", "x"],
    ] {
        assert_eq!(Do::copy(command), None, "{command:?}");
    }
    for path in [
        "/home/alex/.claude/projects/-a/memory/notes.md",
        "/home/alex/.claude/projects/-a/memory/../../x.conflict-3f9a0b1c.md",
        "/home/alex/x.conflict-3f9a0b1c.md",
        "memory/x.conflict-3f9a0b1c.md",
        "/home/alex/memory/\u{202e}x.conflict-3f9a0b1c.md",
        "/home/alex/memory/.x.conflict-3f9a0b1c.md",
    ] {
        assert_eq!(Do::open_conflict(path), None, "{path:?}");
    }
    for key in ["", "cordelia_pk1", "cordelia_pk1abc; rm -rf ~", "x"] {
        let copied = Do::copy_key(key);
        let is_whole = key == "cordelia_pk1";
        assert_eq!(copied.is_some(), is_whole, "{key:?}");
    }
}

/// Each state and level has its icon: the first line that holds counts.
/// A busy node is at work, and has the icon of one that sends.
#[test]
fn each_state_has_its_icon() {
    let of = |state: &str, level: Value, waits: u64, hot: u64| {
        let menu = edited("synced", |status| {
            status["state"] = state.into();
            status["level"] = level.clone();
            status["messages"] = json!({ "unread_by_a_person": waits });
            status["peers"]["hot"] = hot.into();
        });
        menu["icon"].as_str().unwrap().to_string()
    };
    for (state, icon) in [
        ("synced", "synced"),
        ("syncing", "syncing"),
        ("busy", "syncing"),
        ("offline", "offline"),
        ("off", "stopped"),
        ("stopped", "stopped"),
        ("uninitialised", "stopped"),
        ("attention", "red"),
    ] {
        assert_eq!(of(state, Value::Null, 0, 1), icon, "{state}");
        assert_eq!(of(state, "red".into(), 3, 1), "red", "{state}");
        assert_eq!(of(state, "amber".into(), 3, 1), "amber", "{state}");
        // Messages wait, and a relay is connected.
        let waits = if icon == "red" { "red" } else { "message" };
        assert_eq!(of(state, Value::Null, 3, 1), waits, "{state}");
        assert_eq!(of(state, Value::Null, 3, 0), icon, "{state}");
    }
    let menu = edited("synced", |status| {
        status["messages"] = json!({ "unread_by_a_person": 1 });
    });
    assert_eq!(
        menu["tip"],
        "Cordelia: memory synced. 1 message waits for you"
    );
}

/// A level comes from the status alone. With none there, no row has one,
/// whatever a folder, a relay or a device says of itself: only a line of a
/// repository that the status itself calls amber has its own.
#[test]
fn a_row_has_a_level_only_where_the_status_gives_one() {
    for name in saved_names() {
        let menu = edited(&name, |status| {
            status["level"] = Value::Null;
            status["holds"] = json!([]);
            if status["state"] == "attention" {
                status["state"] = "synced".into();
            }
            for repository in status["shared"]["repositories"]
                .as_array_mut()
                .into_iter()
                .flatten()
            {
                repository["lines"] = json!([]);
            }
        });
        let of = rows_of(&menu)
            .into_iter()
            .find(|row| !row["level"].is_null());
        assert_eq!(of, None, "{name}");
    }
    // And the row that opens one that has a level has it too.
    let trouble = edited("trouble", |_| {});
    let app = row(&trouble, "~/work/app");
    assert_eq!(app["level"], "red");
    assert_eq!(row(&trouble, "Memory syncs for 4 folders")["level"], "red");
    assert_eq!(
        row(&trouble, "Connected to 1 of 2 relays")["level"],
        "amber"
    );
}

/// Names that other people choose are text in a menu: cleaned, cut, quoted
/// for a shell in a `copy`, and never an option in a `run`. Whatever a name
/// is, the menu stays in its form.
#[test]
fn a_name_that_another_person_chose_does_nothing() {
    let long = "x".repeat(500);
    for name in [
        "--home",
        "-rf",
        "; rm -rf ~",
        "$(rm -rf ~)",
        "`id`",
        "a'b",
        "a\"b. c",
        "a\nb",
        "a\u{1b}[2Jb",
        "a\u{202e}b",
        "a\u{200b}b",
        "",
        "<b>bold</b> & more",
        "<folder>",
        long.as_str(),
    ] {
        for of in [
            "synced",
            "shared-channels",
            "trouble",
            "device-added",
            "never-list",
        ] {
            let menu = edited(of, |status| {
                let sync = &mut status["sync"];
                sync["available"] = json!([name, "github.com/example/notes"]);
                sync["home_name"] = name.into();
                for list in ["unmapped", "mappings", "projects"] {
                    for entry in sync[list].as_array_mut().into_iter().flatten() {
                        for field in ["name", "says", "error", "project"] {
                            if entry[field].is_string() {
                                entry[field] = name.into();
                            }
                        }
                        for field in ["cwd", "folder"] {
                            if entry[field].is_string() {
                                entry[field] = format!("{HOME}/{name}").into();
                            }
                        }
                    }
                }
                sync["conflicts"] =
                    json!([format!("{HOME}/{name}/memory/{name}.conflict-3f9a0b1c.md")]);
                for device in ["devices", "added"] {
                    for entry in status["person"][device]
                        .as_array_mut()
                        .into_iter()
                        .flatten()
                    {
                        entry["label"] = name.into();
                        entry["by"] = json!({ "label": name });
                    }
                }
                for relay in status["peers"]["relays"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                {
                    relay["host"] = name.into();
                    relay["error"] = name.into();
                }
                status["shared"]["channels"] =
                    json!([{ "name": name }, { "name": format!("a/{name}") }]);
                for repository in status["shared"]["repositories"]
                    .as_array_mut()
                    .into_iter()
                    .flatten()
                {
                    repository["name"] = format!("b/{name}").into();
                    for member in repository["members"].as_array_mut().into_iter().flatten() {
                        member["label"] = name.into();
                    }
                }
                let says = format!("x {name}");
                status["holds"] = json!([{ "what": "conflicts", "level": "red", "says": says }]);
            });
            is_in_its_form(&menu, &format!("{of}: {name:?}"));
            for row in rows_of(&menu) {
                let title = row["title"].as_str().unwrap_or_default();
                // The words of the status, as this hold's, are not cut.
                if row["rows"].is_null() {
                    assert!(title.chars().count() <= MENU_NAME_CHARS + 60, "{title}");
                }
                // A shell that reads what is copied reads the name as one
                // word: a name has no use for these but in quotes.
                let copy = row["do"]["copy"].as_str().unwrap_or_default();
                if let Some((_, rest)) = copy.split_once("sync map <folder> ") {
                    assert_eq!(rest, "github.com/example/notes", "{copy}");
                }
            }
        }
    }
    // A folder of the person's own with a space or a quote is quoted, and
    // one that needs a name is copied with the gap left open.
    let menu = edited("synced", |status| {
        status["sync"]["unmapped"] = json!([
            { "cwd": "/home/alex/it's 東", "folder": "/c/-x", "mappable": true, "needs_name": true,
              "says": "needs a name (not a git project)" },
            { "cwd": "/home/alex/東", "folder": "/c/-y", "mappable": true, "needs_name": true },
        ]);
    });
    is_in_its_form(&menu, "quotes");
    assert_eq!(
        row(&menu, "~/it's 東")["do"]["run"],
        json!(["sync", "map", "/home/alex/it's 東", "it-s"])
    );
    assert_eq!(
        row(&menu, "~/東")["do"]["copy"],
        "cordelia sync map '/home/alex/東' <name>"
    );
}

/// A long list has 50 rows, and then one that opens the whole of it in a
/// terminal: folders, names elsewhere, conflicts, members, devices,
/// channels, relays, and the never-sync list.
#[test]
fn a_long_list_has_fifty_rows_and_one_more() {
    let many = |one: &dyn Fn(usize) -> Value| -> Value { (0..60).map(one).collect() };
    let (mut status, _) = saved_status("trouble");
    let sync = &mut status["sync"];
    sync["mappings"] =
        many(&|n| json!({ "folder": format!("/home/alex/m{n}"), "name": format!("m{n}") }));
    sync["unmapped"] = many(
        &|n| json!({ "cwd": format!("/home/alex/f{n}"), "name": format!("f{n}"), "mappable": true }),
    );
    sync["available"] = many(&|n| json!(format!("e{n}")));
    sync["conflicts"] = many(&|n| json!(format!("/home/alex/x/memory/c{n}.conflict-3f9a0b1c.md")));
    status["person"]["devices"] =
        many(&|n| json!({ "label": format!("d{n}"), "words": "a b", "this_device": n == 0 }));
    status["peers"]["relays"] = many(&|n| json!({ "host": format!("r{n}"), "state": "connected" }));
    status["shared"] = json!({
        "channels": many(&|n| json!({ "name": format!("s{n}") })),
        "repositories": [{ "name": "acme/notes", "lines": [],
            "members": many(&|n| json!({ "label": format!("p{n}"), "in": true })) }],
    });
    let never = json!({ "read": true, "entries": many(&|n| json!(format!("n{n}"))) });
    let menu = menu_of(&status, &never);
    is_in_its_form(&menu, "many");
    let more: Vec<(String, String)> = rows_of(&menu)
        .iter()
        .filter(|row| row["title"].as_str().is_some_and(|t| t.ends_with(" more")))
        .map(|row| {
            let command = words(&row["do"]["terminal"]).join(" ");
            (row["title"].as_str().unwrap().to_string(), command)
        })
        .collect();
    let sync_status = "sync status";
    let expected = [
        ("10 more", sync_status),   // conflicts
        ("10 more", sync_status),   // folders that are mapped
        ("10 more", sync_status),   // folders found
        ("10 more", sync_status),   // names elsewhere
        ("10 more", sync_status),   // the never-sync list
        ("10 more", "shared list"), // members
        ("11 more", "shared list"), // channels: the 60, and the one followed
        ("10 more", "peers"),       // relays
        ("10 more", "devices"),     // devices
    ];
    let expected = expected.map(|(title, command)| (title.to_string(), command.to_string()));
    assert_eq!(more, expected);
}

/// A row that the node or the command would refuse does nothing: beside a
/// node of another version and one that is held up, only sync off is
/// offered, and what is on the never-sync list is offered nowhere.
#[test]
fn a_row_that_would_be_refused_does_nothing() {
    let runs = |menu: &Value| -> Vec<String> {
        let rows = rows_of(menu);
        let runs = rows.iter().map(|row| &row["do"]["run"]);
        runs.filter(|run| run.is_array())
            .map(|run| words(run).join(" "))
            .collect()
    };
    assert!(runs(&edited("synced", |_| {})).len() > 3);
    let other = edited("node-of-another-version", |_| {});
    assert_eq!(runs(&other), ["sync off"]);
    let held = edited("synced", |status| {
        status["held"] = json!({ "by": "step_failed", "why": "x" });
    });
    assert_eq!(runs(&held), ["sync off"]);

    let menu = edited("never-list", |_| {});
    let text = menu.to_string();
    assert!(!text.contains("client-work/acme"), "{menu:#}");
    assert!(
        !runs(&menu).iter().any(|run| run.contains("sync home")),
        "{menu:#}"
    );
    assert_eq!(
        titles(&row(&menu, "Never synced here: 3")),
        ["home memory", "github.com/your-company/*", "~/Client Work"]
    );
    // A name that only other devices sync is left out where the node says
    // that it is on the list.
    assert!(!text.contains("github.com/your-company/tools"), "{menu:#}");
}

/// A folder that is mapped and on the never-sync list says that it does not
/// sync, with the node's reason and the level of the status, and is offered
/// to be unmapped, with sync off too. It is not counted among those that
/// sync. The menu goes by the node's answer, and compares nothing itself.
#[test]
fn a_folder_that_the_list_holds_is_not_said_to_sync() {
    let unmap = json!(["sync", "unmap", "/home/alex/work/app"]);
    let holds = edited("never-list-holds-a-folder", |_| {});
    row(&holds, "No folder syncs");
    let off = edited("never-list-with-sync-off", |_| {});
    row(&off, "Memory does not sync on this device");
    for (menu, level) in [(&holds, json!("red")), (&off, Value::Null)] {
        let app = row(menu, "~/work/app");
        assert_eq!(
            app["detail"],
            "Does not sync: your never-sync list has ~/work"
        );
        assert_eq!((&app["do"]["run"], &app["level"]), (&unmap, &level));
        let asks = app["do"]["ask"]["detail"].as_str().unwrap();
        assert!(asks.contains("What it sent before stays"), "{asks}");
    }

    // One that git does not tell of has a level once the status has: after a
    // minute. One that was not asked of yet is as it was before the list.
    let (status, mut never) = saved_status("never-list-holds-a-folder");
    let mut of = |why: Value, since: i64| {
        never["held"][0]["why"] = why;
        never["held"][0]["since"] = since.into();
        let app = row(&menu_of(&status, &never), "~/work/app");
        let held = app["detail"].as_str().unwrap().starts_with("Does not sync");
        (held, app["level"] == "red")
    };
    let not_told = json!({ "not_told": ["/home/alex/work/app", "late"] });
    assert_eq!(of(not_told.clone(), NOW), (true, false));
    assert_eq!(of(not_told, NOW - 61), (true, true));
    let (mut status, _) = saved_status("synced");
    status["sync"]["mappings"] = json!([never["held"][0]]);
    never["held"][0]["why"] = "not_asked".into();
    row(&menu_of(&status, &never), "Memory syncs for 1 folder");

    // Home memory is unmapped too, where it is held: `sync home off` is
    // refused with sync off.
    let (mut status, mut never) = saved_status("never-list-with-sync-off");
    for of in [&mut status["sync"]["mappings"][0], &mut never["held"][0]] {
        of["folder"] = HOME.into();
        of["name"] = "~".into();
    }
    let menu = menu_of(&status, &never);
    is_in_its_form(&menu, "home memory, held");
    assert_eq!(
        row(&menu, "Home memory")["do"]["run"],
        json!(["sync", "unmap", HOME])
    );
}

/// The menu offers no folder under a name that the node is sure to refuse
/// (cordelia-node#50). The row does nothing, and says why and what to do in
/// two sentences:
///
/// - a folder that is mapped no more is on the never-sync list, and this
///   device still has something under its name: in the words of the refusal;
/// - the list has the name that the menu made up for a folder with none.
///
/// Every other folder is still offered.
#[test]
fn a_folder_whose_mapping_would_be_refused_is_not_offered() {
    use cordelia_api::never::{RuledOut, refuses_its_name};
    let (status, _) = saved_status("synced");
    let menu = |entry: &str, held: Value| {
        let never = json!({
            "read": true, "entries": [entry], "held": held, "home": false, "names": [],
        });
        let menu = menu_of(&status, &never);
        is_in_its_form(&menu, entry);
        menu
    };
    let (acme, client) = ("~/client-work/acme", "~/Client Work");
    let is_offered = |menu: &Value, title: &str| {
        let row = row(menu, title);
        let says = row["detail"].as_str().unwrap().starts_with("Would sync as");
        assert_eq!(says, row["do"].is_object(), "{row}");
        says
    };
    let before = menu("lab", json!([]));
    assert!(is_offered(&before, acme) && is_offered(&before, client));

    for (name, refused, other) in [
        ("github.com/your-company/acme", acme, client),
        ("client-work", client, acme),
    ] {
        let mut held = cordelia_api::types::HeldFolder {
            folder: "/home/alex/old".into(),
            name: name.into(),
            mapped: false,
            why: RuledOut::By("/home/alex/old".into(), None),
            says: "your never-sync list has ~/old".into(),
            since: NOW,
        };
        let is_held = menu("/home/alex/old", json!([held]));
        assert!(!is_offered(&is_held, refused) && is_offered(&is_held, other));
        let says = row(&is_held, refused)["detail"].clone();
        assert_eq!(
            says,
            format!(
                "This device still has something of ~/old under the name {name}, and does not \
                 send it: your never-sync list has ~/old. To remove it from this device, run \
                 cordelia sync unmap {name}."
            )
        );
        let refusal = refuses_its_name(&held, Some(Path::new(HOME)));
        assert!(refusal.contains(says.as_str().unwrap()), "{refusal}");
        held.name = "another".into();
        assert!(is_offered(&menu("/home/alex/old", json!([held])), refused));
    }

    for entry in ["client-work", "client*"] {
        let on_it = menu(entry, json!([]));
        assert!(!is_offered(&on_it, client) && is_offered(&on_it, acme));
        let argument = never::as_an_argument(entry, None);
        assert_eq!(
            row(&on_it, client)["detail"],
            format!(
                "Does not sync as client-work: your never-sync list has {entry}. To take that off \
                 the list, run cordelia sync never --not {argument} at a terminal."
            )
        );
    }
}

/// A menu of many rows loses no level: the red rows come first, and the row
/// that stands for the rest has the gravest of theirs.
#[test]
fn no_level_is_lost_past_the_fiftieth_row() {
    let level = |n: usize| match n {
        55..57 => Some(Level::Red),
        2..52 => Some(Level::Amber),
        _ => None,
    };
    let of = |rows: std::ops::Range<usize>| {
        let rows = rows.map(|n| Row::says(n.to_string()).level(level(n)));
        at_most(rows.collect(), SYNC_STATUS)
    };
    let many = of(0..60);
    let titles: Vec<&str> = many.iter().map(|row| row.title.as_str()).collect();
    assert_eq!(titles[..3], ["55", "56", "2"]);
    assert_eq!((titles[50], many[50].level), ("10 more", Some("amber")));
    assert_eq!(of(0..61)[50].title, "11 more");
    // A list that fits stays in its order.
    assert_eq!(of(0..50)[0].title, "0");
    let alone = Row::says("memory").opens("memory", many);
    assert_eq!(alone.level, Some("red"));
}

/// A device whose configuration cannot be read is not said to be one that is
/// not set up: the menu is red, and leads to the status, which says why.
#[test]
fn a_configuration_that_cannot_be_read_is_red() {
    let at = Path::new("/home/alex/.cordelia/config.toml");
    let menu = serde_json::to_value(config_not_read(at, Path::new(HOME))).unwrap();
    is_in_its_form(&menu, "config");
    assert_eq!(menu["icon"], "red");
    assert_eq!(
        row(&menu, "Cordelia cannot read its configuration")["detail"],
        "~/.cordelia/config.toml has a mistake. Full status says where."
    );
    assert_eq!(
        row(&menu, "Full status")["do"]["terminal"],
        json!(["status"])
    );
}

/// What stops a file for a secret has its row, as every hold does, and is
/// said of the folder that has the file. No value and no name of one is in
/// the menu.
#[test]
fn what_a_secret_stops_is_said() {
    let menu = edited("secret-in-a-file", |_| {});
    assert_eq!(row(&menu, "Memory: a secret stops 1 file")["level"], "red");
    let app = row(&menu, "~/work/app");
    assert_eq!(
        app["detail"],
        "Syncs as github.com/example/app. A secret stops 1 file"
    );
    assert_eq!(app["level"], "red");
    assert!(!menu.to_string().contains("deploy-token"), "{menu:#}");
    let menu = edited("secrets-not-checked", |_| {});
    let title = "Memory: not checked for the values of secrets: run cordelia sync status";
    assert_eq!(row(&menu, title)["level"], "red");
}

/// What did not come in time is left out, and the menu says that the node
/// is busy: it does not say that sync is off, that no relay is connected,
/// or that there is no device.
#[test]
fn what_did_not_come_in_time_is_left_out_and_said() {
    for (missing, gone) in [
        ("sync", "Memory "),
        ("person", "Your devices"),
        ("peers", "Connected"),
    ] {
        let menu = edited("synced", |status| {
            // As the status says it of such a node.
            status["slow"] = true.into();
            status["state"] = "busy".into();
            status["summary"] = "memory: the node is busy".into();
            match missing {
                "peers" => status["peers"] = json!({ "hot": 2, "warm": 0 }),
                part => {
                    status.as_object_mut().unwrap().remove(part);
                }
            }
        });
        is_in_its_form(&menu, missing);
        row(&menu, "The node is busy");
        assert_eq!(menu["in_part"], true);
        assert_eq!(menu["tip"], "Cordelia: memory: the node is busy");
        for row in rows_of(&menu) {
            let title = row["title"].as_str().unwrap_or_default();
            assert!(!title.starts_with(gone), "{missing}: {title}");
        }
    }
    assert!(edited("synced", |_| {})["in_part"].is_null());
    // One that said nothing at all: that it is busy is said once.
    let menu = edited("busy", |_| {});
    assert_eq!(menu["in_part"], true);
    let rows = rows_of(&menu);
    let titles: Vec<Option<&str>> = rows.iter().map(|row| row["title"].as_str()).collect();
    assert_eq!(
        titles,
        [Some("The node is busy"), None, Some("Full status")]
    );
    // Where something holds, both are said, and the icon is of what holds.
    let menu = edited("conflict", |status| status["slow"] = true.into());
    row(&menu, "Memory: 1 conflict");
    row(&menu, "The node is busy");
    assert_eq!(menu["icon"], "red");
    assert_eq!(
        menu["tip"],
        "Cordelia: memory: 1 conflict. The node is busy"
    );
}

/// The menu says how many messages wait, and nothing of one: no text, no
/// sender, no time and no ID that a status carries. The display alone says
/// where the row leads.
#[test]
fn the_menu_holds_nothing_of_a_message() {
    let secret = "zqx";
    let menu = |on: bool, waits: u64| {
        edited("messages-in-shared-channels", |status| {
            status["messages"] = json!({
                "unread_by_a_person": waits,
                "unread_by_an_agent": { secret: 4 },
                "bounds": [{ "a": secret, "b": secret, "bound": 9, "until": secret, "set_on": secret }],
                "filled_by": { "label": secret, "entries": 9 },
                "display": { "on": on, "marked": 9, "last_marked": secret },
            });
            for channel in status["shared"]["channels"].as_array_mut().unwrap() {
                channel["unread_by_a_person"] = 0.into();
                for field in ["id", "words"] {
                    channel[field] = secret.into();
                }
            }
        })
    };
    for (on, waits, title, does) in [
        (
            false,
            3,
            "3 messages wait for you",
            json!({ "terminal": ["msg", "log"] }),
        ),
        (false, 0, "No new messages", Value::Null),
        (
            true,
            3,
            "3 messages wait for you",
            json!({ "messages": true }),
        ),
        (true, 0, "No new messages", json!({ "messages": true })),
    ] {
        let menu = menu(on, waits);
        assert_eq!(row(&menu, title)["do"], does);
        assert!(!menu.to_string().contains(secret), "{menu:#}");
    }
}

/// A shared channel has its short name in the row and its whole name first
/// in what it opens. The owner is in the row only where two short names are
/// the same (cordelia-menu#46).
#[test]
fn a_shared_channel_says_whose_it_is() {
    let menu = edited("shared-channels", |_| {});
    let under = row(&menu, "team-notes");
    assert_eq!(titles(&under)[0], "example/team-notes");
    // And how old the list of its members is, last.
    assert_eq!(
        titles(&under).last().unwrap(),
        "List of github.com/example/team-notes read from your clone, fetched 3h ago."
    );
    assert_eq!(titles(&row(&menu, "garden")), ["acme/garden"]);
    for both in ["acme/notes", "globex/notes"] {
        assert!(row(&menu, both)["rows"].is_null());
    }
    assert!(row(&menu, "lab-channel")["rows"].is_null());
    row(&menu, "Shared channels");
}

/// Two channels never have one row, whatever their names are: names are
/// compared as they came, and shown whole where they would read the same.
/// And a label that calls itself this device is not taken for it: that is
/// said beside the label, by the device's key.
#[test]
fn no_name_passes_for_another() {
    let alike = |middle: &str| format!("a{}{middle}{}", "x".repeat(60), "y".repeat(60));
    let (one, other) = (alike("1"), alike("2"));
    let menu = edited("shared-channels", |status| {
        let names = ["acme/app", "github.com/acme/app", &one, &other];
        status["shared"]["channels"] = names.map(|name| json!({ "name": name })).into();
        let key = status["device"].clone();
        status["shared"]["repositories"][0]["members"] = json!([
            { "key": "k", "label": "laptop (this device)", "in": true },
            { "key": key, "label": "laptop", "in": true },
        ]);
    });
    is_in_its_form(&menu, "alike");
    for name in ["acme/app", "github.com/acme/app", &one, &other] {
        row(&menu, name);
    }
    let members = &row(&menu, "team-notes")["rows"];
    let details: Vec<&Value> = [2, 3].iter().map(|n| &members[*n]["detail"]).collect();
    assert_eq!(details, [&Value::Null, &json!("This device")]);
}

/// A bar knows a row that opens others by a word that stays, whatever its
/// title counts and wherever it stands (cordelia-node#50).
#[test]
fn a_row_that_opens_keeps_its_name() {
    let ids = |menu: &Value| -> Vec<(String, String)> {
        let of = |row: &Value, field: &str| row[field].as_str().unwrap_or_default().to_string();
        let rows = rows_of(menu)
            .into_iter()
            .filter(|row| row["rows"].is_array());
        rows.map(|row| (of(&row, "id"), of(&row, "title")))
            .collect()
    };
    let before = ids(&edited("shared-channels", |_| {}));
    let after = ids(&edited("shared-channels", |status| {
        let sync = &mut status["sync"];
        sync["mappings"].as_array_mut().unwrap().pop();
        status["shared"]["channels"][1]["name"] = "example/garden".into();
        // This device holds the repository's channel now, under its name.
        status["shared"]["repositories"][0]["name"] = "example/team-notes".into();
        status["shared"]["channels"][0]["name"] = "example/team-notes".into();
    }));
    let title = |of: &[(String, String)], id: &str| -> String {
        let (_, title) = of.iter().find(|(own, _)| own == id).unwrap();
        title.clone()
    };
    assert_eq!(title(&before, "memory"), "Memory syncs for 3 folders");
    assert_eq!(title(&after, "memory"), "Memory syncs for 2 folders");
    for (id, name) in [
        ("repository:github.com/example/team-notes", "team-notes"),
        ("relays", "Connected"),
        ("devices", "Your devices"),
    ] {
        for of in [&before, &after] {
            assert_eq!(title(of, id), name);
        }
    }
    assert_eq!(title(&before, "channel:acme/garden"), "garden");
    // The other rows that open, each in a menu that has it.
    for (name, id) in [
        ("conflict", "conflicts"),
        ("synced", "folders"),
        ("never-list", "never"),
    ] {
        title(&ids(&edited(name, |_| {})), id);
    }
}

/// A row that names the rows under it says so, and a bar need not take it
/// for one that does nothing.
#[test]
fn a_heading_says_that_it_is_one() {
    for (name, heading) in [
        ("shared-channels", "Shared channels"),
        ("synced", "On your other devices"),
        ("device-added", "Added since the last change"),
    ] {
        let menu = edited(name, |_| {});
        assert_eq!(row(&menu, heading)["heading"], true, "{name}");
        assert!(row(&menu, "Full status")["heading"].is_null());
    }
}

/// A repository whose list names no channel says that, and what a person
/// can do. It counts no devices, and an empty group of members leaves no
/// line. Members that such a list has are shown.
#[test]
fn a_repository_with_no_channel_says_so() {
    let name = "repository-with-no-channel";
    let menu = edited(name, |_| {});
    let under = row(&menu, "strategy");
    assert_eq!(under["detail"], "No channel");
    assert!(under["level"].is_null());
    let says = "This repository has no shared channel.";
    let read = "List of github.com/example/strategy read from your clone, fetched 3h ago.";
    assert_eq!(
        titles(&under),
        ["example/strategy", "-", says, "-", read],
        "{under:#}"
    );
    assert_eq!(
        row(&menu, says)["detail"],
        "To stop following it, run cordelia unsubscribe in its folder."
    );
    let menu = edited(name, |status| {
        status["shared"]["repositories"][0]["members"] =
            json!([{ "key": "k", "label": "laptop", "words": "a b c", "in": false }]);
    });
    is_in_its_form(&menu, name);
    let under = row(&menu, "strategy");
    assert_eq!(under["detail"], "No channel");
    assert_eq!(
        titles(&under)[..4],
        ["example/strategy", "-", "laptop", "-"]
    );
}

/// A relay has no memory, devices or messages of a person: its menu is the
/// line of its status, and the way to the whole of it.
#[test]
fn a_relays_menu_is_its_line() {
    let menu = edited("synced", |status| {
        status["role"] = "relay".into();
        status["summary"] = "relay: 3 peers".into();
        for part in ["sync", "person", "messages"] {
            status.as_object_mut().unwrap().remove(part);
        }
    });
    is_in_its_form(&menu, "relay");
    let rows = rows_of(&menu);
    let titles: Vec<Option<&str>> = rows.iter().map(|row| row["title"].as_str()).collect();
    assert_eq!(titles, [Some("Relay: 3 peers"), None, Some("Full status")]);
}

/// What a device, a relay and a member say of themselves, where it is not
/// the usual: each on the second line of its row.
#[test]
fn what_is_unusual_is_on_the_second_line() {
    let menu = edited("shared-channels", |status| {
        status["person"]["devices"] = json!([
            { "label": "laptop", "words": "a b c d", "this_device": true, "left": false },
            { "label": "", "words": "e f g h", "left": true },
        ]);
        status["person"]["added"] = json!([
            { "label": "tablet", "words": "i j k l", "counted": false,
              "why_not": "a device that you removed added it", "by": { "label": "desktop" } },
        ]);
        status["person"]["relays"][0]["read_short"] = "it does not give everything".into();
        status["person"]["relays"][0]["holds_latest"] = false.into();
        let members = &mut status["shared"]["repositories"][0]["members"];
        members[1]["in"] = Value::Null;
        members[1]["label"] = "".into();
    });
    is_in_its_form(&menu, "unusual");
    for (title, detail) in [
        ("e f g h", "e f g h. Has left"),
        (
            "tablet",
            "i j k l. Added from desktop. Not counted: a device that you removed added it",
        ),
        (
            "relay1.example.net:9474",
            "Connected for 42s. May not have the latest change to your devices. It does not \
             give everything",
        ),
    ] {
        assert_eq!(row(&menu, title)["detail"], detail);
    }
    // Whether that member is in the channel is not known: no tick.
    let not_known = row(&menu, "gold hill iron jade kite lime");
    assert!(not_known["checked"].is_null() && not_known["detail"].is_null());
    // A device that left is not one that memory is also on.
    assert_eq!(
        row(&menu, "Your devices")["detail"],
        "laptop, and also tablet"
    );
}
