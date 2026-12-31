use super::*;
use std::process::Command;

const HOME: &str = "/home/sam";

std::thread_local! {
    /// How often this test asked the disk what a path leads to.
    pub(super) static ASKED: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

fn home() -> Option<&'static Path> {
    Some(Path::new(HOME))
}

fn list(entries: &[&str]) -> Vec<String> {
    entries.iter().map(|e| e.to_string()).collect()
}

fn add(db: &Connection, words: &[&str]) -> Result<(), ApiError> {
    change(db, &SyncNeverRequest::Add(list(words)), home())
}

/// A home directory of the test's own, by its real path.
struct Home {
    _dir: tempfile::TempDir,
    at: PathBuf,
}

impl Home {
    fn new() -> Self {
        let dir = tempfile::tempdir().unwrap();
        let at = dir.path().canonicalize().unwrap();
        Self { _dir: dir, at }
    }

    /// The path of `rel` under it.
    fn path(&self, rel: &str) -> String {
        self.at.join(rel).display().to_string()
    }

    fn folder(&self, rel: &str) -> String {
        std::fs::create_dir_all(self.at.join(rel)).unwrap();
        self.path(rel)
    }

    /// A repository at `rel`, with each of `remotes` as (name, URL).
    fn repository(&self, rel: &str, remotes: &[(&str, &str)]) -> String {
        let at = self.folder(rel);
        let git = |args: &[&str]| {
            let ran = Command::new("git").args(["-C", &at]).args(args).output();
            assert!(ran.unwrap().status.success(), "{args:?}");
        };
        git(&["init", "-q"]);
        for (name, url) in remotes {
            git(&["remote", "add", name, url]);
        }
        at
    }

    /// Say in Claude Code's folder for `rel` that a session was in `cwd`.
    fn session(&self, rel: &str, cwd: &str) -> PathBuf {
        let own = found::claude_folder(&self.at.join(".claude"), &self.at.join(rel)).unwrap();
        std::fs::create_dir_all(&own).unwrap();
        let transcript = own.join(format!("{}.jsonl", cwd.replace('/', "_")));
        let line = serde_json::json!({ "cwd": self.path(cwd) });
        std::fs::write(&transcript, format!("{line}\n")).unwrap();
        transcript
    }

    /// What is answered of `folder`, mapped under `name`, with `entries` on
    /// the list.
    fn asks(&self, entries: &[&str], folder: &str, name: &str) -> Option<RuledOut> {
        let list = list(entries);
        let mut kept = Kept::default();
        let claude_dir = self.at.join(".claude");
        let mut asks = Asks::new(&list, Some(&self.at), &claude_dir, &mut kept);
        asks.rules_out(folder, Some(name), &mut Vec::new())
    }
}

/// The entry that covers a folder, where one does.
fn by(ruled_out: Option<RuledOut>) -> Option<String> {
    match ruled_out {
        Some(RuledOut::By(entry, _)) => Some(entry),
        None => None,
        other => panic!("{other:?}"),
    }
}

/// Each word has one spelling on the list, and that spelling is an entry as
/// it is. What could never match anything is refused: a person would take it
/// for a promise.
#[test]
fn an_entry_has_one_spelling_and_can_match() {
    for (word, on_the_list) in [
        ("~", "~"),
        ("/home/sam", "~"),
        ("/home/sam/", "~"),
        ("/home/sam/client-work", "/home/sam/client-work"),
        ("/home/sam//client-work/", "/home/sam/client-work"),
        ("/home/sam/odd ", "/home/sam/odd "),
        ("/home/sam/client*", "/home/sam/client*"),
        ("/home/sam/client/*", "/home/sam/client/*"),
        ("/home/sam/*", "/home/sam/*"),
        ("/", "/*"),
        ("/*", "/*"),
        ("*", "*"),
        ("GitHub.com/Client-Co/App.git", "github.com/client-co/app"),
        ("github.com/Client-Co/*", "github.com/client-co/*"),
        ("client*", "client*"),
    ] {
        assert_eq!(entry(word, home()).as_deref(), Ok(on_the_list), "{word}");
        // As it is stored, it is read again.
        assert_eq!(entry(on_the_list, None).as_deref(), Ok(on_the_list));
    }
    for word in [
        "",
        "  ",
        "/home/sam/../other",
        "/home/*/secret",
        "~/client-work",
        "~*",
        "My Folder",
        "https://github.com/client-co/app",
        "git*hub",
        "--home",
        "-*",
        "a\u{1b}[2J",
    ] {
        assert!(entry(word, home()).is_err(), "{word:?}");
    }
}

/// What each kind of entry covers by its text alone, where nothing is on the
/// disk yet, and what it does not: a folder with what is in it, a name with
/// what is under it, `~` for home memory alone, and a `*` for any ending.
/// Two spellings that a disk may take for one are one here, on every system:
/// another case, and an accent that is written apart from its letter.
#[test]
fn an_entry_covers_what_it_says_and_no_more() {
    let home = Home::new();
    let of = |entry: &str| match entry.strip_prefix("~/") {
        Some(rest) => home.path(rest),
        None => entry.to_string(),
    };
    for (entry, folder, name, covers) in [
        ("~/client", "~/client", "x", true),
        ("~/client", "~/client/app", "x", true),
        ("~/client", "~/client-2", "x", false),
        ("~/client*", "~/client-2", "x", true),
        ("~/client/*", "~/client", "x", false),
        ("~/client/*", "~/client/app", "x", true),
        ("lab", "~/a", "lab", true),
        ("lab", "~/a", "labour", false),
        ("a", "~/a", "x", false),
        ("~", "~/a", "x", false),
        ("*", "~/a", "x", true),
        ("~/secret-lab", "~/Secret-Lab/app", "x", true),
        ("~/client*", "~/Client-Work", "x", true),
        ("~/caf\u{e9}", "~/cafe\u{301}", "x", true),
        ("~/CAFE\u{301}*", "~/caf\u{e9}-2", "x", true),
        ("~/cafe", "~/caf\u{e9}", "x", false),
    ] {
        let answer = by(home.asks(&[&of(entry)], &of(folder), name));
        assert_eq!(answer.is_some(), covers, "{entry}: {folder}, {name}");
    }
    // Home memory, whatever name it has: by its own entry, or with all that
    // is in a folder above it.
    let at_home = home.at.display().to_string();
    let above = home.at.parent().unwrap().display().to_string();
    for (entry, covers) in [("~", true), ("*", true), (&above, true), ("~/*", false)] {
        let answer = by(home.asks(&[&of(entry)], &at_home, "work-home"));
        assert_eq!(answer.is_some(), covers, "{entry}");
    }
}

/// The name of a project goes by its path, whatever the host is: a clone
/// through an ssh alias has another. An entry that is a host alone goes by
/// the host.
#[test]
fn a_projects_name_goes_by_its_path() {
    for (entry, name, covers) in [
        ("github.com/client-co", "github.com/client-co/app", true),
        ("github.com/client-co", "github-work/client-co/app", true),
        (
            "github.com/client-co/app",
            "github-work/client-co/app",
            true,
        ),
        ("github.com/client-co/*", "github-work/client-co/app", true),
        ("client-co/app", "github.com/client-co/app", true),
        ("github.com/client-co", "github.com/client-co2/app", false),
        ("github.com/client-co*", "github-work/client-co2/app", true),
        ("github.com/client-co", "github.com/me/client-co", false),
        ("github.com", "github.com/me/app", true),
        ("github.com/*", "github.com/me/app", true),
        ("github.com", "gitlab.com/me/app", false),
        ("github.com/*", "gitlab.com/me/app", false),
    ] {
        assert_eq!(covers_name(entry, name), covers, "{entry}: {name}");
    }
}

/// An entry that was made before its folder was there covers the folder that
/// is there now, whatever way leads to it: the disk says that they are one.
#[cfg(unix)]
#[test]
fn the_disk_says_which_folder_an_entry_is() {
    let home = Home::new();
    let app = home.folder("data/real/app");
    let other = home.folder("data/other");
    let entry = home.path("work");
    assert_eq!(home.asks(&[&entry], &app, "x"), None);
    std::os::unix::fs::symlink(home.at.join("data/real"), home.at.join("work")).unwrap();
    assert_eq!(by(home.asks(&[&entry], &app, "x")), Some(entry.clone()));
    assert_eq!(home.asks(&[&entry], &other, "x"), None);
    // And the other way round: a request that names the folder by a link.
    let real = home.path("data/real");
    let by_the_link = home.path("work/app");
    assert_eq!(
        by(home.asks(&[&real], &by_the_link, "x")),
        Some(real.clone())
    );
    // So it is of a link that leads below it, and into a repository there.
    let below = home.path("below");
    std::os::unix::fs::symlink(&app, &below).unwrap();
    assert_eq!(by(home.asks(&[&real], &below, "x")), Some(real));
    let project = "https://github.com/client-co/app.git";
    home.repository("data/real", &[("origin", project)]);
    let answer = home.asks(&["github.com/client-co"], &below, "x");
    assert_eq!(by(answer).as_deref(), Some("github.com/client-co"));
}

/// On a Mac the disk itself takes two spellings for one folder: another
/// case, and an accent written the other way.
#[cfg(target_os = "macos")]
#[test]
fn on_a_mac_two_spellings_are_one_folder() {
    let home = Home::new();
    for (made, spelt) in [("Secret-Lab", "secret-lab"), ("caf\u{e9}", "cafe\u{301}")] {
        home.folder(made);
        let (made, spelt) = (home.at.join(made), home.at.join(spelt));
        // A volume can be made to tell case apart: the text then answers.
        if spelt.exists() {
            assert_eq!(on_disk(&made), on_disk(&spelt), "{spelt:?}");
        }
        let entry = spelt.display().to_string();
        let answer = home.asks(&[&entry], &made.join("app").display().to_string(), "x");
        assert_eq!(by(answer), Some(entry));
    }
}

/// Claude Code keeps one memory for a repository. So an entry for a folder in
/// one covers the repository, also where the folder was not there when the
/// entry was made; and nothing else that is in it with a memory of its own.
/// Home memory goes by its own entry, where the home directory is a
/// repository.
#[test]
fn an_entry_in_a_repository_covers_its_memory() {
    let home = Home::new();
    let mono = home.repository("mono", &[]);
    let inner = home.repository("mono/vendor/inner", &[]);
    let entry = home.path("mono/client-a");
    assert_eq!(by(home.asks(&[&entry], &mono, "x")), Some(entry.clone()));
    assert_eq!(home.asks(&[&entry], &inner, "x"), None);
    // A linked working tree has its memory with the main one.
    let git = |args: &[&str]| {
        let ran = Command::new("git").args(["-C", &mono]).args(args).output();
        assert!(ran.unwrap().status.success(), "{args:?}");
    };
    let who = ["-c", "user.name=a", "-c", "user.email=a@example.org"];
    git(&[&who[..], &["commit", "-q", "--allow-empty", "-m", "a"]].concat());
    git(&["worktree", "add", "-q", &home.path("tree")]);
    let tree = home.path("tree");
    assert_eq!(by(home.asks(&[&entry], &tree, "x")), Some(entry));
    let known = |at: &str| {
        let at = Path::new(at);
        let by_the_disk = found::repository_at(at).map(|at| at.root);
        assert_eq!(by_the_disk, found::memory_root_known(at), "{at:?}");
    };
    for at in [&mono, &inner, &tree] {
        known(at);
    }

    home.repository("", &[]);
    let at_home = home.at.display().to_string();
    assert_eq!(home.asks(&[&home.path("client")], &at_home, "~"), None);
}

/// A project on the list is ruled out under whatever name it is mapped, by
/// each remote of its repository, and not by the one called `origin` alone.
/// That a repository has no remote is an answer.
#[test]
fn a_project_on_the_list_is_ruled_out_by_each_of_its_remotes() {
    let home = Home::new();
    let ours = "https://github.com/me/app.git";
    let theirs = "git@github-work:Client-Co/app.git";
    let entries = ["github.com/client-co"];
    for (rel, remotes, covers) in [
        ("a", &[("origin", theirs)][..], true),
        ("b", &[("client", theirs)], true),
        ("c", &[("origin", ours), ("client", theirs)], true),
        ("d", &[("origin", ours)], false),
        ("e", &[], false),
        ("bare", &[("origin", theirs)], true),
    ] {
        let mut at = home.repository(rel, remotes);
        if rel == "bare" {
            let bare = home.path("app.git");
            std::fs::rename(format!("{at}/.git"), &bare).unwrap();
            at = bare;
        }
        let answer = home.asks(&entries, &at, "another-name");
        assert_eq!(by(answer.clone()).is_some(), covers, "{rel}");
        if let Some(says) = answer.map(|answer| answer.says(None)) {
            assert!(
                says.ends_with("a remote of it is github-work/client-co/app"),
                "{says}"
            );
        }
    }
}

/// Where git fails in a repository and a project is on the list, it is not
/// known whether the folder may sync: it may not. A plain folder needs no git
/// and is never refused for it, nor is any folder where the list has no
/// project.
#[test]
fn a_repository_that_git_does_not_tell_of_does_not_sync() {
    let home = Home::new();
    let app = home.repository("app", &[("origin", "https://github.com/me/app.git")]);
    std::fs::write(home.at.join("app/.git/config"), "[remote \"origin\"\n").unwrap();
    let plain = home.folder("plain");
    let project = "github.com/client-co";
    match home.asks(&[project], &app, "x") {
        Some(RuledOut::NotTold(at, NoAnswer::Failed(said))) => {
            assert_eq!(at, app);
            assert!(said.contains("config"), "{said}");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(home.asks(&[project], &plain, "x"), None);
    assert_eq!(home.asks(&["~", &home.path("other")], &app, "x"), None);
    // What is certain comes before what is not.
    assert_eq!(by(home.asks(&[project, "x"], &app, "x")), Some("x".into()));
}

/// Two directories whose memory Claude Code keeps in one folder: an entry
/// for either rules out both. A session that only moved into a directory on
/// the list rules out nothing: it keeps its memory where it began.
#[test]
fn two_directories_of_one_claude_folder_are_one() {
    let home = Home::new();
    let clash = home.folder("acme-app");
    let entry = home.path("acme");
    assert_eq!(home.asks(&[&entry], &clash, "x"), None);
    home.session("acme-app", "acme/app");
    let answer = home.asks(&[&entry], &clash, "x");
    let says = answer.clone().unwrap().says(Some(&home.at));
    assert!(
        says.contains("Claude Code keeps the memory of ~/acme/app"),
        "{says}"
    );
    assert_eq!(by(answer), Some(entry.clone()));

    let notes = home.folder("notes");
    home.session("notes", "acme/app");
    assert_eq!(home.asks(&[&entry], &notes, "x"), None);
}

/// Git is not run again while a repository's configuration stays as it is,
/// and is run again once that changes, or the list does, or after an hour:
/// that file can read others.
#[test]
fn git_is_asked_again_where_something_changed() {
    let home = Home::new();
    let app = home.repository("app", &[("origin", "https://github.com/me/app.git")]);
    let config = home.at.join("app/.git/config");
    let mut kept = Kept::default();
    let mut asked = |entries: &[&str], secs_later: u64| {
        if let Some(kept) = kept.remotes.get_mut(&config) {
            kept.1 -= Duration::from_secs(secs_later);
        }
        let list = list(entries);
        let claude_dir = home.at.join(".claude");
        let mut asks = Asks::new(&list, Some(&home.at), &claude_dir, &mut kept);
        let ruled_out = asks.rules_out(&app, Some("x"), &mut Vec::new());
        let when = kept.remotes[&config].1;
        (ruled_out, when)
    };
    let ours = ["github.com/client-co"];
    let (_, first) = asked(&ours, 0);
    let later = Duration::from_secs(NEVER_REMOTES_STAND_SECS - 60);
    assert_eq!(asked(&ours, later.as_secs()), (None, first - later));
    assert!(asked(&ours, 60).1 > first);
    assert!(asked(&["github.com/other"], 0).1 > first);
    let renamed = "[remote \"origin\"]\n\turl = https://github.com/other/a-new-home.git\n";
    std::fs::write(&config, renamed).unwrap();
    assert_eq!(
        by(asked(&["github.com/other"], 0).0).as_deref(),
        Some("github.com/other")
    );
}

/// A node whose folders are asked about, on a disk of its own. It follows a
/// phrase, and each folder is mapped under its last part.
struct Asked {
    home: Home,
    state: AppState,
}

impl Asked {
    fn new(home: Home, folders: &[&str]) -> Self {
        Self::of(home, folders, true)
    }

    fn of(home: Home, folders: &[&str], has_a_phrase: bool) -> Self {
        let mut s = crate::several::Several::new(1);
        if has_a_phrase {
            s.make_phrase(0);
        }
        let state = crate::several::state_of(s.machines.remove(0));
        let on = Self { home, state };
        on.maps(folders);
        let dir = on.home.path(".claude");
        meta::set(&on.db(), meta::SYNC_CLAUDE_DIR, &dir).unwrap();
        crate::names::hold_mapped(&on.db(), &on.state.identity, 1).unwrap();
        on
    }

    fn db(&self) -> cordelia_core::lock::TimedGuard<'_, Connection> {
        self.state.db.lock().unwrap()
    }

    fn maps(&self, folders: &[&str]) {
        let mapping = |rel: &&str| SyncMapping {
            folder: self.home.path(rel),
            name: rel.rsplit('/').next().unwrap().into(),
        };
        let mapped: Vec<SyncMapping> = folders.iter().map(mapping).collect();
        let mapped = serde_json::to_string(&mapped).unwrap();
        meta::set(&self.db(), meta::SYNC_CLAUDE_MAPPINGS, &mapped).unwrap();
    }

    fn never(&self, words: &[&str]) {
        add(&self.db(), words).unwrap();
    }

    fn looks(&self) -> bool {
        looks(&self.state, Some(&self.home.at)).unwrap()
    }

    /// The names that are held, each with why.
    fn held(&self) -> Vec<(String, RuledOut)> {
        let held = held(&self.db()).unwrap().into_iter();
        held.map(|held| (held.name, held.why)).collect()
    }

    /// The names that are held, after a look.
    fn held_after_a_look(&self) -> Vec<String> {
        self.looks();
        self.held().into_iter().map(|(name, _)| name).collect()
    }

    /// What a pass sends to a relay, by kind.
    fn sends(&self) -> Vec<crate::at_relays::Kind> {
        let own = crate::at_relays::channels(&self.db(), &self.state.identity).unwrap();
        own.into_iter().map(|own| own.kind).collect()
    }
}

/// Every mapped folder is held until it was asked under the list as it
/// stands, and what was answered stands until the next look. A directory
/// that a Claude Code folder once recorded is kept, whatever becomes of the
/// list: a folder does not begin to sync again since a transcript went.
#[test]
fn a_folder_is_held_until_it_was_asked() {
    let home = Home::new();
    home.folder("notes");
    home.folder("acme-app");
    let transcript = home.session("acme-app", "acme/app");
    let on = Asked::new(home, &["acme-app", "notes"]);
    assert!(!on.looks());
    assert_eq!(on.held(), []);

    let entry = on.home.path("acme");
    on.never(&[&entry]);
    let not_asked = |name: &str| (name.to_string(), RuledOut::NotAsked);
    assert_eq!(on.held(), [not_asked("acme-app"), not_asked("notes")]);
    assert!(on.looks());
    let held = on.held();
    assert_eq!(held.len(), 1, "{held:?}");
    assert_eq!(held[0].0, "acme-app");
    assert_eq!(by(Some(held[0].1.clone())), Some(entry.clone()));
    // The same again is no change, and is not written.
    assert!(!on.looks());

    std::fs::remove_file(&transcript).unwrap();
    for add in [None, Some("lab")] {
        *on.state.sync_control.never_kept() = Kept::default();
        on.never(
            add.as_slice()
                .iter()
                .chain(&[entry.as_str()])
                .copied()
                .collect::<Vec<_>>()
                .as_slice(),
        );
        assert_eq!(on.held_after_a_look(), ["acme-app"], "{add:?}");
    }
    change(&on.db(), &SyncNeverRequest::Clear, None).unwrap();
    assert_eq!(on.held_after_a_look(), [""; 0]);
}

/// What cannot be asked now stands as it was answered. A folder that is not
/// there is no repository and in no other folder, and yet is held while the
/// list has what covered it; one that was not held is not held by its disk
/// being away. Where git has no time left, any answer under the list stands,
/// and only what has none is held until it is asked.
#[test]
fn what_cannot_be_asked_now_stands_as_it_was_answered() {
    let home = Home::new();
    home.repository(
        "away",
        &[("origin", "https://github.com/client-co/app.git")],
    );
    home.repository("mine", &[("origin", "https://github.com/me/app.git")]);
    let on = Asked::new(home, &["away", "mine"]);
    let over = || looks_until(&on.state, Some(&on.home.at), Instant::now()).unwrap();
    on.never(&["github.com/client-co"]);
    over();
    let not_asked = |name: &str| (name.to_string(), RuledOut::NotAsked);
    assert_eq!(on.held(), [not_asked("away"), not_asked("mine")]);
    assert_eq!(on.held_after_a_look(), ["away"]);
    // As after a restart: nothing is kept of what git said.
    *on.state.sync_control.never_kept() = Kept::default();
    over();
    assert_eq!(on.held().len(), 1, "{:?}", on.held());
    // Under another list a hold stands, and that it may sync does not, however
    // often there is no time.
    on.never(&["other"]);
    for _ in 0..2 {
        over();
        let held = on.held();
        assert_eq!((held.len(), &held[1]), (2, &not_asked("mine")), "{held:?}");
        assert_eq!(
            by(Some(held[0].1.clone())).as_deref(),
            Some("github.com/client-co")
        );
    }
    assert_eq!(on.held_after_a_look(), ["away"]);

    for rel in ["away", "mine"] {
        std::fs::remove_dir_all(on.home.at.join(rel)).unwrap();
    }
    assert_eq!(on.held_after_a_look(), ["away"]);
    on.never(&["lab"]);
    assert_eq!(on.held_after_a_look(), ["away"]);
    let off = SyncNeverRequest::Remove(list(&["github.com/client-co"]));
    change(&on.db(), &off, None).unwrap();
    assert_eq!(on.held_after_a_look(), [""; 0]);
}

/// Nothing is sent under a name that is held, as no kind of channel: not as
/// a name, and not as a pair channel, though this device wrote in it. So it
/// is too once the folder is unmapped, as the status says to do, where a
/// carry brought something into the name, which then stays. It goes from this
/// device on a word, with no relay asked, or is sent again once it is off the
/// list. A name that goes with its folder is held no more.
#[actix_web::test]
async fn a_held_name_is_sent_as_nothing_until_the_list_lets_it_go() {
    let home = Home::new();
    home.folder("client");
    home.folder("brought");
    let on = Asked::new(home, &["client", "brought"]);
    let write = |name: &str| {
        let write = crate::publish::Write {
            name,
            file: "a.md",
            value: cordelia_crypto::entry::Value::Text("a".into()),
            planned: crate::publish::PlannedAgainst::NoVersion,
            merge: None,
        };
        crate::publish::publish(&on.db(), &on.state.identity, &write, 2)
    };
    write("client").unwrap();
    write("brought").unwrap();
    crate::names::note_brought_in(&on.db(), "brought").unwrap();
    use crate::at_relays::Kind;
    let name = |name: &str| Kind::Name(name.into());
    // The names of secrets are no folder's, and go on.
    let others = [Kind::Personal, Kind::Messages, Kind::Secrets];
    assert_eq!(
        on.sends(),
        [
            Kind::Personal,
            name("brought"),
            name("client"),
            Kind::Messages,
            Kind::Secrets
        ]
    );
    on.never(&[&on.home.path("client"), &on.home.path("brought")]);
    assert_eq!(on.sends(), others);
    assert!(write("client").is_err());
    assert_eq!(on.held_after_a_look(), ["client", "brought"]);
    assert_eq!(on.sends(), others);

    let before = ["client".to_string(), "brought".into()];
    on.maps(&[]);
    crate::sync::names_follow(&on.state, &on.db(), &before);
    for _ in 0..2 {
        let held = held(&on.db()).unwrap();
        assert_eq!(held.len(), 1, "{held:?}");
        assert_eq!((held[0].name.as_str(), held[0].mapped), ("brought", false));
        assert_eq!(on.sends(), others);
        on.looks();
    }
    // Another folder is not mapped under that name: what is left there would
    // go into it, and out, once the entry is off the list.
    on.home.folder("notes");
    let maps = |name: &str| {
        let request = crate::types::SyncMapRequest {
            folder: on.home.path("notes"),
            name: name.into(),
            home: false,
        };
        let control = &on.state.sync_control;
        crate::sync::add_mapping(control, &on.db(), &request, &on.home.at)
    };
    let refused = maps("brought").unwrap_err().to_string();
    assert!(refused.contains("Nothing was mapped. "), "{refused}");
    assert!(
        refused.contains("something of ~/brought under"),
        "{refused}"
    );
    assert!(
        refused.contains("run cordelia sync unmap brought. "),
        "{refused}"
    );
    assert!(refused.ends_with("sync never --not ~/brought"), "{refused}");
    let asked = crate::types::SyncUnmapRequest {
        folder: "brought".into(),
        asks: true,
        ..Default::default()
    };
    let answer = crate::sync::unmapped(&on.state, &asked).await.unwrap();
    let asked = answer.not_let_go.unwrap();
    assert_eq!(asked["versions"], 1, "{asked}");
    let said = asked["said"].as_str().unwrap();
    assert!(
        said.starts_with("This device sends nothing of brought"),
        "{said}"
    );
    change(&on.db(), &SyncNeverRequest::Clear, None).unwrap();
    assert_eq!(
        on.sends(),
        [
            Kind::Personal,
            name("brought"),
            Kind::Messages,
            Kind::Secrets
        ]
    );
    maps("brought").unwrap();
}

/// A folder that is unmapped is held no more on a device with no phrase too,
/// where no name was ever made of it, and with sync off, where no cycle asks.
#[test]
fn an_unmapped_folder_goes_on_a_device_with_no_phrase() {
    let home = Home::new();
    home.folder("client");
    let on = Asked::of(home, &["client"], false);
    on.never(&[&on.home.path("client")]);
    assert_eq!(on.held_after_a_look(), ["client"]);
    on.maps(&[]);
    crate::sync::names_follow(&on.state, &on.db(), &["client".to_string()]);
    assert_eq!(on.held(), []);
}

/// Who has no list pays nothing for it: of the database it is read that there
/// is none, and the disk and git are not asked. (That git is not run is seen
/// from outside too: `a_repository_is_held_while_git_does_not_tell_of_it`.)
#[test]
fn an_empty_list_costs_nothing() {
    let home = Home::new();
    let app = home.repository("app", &[("origin", "https://github.com/me/app.git")]);
    let state = crate::several::state_of(crate::several::Several::new(1).machines.remove(0));
    let db = || state.db.lock().unwrap();
    let asked = |list: &[&str]| {
        ASKED.set(0);
        looks(&state, Some(&home.at)).unwrap();
        assert_eq!(home.asks(list, &app, "x"), None);
        ASKED.get()
    };
    // Neither the mappings nor the answers are read: who reads one of these
    // rows is given an error, since it holds no text.
    for row in [meta::SYNC_CLAUDE_MAPPINGS, meta::SYNC_NEVER_TOLD] {
        meta::set(&db(), row, "").unwrap();
        let no_text = "UPDATE node_meta SET value = x'ff' WHERE key = ?1";
        assert_eq!(db().execute(no_text, [row]).unwrap(), 1);
    }
    assert_eq!(asked(&[]), 0);
    assert_eq!(held(&db()).unwrap().len(), 0);
    assert!(status(&db(), ["x"].into_iter()).unwrap().read);
    assert_eq!(ASKED.get(), 0);
    assert!(state.sync_control.never_kept().remotes.is_empty());

    // One with an entry on it does ask.
    let entry = home.path("other");
    assert!(asked(&[&entry, "lab"]) > 0);
    meta::set(&db(), meta::SYNC_NEVER_TOLD, "").unwrap();
    add(&db(), &["lab"]).unwrap();
    assert!(held(&db()).is_err());
}

/// Whatever is stored that this version would not write holds every mapped
/// folder, and nothing can be added to it or taken off it. What stands there
/// is said, and an empty one is where a person begins again.
#[test]
fn a_list_that_cannot_be_read_holds_every_folder() {
    let db = cordelia_storage::db::open_in_memory().unwrap();
    let mapped = r#"[{"folder":"/home/sam/app","name":"x"}]"#;
    meta::set(&db, meta::SYNC_CLAUDE_MAPPINGS, mapped).unwrap();
    for stored in [
        "",
        "{",
        "{}",
        "[1]",
        r#"["a", 1]"#,
        r#"["A"]"#,
        r#"["a/**"]"#,
    ] {
        meta::set(&db, meta::SYNC_NEVER, stored).unwrap();
        let held = held(&db).unwrap();
        assert_eq!(held.len(), 1, "{stored}");
        assert_eq!(held[0].why, RuledOut::NotRead);
        let status = status(&db, std::iter::empty()).unwrap();
        assert_eq!(
            (status.read, status.stored.as_deref()),
            (false, Some(stored))
        );
        assert!(add(&db, &["lab"]).is_err());
        let off = SyncNeverRequest::Remove(vec!["a".into()]);
        assert!(change(&db, &off, home()).is_err());
        let still = meta::get(&db, meta::SYNC_NEVER).unwrap();
        assert_eq!(still.as_deref(), Some(stored));
    }
    change(&db, &SyncNeverRequest::Clear, home()).unwrap();
    assert_eq!(Never::stored(&db).unwrap(), Never::default());
}

/// A request is done whole or not at all, and putting on the list what is
/// there changes nothing: a bar can hand over its own list again.
#[test]
fn a_change_of_the_list_is_whole() {
    let db = cordelia_storage::db::open_in_memory().unwrap();
    let stored = || match Never::stored(&db).unwrap() {
        Never::Read(list) => list,
        other => panic!("{other:?}"),
    };
    let handed = ["~", "github.com/Client-Co/*", "/home/sam/client-work/"];
    add(&db, &handed).unwrap();
    let now = list(&["~", "github.com/client-co/*", "/home/sam/client-work"]);
    assert_eq!(stored(), now);
    add(&db, &handed).unwrap();
    assert_eq!(stored(), now);

    for refused in [&["lab", "My Folder"][..], &[]] {
        assert!(add(&db, refused).is_err(), "{refused:?}");
        assert_eq!(stored(), now);
    }
    let off = |words: &[&str]| change(&db, &SyncNeverRequest::Remove(list(words)), home());
    assert!(off(&["~", "lab"]).is_err());
    assert_eq!(stored(), now);
    off(&["/home/sam", "github.com/client-co/*"]).unwrap();
    assert_eq!(stored(), list(&["/home/sam/client-work"]));
}

/// The status says which names that other devices sync are on the list, so
/// that whoever shows them compares nothing.
#[test]
fn a_status_says_which_names_elsewhere_are_on_the_list() {
    let db = cordelia_storage::db::open_in_memory().unwrap();
    add(&db, &["github.com/client-co", "lab"]).unwrap();
    let elsewhere = ["lab", "notes", "github-work/client-co/app"];
    let status = status(&db, elsewhere.into_iter()).unwrap();
    assert_eq!(status.names, ["lab", "github-work/client-co/app"]);
}

/// The words of a refusal name the entry, as the command takes it, and what
/// else than the folder it covers; and where git did not say, what git said.
#[test]
fn a_refusal_says_why_and_what_to_do() {
    let folder = "/home/sam/Client Work/app";
    let covered =
        |entry: &str, what: Option<&str>| RuledOut::By(entry.into(), what.map(Into::into));
    let not_told = RuledOut::NotTold(folder.into(), NoAnswer::NotInstalled);
    for (why, says, ends) in [
        (covered("~", None), "has home memory. ", "--not ~"),
        (
            covered("/home/sam/Client Work", None),
            "has ~/Client Work. ",
            "--not ~/'Client Work'",
        ),
        (
            covered("github.com/client-co/*", Some("a remote of it is x/y")),
            "has github.com/client-co/*, and a remote of it is x/y. ",
            "--not 'github.com/client-co/*'",
        ),
        (
            not_told,
            "does not say which project ~/Client Work/app is (git is not installed). ",
            "git -C ~/'Client Work/app' remote -v",
        ),
    ] {
        let said = why.refuses(folder, home());
        assert!(
            said.starts_with("Nothing was mapped. ~/Client Work/app does not sync"),
            "{said}"
        );
        assert!(said.contains(says), "{said}");
        assert!(said.ends_with(ends), "{said}");
    }
}
