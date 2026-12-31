//! A laptop that is put back from a copy of its data, and on which memories are edited before
//! its node has read a relay (decision 2026-10-04 §2.3, "Nothing is published before the
//! channel was read"). Real folders, with a laptop, a desktop and relays.

use super::*;

use cordelia_api::at_relays::{self as at, Kind, Most, Own, Page, PageTaken, Places};
use cordelia_api::at_relays::{Pushed, Which};
use cordelia_storage::at_relays as kept_rows;
use cordelia_storage::relay::{Mark, NO_MARK};

const NOTES: &str = "notes.md";
const INDEX: &str = crate::memory_md::INDEX_FILE;
const MARK: Mark = [7; 8];

/// A relay: of each key in each slot the entry at the highest revision, and of two at one
/// revision the first.
struct Relay {
    key: [u8; 32],
    rows: Vec<(u64, CheckedEntry)>,
    last: u64,
}

impl Relay {
    fn new(key: u8) -> Self {
        Self {
            key: [key; 32],
            rows: Vec::new(),
            last: 0,
        }
    }

    fn pushed(&mut self, entry: &CheckedEntry) -> Pushed {
        let is_its = |(_, held): &(u64, CheckedEntry)| {
            (held.channel, held.author, held.slot) == (entry.channel, entry.author, entry.slot)
        };
        if let Some(at) = self.rows.iter().position(is_its) {
            let held = &self.rows[at].1;
            if held.id() == entry.id() {
                return Pushed::Holds;
            }
            match held.rev.cmp(&entry.rev) {
                std::cmp::Ordering::Greater => return Pushed::HoldsLater,
                std::cmp::Ordering::Equal => return Pushed::HoldsAnother,
                std::cmp::Ordering::Less => drop(self.rows.remove(at)),
            }
        }
        self.last += 1;
        self.rows.push((self.last, entry.clone()));
        Pushed::Holds
    }
}

/// A device, with its memory folder.
struct Device {
    st: AppState,
    mem: PathBuf,
    tag: &'static str,
}

/// What was copied of a device: its data, and its files.
struct Copy {
    db: PathBuf,
    files: Vec<(String, String)>,
}

impl Device {
    /// A memory says `text` from now on, or is deleted; and the folder has a cycle.
    fn edits(&self, file: &str, text: Option<&str>) {
        let at = self.mem.join(file);
        match text {
            Some(text) => std::fs::write(at, text).unwrap(),
            None => std::fs::remove_file(at).unwrap(),
        }
        self.cycles();
    }

    /// The folder has a cycle, as the adapter gives it one.
    fn cycles(&self) {
        let (folder, generation) = (
            self.mem.display().to_string(),
            self.st.sync_control.generation(),
        );
        if !matches!(
            name_channel(&self.st, &folder, NAME, generation).unwrap(),
            Channel::Ready(_)
        ) {
            return;
        }
        let report = cycle_of(&self.st, &self.mem, self.tag);
        assert!(
            report.failed.is_empty() && report.error.is_none(),
            "{report:?}"
        );
    }

    fn channel(&self) -> Own {
        let all = at::channels(&self.st.db.lock().unwrap(), &self.st.identity).unwrap();
        let of_the_name = Kind::Name(NAME.into());
        all.into_iter().find(|own| own.kind == of_the_name).unwrap()
    }

    /// It reads the channel at `relay` to its end, in pages of three.
    fn pulls(&self, relay: &Relay) {
        let channel = self.channel();
        let db = self.st.db.lock().unwrap();
        loop {
            let (mark, after) = at::place(&db, &relay.key, &channel.id).unwrap();
            let after = if mark == NO_MARK { 0 } else { after };
            let next = relay.rows.iter().filter(|(at, _)| *at > after).take(3);
            let (places, entries): (Vec<u64>, Vec<CheckedEntry>) = next.cloned().unzip();
            let page = Page {
                relay: &relay.key,
                channel: &channel,
                entries: &entries,
                mark: MARK,
                next: places.last().copied().unwrap_or(after),
            };
            let taken = at::take_page(&db, &self.st.identity, &page, Places::Kept, now(), None);
            assert!(matches!(taken.unwrap(), PageTaken::Taken { .. }));
            if entries.is_empty() {
                let name = hex::encode(relay.key);
                let own = &self.st.own_channels;
                return own.fetched_from(&channel.id, &name, Instant::now());
            }
        }
    }

    /// It sends `relay` what waits for it. Returns how many entries the relay said that it
    /// holds in another form.
    fn pushes(&self, relay: &mut Relay) -> usize {
        let channel = self.channel();
        let db = self.st.db.lock().unwrap();
        let (key, own) = (relay.key, &self.st.identity);
        let most = Most {
            entries: 100,
            bytes: 1_000_000,
        };
        let mut another = 0;
        for which in [Which::Since, Which::Carried] {
            loop {
                let batch = at::to_send(&db, own, &key, &channel, which, most, false).unwrap();
                if batch.is_empty() {
                    break;
                }
                let entries = batch.entries.iter();
                let answers: Vec<Pushed> = entries
                    .map(|entry| relay.pushed(&entry.clone().check().unwrap()))
                    .collect();
                let done = at::sent(&db, &key, &channel, &batch, &answers).unwrap();
                another += done.another;
            }
        }
        another
    }

    fn passes(&self, relay: &mut Relay) {
        self.pulls(relay);
        self.cycles();
        self.pushes(relay);
    }

    fn copied(&self) -> Copy {
        let named = |n| self.mem.with_file_name(format!("copy-{n}.db"));
        let db = (0..).map(named).find(|db| !db.exists()).unwrap();
        let to = [db.to_str().unwrap()];
        let conn = self.st.db.lock().unwrap();
        conn.execute("VACUUM INTO ?1", to).unwrap();
        Copy {
            db,
            files: files_in(&self.mem),
        }
    }

    /// The device as it was then, home and all, with its node started again.
    fn put_back(&mut self, copy: &Copy) {
        let mut st = state(self.mem.parent().unwrap());
        let seed = *self.st.identity.seed();
        st.identity = cordelia_crypto::identity::NodeIdentity::from_seed(seed).unwrap();
        let db = copy.db.with_extension("back.db");
        std::fs::copy(&copy.db, &db).unwrap();
        st.db = cordelia_core::lock::TimedLock::new(cordelia_storage::db::open(&db).unwrap());
        st.own_channels
            .set_up_with(self.st.own_channels.relays_set_up().unwrap());
        self.st = st;
        for (file, _) in files_in(&self.mem) {
            std::fs::remove_file(self.mem.join(file)).unwrap();
        }
        for (file, text) in &copy.files {
            std::fs::write(self.mem.join(file), text).unwrap();
        }
    }
}

struct World {
    laptop: Device,
    desktop: Device,
    relays: Vec<Relay>,
    _tmp: tempfile::TempDir,
}

impl World {
    /// The laptop and the desktop with `file`, which says `text`, and so many relays.
    fn in_step(relays: u8, file: &str, text: &str) -> Self {
        let tmp = tempfile::tempdir().unwrap();
        let st = state(&tmp.path().join("laptop"));
        person_of(&st, NAME);
        let other = another_device(&st, &tmp.path().join("desktop"), NAME);
        let device = |st: AppState, name: &str, tag| {
            let mem = tmp.path().join(name).join("memory");
            std::fs::create_dir_all(&mem).unwrap();
            st.own_channels.set_up_with(relays.into());
            Device { st, mem, tag }
        };
        let mut all = Self {
            laptop: device(st, "laptop", "1a1a"),
            desktop: device(other, "desktop", "de5c"),
            relays: (0..relays).map(|n| Relay::new(0xa1 + n)).collect(),
            _tmp: tmp,
        };
        all.laptop.edits(file, Some(text));
        all.meet(2);
        assert_eq!(files_in(&all.desktop.mem), these(&[(file, text)]));
        all
    }

    /// Each device passes each relay, `times` times.
    fn meet(&mut self, times: usize) {
        for _ in 0..times {
            for device in [&self.laptop, &self.desktop] {
                for relay in &mut self.relays {
                    device.passes(relay);
                }
            }
        }
    }

    /// Every device reads the channel at every relay from its start, as a week later.
    fn a_week_later(&mut self) {
        for device in [&self.laptop, &self.desktop] {
            let id = device.channel().id;
            let db = device.st.db.lock().unwrap();
            for relay in &self.relays {
                kept_rows::from_the_start(&db, &relay.key, &id, now()).unwrap();
            }
        }
        self.meet(1);
    }

    /// Each device has these files, and no relay has an entry of either in another form. A
    /// week later nothing has moved.
    fn rests_at(&mut self, files: &[(&str, &str)], of: &str) {
        for week in 0..3 {
            for device in [&self.laptop, &self.desktop] {
                assert_eq!(files_in(&device.mem), these(files), "{of}, week {week}");
                let secret = name_secret(&device.st, NAME);
                let key = device.st.identity.public_key();
                for mine in held_under(&device.st, &secret) {
                    let is_there = |relay: &Relay| relay.rows.iter().any(|(_, it)| *it == mine);
                    let at_all = self.relays.iter().all(is_there);
                    assert!(mine.author != key || at_all, "{of}, week {week}");
                }
            }
            let last: Vec<u64> = self.relays.iter().map(|relay| relay.last).collect();
            self.a_week_later();
            let now: Vec<u64> = self.relays.iter().map(|relay| relay.last).collect();
            assert_eq!(now, last, "{of}, week {week}");
        }
    }
}

const ONE: &str = "- [Notes](notes.md) one\n";
const DAY: &str = "- [Notes](notes.md) one\n- [Day](day.md) a day's work\n";
const NEW: &str = "- [Notes](notes.md) one\n- [New](new.md) three\n";
const BOTH: &str = "- [Notes](notes.md) one\n- [Day](day.md) a day's work\n- [New](new.md) three\n";

/// **What the devices had stands, and the edit is beside it in a conflict file,** however often
/// either life of the laptop edited it. An index is merged. An edit stands over a delete that
/// did not see it, on either side. So it is too where a relay alone had the text, and where
/// each relay had another one.
#[test]
fn what_the_devices_had_stands_and_the_edit_is_beside_it() {
    let copy = "notes.conflict-1a1a.md";
    type Texts<'a> = &'a [Option<&'a str>];
    type Case<'a> = (
        (&'a str, &'a str),
        Texts<'a>,
        Texts<'a>,
        &'a [(&'a str, &'a str)],
    );
    let notes = (NOTES, "one\n");
    let two = Some("two\n");
    let more = Some("two, and more\n");
    let three = Some("three\n");
    let stands: &[(&str, &str)] = &[(copy, "three\n"), (NOTES, "two\n")];
    let more_stands: &[(&str, &str)] = &[(copy, "three\n"), (NOTES, "two, and more\n")];
    let cases: [Case; 9] = [
        (notes, &[two], &[three], stands),
        (notes, &[two], &[more, Some("for now\n"), three], stands),
        (notes, &[two, more], &[three], more_stands),
        (notes, &[two, more], &[None, three], more_stands),
        (notes, &[None], &[three], &[(NOTES, "three\n")]),
        (notes, &[two], &[None], &[(NOTES, "two\n")]),
        (notes, &[two], &[two], &[(NOTES, "two\n")]),
        ((INDEX, ONE), &[Some(DAY)], &[Some(NEW)], &[(INDEX, BOTH)]),
        (
            (INDEX, ONE),
            &[Some(DAY)],
            &[Some(ONE), Some(NEW)],
            &[(INDEX, BOTH)],
        ),
    ];
    for ((file, text), earlier, since, files) in cases {
        for (desktop_is_off, apart) in [(false, false), (true, false), (true, true)] {
            let of =
                format!("{earlier:?}, {since:?}, desktop off: {desktop_is_off}, apart: {apart}");
            let mut all = World::in_step(2, file, text);
            let copy = all.laptop.copied();
            for (n, text) in earlier.iter().enumerate() {
                all.laptop.edits(file, *text);
                match (desktop_is_off, apart) {
                    (false, _) => all.meet(1),
                    // Each relay is sent one text alone, where there are two.
                    (true, true) => drop(all.laptop.pushes(&mut all.relays[n])),
                    (true, false) => all.relays.iter_mut().for_each(|it| all.laptop.passes(it)),
                }
            }
            all.laptop.put_back(&copy);
            for text in since {
                all.laptop.edits(file, *text);
            }
            all.meet(3);
            all.rests_at(files, &of);
        }
    }
}

/// **The limit, and what ends it.** The relays that had the laptop's later text did not answer
/// in time, so it signed another text at that revision, and the devices stay apart. The next
/// edit of the file ends it, whichever device makes it, and the text that the other device had
/// is kept beside it.
#[test]
fn the_next_edit_ends_it_where_devices_are_apart() {
    let cases = [
        (true, "notes.conflict-de5c.md", "two\n"),
        (false, "notes.conflict-1a1a.md", "three\n"),
    ];
    for (laptop_edits, copy, kept) in cases {
        let mut all = World::in_step(2, NOTES, "one\n");
        let before = all.laptop.copied();
        all.laptop.edits(NOTES, Some("two\n"));
        all.meet(1);
        all.laptop.put_back(&before);
        all.laptop.st.own_channels.set_up_with(0);
        all.laptop.edits(NOTES, Some("three\n"));
        all.laptop.st.own_channels.set_up_with(2);
        all.meet(3);
        all.a_week_later();
        assert_eq!(files_in(&all.laptop.mem), these(&[(NOTES, "three\n")]));
        assert_eq!(files_in(&all.desktop.mem), these(&[(NOTES, "two\n")]));

        let device = if laptop_edits {
            &all.laptop
        } else {
            &all.desktop
        };
        device.edits(NOTES, Some("four\n"));
        all.meet(3);
        for week in 0..3 {
            for device in [&all.laptop, &all.desktop] {
                let files = these(&[(copy, kept), (NOTES, "four\n")]);
                assert_eq!(files_in(&device.mem), files, "{laptop_edits}, week {week}");
            }
            all.a_week_later();
        }
    }
}

/// **A folder publishes nothing until its channel was fetched since the node started,** also
/// where it has a record there: an edit, a delete, a new file, a merged index. Its cycle does
/// the rest as ever. It takes what the store has already, and says which conflict files there
/// are. It says that it waits only where it has something to publish. Then all of it goes out
/// in one cycle, and the folder waits no more.
#[test]
fn nothing_is_published_before_the_channel_was_fetched_since_the_start() {
    let p = Pair::new();
    let index = "- [Notes](notes.md) one\n";
    for (file, text) in [("notes.md", "one\n"), ("gone.md", "one\n"), (INDEX, index)] {
        p.file(file, text);
    }
    assert_eq!(p.cycle().published, 3);
    // The other device's edits are in the store when the node starts, set up with two relays.
    p.other_writes("other.md", Some("of the other\n"));
    p.other_writes(
        INDEX,
        Some("- [Notes](notes.md) one\n- [Other](other.md) of the other\n"),
    );
    p.file("notes.conflict-0a0a0a0a.md", "an older one\n");
    p.cycle();
    p.other_writes("other.md", Some("of the other, and more\n"));
    p.st.own_channels.set_up_with(2);
    let quiet = p.cycle();
    assert_eq!(
        (quiet.published, quiet.pulled, quiet.waiting),
        (0, 1, false)
    );

    p.file("notes.md", "two\n");
    p.file("new.md", "new\n");
    std::fs::remove_file(p.mem.join("gone.md")).unwrap();
    p.other_writes(
        INDEX,
        Some("- [Notes](notes.md) one\n- [Theirs](theirs.md) theirs\n"),
    );
    p.file(INDEX, "- [Notes](notes.md) one\n- [New](new.md) new\n");
    let id = p.channel_id();
    let before = held(&p.st, NAME);
    // A carry into the channel holds back nothing of a folder that has a record there.
    p.st.own_channels.carrying(&id, Instant::now());
    for fetched_from in [None, Some("relay one")] {
        if let Some(relay) = fetched_from {
            p.st.own_channels.fetched_from(&id, relay, Instant::now());
        }
        let report = p.cycle();
        assert_eq!((report.published, report.waiting), (0, true), "{report:?}");
        assert_eq!(report.conflict_files.len(), 1, "{report:?}");
        assert_eq!(held(&p.st, NAME), before);
    }
    p.st.own_channels
        .fetched_from(&id, "relay two", Instant::now());
    let report = p.cycle();
    assert_eq!((report.published, report.waiting), (4, false), "{report:?}");
    assert_eq!(p.held("notes.md").as_deref(), Some("two\n"));
    assert_eq!(p.held("new.md").as_deref(), Some("new\n"));
    assert!(p.deleted("gone.md"));
    let merged = p.held(INDEX).unwrap();
    assert!(
        merged.contains("theirs.md") && merged.contains("new.md"),
        "{merged}"
    );
    assert_eq!(p.cycle().published, 0);
}
