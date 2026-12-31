# Memory sync

Cordelia keeps Claude Code's memory folders in step across your devices.
The adapter is `crates/cordelia-sync/src/claude.rs`; the commands are in
`crates/cordelia-node/src/sync_cmd.rs`.

## Folders mapped

**Only what you map syncs** (decision 2026-10-04 §10.1). No scan picks
folders for you. Turn it on with `cordelia sync claude`, then map a folder:

- `cordelia sync map <folder> [name]`: Claude's memory for the folder syncs under a name. A git project gets its name from its remote (`github.com/owner/repo`); another folder needs a name; your home directory needs `--home`, and its name is `~`.
- The name is what your devices share. Map the same name on each device and the folders stay in step, whatever each machine calls its folder.
- A mapped folder syncs exactly Claude Code's folder for it, `~/.claude/projects/<folder-slug>/memory` (`crates/cordelia-sync/src/discover.rs`). Claude Code keeps one memory per repository, so mapping any folder of a repository maps the whole repository.
- `cordelia sync status` lists what syncs, memory folders found that do not, and names your other devices sync that this one does not. `unmap` leaves files where they are. `sync off` turns it all off.

**What must never sync from a device** goes on its never-sync list, with
`cordelia sync never <folder or name>` (`crates/cordelia-api/src/never.rs`).
`map` then refuses it, in a menu, at a terminal and for an agent. A folder
that is mapped already is held: nothing of it is sealed, sent, asked for or
written, by a cycle, by a pass or by the local API. It stays mapped, nothing in
it is deleted, and it goes on from where it was once it is off the list. The
status is red until you unmap it or take it off the list. Your other devices
go on, and what was sent before stays with them and at the relays. What was
sealed before and not sent yet stays here. Unmapped, a name into which a carry
or a recovery brought something stays on this device: nothing of it is sent
then either, until the list lets it go. Until then `map` refuses the name for
another folder. `cordelia sync unmap <name>` removes it from the device, and
asks for a word where a version went to no relay.

One function answers whether a folder may sync (`Asks::rules_out`), and
everything goes by its answer. It asks the disk, git and Claude Code's own
folders, since one folder has many names:

- An entry that is a folder covers every folder in it, by whatever path or
  link it is reached, also a link that leads below it. It also covers the repository that it is in: Claude Code
  keeps one memory for a repository.
- An entry that is a name covers every name under it. A project goes by each
  remote of its repository, whatever the host is called there, so a clone
  through an ssh alias counts. An entry that is a host alone goes by the host.
- Claude Code can keep the memory of two directories in one folder. An entry
  for either covers both.
- Where nothing is on the disk yet, or an entry ends in a `*`, only the text
  can answer. Upper and lower case are then the same, and so are two ways to
  write an accent. On Linux this can hold a folder whose name differs from the
  entry by case alone.

**What is not certain does not sync.** If git does not say which project a
repository is, and a name is on the list, the folder is held, and the line says
what git said. A plain folder needs no git. That is asked again every 30
seconds, and turns red after a minute, so a git that is slow at a start is no
alarm. A git that hangs holds its own repository and no other: those that did
not answer are asked last. If the list cannot be read, no folder syncs. An
empty list costs nothing: neither the disk nor git is asked.

**What cannot be asked now stands as it was answered.** If git has no time
left, the last answer under the same list stands. If a folder is not there, as
on a disk that is away, it stays held while the list has what covered it. One
that was not held is not held for that.

The limits of the list:

- It goes by the folder where a session began. A session that began elsewhere
  keeps its memory there, also when it moves to a folder on the list.
- A copy or a local clone of a folder is a folder of its own. So is a folder
  that you gave another name. Put it on the list too.
- Two folders that share one Claude Code folder are known by its 20 newest
  sessions. What was seen once is kept.
- A device with a held folder still tells the others that it has sent what it
  carried. So a recovery after the loss of that device, where it was the only
  one, lists the name empty, with no warning.
- `cordelia sync unmap` of a held name asks no relay. It goes by what this
  device noted that it sent. If it noted that all was sent, it asks for no word,
  and a relay that lost its store since is not noticed.
- A remote that another file gives a repository, such as `~/.gitconfig`, is
  seen within an hour. One in the repository's own configuration is seen at
  once.

What loosens the list asks you for a yes at a terminal (`--not`, `--clear`),
and what tightens it does not. It is no lock: a program of yours can give the
command a terminal.

A device that follows no phrase has no secret and publishes nothing. Its
files stay on the machine.

## What syncs

Each cycle (every 5 s) reads a name's channel, plans every file against it,
and writes the result. A file syncs if it is a regular file with a plain
name: no `/` or `\`, not hidden, at most 255 bytes, not a link, and text
(UTF-8). Its name and text together must fit 60 KiB. A file that cannot is
reported (a file too large shows red) and is never deleted anywhere. So is a
file that has the value of a secret in it which ran on this device: it stays
as it is, and the other devices keep its last version (decision 2026-12-22
(secrets), rule 7). A conflict copy of such a file stays here too.
Writes go to a temporary file and then rename.

The unit of storage is an **entry**: one per author (device key) per
slot (one slot per file name), at a revision. A reader takes, among keys
that count, the highest revision. A tie at one revision goes to the higher
hash of the text. A delete is an entry too; it is kept 90 days. When a
device's sweep takes it, the device keeps the slot, the author and the
revision that went. It refuses that author's entries there below that
revision, and one at it that is no delete. It takes the delete back. A
file made again on that device starts above it (decision 2026-10-04
§2.3, "What a sweep keeps", and table `swept_revisions`, schema step
38). The rows of a generation go with its secret.

A folder with no record in its channel yet has its first cycle only after
the channel was fetched from a relay, so what other devices already sent
meets its files and is not published a second time. A folder that has a
record has its cycles at once, and publishes nothing before that same
fetch: its data may have been put back from a copy while the node was
stopped (decision 2026-10-04 §2.3).

## The personal channel

The channel that comes from your person secret and no name. It holds, for
each device, small entries named by kind: the names this device syncs
(`name/`), the statement it has applied (`applied/`), its mark that it
left (`left/`), records of additions (`added/`), and its list of shared
channels and subscriptions (`shared/`). It is how a device learns which
names exist. It is sized with room: status turns amber past 12 MiB of its
16 MiB at a relay.

## Conflicts

`crates/cordelia-sync/src/plan.rs`, a pure function of the local file, the
channel's version, what the folder last agreed with the channel, and the
keys that count:

- Only one side changed: take that side.
- Both changed to the same thing: record it.
- Both changed differently: the channel's version goes into the file, and your version is kept beside it as `<name>.conflict-<8 hex of this device's key>.<ext>`. It syncs like any file. Merge it by hand and delete the copy. **An edit beats a delete.**
- A version at a higher revision that is not known to follow what the folder had is taken, and what the file held is first kept as a conflict copy.
- If the entry the folder agreed with no longer counts (its device was removed), the folder's version is kept as a conflict copy.
- If an entry that this device cannot read took the place of the version the folder agreed, the file stays as it is. The status says why: red where no version of Cordelia wrote the entry, and amber where a later one may have (decision 2026-10-04 §2.3).

`MEMORY.md`, the index of one-line pointers, is merged instead: the union
of the lines of both sides, minus lines pointing at deleted files. A line
a merge drops is put back once it has been missing at every look for a
minute (`INDEX_LINE_*` in `crates/cordelia-core/src/protocol.rs`).

Conflict files make the status red until you resolve them.

## History

`cordelia history`, `crates/cordelia-storage/src/history.rs`. Before sync
replaces or removes a file's text, the node keeps the old text in `history/`
under its data directory, readable by you alone. It is written before the
change and made final after, so a failed change takes its record with it.

- Kept 30 days and up to 256 MiB (`[history] days`, `max_bytes`; `days = 0` turns history off and removes what is kept). Over the size, the oldest go first.
- `history` lists, `history show <id>` prints one inside a labelled envelope (a kept text is something an agent once wrote), `history drop` removes, `restore <id>` puts a version back. The restored file then syncs as an edit.
- `restore` refuses any version of a file that a carry cut, but those this device wrote after the cut (decision 2026-10-24 (removal), rule 7).
- History is local. No other device sees it.
