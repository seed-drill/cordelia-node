# The command line

`cordelia <command>`. The commands are in `crates/cordelia-node/src/cli.rs`
(what clap reads and `--help` says) and the `*_cmd.rs` files beside it. A
command that asks a yes asks it at a terminal, and refuses where its input
is not one. A command that changes something refuses a node of another
version than its own, with the note that says how to restart it.
`--config <path>` (or `CORDELIA_CONFIG`) names the configuration file,
`~/.cordelia/config.toml` by default.

## The node

- `init`: make this device's key and database. Run it once; the installer does. `--new-key` gives the device a new key and it leaves your other devices. `--force` writes the configuration again.
- `start`, `stop`: run or stop the node. It does the syncing.
- `status`: see below.
- `menu --json`: the whole menu for a bar, made from what `status --json` says (`crates/cordelia-node/src/menu.rs`): its rows, how each stands, and what a click does. The form is in `docs/specs/channels-api.md`, section 3.22.
- `peers`, `channels`, `stats`: what the node is connected to, what names this device holds (or, on a relay, its channels), and counts of what it stores. `--json` where offered.
- `id [--words]`: print this device's key (alias `pubkey`). `--words` adds six words of its fingerprint, to read to another person by another way than the one the key came by.

## Devices

See `devices.md`.

- `phrase`: make your recovery phrase.
- `add-device <key> [--name <name>]` and `accept <key>`: add a machine.
- `devices [--clear]`: list your devices, each removed key, the names no device lists yet, and for each relay whether it has the last change. `--clear` goes through its notices and clears those you answer yes to.
- `remove-device <key>`, `renew`, `settle`, `recover`: changes that need the phrase. `change-made` and `recover-made` are hidden steps they continue with.

## Memory

See `memory-sync.md`.

- `sync claude` turns memory sync on; `sync map <folder> [name]` and `sync unmap` choose folders; `sync status`, `sync off`, `sync home on|off`.
- `sync never <folder or name>`: what never syncs on this device; `sync map` refuses it, and a mapped folder that is on it stops at once and stays mapped. With none it shows the list, and each folder that it holds. `--not` takes one off and `--clear` empties the list: both ask a yes at a terminal.
- `sync carry [name] [--from <device>] [--phrase]`: bring in what a change left behind at the relays.
- `history [name]` (`--removed`, `--since`), `history show <id>`, `history drop`, and `restore <id>...`.

## Messages and shared channels

See `messages.md`.

- `msg summary`, `msg read <id>`, `msg send`, `msg log`, `msg log --read` (what you have read), `msg allow`; and for a menu that shows you your messages, `msg display [on|off]`, `msg log --json` (with `--read` too) and `msg mark <value>`.
- `share <name> <key>`, `accept <key> --channel <name>`, `label <key> <label>`.
- `subscribe [name]`, `unsubscribe [name]`, in a folder, with `--new`, `--remote`, `--agent`.
- `shared new | list | seen | rename | anew | move | stay | drop`.

What a command prints shows control characters, and others that cannot be
seen, as escapes (`\u{1b}`), whoever chose the text: a file's name from
another device cannot hide a line. `--json` holds each name as it is, but for
`msg log --json`: there such characters are taken out of a name, and are
escapes in a message's text (decision 2026-12-26 (a display), rule 2).

## `status`

With no flag it prints one line for each area when all is well: whether the
node runs, memory sync, your devices, and each repository you follow. It
shows more where something waits or is wrong: no peer, another version, a
hold, conflicts, errors, a shared channel, messages held for you. `-v`
shows the rest (your key, storage, settings, peers, every list line).
`--json` prints the whole state for panels and scripts; `--waybar` prints an
icon, a tooltip and a class for a bar, the tooltip as Waybar's markup, in
which a name's `<` is `&lt;`. A relay or bootnode says its role and its peer
count.

While no relay is connected, a device says one line for each relay, as
`cordelia peers` does: how it stands, and each address that was tried, with
how the dial ended there (decision 2026-12-31, rule 9).

While the data directory has a copy of the database from before an upgrade, one
more line says so, and until when; `--json` has it as `database_copy`. It sets no
level. The node makes that copy when it starts and changes the database, where the
disk has room for twice the database. No command changes a database that an
earlier version left. The copy goes after 7 days, when less than the database's
size is left on the disk, and at once when something is taken away from the device
(`crates/cordelia-storage/src/before_step.rs`; decision 2026-12-24 (a copy before
a step)).

While folders are read for the first time, the line of memory says how many
files came so far (`files_so_far` of each folder in the last cycle's report).
They are in the database: a folder has them once its whole channel was read.
What is to fetch is said before what is to send. The folder's row in `sync
status` and in the menu says the count too, as a notice can have the line.
`sync status` says how long a fetch takes, by what a relay gives a device in a
minute (issue #489).

The state and the level are worked out in the command and nowhere else
(`crates/cordelia-node/src/indicator.rs`, functions `derive` and `holds`).

- **State**: `synced`, `syncing` (sending, fetching or starting), `offline` (no relay connected), `attention`, `off` (sync off or nothing mapped), `busy` (the node did not answer in time, or not how sync stands), `stopped` (node not running), `uninitialised`.
- **Red** is what you should act on now: a device that stopped (removed, not listed, a fork, a change that could not be opened or is not clear), a node held up (a database from another version), a device still on a change of alpha.23 (`memory: finish the update: run cordelia renew`), no phrase with folders mapped, a mapped folder that the never-sync list holds, and that list where it cannot be read, a sync error or stall, a conflict file, a file too large, a file that a secret's value stops, no key to look for the values of secrets with (`memory: not checked for the values of secrets: run cordelia sync status`).
- **Amber** is what you should know of: a relay whose version does not work with this one; a relay out of reach, with no room, that never gives this device everything, or that may not have the last change; no relay for over five minutes; a device added, or one that left, and not yet cleared; a removal not every device knows yet; a change set aside; the personal channel nearly full; a removed device that still holds a shared channel; a device of yours that has not updated (`memory: <device> has not updated yet`), and a shared channel you made that waits for one before it is reset; names copied over and not yet sent; the node is another version; a repository's notices.
- The level is the gravest that holds, and the line shows the first thing of that level. Messages never set a level.

**For a reader of `--json`: go by `state`.** `running` is true where the node
answered, false where none runs, and null where the node did not say.
`slow: true` says that it took the connection and did not answer in time. The
field is absent otherwise.

- **A node that does not say its status in time** has the state `busy`,
  `running` null and no level. Do not start it, and do not restart it.
- **One that says its status, and not in time whether sync is on,** is `busy`
  too, with `running` true.
- **`not_asked`** says why a node could not be asked at all, as one of a
  version before the socket. `running` is then true where it holds the lock
  on its data directory, and null otherwise.

## The status line

`status --line` prints one line for a status bar, such as Claude Code's
status line: a mark and a few words, coloured unless told not to.

| Mark | Meaning | Words, for example |
|---|---|---|
| `▲` red | act now | `memory: 2 conflicts`, `memory sync stopped: this device was removed` |
| `◆` amber | know of it | `memory: a relay is out of reach and may not have the latest change to your devices` |
| `●` green | synced | `memory synced` |
| `◐` yellow | working | `memory: 3 folders to fetch, 412 files so far`, `memory: 3 to send`, `memory: the node is busy` |
| `○` dim | nothing moving | `memory offline`, `memory sync off`, `memory: node stopped` |

It prints nothing before `cordelia init`. After the words it adds what
waits for you to read, with `✉`: `✉ 3 from your agents`, `✉ 2 in notes` for
one shared channel, or `✉ 5 to read` for both. `✉` sets no level.
`crates/cordelia-node/src/indicator.rs` has `line`, `bar` and `unread_says`.
