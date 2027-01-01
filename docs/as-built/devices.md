# Devices

A person's devices (a laptop, a desktop) share one secret. Every channel of
their own comes from it: the channel of each memory name, the personal
channel, the messages channel. A new secret means new channels. Code:
`crates/cordelia-api/src/person.rs` (device side) and
`crates/cordelia-crypto/src/statement.rs`.

## The recovery phrase

Twelve words from the BIP39 English list (`crates/cordelia-crypto/src/phrase.rs`).
`cordelia phrase` makes them on one device, shows them once, and has you
type them back. No device keeps the words. The phrase gives a signing key,
the key of the phrase's own channel, and the keys that seal a change.

You need it to **remove** a device, **renew**, **settle** and **recover**.
You do not need it to **add** a device. The command that needs it asks at
a terminal, with echo off, one word at a time; the words are never an
argument and never reach the node. The command shows what it will sign,
asks yes, and only then asks for the phrase, signs, and drops it
(`crates/cordelia-node/src/person_cmd.rs`).

## The statement and the change

A **statement** says which keys are your devices (at most 32, each with a
label; 64 in a change of the old layout, which a device still reads) and
which keys are removed (at most 256). It carries a number, the
chain of earlier statements, and a commitment to the new secret. Only the
phrase's key signs one. A phrase makes at most 256 statements.

A **change entry** is what devices see: the statement, the new secret
sealed to each listed device's key, and a part sealed to the phrase. Each
seal to a device is hybrid, X25519 and ML-KEM-768, and stays shut while
either half holds (`crates/cordelia-crypto/src/hybrid.rs`). A device's
ML-KEM key comes from the seed of its key, and travels signed: in its key
channel at each of its relays, and in the personal channel. A device seals
nothing to a key whose ML-KEM key it does not hold; it says that device
`has not updated yet` (decision 2026-12-16 (post-quantum seals), rules 5
to 9). It is
written to the phrase's channel and shown to every relay. A device that
sees a change applies it when it was made after the one it follows, lists
this device, and is **clear** (no removed key holds its secret); otherwise
it stops (`decide`, `apply`). A device keeps the change it follows and up
to seven set aside. Where it stands is one of: no phrase, applied, `fork`,
`removed`, `not_listed`, `not_opened`, `closed`.

## The changes

- **Add** (`add-device`, then `accept`). No phrase. On a device that is in, you type the new machine's key; on the new machine you type the first device's key, within an hour. They meet in a pair channel derived from both keys. The first device writes a record of the addition in the personal channel and a hand-over (statement, secret, change) that goes away after two hours, with a delete written over it (`crates/cordelia-api/src/adding.rs`). A device counts if the applied statement lists it, or a record of its addition was signed by a listed device or by one such a device added (two steps at most). Each device shows amber until you run `devices --clear`.
- **Remove** (`remove-device <key>`). Needs the phrase and a device that stays. You see the removed key and every device that stays, and answer for each device added since the last change. Before the yes it names the secrets that Cordelia keeps itself and that this device then loses: what the removed device sent here in the last ten minutes, and what is past the first 128. After it, it gives the line that brings them back. The change names a new secret and lists the removed key. You cannot remove the device you are on.
- **Renew** (`renew`). A removal that removes no one: a new secret for the devices listed. Run it after adding your devices, and where a status says a removed device still holds your secret.
- **The update from alpha.23.** Every device and relay is updated the same day. A device that ran alpha.23 is on a change of the old layout, its secret sealed with X25519 alone: it is red until you run `renew` (`memory: finish the update: run cordelia renew`), and files no shared channel's card: `shared new`, `accept --channel`, `shared reset`, `shared move` and `subscribe --new` refuse (`Finish the update first: run cordelia renew. Nothing was done.`; `standing_to_file` in `crates/cordelia-api/src/sharing.rs`). Until then it still opens a change of the old layout; once on a hybrid change, it opens none (`open_for_device` in `crates/cordelia-crypto/src/change_entry.rs`). The renewal makes no new phrase (decision 2026-12-16 (post-quantum seals), rules 12 and 14).
- **Settle** (`settle`). Two changes made apart are a fork; settling makes one change that joins them.
- **Recover** (`recover`). For when no device is left that you trust. On a machine with no phrase you type the phrase; the command reads the phrase's channel at every relay, finds the change with the highest number, and shows every device so you can mark each `have`, `lost` or `hands` (maybe in someone else's hands). It makes a change that lists only this machine. Every other device stops until you add it again. It brings back only what relays still hold (`crates/cordelia-api/src/recover.rs`).
- **`init --new-key`** gives a device a new key. It leaves your devices and starts alone.

Each of remove, renew, settle and recover ends in a process that never held
the phrase (`change-made`, `recover-made`), which waits for relays to hold
the change. Status 3 means the change is made but a relay is not known to
hold it.

## What a removal does

- **Channels of memory.** The new secret makes a new channel for every name. Each remaining device **carries** what it holds: every current version in each name, sealed again as its own entry at its revision, and its entries in the personal channel. What it held of the old generation is dropped. Relays keep the old channels until they are unused for 90 days. A device keeps the secret of a generation it left for 90 days.
- **The secret that was left** is kept 90 days, for `sync carry`, and then forgotten in the hourly work (`crates/cordelia-api/src/forgetting.rs`, function `left_by_age`).
- **What the removed device wrote.** Entries of a key that does not count are not read. Edits that only it had are brought in by `sync carry --from <device>`, with the phrase, into slots that are empty (`crates/cordelia-api/src/carry.rs`, function `bring`). A delete it signed is never taken.
- **Messages.** Nothing is carried (decision 2026-10-09 §9.1). The old messages channel is dropped, the new one is empty, and the bounds (`msg allow`) are cleared. A message not yet sent is lost.
- **Shared channels** (with other people). A removal marks every shared channel this device holds as not clean. The device that makes the removal makes each one anew in the same act, and a device that finds one not made anew sends nothing there (decision 2026-10-24 (removal), rules 23 to 25). A channel whose last act was the removed device's is reset as any other. The end of the removal names each device of another person's that a reset left out, and each that is still in a channel that the removed device dropped, or moved you out of, with what to do. From then on, a channel that a device of yours took from a share is not clean until one of them resets it (decision 2026-12-19 (one reset), rule 7). Status shows amber for seven days while a removed device still holds one.
- **The removed device** sees it, stops, and shows red: "this device was removed".

Checks in the code fail safe: a device seals only under a clear secret.
A device that a relay answered with a change that it cannot read, or could
not apply, sends nothing in any channel until it has dealt with it, and nor
does one whose store takes no write. A message is refused meanwhile. The change
is kept across a restart, and an updated device reads it first
(`crates/cordelia-api/src/undealt.rs`, `try_again` in
`crates/cordelia-node/src/device_entries.rs`; decision 2026-12-24 (no clean
break), rule 9).
A change not clear leaves devices `closed` until you run `renew` (decision
2026-10-24 (removal), rules 2 and 4).
