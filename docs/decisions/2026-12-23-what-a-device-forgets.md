# Decision: what a device says it forgot, it forgets

**Date**: 2026-12-23
**Status**: Accepted, and built with this record.
**Cited as**: "decision 2026-12-23 (forgetting), rule 3".
**Amends**: decision 2026-10-04 §2.3 and §2.5 (by whose time a delete and an unused channel go), §3 (what forgets a secret left) and §5.1 (what a device that moves to another phrase leaves, and what its yes says); decision 2026-10-10 §3.4, §6.3 and §7 (when the old seed goes); decision 2026-10-09 §7.1 (the hourly task); decision 2026-12-22 (what a relay keeps), rules 1 and 3 (by whose time); decision 2026-09-30 §4.5b (by whose time local history goes).

## 0. Why

What a device keeps matters most where somebody gets its disk. So this record says what goes, when, and by whose time.

**Forgetting by age is the one delete that nobody asked for at that moment, and nobody can undo.** So it needs a guard first: rule 1.

## 1. The rules

**Rule 1. What goes by age goes by a time that another node agreed to.** At a handshake each end refuses a clock that is more than 5 minutes from its own (`MAX_CLOCK_SKEW_SECS`). So a node that has connected to another knows that its clock was right then. It counts ages from that time, and adds what has gone by since on the clock that cannot be set. Where its own clock says an earlier time than that, it goes by its own clock. Until a node has connected to another since it started, nothing goes by age.
- It is one rule for a device and a relay. On a device: the secrets it left (rule 2), messages after 30 days, deletes after 90, local history after 30, and the offer of a reset after 30. On a relay: channels that nobody used for 90 days, and deletes after 90.
- It is the one rule wherever a delete goes by its age. A device also sweeps its old deletes when a relay says that it holds nothing of a channel (decision 2026-12-22 (what a relay keeps), rule 3), and goes by the same time there.
- **A clock that jumps ahead deletes nothing.** Nor does one that was ahead when the node started, for as long as no node with the same wrong time connects. Every node whose clock is right refuses it.
- **A clock that is set back deletes nothing either.** What the node writes meanwhile is dated by the earlier time, so it is judged by the earlier time.
- A refusal at the handshake says no time (it sends 0), so a stranger does not learn from it how wrong a clock is. No version reads a time there.
- The hourly work runs as soon as another node has agreed to a time, and each hour after. So a machine that is on for some minutes a week forgets too.
- Nothing is kept on the disk for it, and nothing changes in the protocol.
- What a person drops goes at once, as before, and local history stays within its size. The rest of the hourly clearing of messages waits with what goes by age.

**Rule 2. A secret that a device left goes 90 days after the device left it.** The hourly work deletes it, with the notes of the names that only it could bring in and with what the device's sweeps kept of that change's channels (decision 2026-10-04 §2.3, "What a sweep keeps"), and then truncates the log.
- The 90 days count from when this device left the change, and not from when the change was made. A device that was off for two changes has 90 days from the day it came back.
- Nothing but a carry that a person asks for reads such a secret (2026-10-04 §7.3). `cordelia devices` says for how many more days a name can be brought in. After that, only the recovery phrase opens those changes.
- The secret that the device has applied never goes by age, however old it is and whatever state the device is in.

**Rule 3. What opens a shared channel goes with the channel.** Once the entries of a channel dropped or moved from have gone from the store, the device writes zeros over its seed. In each offer that it read there, it deletes the seal for its own key. It keeps the rest of the offer: who made it, and the keys it sealed to, which say who has not moved yet.
- A device that made the reset keeps the old seed until its offer is at each relay of the channel, or for 30 days: the push opens with it. The seed goes with the entries then.
- The hourly work looks at each channel dropped or moved from again. So no schema step is needed.
- A channel that is filed again gets its card from the filing, as before.

**Rule 4. A device that leaves its phrase keeps nothing that it shared, typed or followed.** One function does it, `adding::leave`, and each way out of a phrase goes through it: `cordelia accept` on a device that is alone, `cordelia phrase`, and `cordelia init --new-key`. The shared channels go with their entries and seeds. So do the list of them, the shares made, the keys typed, the offers read, and each repository followed. The key that the device moves by stays until it is spent.
- **The person is told before the yes,** in the same words by each of the three commands: each shared channel that goes, by its name; that somebody else who is in it can share it with them again; that a channel which no other device is in is gone; and each repository whose list the device stops reading.
- **A share by hand is the one way back.** `cordelia subscribe` in a clone reads the list again, and brings no channel back by itself. The members' nodes hand a repository's channel only to a listed key that is not in it yet (decision 2026-11-06 (joining), rule 4.2). A device writes in a channel as soon as it has it, so its key counts as in it from then on.
- **`cordelia add-device` says how to keep a channel,** because `cordelia accept` asks too late. Until it is added, the new device is another person's, so it can share a channel with the device that adds it. Once it is added it counts as the person's own, and a channel is shared only with another person. So the prompt says: answer no, share it first, and then add the device. The channel is then on the person's list, and the device gets it back when it joins. The README says the same.
- A channel does not cross to the new phrase by itself. It would have to cross with a mark that it is not clean, and with a word in the yes. A share does all that already.
- A share made in the last two hours stays at the relay with no delete over it, as before with `cordelia phrase`. Only the device that it is sealed to can open it, and only where its person types the key within an hour of the share.

**Rule 5. The file itself.**
- The database is its owner's alone (mode 0600), whoever makes it, with its log. One that is open to others is set so at the start.
- A synced memory file keeps the mode of the file that it replaces. A new file is made 0600, and a new folder 0700.
- A personal node writes its database afresh once (`VACUUM`), so that nothing stays in pages that were free before SQLite was told to write over them. Its working copy is in memory. Where it cannot, it cuts the log to nothing and tries again at the next start.
- A copy of `~/.cordelia` is the device itself. Nothing in the program can forget what a copy holds. The README says so, and what to do where one leaks. The upgrade to `v0.2.0-alpha.9` made such a copy itself, `before-0.2.0-alpha.9` in the data directory, with old channel keys and text in the clear. No program deletes it: the README says to remove it, and why.

## 2. What each rule costs

- **Rule 1.** A node that reaches no other node deletes nothing by age. A device kept off the network keeps what it left, its messages and its history. Local history stays within its size. A machine that sleeps while connected counts no sleep until it connects again.
- **Rule 1, its limit.** A node whose clock is ahead deletes by age as soon as any node with the same wrong time connects. That can be a relay on the same machine, a relay that says the device's own time back to it, or a stranger who finds a relay with a wrong clock. The relay's guide says to use a time source that you trust.
- **Rule 1, its other limit.** What a node writes while its clock is far behind carries that old time. Once the clock is right, it counts as that much older, and goes too early.
- **Rule 2.** A name that no device brought in within 90 days, and that no device lists, is out of reach of `cordelia sync carry`. So it was meant. Before, it worked for as long as a relay had the channel, which is 90 days after its last use.
- **Rule 2, its limit.** A change that a device keeps set aside (decision 2026-10-24 (removal), rules 1 and 9) holds that change's secret, sealed to the device. The device keeps it until a change joins the two, because `cordelia settle` and a move need it, and `cordelia devices` names it until then. So a secret that the device left by a move goes for good once the changes are joined.
- **Rule 3.** A device of yours that is off keeps what it held until it comes back. Its own list of shared channels, which each of your devices stores, names the old channel with its card until then. So the seed of a channel dropped goes from your devices for good once each of them has come back, or was removed.
- **Rule 3, its limit.** An offer stays open in the channel that it is in. Where you have the old channel and an offer in it into a channel that you dropped, that offer still opens the dropped one. Drop the old one too.
- **Rule 4.** Whoever has the only device in a shared channel, and says yes, loses it. The prompt says so.
- **Rule 2 and 3, their limit.** What stands in the database is what goes. Whoever has the disk and also a recording of the relay's traffic, or a relay that kept an old change entry, can open that entry with the device's own key, and with it that change's secret. Only a new key ends that (`cordelia init --new-key`).
- **Rule 5.** A new memory file and a new memory folder are their owner's alone, so another account, or a container that runs as another user, no longer reads them. A file that is there keeps its mode.
- **Rule 5.** The first start of this version takes longer by a write of the whole database. It needs memory, and free room on the disk, of about the database's size.

## 3. A database from October, on its first day

- Nothing goes when the node starts. The first relay that connects agrees to a time, and then the hourly work runs.
- **A secret that the device left less than 90 days ago stays,** and a carry works as before. One that it left earlier goes in that first hour. The version before said for how many days a name could be brought in, and those days are over.
- What rule 3 takes goes in that first hour. The channels that the device has now are not touched.
- Messages, deletes and history go as they went before.
- The database is written afresh once, and its mode is set.

## 4. What reads what goes, and what it loses

| What goes | Who reads it | What an honest person loses |
|---|---|---|
| A secret left, by age | `cordelia sync carry`, with a name or with none | Nothing for 90 days. After that nothing is left to read, as a rule: a relay drops a channel 90 days after its last use, and a channel of an earlier change is used by nobody but a carry. Where a device left that change later than this one did, a relay can still have it. Then `cordelia sync carry <name> --phrase` brings in what the person's own devices wrote, and what a removed device wrote (`--from`) is out of reach. The commands say to do it within 90 days |
| | A carry that a removal, a renewal or a settle makes | Nothing: it reads the secret applied |
| | A recovery | Nothing: it takes the earlier secrets from the change entry, which the phrase opens. The machine keeps them for 90 days from the recovery. A look that was cut short is finished within those days by `cordelia sync carry` |
| | A device that was off for two changes | Nothing: its 90 days start when it comes back |
| What a sweep of old deletes kept: for each author whose delete went, the slot, the author and the revision | The store's door, in a channel of the change that was left | Nothing: with the secret gone, the device reads that channel no more |
| The time of the last change, which the status reads from that secret | The amber lines of the first 7 days | Nothing: they ended 83 days before |
| The seed of a channel moved from | The push of the offer, at the maker | Nothing: it stays until the offer is at each relay, or for 30 days |
| | Another device of the person that has not moved yet | Nothing: it has its own row, and the filing of the new channel carries the card |
| | The messages it still shows of the old channel | Nothing: they are in the index, which holds their text |
| The seal in an offer read there | `cordelia shared move` | Nothing: the person has moved |
| | A second offer in the old channel, into another channel | The person cannot move to that one from this offer. The name is filed as the channel moved to, so the command did not offer it before either |

## 5. Turned down

- **Two looks an hour apart, with a stored time,** as the guard of rule 1. It lets a clock that stays wrong for an hour delete everything, and a machine that is on for minutes at a time never forgets.
- **An age clock that moves by a bounded step.** It deletes a part at each step, and nobody can say which.
- **A schema step that cleans the seeds.** The hourly look does it, and does it again where an older version ran in between.
- **Taking shared channels along at `accept`.** See rule 4.

## 6. Tests

In-process, `crates/cordelia-api/src/forgetting/tests.rs`:
- `the_hourly_task_forgets_a_secret_90_days_after_the_device_left_it` (rule 2);
- `nothing_on_the_disk_opens_a_channel_dropped_or_moved_from`, `a_reset_keeps_the_old_seed_until_its_offer_is_delivered` and `the_first_hourly_task_clears_what_an_earlier_version_kept` (rule 3);
- `a_device_that_leaves_a_phrase_keeps_nothing_it_shared_typed_or_followed` (rule 4).

Elsewhere:
- `what_goes_by_age_goes_by_the_time_another_node_agreed_to` (`state.rs`) and `a_clock_that_jumps_ahead_deletes_nothing` (`device_entries.rs`), rule 1;
- `test_a_relay_that_holds_nothing_of_a_channel_is_not_sent_its_old_deletes` (`at_relays.rs`), rule 1 where a relay holds nothing of a channel;
- `a_secret_left_90_days_ago_goes_once_a_relay_agrees_what_time_it_is` (`forgetting_e2e.rs`) and `a_relay_drops_what_nobody_has_used_for_90_days` (`relay_entries_e2e.rs`), rules 1 and 2 with real processes;
- `beginning_again_says_which_shared_channels_and_lists_go` (`person_cmd.rs`) and `a_channel_comes_back_after_a_move_as_the_prompts_say` (`forgetting_e2e.rs`), the words of rule 4, and that each is so;
- `a_cycle_drops_no_history_for_its_age_until_a_node_agrees_what_time_it_is` (`claude.rs`), rule 1 for local history;
- `a_personal_node_writes_over_what_its_database_freed_as_it_starts` (`main.rs`), `what_free_pages_held_goes_from_the_file_once`, `a_database_is_its_owners_alone_whoever_makes_it` (`db.rs`) and `a_write_keeps_the_mode_of_the_file_it_replaces` (`atomic.rs`), rule 5.
