# Decision: a device gives its relays a change that it could not keep

**Date**: 2026-12-25
**Status**: Accepted, and built with this record.
**Cited as**: "decision 2026-12-25 (full disk), rule 2".
**Amends**: decision 2026-12-24 (no clean break), rule 9 and its limits; decision 2026-10-24 (removal), rules 18 and 19 (what a device shows, and what wakes its pass); decision 2026-10-09 §7.1 (the hourly cut of the log).

## 0. Why

A device that is handed a change to its person's devices, and that has not dealt with it, sends nothing. Such a change can be a removal. A device whose disk is full cannot write the change down, and knows it in memory only. `v0.2.0-alpha.30` states what follows:

- The disk is full as a removal comes, and the node stops before there is room.
- After the next start there is room, and the relay that has the removal is out of reach.
- Another relay answers, and does not have the removal.

The device then waits for 30 seconds at most, and sends at that other relay. A dial that times out ends the wait sooner, once a relay has answered (decision 2026-10-24 (removal), section 8).

## 1. The rules

**Rule 1. A device shows each relay every change that it was handed.** These are the change it follows, each one it set aside, and each one that waits. One waits where the device could not keep, read or apply it.
- What its own disk cannot hold, its relays hold. After a restart, each of them gives the change back at the first question, before the device sends anything.
- One that waits is shown as a change set aside is (decision 2026-10-24 (removal), rule 18). A relay takes it from any device, as the phrase's key signed it. Nothing on the wire is new.
- A change that comes to wait wakes the pass at once. A relay that is busy with the pass before is shown it in the next whole pass, some 10 seconds later. The same change, given again, wakes nothing.
- Of changes that were made apart, eight at most wait.
- A device that has stopped shows nothing, as before.

**Rule 2. The store's log keeps room for one change.**
- The node cuts the log to nothing each hour. It then writes as much as a change, takes that away, and writes the log back. So the log keeps its blocks, and the database as many free pages. The first pass after a start does the same.
- Where the store refuses a change, the node writes the log back. If all of it went back, the node tries once more. The change then goes over the blocks that the log has.
- The trial leaves zeros in the log, and the page of small settings that it touched. That page is as it is in the database.
- Where the hourly trial fails, the device goes on. It stops as it is handed a change, and rule 1 holds.

**Rule 3. Where the disk refuses a change, the status says to make room on it.** `cordelia devices` gives the same next step, and to see that Cordelia can write there. That comes before any other step, as no other one helps on a full disk. A device that is closed says so too: a change made there needs room as well. A message is refused with the same step, but on a closed device with the words of a closed one.

## 2. When rule 1 adds something

Two relays that work together pass every change on already, each 5 seconds. And each device that keeps a change shows it to every relay that it reaches. So rule 1 adds something in three cases:

- The person's relays do not list each other by key.
- The link between two relays is down.
- None of the person's other devices reaches the second relay.

## 3. What was tried

SQLite was run with each write refused that makes a file longer. ext4 and xfs answer so on a full disk: a block that a file has can be written again. No volume that was really full was used.

| The log | A change, and the small write that closes a device |
|---|---|
| Cut to nothing, as `v0.2.0-alpha.30` leaves it each hour | Both are refused |
| Rule 2, and little or nothing was written since | Both are kept, and no file grows |
| Rule 2, and the database had to grow since | Both are refused: the log cannot be written back |

- That small write is enough by itself to close a device for a removal that this version reads.
- **On btrfs and APFS rule 2 may do nothing.** They write a changed block to a new place.
- Two relays and three devices were run in the same way, as real processes. A removal came to a full laptop from one relay. The laptop stopped, there was room again, and that relay was gone. In a quiet laptop the store had kept the removal. In one with 60 new files it had kept nothing, and the other relay gave the removal back. Each followed the removal before it sent anything.

## 4. What stays

**After a restart on a full disk, such a device is as one that was off when the removal came.** That limit is stated already (decision 2026-10-24 (removal), section 8). It comes to that only where the disk kept nothing of the change. And no other relay can have taken it before the node stopped.

- A relay that hides the change stops nothing, as before.
- `cordelia accept` can be handed a change that the store does not take. That change holds the device only once a relay shows it.

## 5. Turned down

- **A mark that needs no room, by the name of a file.** What rule 1 leaves is far rarer than a device that was off, and it is the same limit. The mark is some 230 lines, and one more way to stop a device for good: where the device deals with a change and keeps nothing of it, nothing would end the mark.
- **A file of fixed size that is let go when the disk is full.** Another program takes the room first. And a snapshot keeps the blocks of a deleted file.
- **To write down which relay is asked, before it is asked.** After a crash, the device would wait for each relay that it had a connection to. That wait has no limit.

## 6. The tests

Each fails without the part that it names.

- Rule 1, `device_entries_e2e.rs`: `a_change_that_waits_is_shown_to_every_relay_at_once` and `after_a_restart_another_relay_gives_back_a_change_that_was_not_kept`.
- Rule 2: `a_trial_leaves_the_log_and_the_database_room_for_a_change` (`undealt.rs`). `a_change_that_the_store_refuses_is_tried_over_the_blocks_of_the_log` and `the_hourly_task_leaves_the_log_room_for_a_change_and_no_text_in_it` (`device_entries.rs`).
- Rule 3: `only_what_the_disk_refuses_says_to_make_room` (`undealt.rs`), `a_change_that_could_not_be_applied_stops_every_send`, `a_change_that_the_store_could_not_keep_is_written_down_later` and `a_device_whose_store_takes_no_write_sends_nothing` (`device_entries_e2e.rs`), and `a_device_that_could_not_apply_a_change_is_attention_and_not_synced` (`indicator.rs`).
