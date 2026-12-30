# Decision: one copy of the database before an upgrade changes it

**Date**: 2026-12-24
**Status**: Accepted. The owner ruled on it on 24 December. Built on 30 December, and section 4 says what the build settled. The first version after `v0.2.0-beta.1` that changes the database, which is the one with secrets, is the first to use it.
**Cited as**: "decision 2026-12-24 (a copy before a step), rule 2".
**Amends**: decision 2026-12-23 (forgetting), rule 5 (a copy of the database).

## 0. Why

An older version refuses a database that a newer one has changed. So there is no way back from an upgrade without a copy made before it. Until now a person has to know that, and make the copy by hand. Most will not.

But a copy holds what the device had: its secrets, and every text. A device that says it forgot something must have forgotten it. So the copy has to go, and soon.

## 1. The rules

**Rule 1. The node makes the copy, and only just before a step that changes the database.** The installer does not make it: the node alone knows that a step is coming. A version with no step makes none.
- It is one file in the data directory, `cordelia.db.before-<version>`, mode 0600, whole and checked, before the first step runs. A node that is stopped in the middle makes it again at its next start.
- The device's key is not in it. The key stays where it is, in `identity.key`, and an older version reads it there.
- Where the copy cannot be made, for want of room as a rule, the node says so and starts all the same. The upgrade does not wait for it.
- A relay makes one too.

**Rule 2. There is one copy, for 7 days** (`COPY_BEFORE_A_STEP_SECS`). Then the node deletes it. A later step takes the place of the one before. Its 7 days go by the time that another node agreed to (decision 2026-12-23 (forgetting), rule 1), as everything that goes by age does.

**Rule 3. What takes something away deletes the copy at once.** Each change to the person's devices that this device applies: a removal, a renewal, a recovery, a settlement. And each time that a person asks the device to forget: a channel dropped, `cordelia history drop`, and leaving a phrase. Going back would bring back what was taken away.
- The node writes zeros over the file, and then deletes it.

**Rule 4. The person is told.** `cordelia status` has one line for as long as the copy is there, with no colour: that it is there, until when, and which version it is for. `cordelia status --json` has the same. The README says how to go back: stop the node, put the copy in the place of the database, install that version, and start it.

## 2. What it costs

- **For 7 days the copy holds what the device forgot by age in that time.** What a person asked it to forget is covered by rule 3.
- **Going back loses the days since the upgrade** in the database: settings, history, and what was not sent. The memory files stay as they are, and sync goes on from there.
- **Free room of about the database's size,** for a week.
- **Zeros written over a file do not reach every old block** on a solid-state disk, or on a file system that writes each change to a new place. The device's own database has the same limit.
- **After a removal there is no way back** to the older version. That is meant.

## 3. The tests that hold it

- **A step makes one copy, whole, and a version with no step makes none:** `a_step_makes_one_copy_and_a_start_with_no_step_makes_none` (`before_step.rs`). The released binary of alpha.23 opens it and goes on from it: `the_version_before_goes_on_from_the_copy_that_an_upgrade_keeps` (`baseline_e2e.rs`).
- **Killed at any point of the copy or of the steps,** the node starts again with either the old database or the new one, and with a copy that is whole: `a_node_that_is_killed_as_it_copies_or_steps_ends_with_a_whole_copy` (`first_start_e2e.rs`), `a_start_that_was_cut_short_ends_with_a_whole_copy` (`before_step.rs`) and `where_the_last_step_does_not_finish_none_was_taken` (`schema.rs`).
- **With no room for the copy,** the node starts and says that there is none: `with_no_room_for_a_copy_the_node_starts_and_says_that_there_is_none` (`first_start_e2e.rs`) and `an_upgrade_goes_on_without_a_copy_where_there_is_no_room_for_one` (`before_step.rs`).
- **Each of rule 3's acts deletes it,** on the device that acts and on each other device that applies the change: `each_act_that_takes_something_away_deletes_the_copy_on_each_device` and `what_takes_something_away_is_listed` (`forgetting/tests.rs`), `a_drop_of_history_deletes_the_copy_from_before_an_upgrade` (`history.rs`) and `what_takes_something_away_writes_zeros_over_the_copy_and_deletes_it` (`before_step.rs`).
- **After 7 days it is gone, and not before.** A clock that jumps ahead does not delete it: `the_copy_goes_after_7_days_by_a_time_that_another_node_agreed_to` (`before_step.rs`) and `the_copy_from_before_an_upgrade_goes_after_7_days_and_with_what_is_taken_away` (`forgetting_e2e.rs`), which reads the status too.

## 4. What the build settled

- **`<version>` is the new version,** the one that changed the database: `cordelia.db.before-0.2.0-beta.2`. No device knows which version ran there before, and nothing was added to keep it. The status says "the database from before version 0.2.0-beta.2". The README says to install the version that the person had, or the release before the one in the name, which opens that database too.
- **Only the node takes a step on a database that is there.** Until now a command that opened the database while no node ran took the steps itself (`stats`, `channels`, `status -v`, `init --force`). Now it changes nothing, and says how the node is started. *Its cost:* after an upgrade these say nothing of the database until the node was started once.
- **All the steps of one upgrade are one transaction.** Before, each was one of its own, and a stop between two left a database that neither version had. A copy of that would have been of no use.
- **SQLite makes the copy (`VACUUM INTO`),** in a file that is 0600 before its first byte. It is read back (`quick_check`) and flushed, and only then has its name. `.part` stands after the name until then, and again from the moment that the copy is to go. A part is no copy, and goes at the next start.
- **A copy that this version finished, and whose 7 days have not begun, is not made again.** Any other is replaced. *Its limit:* a node is killed between its copy and the end of its steps, or never reaches another node after them. The person then goes back to the version before, leaves that copy where it is and runs on, and takes the same new version again. The copy is then from the first try.
- **On a full disk** the copy that could not be finished goes at once, and the steps are run. Where a step has no room beside a whole copy, the copy goes and the steps are run once more. Only the log says that there is no copy.
- **The 7 days begin at the first time that another node agrees to after the copy was made.** The file's own time holds it, and is the start of 1970 until then. So a clock that was wrong during the upgrade neither shortens nor lengthens the week. The status says "7 days from the next connection" until then.
- **What counts as taking away,** beside what rule 3 names: a shared channel moved from (a reset, a move), a name that the device lets go (a folder unmapped, a carried name discarded), and local history turned off in the configuration where some was kept. Turning sync off, and stopping to follow a repository, take no text and no secret, and leave the copy.
- **The copy goes before the act is committed.** An act that then fails has cost the copy, and never leaves one behind.
- **A node that is held up** (over a database from a later version) deletes nothing by age: its copy is the way back.
- **An older version does not know of the copy.** Going back moves it into the place of the database, so none is left. Whoever copies it there instead must delete it by hand.
- **Local history is in files of its own,** not in the database, so going back does not lose it (section 2 says that it does).
- **A relay starts later by the time that the copy takes.** A database of 1.09 GB, as alpha.23 left it with 223,882 entries, was copied in 2.9 seconds, and the relay answered 3.0 seconds after its start. With no step to come it answered after 0.07 seconds. That was a virtual machine with a fast disk, and the database was in the system's memory already. On a slow disk it is the time to read that much and write it. The node held 24 MB of memory at most.
