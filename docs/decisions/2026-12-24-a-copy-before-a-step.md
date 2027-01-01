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
- **Zeros written over a file do not reach every old block** on a solid-state disk, or on a file system that writes each change to a new place, as APFS on a Mac does. The disk's own encryption is what helps there. The device's own database has the same limit.
- **A backup of the machine is not the node's to clean.** On a Mac the copy is marked so that Time Machine leaves it out (section 4). The database itself is in a backup, as the person's other files are, and what the device forgot since stands there. A backup that a person makes in another way has both.
- **After a removal there is no way back** to the older version. That is meant.

## 3. The tests that hold it

- **A step makes one copy, whole, and a version with no step makes none:** `a_step_makes_one_copy_and_a_start_with_no_step_makes_none` and `a_step_that_fails_makes_no_copy` (`before_step.rs`). The released binary of alpha.23 opens it and goes on from it: `the_version_before_goes_on_from_the_copy_that_an_upgrade_keeps` (`baseline_e2e.rs`).
- **Killed at any point of the copy or of the commit,** the node starts again with either the old database or the new one, and ends with a copy that is whole: `a_node_that_is_killed_as_it_copies_or_steps_ends_with_a_whole_copy` (`first_start_e2e.rs`), `a_copy_that_was_there_is_replaced_by_one_of_the_database_as_it_is` (`before_step.rs`) and `where_the_last_step_does_not_finish_none_was_taken` (`schema.rs`).
- **Only a whole copy is ever shown, or goes by age:** `only_a_file_with_a_copys_exact_name_is_a_copy` and `this_programs_version_is_a_version` (`before_step.rs`), and the kill above.
- **With no room for the copy,** the node starts and says that there is none: `with_no_room_for_a_copy_the_node_starts_and_says_that_there_is_none` (`first_start_e2e.rs`), `an_upgrade_goes_on_without_a_copy_where_there_is_no_room_for_one` and `the_copy_goes_where_the_disk_has_little_room` (`before_step.rs`).
- **Each of rule 3's acts deletes it,** on the device that acts and on each other device that applies the change: `each_act_that_takes_something_away_deletes_the_copy_on_each_device` and `what_takes_something_away_is_listed` (`forgetting/tests.rs`), `a_drop_of_history_deletes_the_copy_from_before_an_upgrade` (`history.rs`), `what_takes_something_away_writes_zeros_over_the_copy_and_deletes_it` and `a_copy_that_cannot_be_renamed_goes_all_the_same` (`before_step.rs`).
- **After 7 days it is gone, and not before.** A clock that jumps ahead does not delete it: `the_copy_goes_after_7_days_by_a_time_that_another_node_agreed_to` (`before_step.rs`) and `the_copy_from_before_an_upgrade_goes_after_7_days_and_with_what_is_taken_away` (`forgetting_e2e.rs`), which reads the status too.
- **A command leaves the step to the node:** `a_command_that_opens_the_database_asks_the_data_directorys_lock` (`person_e2e.rs`) and `init_force_repairs_a_configuration_beside_a_database_of_an_earlier_version` (`first_start_e2e.rs`).

## 4. What the build settled

- **The order.** All the steps of an upgrade are one transaction. The node takes them, then makes the copy, and then commits. The copy is made through a second connection that only reads, and which sees the database as it was until the commit. So a step that fails makes no copy, the steps have their room before the copy takes any, and a database that was changed always had its copy first. Rule 1 says that the copy is there before the first step runs: it is there before the first step counts. Before, each step was a transaction of its own, and a stop between two left a database that neither version had.
- **A copy is always made afresh,** and takes the place of any that was there. So no copy is from an earlier try, with what was taken away since.
- **`<version>` is the new version,** the one that changed the database: `cordelia.db.before-0.2.0-beta.2`. No device knows which version ran there before, and nothing was added to keep it. So the copy is put back only by a person who goes back to a version before that one.
- **A copy is a file of exactly that name:** three numbers, and for a pre-release a word with a number or none. Nothing else is shown, goes by age or with what is taken away, or is named to a person. A file that a person put there under another name is theirs.
- **SQLite makes the copy (`VACUUM INTO`),** in a file that is 0600 before its first byte. It is read back (`quick_check`) and flushed, and only then has its name. `.part` stands after the name until then, and again from the moment that the copy is to go. What a stop leaves of a part, with what SQLite keeps beside it, goes at the next start, by its exact names.
- **Room.** No copy is made where the volume has less free than twice the size of the database and its log. And the copy goes once less than the database's size is free: the node looks every 10 seconds, at each tick of its governor. So the copy never keeps the store from its last room for longer. Where the commit has no room beside the copy, the copy goes and the whole is run once more without one. Only the log says that there is no copy. *Its cost:* a quota that the system sets for one user is not seen, since the volume says that it has room. The upgrade still goes on without a copy where its own write fails. But a copy that was made then stays for its 7 days.
- **Only the node takes a step on a database that is there.** Until now a command that opened the database while no node ran took the steps itself (`stats`, `channels`, `status -v`, `init --force`). Now the first three change nothing, and say how the node is started. `init --force` leaves the database alone and does the rest. *Its cost:* after an upgrade these say nothing of the database until the node was started once.
- **The 7 days begin at the first time that another node agrees to after the copy was made.** The file's own time holds it, and is the start of 1970 until then. So a clock that was wrong during the upgrade neither shortens nor lengthens the week. The status says "7 days from the next connection" until then.
- **What counts as taking away,** beside what rule 3 names: a shared channel moved from (a reset, a move), and a name that the device lets go (a folder unmapped, a carried name discarded). And the name of a secret that a person removes (`cordelia secret rm`). Turning sync off, and stopping to follow a repository, take no text and no secret, and leave the copy.
- **Local history turned off in the configuration leaves the copy.** *Its cost:* a text that history held, and that the database held too when the upgrade came, stands in the copy for up to 7 days more. `cordelia history drop --all` deletes both.
- **The copy goes before the act is committed.** An act that then fails has cost the copy, and never leaves one behind. (Since 1 January 2027 not at `cordelia secret set` and `rm`: these commit first. *Their cost:* a node that stops between the two leaves the copy for its 7 days. Decision 2026-12-22 (native lock), section 11, M.)
- **A node that is held up** (over a database from a later version) deletes nothing by age: its copy is the way back.
- **An older version does not know of the copy.** Going back moves it into the place of the database, so none is left. Whoever copies it there instead must delete it by hand.
- **The copy gives each channel of a relay a new mark** (decision 2026-10-04 §16). A database that is put back is behind what the devices know the relay to hold. With the old marks they would send it what it lacks only over a week, and an operator would have to know a command.
- **On a Mac the copy is in no backup of Time Machine:** its part has the mark that `tmutil addexclusion` sets from before its first byte, and a file keeps that under another name. Without it a copy that went here after a removal could stand in a backup for months. **A person who goes back moves the mark onto the database itself,** so the README has a command that takes it off. The node does not: a person can have set such a mark on purpose. A snapshot that macOS keeps on the disk itself is of the whole volume, and may hold the copy for about a day (added 30 December 2026).
- **Local history is in files of its own,** not in the database, so going back does not lose it (section 2 says that it does).
- **A relay starts later by the time that the copy takes,** and its log says so before. A database of 1.09 GB, as alpha.23 left it with 223,882 entries: the relay answered 2.5 seconds after its start, and after 0.06 seconds with no step to come. It held 23 MB of memory at most. That was a virtual machine with a fast disk, and the database was in the system's memory already. On a slow disk it is the time to read that much and write it.
