# Decision: one copy of the database before an upgrade changes it

**Date**: 2026-12-24
**Status**: Accepted. The owner ruled on it on 24 December. Nothing is built: it comes with the first version after `v0.2.0-beta.1` that changes the database, which is the one with secrets.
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

## 3. The tests that will hold it

- A step makes one copy, whole, that the released binary of the version before opens and goes on from. A version with no step makes none.
- Killed at any point of the copy or of the step, the node starts again with either the old database or the new one, and with a copy that is whole.
- With no room for the copy, the node starts and says that there is none.
- Each of rule 3's acts deletes it, on the device that acts and on each other device that applies the change.
- After 7 days it is gone, and not before. A clock that jumps ahead does not delete it.
