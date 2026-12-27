# Decision: what a node found stands until a row is written

**Date**: 2026-12-26
**Status**: Accepted (27 December 2026). Built with this change.
**Cited as**: "decision 2026-12-26 (what was found stands), rule 4". Rules 2, 3 and 5 were in drafts, and are not built.
**Amends**: decision 2026-10-09, section 8, decision 2026-10-10, section 9, and decision 2026-10-25, rule 4 (what a status says).

Files and lines are of commit 85a0cc15.

## 0. Why

A personal node must use less than 1 % of a core in normal use, and answer a status in less than 5 ms. The released `v0.2.0-alpha.31` takes 1.04 % on a laptop with several agent sessions, and 1.04 % on a desktop of 2013 with few askers.

**The laptop decides.** It is a machine of today, and what a node takes there is battery. The desktop is close to the oldest hardware that a node runs on. There it is enough to stay close to 1 %.

**Where it goes,** by a profile:
- With 27 askings a minute, a status is 29 % of the processor time where each shared channel holds 60 messages, and 42 % where it holds 192. It takes 7.0 and 14.4 ms, and works out the same each time.
- File locks are 8 to 13 %. SQLite takes one for each statement that reads outside a transaction.
- At rest, a whole pass's work at home is 30 %.

## 1. Rule 4: three parts of a status stand

**What waits at the relays, the messages, and the shared channels** (`handlers.rs:302`) **stand while no row was written, and for a minute at most** (`STATUS_PARTS_STAND_SECS`, 60).

- **Two counts of SQLite say so:** the rows that the node changed (`total_changes`), and whether another connection wrote (`data_version`). They are read before the work and outside any transaction, so a write during the work ends the part.
- **The memory that they read is as it was:** the relays set up, reached and connected, what the shared pass said, whether the messages channel has a place and room at the relays, and whether the node is held up. The work is given these and no more.
- **A part that could not be read is not kept.**
- **Each asking gives places to messages first, as today** (`messages.rs:1156`). A send counts only messages with a place, and gives none (`sender.rs:733`). Otherwise a hold could be set late, where one signer sent more than 64 in an hour. It cost under 0.1 ms in the profile, where none waited. Where the places cannot be given, no part stands, and the status says nothing of messages.
- **The parts end when the next bound on a pair ends.** So the amber of a held pair comes no later than today.
- **The views of the repositories are not kept.** All ages in words are in them (`read_line`, `waiting_line`), so no age is later than today.

**What can still be late,** by a minute and the 2 seconds that a whole answer is kept:
- a message that is 30 days old still counts, so an amber can go late,
- a message in a shared channel that gets its place in the next hour is not yet unread, and still held back,
- the note of a reset past the bound on channels stays after its seven days.

**A send never goes by what a status keeps.** It reads the rows.

## 2. Rule 6: what one hold of the lock reads, it reads in one transaction

A guard (`one_read`, in `db.rs`) begins it and ends it. SQLite then takes its lock once for each hold, and all that is read there is of one moment. The guard stands in about 25 places, in passes and in answers. In a transaction of the caller's it does nothing.

**No write may be inside it.** Its commit is at the end of the hold, where an error has nobody to go to. As it ends, the guard asks SQLite whether it came to write (`sqlite3_txn_state`). Where it did, a debug build panics, and the tests are such builds. A released build says it in the log as an error, with what became of the commit. No test shows that, since the tests are debug builds. SQLite can refuse writes by itself (`query_only`), but each turn of that switch has every prepared statement prepared again.

## 3. Rule 2 is not built

By it, a whole pass by the timer would do its work at home only where something had moved. Added to rules 4 and 6 it would take the laptop from about 0.73 to 0.60, and the desktop from 0.93 to 0.75. **It is left out because it spares work in the pass that carries removals.** One reading found two conditions that it lacked. A reset that a recovery owes waits by the clock alone where a relay is out of reach (`state.rs:1183`), and would come at about 70 seconds, not 30 to 40. Until then a removed device reads what others write there. And work that failed would count as done.

It is looked at again only if the laptop needs it, with rules 4 and 6 built and measured there.

## 4. What was measured

Saved on the same kept nodes, in per cent of the released build's processor time (commit ae32700a). Rows A to D and their pairs are throw-away builds from that commit, which are not published. The last two rows are this change, by its commits before it was merged: 0472ae7e, and e7848a5e with the mends of its review.

| | At rest | 60 messages | 192 messages | A status, ms | 1.04 % becomes, desktop and laptop |
|---|---|---|---|---|---|
| **A.** Rule 2 | 22 | 13 | 14 | 6.0 and 13.2 | 0.81 and 0.91 |
| **B.** Rule 4 | 2 | 22 | 36 | 0.8 and 1.3 | 1.02 and 0.81 |
| **C.** Another allocator | 17 | 9 | 15 | 5.2 and 10.9 | 0.86 and 0.95 |
| **D.** Rule 6 | 12 | 8 | 7 | as released | 0.92 and 0.96 |
| **B and D** | **10** | **30** | **43** | **0.8 and 1.3** | **0.93 and 0.73** |
| A and B | 20 | 36 | 51 | 0.8 and 1.2 | 0.83 and 0.67 |
| A, B and D | 28 | 42 | 57 | 0.8 and 1.3 | 0.75 and 0.60 |
| Built, 0472ae7e | 9 | 29 | 42 | 1.4 and 2.0 | 0.94 and 0.74 |
| **Built, e7848a5e** | not measured | **27** | **41** | **1.4 and 2.0** | **0.76** on the laptop |

- **This change leaves about 0.76 on the laptop,** and at the worst 0.78. On the desktop it leaves about 0.94, which is close enough, and at the worst 1.03. The worst is its dearest run beside the cheapest run of the released build in any round.
- **This record departs from its own rule.** Written before the second round, that rule asked for 0.90 or less on both machines, and chose A and B. B and D reach it on the laptop, which decides, and no removal comes later by them.
- **The saving at rest is not sure.** Two runs of 0472ae7e were 8 % apart there, and two of the released build 4 %. No saving under twice what two runs differ by is believed. With messages held, no two runs of one build were more than 6 % apart. The mends do not touch what a node does at rest, so that was not measured again.
- **The last column is worked out:** the nodes ran on another machine.
- **Every status was the released build's,** ages aside, and each of 3,232 ages of a list was that of its moment. But the nodes met no removal, hand-over, waiting share, reset, hold, full disk or second writer.
- **C is out for its memory:** 79 to 145 MB, where the released build has 6.5 to 8.6.

**The change** adds 440 lines without tests and takes 130 out. 360 of them are for rule 4, most in `kept_answer.rs`, and 80 for rule 6.

## 5. The tests that will hold it

Rule 4:
- `each_row_and_each_memory_that_a_kept_part_reads_is_in_the_next_answer`
- `what_is_written_during_the_work_is_in_the_next_answer`: by the node, and by another connection.
- `a_part_that_could_not_be_read_is_not_kept`
- `a_part_stands_for_a_minute_at_most`
- `a_status_gives_places_at_each_asking`
- `no_part_stands_where_the_places_could_not_be_given`
- `a_part_ends_with_the_next_bound`
- `no_age_of_a_repository_is_later_than_today`
- `what_is_kept_is_late_only_as_the_record_says`: it tries the three cases of section 1. A new use of the time in a part has to be added there and here.
- `a_send_is_refused_while_a_status_is_late`
- `a_status_that_waits_for_the_database_holds_up_no_one_who_has_it`: at each of the two waits in `kept_answer.rs`.

Rule 6:
- `a_write_in_a_read_transaction_is_caught`
- `no_hold_that_reads_in_one_transaction_writes`: a whole pass, and each answer.
- `a_read_in_a_callers_transaction_leaves_it_open`
- `what_one_hold_reads_is_of_one_moment`: another connection writes between two reads.
