# Decision: four changes to recovery and carrying

**Date**: 2026-10-17
**Status**: Built. Its quoted lines amended by decision 2026-11-11 (plain words). Section 14 added on 23 December 2026, and built: what a thief, or one relay, can cost a recovery and a carry. It amends sections 3.2 and 11 here, and sections 7.3 and 9 of the record of 2026-10-04, section 3.5 of that of 2026-10-10 and section 9 of that of 2026-10-24 (removal). This record changes [`2026-10-04-a-persons-devices.md`](2026-10-04-a-persons-devices.md) in sections 6, 9 and 16, and that record now says what this one decides.
**Cited as**: code comments cite the sections of this record ("decision 2026-10-17 §3.2"), the numbered properties ("§1, property 5"), and the rules of section 14 ("decision 2026-10-17 (recovery), rule 14.2"). The numbers do not change. A number that is not used stays unused.

Words used throughout:

- **The record of 2026-10-04** is [`2026-10-04-a-persons-devices.md`](2026-10-04-a-persons-devices.md).
- **Alpha.11** is the release 0.2.0-alpha.11, and **this version** is the version of the node that first carries what is below.
- **A record** is a record of an addition (the record of 2026-10-04, section 6). **Its adder** is the key that signed it, and **its key** is the key that it adds.
- **An adder that may add** is a key that `Counting::may_add` says yes of (`crates/cordelia-api/src/person.rs`): a device of the statement, or a key that counts and that such a device added.
- **A key that the 64 kept out** is the key of a record that fails for one thing only, that 64 devices count already (`NotCounted::NoRoom`). Such a key does not count.
- **The bound of 256** is `MAX_NOT_COUNTED_RECORDS`, the records that a reader keeps as not counted, and **the 256 rows** are `RECOVERY_MAX_DEVICES_SHOWN`, the rows that a recovery shows.
- **A carried name** is a name that a carry by command, or a recovery, brought versions into (section 4.3 says how a device knows).
- Examples say laptop and desktop.

---

## 0. What this is

Reviews of alpha.11 found four places where recovery and carrying keep a rule that does not protect what it is for. This record defines a change for each.

1. **Fairness between adders in the two bounds of 256** (section 2). Which records a reader keeps, and which rows a recovery shows, go by who signed them and not by when they were seen. Among the records the relays hold, each adder that may add keeps its first three keys that the 64 kept out, whatever another device signs.
2. **A recovery reads the personal channel on to its end** (section 3). The personal channel of the change recovered from is read on from the place reached, for up to 615 seconds, which is what a channel at its cap takes. The command says that it is reading. The phrase's own channel holds one entry, and a relay that handed none of it is said before the yes.
3. **What "sent to no relay" means where a carried name is let go** (section 4). Each entry of the name that this device signed counts as held only where a relay that the device is set up with handed it, or what moved its slot on, in a read made after the person asked, which reads on until each is found or the channel's end is reached.
4. **A way out for a carried name that no relay takes** (section 5). A typed `discard`, at a terminal, lets the name go with what no relay holds.

Nothing on the wire changes, and no relay needs a change (section 6). Two of the changes alter what every device runs: the order of keeping records (section 2), which every reader applies, and the check before a carried name is let go (section 4), which is local to each device. A person whose devices run alpha.11 and this version at once is safe with both (section 6).

## 1. The properties

Each is one sentence that a test can hold. Section 9 names the tests. Security properties come first.

1. **Among the records the relays hold, no record that one key signs takes from another adder that may add the first three places of its keys that the 64 kept out,** among the records a reader keeps and among the rows a recovery shows (`KEPT_OUT_PER_ADDER`).
2. **The records that a reader keeps do not turn on the order in which it saw them,** given who counts.
3. **A row of a key that the 64 kept out shows the label that each adder that may add gave it,** each beside that adder, and no one adder's label stands for the key.
4. Not used.
5. **On a device that reads the relays, a carried name is let go with an entry of its own that no relay holds only after the word `discard` is typed at a terminal,** once the command has said how many such entries there are, and where they may still be.
6. **For that check, an entry that this device signed counts as held only where a relay that the device is set up with handed, in a read that began after the person asked, the same version signed by a key that counts, or entries that, read as a slot is read, give its slot a current version at a higher revision.**
7. **A folder's unmapping never lets go of a name that a carry on this version brought versions into,** whether the folder was mapped before the carry or after it.
8. **On a device that has stopped, a carried name of which its own notes say it sent a version that it signed to no relay is let go only after the same typed word,** and the command says that the device could not read the relays.
9. **No let-go lets go of an entry that the read did not ask about:** where the store has taken anything of the name's channel since the read ended, or a `discard` comes with a read that is more than ten minutes old or a number that is not the one found, the node refuses.
10. **A recovery reads the personal channel of the change it recovers from on from the place each relay reached,** until each relay has handed it to its end or holds none of it, or until it has been asked in `RECOVERY_READ_ON_READS` readings of `CARRY_READ_MAX_SECS`, each relay its own count: five, the readings that fit in 615 seconds (`RECOVERY_READ_ON_MAX_SECS`).
11. **A recovery says before its yes each relay at which it read that channel in part, and each at which it could not read the phrase's own channel to its end.**
12. **The count of versions sent to no relay that a command says before its yes counts only entries that this device signed.**
13. **Nothing on the wire changes:** a relay of alpha.11 serves a device of this version as it serves one of alpha.11.

## 2. Fairness between adders in the two bounds of 256 (C1)

### 2.1 What the code does today

- **A reader keeps 256 records that do not count, the oldest it saw going first.** `keep_to_the_bound` (`crates/cordelia-api/src/person.rs`) splits the records that do not count into those that let a key add (`Counting::lets_add`: for each key that counts by a record, one record that a device of the statement signed, the first of them it saw) and the rest. The rest are dropped in the order the device saw them (`held_rows::additions` reads them `ORDER BY seen`), until 256 are left. Every device runs it, after each record it takes (`see_addition`).
- **A reader takes no record whose adder does not count.** The one door refuses every entry whose signer does not count (`take::taken_as_its_own`, `NotTaken::SignerDoesNotCount`), and `see_addition` refuses such a record besides. A recovery reads through the same door (`recover::read_generation` calls `take::take`).
- **A recovery reads the records in the order of the statement.** `read_generation` (`crates/cordelia-api/src/recover.rs`) sorts what the relays handed by the place of the signer in the statement, then by key, slot and revision, and gives it to the same functions over a database in memory. So the bound of 256 drops first the records of the device listed first.
- **A recovery shows 256 rows.** `read_generation` puts every device of the statement first, then the keys added since that count, then the records that do not count: those that fail only for the 64 (`only_for_room`) before the others, each group in order of key. `rows.split_off(RECOVERY_MAX_DEVICES_SHOWN)` cuts the rest.
- **A row of a key that the 64 kept out is shown by the record whose adder has the lowest key** among those that fail only for the 64 (the sort by `(row.key, !row.counts, !for_room, adder)` and `dedup_by`). Its label is that adder's word. The question is asked under the first adder, in order of key, that is not in someone else's hands (`asked_for_room`), and `recover_cmd::for_room_says` names that adder where it differs, without the label it gave.
- **What holds today:** nothing a key that does not count signed comes in. The command says how many rows it could not show (`not_shown_says`), counts the keys that a record was read for and that have no row at all (`Generation::no_row`, `no_row_says`), and marks each row one of whose records was read and not kept (`Row::record_let_go`). The key can be removed afterwards by `cordelia remove-device <key>`. But a key that has no row cannot be shown.

### 2.2 The rule: the order of keeping

A reader keeps the records that do not count in one order, and drops from its end until 256 are left. The order is a function of the records it holds and of who counts. It does not use the order in which they were seen.

1. **Records that let a key add** (`Counting::lets_add`). They are never dropped. There are at most 63: one for each key that counts by a record. Where several devices of the statement signed a record for that key, the one kept here is the oldest by the time it says (`Addition::at`), and then by the record's bytes; the others are in the fourth group. So which one is kept does not turn on when a reader saw them.
2. **Records whose key the 64 kept out and whose adder may add.** They are dealt by key to their adders in turn: each adder's first key before any adder's second, each adder's second before any adder's third, and so on.
   - An adder's keys are in the order of the time its first record for each says it was made (`Addition::at`), the oldest first, and then by key. That is the adder's word, and it orders only that adder's keys.
   - An adder has one place for each key. Where it signed two records for one key (`cordelia add` run twice), the oldest by its time, and then by the record's bytes, takes the place, and the other is in the fourth group.
   - Among the keys of one turn, the devices of the statement come first, in its order, and then the other adders by key.
3. **Records whose adder counts and may not add yet** (`NotCounted::MayNotAdd`): the adder was added by a key added since, not by a device of the statement. Dealt to their adders in turn, in the same way. Such a record comes to count where a record by a device of the statement is kept for its adder, so it is kept before the rest.
4. **Every other record that does not count:** a record of a removed key (`NotCounted::Removed`), a record of a key that counts already that is not the one of the first group (`NotCounted::CountsAlready`), and an adder's second record for a key it has a place for. By the time each says, and then by key, adder and the record's bytes.

**What it gives.** At most 63 records are of the first kind, and at most 64 adders may add. So at least 193 places are left for the second kind, and each adder that may add keeps at least its first three keys that the 64 kept out: `KEPT_OUT_PER_ADDER`, 3. That holds whatever any other key signs, and however many adders sign, **among the records that the relays hold.** A record that no relay holds reaches no reader (section 7).

**The rows of a recovery follow the same order.** After every device of the statement and every key added since that counts (at most 64 rows together), the rows of records that do not count are in the order above. At least 192 rows are left, so each adder that may add has a row for at least its first three keys that the 64 kept out: 3 again. A row of a key that several adders added stands at the best place any of them gives it.

**Why three is enough.** A person adds devices one at a time, from a device in hand. An adder that added more than three devices since the last change, all while 64 already counted, is not an ordinary case. Where it happens, the command still says what it could not show (section 2.5).

### 2.3 A key that a key the 64 kept out added

A tablet that the 64 kept out does not count. A phone added from that tablet is a second level.

**The phone has no row, and is counted nowhere.** Its record is signed by a key that does not count, so no reader takes it: not a live reader and not a recovery (2.1). It is not among the records a reader keeps, so it is not in `no_row` either. This is the rule of the record of 2026-10-04 (section 4.4): a key that does not count adds nothing, and its word is not read.

**It is not the case of `NotCounted::MayNotAdd`.** That is a record whose adder counts, but was itself added by a key added since. Such a record is kept, in the third group of 2.2, and has a row where room is left.

**The row of a key that the 64 kept out says it, where that key signed a record:** a device that it added is not shown, since a key that does not count adds nothing. The door takes nothing that key signed, so `read_generation` looks for it in what the relays handed, outside the door, as `names_before` reads names there: an entry of the personal channel under an `added/` name, signed by that key, that opens with the channel's secret. So a person whose tablet is asked about learns that a phone added from it is in no row. What the phone wrote is not brought back. If the person still has the phone, they add it again by hand.

**It is not asked about.** What lets a key that does not count be asked about is that an adder that counts vouched for it. An adder that never counted vouches for nothing. Were such keys read, any chain of records would be read, and each answer of "gone" would take one of the phrase's 256 removals.

### 2.4 Labels

A label is the word of the key that added a device. Where several adders that may add added one key, each gave it a label, and the labels can differ.

**The row shows each of those labels, each beside the adder that gave it, in the order of the adders' rows.** The first four words of the key's fingerprint are shown first, as everywhere (the record of 2026-10-04, section 16). An adder that may be in someone else's hands, by what was said of it and of the devices that added it (`in_other_hands`), is counted and not shown: "and 2 more added it, which may be in someone else's hands". So no one adder's label stands for the key, and the words are what tell a device.

The question is asked under the first adder, in the order of the rows, that the person still has or said is lost or broken. Today it is the first in order of key: the order of the rows is the statement's, which no adder chooses.

### 2.5 What a person reads

At a recovery, a row of a key that two adders gave two labels:

```
able baker charlie delta "phone", added since change 3, from able echo fox golf "laptop" at
2026-10-12 09:14 as "phone", and from hotel india juliet kilo "desktop" at 2026-10-13 18:02 as
"kitchen tablet", by a record that does not count: 64 devices counted already. It signed 4
entries in the personal channel of that change.
  The labels differ. A label is what the device that added it called it: the words are what
  tells two apart.
  A device that it added is not shown here: a device that does not count adds nothing.
```

The last line is said only where the key signed a record of an addition (2.3).

What `no_row_says` says before the first question gains one sentence after its first:

```
Each device that may add keeps a row for at least the first 3 devices that it added since
change 3 and that 64 devices counted already kept out: a device that added more than that
may have left one of them here.
```

The other lines of a recovery, of `cordelia devices` and of the prompt of the next statement stay as they are.

### 2.6 Turned down

- **The oldest first, as today.** It drops a record by when it was seen. A device that signs many records drops another adder's, at a live reader where they come after it, and at a recovery where its signer is listed after it.
- **A larger bound.** Every reader loads what it keeps each time it asks who counts. A larger bound costs every device on every record, and moves the edge without removing it.
- **A bound of four for each adder, and no more.** It gives the same floor, and leaves room unused where few adders sign. Dealing in turn uses all 256 places and keeps the floor.
- **Signers that are not listed read first, at a recovery.** It mends the recovery and not a live reader, whose order is the order records arrived.
- **Reading a second level outside the door, at a recovery.** It would show at a recovery a key that no live reader reads, and ask the person about a chain that no device vouched for.

### 2.7 What every device runs

`keep_to_the_bound` changes, and every device runs it. A person whose devices run alpha.11 and this version at once is safe:

- **Who counts does not change inside the bound of 64.** A record that counts is never dropped, by either version. The records that can come to count later are those whose adder may not add yet. Where a reader drops one, and then a record comes to count or a key comes to add, the reader reads every channel of its own again from the start (the record of 2026-10-04, section 16; `at_relays::take_page` forgets every place where `came_to_count` or `came_to_add` is not 0). The dropped record is given again, and is judged again. So two versions that kept two sets beyond the bound count the same keys, as two readers that saw records in two orders do today.
- **What differs beyond the bound is which records that do not count each keeps,** and so what `cordelia devices` and the prompt of a statement show of them. Beyond the bound two readers can differ already (the record of 2026-10-04, section 6).
- **A recovery reads with the command's own functions,** so a recovery of this version reads by this order, whichever version the devices ran.

**Schema:** nothing is stored. The order is worked out from the rows of `person_additions` as they are: the record's bytes hold its time, and the row holds its key and adder.

**Constants,** in `crates/cordelia-core/src/protocol.rs`:

- `KEPT_OUT_PER_ADDER: usize = 3`. Derived: the lesser of `(MAX_NOT_COUNTED_RECORDS − (MAX_COUNTED_DEVICES − 1)) / MAX_COUNTED_DEVICES` (193 / 64 = 3) and `(RECOVERY_MAX_DEVICES_SHOWN − MAX_COUNTED_DEVICES) / MAX_COUNTED_DEVICES` (192 / 64 = 3), checked at compile time to be at least 1. For `parameter-rationale.md` §12.6: "How many keys that the 64 kept out each adder that may add keeps among the records a reader keeps, and among the rows a recovery shows, whatever another key signs, of the records the relays hold. It is what is left of each bound once the records that let a key add, or the rows of the devices that count, have their places, shared among the 64 adders there can be. It is not chosen: it follows from the three bounds it is made of. A person who adds more than three devices from one device while 64 count is told what could not be shown."

## 3. A recovery reads the personal channel on to its end (C2)

### 3.1 What the code does today

- **The command reads each channel in one call.** `recover_cmd::read_channel` calls `carry_cmd::read_with_secret`, which posts to `POST /api/v1/carry/read` (`carrying::read_proved`). There `read_with_proofs` reads at every relay until `CARRY_READ_MAX_SECS` (120 seconds), through `DeviceEntries::read_left` (`crates/cordelia-node/src/device_entries.rs`), which starts at `(NO_MARK, 0)`: from the start. Where a connection changed, `read_again_where_changed` reads again, from the start, up to `CARRY_PROOFS_MADE_AGAIN` times.
- **`read_left` says where a channel ends.** A page that holds nothing, or that leaves the place where it was, is the channel's end: the read is whole. A page of which nothing is an entry of the channel, though the relay handed something, is not: the read is in part. So is a read that reaches its time.
- **A device takes from one relay about 2 MiB a minute.** `room_to_take` holds a read to `PUSH_BYTES_PER_PEER_PER_MINUTE`, counted with `ENTRY_OVERHEAD_BYTES` for each entry, and a relay sizes a page to leave `SHOW_ANSWER_ROOM_BYTES` for the answer to a show. A channel may hold `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY`, 16 MiB, counted the same way. So one read reaches about 4 MiB, and a channel at its cap takes about 8¼ minutes.
- **The personal channel read in part.** The command goes on with what it read, and `WasRead::lines` says so before its yes. It refuses only where nothing is known at any relay (`personal_not_read_says`).
- **Step 1, the phrase's own channel.** It holds one entry, the change entry of 32 KB, which only the phrase writes (the record of 2026-10-04, section 2.2). So one read takes it whole at a relay that hands anything. It is read by the same `read_channel`. As it reads, the command says each relay that it could not read to its end, but not one that holds none of it (`recover_cmd::read_channel`, `not_read_to_its_end`). Where a change is found, the command goes on from the one with the highest number (`recover::found`). It says nothing of those relays again before its yes, and `none_found_says` names them only where no change was found.

### 3.2 The rule: read on

**The command reads the personal channel of the change it recovers from (step 3) on from where each relay reached,** round after round:

1. The first round is the read of today: from the start, for `CARRY_READ_MAX_SECS` at most. As today, a relay whose connection changed is read again within it, alone and from the start, over the connection there is then: `CARRY_PROOFS_MADE_AGAIN` times at most, each one of its readings. One that holds none of the channel then is said to hold none.
2. The node says, of each relay that it read in part, the place it reached there: the mark of the relay's holding and the next place, as a pull keeps them (`at_relays.mark`, `at_relays.place`).
3. The command asks again, of those relays only, from those places, and of each relay whose connection changed at every reading of the first round. Where a relay says in a later round that its connection changed, it handed nothing: the command asks for the sessions again, and **asks that relay in the next round,** from the place it had, over the connection there is then. No relay is read again within a round after the first. A relay that answers under another mark than the place was asked under has dropped and taken the channel again since: it is read from the start there, and what was read before is kept.
4. It stops at a relay that has handed the channel to its end or holds none of it, at a relay that was away as its last reading ended or handed too little in it (rule 14.6), and at a relay that has been asked in `RECOVERY_READ_ON_READS` rounds (five). **Each relay has its own count:** a round asked of a relay is one of its readings, whether it hands part of the channel or says that its connection changed, so what one relay does never costs another a reading. The bound is counted in readings and not in seconds since the first round: what a reading takes beyond its `CARRY_READ_MAX_SECS` (a page in flight at its end, the handing of what it read to the command) then never costs the fifth reading, which a channel at its cap needs. There are five rounds at most, each one reading at every relay asked but the first, which is up to two readings longer where a connection changed in it: so the reading is five readings of two minutes, or seven where a connection changed in the first round, and what each takes beyond that. **The end is what `read_left` says it is:** a page that holds nothing, or that leaves the place where it was. A relay that stalls so is read to its end, as today. **A relay that is not reached in a round is not asked again:** it stays as it was, and a relay that is down does not hold the read for 615 seconds. A relay that handed part of the channel and then answers that it holds none of it is read in part; one that handed nothing and then answers so holds none of it.

The personal channels of the generations before, which are read for names, are read once, all of them in one reading (rule 14.6).

**The phrase's own channel (step 1) is read in one round, as today.** It holds one entry, so a relay that hands anything of it hands it whole. A relay that holds none of it says so, and is not said. A relay that could not be read to its end (it was not reached, or its read ended before the entry was handed) is said as today while the command reads, and again before the yes, whether or not a change was found elsewhere: it may hold a later change than the one recovered from.

Through the door the node still stores nothing of what it pulls and pushes nothing (the record of 2026-10-04, section 4.6). It keeps no place of its own either: the command is handed the place, and asks from it.

**Where a relay is still read in part at the end,** the command goes on with what it read, as today, and says so before its yes.

The command holds the phrase while it reads, as it does today for the first round. Ctrl-C stops it there, and nothing is made.

### 3.3 What a person reads

After the first round, where a relay was read in part, and then one line after each round (a relay whose connection changed at every reading of the first round is not named in the first line: it handed nothing, and its line is the one below):

```
The personal channel of change 3 is larger than one read. Reading on at relay-one: a relay
may hold up to 16 MiB of it, which takes up to 5 reads: up to 4 more are made, each of up to
2 minutes and what it takes beyond that. Ctrl-C stops here, and nothing is made.
  relay-one: 4.0 MiB read so far.
  relay-one: 8.1 MiB read so far.
  relay-one: read to its end, 9.3 MiB.
```

The lines are on standard output, as the other lines of a recovery are. A size is counted as a relay counts it against its cap: each entry's content and `ENTRY_OVERHEAD_BYTES`. So 9.3 MiB is of the 16 MiB a relay may hold.

Where a relay is still read in part at the end, the line of `WasRead::lines` for a channel read to its end at no relay names, for each relay read on, why its reading stopped, as the line said of it after its last round does: its five reads were made (and its connection changed at the last, where it did), it holds none of it now, it handed nothing more, it was not reached, or it was not read. It says nothing of how long the channel was read. It ends so, in place of what it says of a device that filled the channel:

```
The personal channel of change 3 was read to its end at no relay: in part at relay-one (its
5 reads were made), relay-two (it was not reached). Devices added since that change, and
names, may be missing from what was read. A relay that hands it more slowly than a channel
at its largest needs, or stops, leaves it in part.
```

Each other line before the yes that names a relay read on that was not read to its end names why too, whether it handed part of the channel or nothing. After its last round, a relay read on that handed nothing is said as "  relay-two: nothing of it was read: it was not reached.", and one that holds none of it as "  relay-two: it holds none of it."

After a round in which a relay's connection changed: "  relay-two: its connection changed; it is read again from where it was."

Step 1, before the yes, where the phrase's own channel could not be read to its end at a relay:

```
The recovery phrase's own channel could not be read to its end at relay-two: it may hold a
later change. This recovery is made from change 3, the latest in what was read. Only the
recovery phrase writes in that channel.
```

### 3.4 Turned down

- **A longer read for every carry.** `CARRY_READ_MAX_SECS` bounds the read of every name by `cordelia sync carry` and by the look of a recovery, and the time a mapped folder waits for its first cycle (`CARRY_FIRST_MAX_SECS`). Those are read for each name. Ten minutes for each would hold a folder up for ten.
- **One call that lasts ten minutes.** A connection that changes in that time would cost the read from the start, and the person would see nothing for ten minutes. Rounds from a place cost one round where a connection changes, and say how far they are.
- **Refusing where the channel was read in part.** A relay that answers slowly could refuse every recovery for ever. That is why today's rule goes on, and this one keeps it.
- **Reading only the slots that matter.** A relay sees no names, and the command does not know them before it reads: a slot is the hash of a name under the channel's slot key.
- **Reading the phrase's own channel on.** It holds one entry: a relay that hands anything of it hands it whole.

### 3.5 What every device runs

Only the command of a recovery and the node it talks to. The door's read gains a place to start from, and `POST /api/v1/carry/read` gains, for each relay, a place to start from and the place reached. A command of alpha.11 does not talk to a node of this version: a command that changes anything refuses a node of another version (the record of 2026-10-04, section 10.1, rule 6). Nothing else of a device changes.

**Schema:** nothing is stored.

**Constants,** in `crates/cordelia-core/src/protocol.rs`:

- `RECOVERY_READ_ON_MAX_SECS: u64 = 60 × MAX_ENTRY_CHANNEL_BYTES_AT_RELAY / (PUSH_BYTES_PER_PEER_PER_MINUTE − SHOW_ANSWER_ROOM_BYTES) + CARRY_READ_MAX_SECS`, that is 60 × 16,777,216 / 2,030,592 = 495, and 495 + 120 = 615. For `parameter-rationale.md` §12.9: "How long a recovery reads the personal channel of the change it recovers from, at most, counted from its first round, and how long the check before a carried name is let go reads the name's channel (decision 2026-10-17 §3, §4.2). It is what a channel at its cap takes to read at what a device takes from one relay in a minute, less the room a relay keeps for the answer to a show, and one round more: so a relay that hands what it may is read to its end. What a person's devices write in the personal channel is small, so this is reached only where a channel is near its cap, or a relay is slow."
- `RECOVERY_READ_ON_READS: u64 = RECOVERY_READ_ON_MAX_SECS / CARRY_READ_MAX_SECS`, that is 5. For `parameter-rationale.md` §12.9: "How many readings of `CARRY_READ_MAX_SECS` a recovery makes of the personal channel of the change it recovers from at each relay, at most: each round asked of a relay is one of its own, so that what one relay does never costs another a reading. The bound is counted in readings so that what a reading takes beyond its time never costs the reading that reaches a channel at its cap."
- No other. A round is `CARRY_READ_MAX_SECS`, and a line is said after each round.

## 4. What "sent to no relay" means where a carried name is let go (C3)

### 4.1 What the code does today

- **Unmapping a carried name is refused while a version of it was sent to no relay.** `sync::let_go_of_a_carried_name` asks `names::waits_to_be_sent`, which asks `at_relays::sent_to_no_relay` (`crates/cordelia-storage/src/at_relays.rs`): the entries of the name's channel in the store whose place is above what the device keeps as sent to every relay (`at_relays.sent_to`, or `carried_to` for what it carried when it last applied a statement, `carried_up_to`), or that a relay refused for room (`at_relays_refused`). The refusal is `sync::not_let_go_says`. The route `sync::unmap` holds the database's lock for the whole of its body.
- **What that counts as sent:**
  - **what went to a relay the device is no longer set up with.** Rows of such a relay go only in `at_relays::forget_what_is_done`, where every relay's key is known, which is while all of them are connected;
  - **what a relay refused as not checking** (`Pushed::DoesNotCheck`), **and what it holds in another form** (`Pushed::HoldsAnother`): `at_relays::sent` moves on past both;
  - **what a relay dropped since,** until the next pull there finds no holding, or another mark (`take_page`, `start_again`), or a proof is answered no (`not_held_at`).
- **The refusal lasts for as long as no relay has room.** An entry refused for room stays in `at_relays_refused`, and is offered again after a wait.
- **A name that a folder was mapped to before a carry brought versions in is the folder's name.** `names::hold_for_a_carry`, which a carry by command (`carrying::holds`, `carrying::brought_holding`) and a recovery's look (`recover::follow`, after `names::hold_mapped`) each call, adds a name to `person.names_carried` only where no folder is mapped to it. A folder's unmapping (`sync::names_follow`) then stops the name with what waits.
- **On a device that has stopped,** `waits_to_be_sent` counts none (it asks `at_relays::stands` first). So `cordelia sync unmap <name>` lets go of a carried name at once, what no relay holds included. The line after a folder's unmapping (`still_held_says` in `crates/cordelia-node/src/main.rs`) says "once nothing of it waits to be sent" there too, where nothing is ever sent again.
- **And the count can overstate.** `take_page` marks what it took from a relay as sent there only where nothing else waited (`if !waiting`). On a device that sends, the next push clears that: the relay answers that it holds it. On a device that has stopped, nothing clears it. So the count that `cordelia init --new-key`, `cordelia phrase` and `cordelia accept` say before their yes (`names::waits_in_every_name`) can include entries that came from a relay.
- **A refusal is said on standard error, and the command ends with status 1.** A let-go is said on standard output, with status 0.

### 4.2 The rule: held is what a relay just handed

The check protects one thing: **a version of a carried name that is nowhere else in the generation applied.** On a machine that has just recovered, that is the only copy outside the generation that was left. So the check asks the relays, and not the device's notes of what it sent.

1. **Before a carried name is let go, the device reads the name's channel at each relay it is set up with.** It is a pull of the device's own channel, under leave, as a pass makes it (the record of 2026-10-04, section 4.6), from the start and then on from the place reached, round after round as a recovery reads (3.2). It stops at a relay that has handed the channel to its end or holds none of it; everywhere once each entry asked about is held at one relay; and everywhere at `RECOVERY_READ_ON_MAX_SECS` from the first round.
2. **What it pulls through, and what it keeps.** The carry door refuses a device's own channel (`LeftRefused::OwnChannel`), so the read is a pull of pages under leave, taken through `at_relays::take_page` and the one door, as a pass takes them. It differs from a pass in three things:
   - **Its places are its own,** in memory, under the read's ID: it starts at `(NO_MARK, 0)` and never writes the stored place (`keep_place`). The pass's place at each relay is left as it was.
   - **It marks nothing as sent.** What it is handed is stored as any entry is, but `at_relays.sent_to` does not move for it.
   - **It notes what each relay handed in each slot,** for the check.

   It asks and takes within the same budget as the pass at that relay, and not beside it: what the device takes from one relay in a minute (`room_to_take`, `PUSH_BYTES_PER_PEER_PER_MINUTE`), and the requests it makes there on its own channels (`OWN_ENTRY_REQUESTS_PER_MINUTE`). Where the minute is used, it waits, as a pass does.
3. **The read runs outside the database's lock.** The node keeps the read in memory under an ID, with its places, and the command asks it to read on, round by round, under that ID. The let-go itself takes the lock.
4. **The entries asked about are every entry of the name's channel that this device signed, as the store holds them when the read ends.** A slot keeps one entry for each author, so this is at most one for each slot: the device's current version there, one that lost a tie (`version::Slot::lost`), or one that another device wrote over. What a carry or a recovery brought is among them: a carried entry is this device's own (`person::carried_entry`). An entry that another key signed came here from a relay (4.5).
5. **An entry is held where one relay handed, in its slot, in that read:**
   - an entry that is the same version (the same text or delete at the same revision: the record of 2026-10-04, section 2.3) signed by a key that counts; or
   - entries that, read as a slot is read (`version::read`, with who counts and under the statement applied), give the slot a current version at a higher revision. An entry that does not open, is over its bound, or is in a band above the statement is no version there, and moves nothing on.

   So an entry of this device's that lost a tie is held only where a relay handed it, or the same version, or a higher one: the winner of the tie does not hold it.
6. **One relay is enough.** Relays that work together pass entries on, and a recovery is set up with relays of the person's choosing.
7. **Anything else is held by no relay:** a relay that was not reached; one that was read in part, for what it did not hand; one that refused the entry as not checking, holds another, dropped the channel, or had no room; and an entry signed by a key that does not count, which no reader takes.
8. **Every let-go is bound to its read.** The node lets go only where its store has taken nothing of the name's channel since the read ended (`at_relays::last_taken` of the channel is what it was then). Otherwise it refuses, and the command says to run it again. So an entry that a pass or a `sync carry` brought in after the read is never let go unasked. The node refuses too where a folder was mapped to the name while it was read, which the store's order does not show until the folder's first cycle: the folder holds the name now, and the command says so, and not to run it again, which would unmap that folder.

So each of the gaps of 4.1 closes by the same rule. A relay that the device is no longer set up with is not read. What was refused, held in another form that is not the same version, dropped, or refused for room, is not handed.

**The notes of what was sent stay as they are** for what they decide: what is offered again, what `cordelia devices` says is still to send, and whether a device writes that it has sent what it carried (the record of 2026-10-04, section 8). Section 11 says why.

### 4.3 A name a carry brought versions into, folder or not

**A name into which a carry by command, or a recovery, brings a version is a carried name from then,** whether or not a folder is mapped to it:

- Where no folder is mapped, it is in `person.names_carried`, as today.
- Where a folder is mapped, it is in a new key of `node_meta`, `person.names_brought_in`, a list of names as the first is.

**The mark is set where a version is brought in.** Where `carry::bring` returns `Brought::Carried` under a name that a folder is mapped to, the caller adds the name to `person.names_brought_in`, in the transaction of the bring. Every carry brings through `carry::bring`: a carry by command (`carrying::carry_name` for `cordelia sync carry`, `carrying::take_from` for the carry `--from`, and `carrying::take_handed` for what a command hands under the phrase's word) and the look of a recovery (`recover::the_look`). Holding a name sets no mark: `names::hold_for_a_carry` is called before anything is brought, and not at all for a name that a folder already holds (`carrying::holds`).

**The carry that `cordelia sync map` makes is not a carry by command.** It brings, before the folder's first cycle, versions of the folder's own name into the slots that hold nothing (`carry_name` with `only_where_empty`, from `sync::map`). The name is the folder's from the start, and the folder publishes over what it brought. It sets no mark, and the folder's unmapping stops the name as it stops any folder's name.

**A folder's unmapping never lets go of a carried name.** Where the folder was the name's last, the name is added to `person.names_carried`, and is held as it is held today when a carry brought it with no folder. It stays in `person.names_brought_in`, which then says that a folder was mapped to it. `cordelia sync unmap <name>` then lets it go by the check of 4.2. A name leaves `person.names_brought_in` when the device stops it, and both lists go when the device leaves its phrase, as the first does today.

**A name brought in under a folder on alpha.11 is not in the list.** Nothing fills `person.names_brought_in` for it at the upgrade. Unmapping that folder still stops the name, as on alpha.11. The relays still hold what was carried, in the channels it was carried from.

### 4.4 A device that has stopped

A device that has stopped (it was removed, is in no list, could not open a change, or is closed: decision 2026-10-24, rule 10) has no leave anywhere, and reads none of its channels. It cannot ask the relays.

- **`cordelia sync unmap <name>` there lets a carried name go only after the typed word of section 5,** where the device's own notes say that it holds a version of the name that it signed and sent to no relay. Where they say none, it lets the name go at once, as today.
- **The node keeps the count it took from its notes under an ID,** as it keeps a read (4.2), for `LET_GO_READ_STANDS_SECS`. A `discard` there is bound to that ID and that number, and to a store that has taken nothing of the channel since, as anywhere.
- **Property 5 is of a device that reads the relays.** On a device that has stopped, the notes decide: where they are wrong (a relay dropped the channel, or the entry went to a relay the device is no longer set up with), the name is let go at once, with no word. Property 8 is what holds there.
- What it loses matters for one case: a device in no list, or one that could not open a change, can be added again, and then carries what it holds.
- **The notes count only what the device signed** (4.5). They are a device's own word, and the command says that it could not check them.

### 4.5 The count said before a yes counts only this device's entries

`at_relays::sent_to_no_relay` counts only entries whose author is this device's key. An entry that another key signed came to this device from a relay. So `names::waits_in_every_name`, which `cordelia init --new-key`, `cordelia phrase` and `cordelia accept` say before their yes, no longer counts what a device took from a relay while something else waited there. The same count is what 4.4 uses.

**It can still overstate in one case:** a device's own entries that come back to it from a relay. A device restored from a backup takes its own later entries from a relay. One taken while something else waited is counted until the next push clears it, and for ever on a device that has stopped. The count then errs toward asking.

### 4.6 What a person reads

`cordelia sync unmap lab`, where every version is held, on standard output, with status 0:

```
This device holds lab no longer. It held it by a carry, with no folder mapped to it: a relay
held each of its 12 versions when it was read just now, so nothing is lost by it. Your other
devices keep what they hold of it.
```

Where the read takes more than one round, a line is said after each on standard output, as in 3.3: "Reading lab at relay-one: 4.0 MiB so far."

`cordelia sync unmap lab`, where a version is held by no relay, with no terminal. The node's refusal, in place of `not_let_go_says`, on standard error, with status 1:

```
lab is not let go: no relay that this device is set up with held 3 of its versions when it
was read just now.
  relay-one: read to its end. 3 of them wait to go there again. The relay last had no room 2 minutes ago.
  relay-two: not reached.
This device goes on sending them, and lab can be let go once a relay holds them. To let it go
now, with them, run `cordelia sync unmap lab` at a terminal.
```

Where the store took something of the channel since the read, on standard error, with status 1: "lab is not let go: this device took something of it while it was read. Run `cordelia sync unmap lab` again."

Where the node no longer knows the read's ID (it was started again during the read, or before the word), on standard error, with status 1: "lab is still held: the node was started again since lab was read. Run `cordelia sync unmap lab` again."

At a terminal, the same lines, and then the prompt of section 5.

After a folder's unmapping, where the name is a carried name, on a device that sends (in place of `still_held_says`):

```
This device still holds lab, since a carry or a recovery brought versions into it:
`cordelia sync unmap lab` lets it go, once a relay holds each of its versions.
```

On a device that has stopped:

```
This device still holds lab, since a carry or a recovery brought versions into it. This
device has stopped, and sends nothing more: `cordelia sync unmap lab` lets it go, and asks
first where this device's own notes say that it sent a version of lab to no relay.
```

### 4.7 Turned down

- **Mending each gap in the notes.** It needs a rule and a row for each: for a relay no longer set up with, for an entry refused as not checking, for one held in another form. And a relay that dropped the channel since cannot be known without asking it. A read asks it, and closes the four at once.
- **Every relay must hold it.** A relay that is down for a day would hold up every let-go for a day, where a relay that holds the version is enough for every device and recovery to find it.
- **No check at all.** On a machine that has just recovered, it would let go of the only copy.
- **A read at every folder's unmapping.** A folder's unmapping is answered at once today. It leaves a carried name held instead (4.3), and the read is made when the name itself is let go.
- **One read of 120 seconds from the start.** A name of more than about 4 MiB would never be read to its end, and every let-go of it would need `discard`. That teaches the word.

### 4.8 What every device runs

Each device, for itself. Nothing is sent to another device or to a relay but a pull that a pass would make anyway. A device of alpha.11 beside one of this version is not affected.

**Schema:** one key of `node_meta`, `person.names_brought_in`, listed in `crates/cordelia-storage/src/meta.rs`. No step of the schema: a key of `node_meta` is a row of a table that exists.

**Constants:** none. The read is bounded by `RECOVERY_READ_ON_MAX_SECS`, in rounds of `CARRY_READ_MAX_SECS`.

## 5. A way out for a carried name that no relay takes (C4)

### 5.1 What the code does today

Short of beginning again (`cordelia init --new-key`, or `cordelia phrase`), a carried name whose versions no relay takes can never be let go. `let_go_of_a_carried_name` refuses while a version was sent to no relay, and a folder's unmapping leaves the name held (`names_follow`). The device goes on offering what was refused for room, after a wait that doubles up to `OUTBOX_REFUSED_RETRY_MAX_SECS`.

### 5.2 The rule: a typed `discard`, at a terminal

**Where the check of 4.2 finds a version held by no relay, `cordelia sync unmap <name>`, at a terminal, says what it found and asks for a typed word: `discard`.** No answer is suggested. Anything else, or Enter, keeps the name.

- **Who may give it.** The rules of a yes in the record of 2026-10-04 (section 5): it is asked by the command, at a terminal, and refused where the command's input is not a terminal. It stops a command run by mistake, or by a script that has no terminal. It does not stop a program that runs as the person (section 7).
- **It asks for no phrase.** Nothing comes in by it, and nothing is signed. It lets go of what this device holds, which a program that runs as the person could delete from the database anyway.
- **What is let go is what was shown.** The node keeps the result of the read in memory, by an ID, for `LET_GO_READ_STANDS_SECS` (600 seconds) from the end of the read, measured on the node's monotonic clock (an `Instant`), so that a step of the wall clock neither widens nor shortens it. The command sends that ID with the word and the number of versions it showed. The node lets go only where the read stands, the number is the one it found, and its store has taken nothing of the name's channel since the read ended (4.2, item 8). Otherwise it refuses, and the command says to run it again.
- **Where the versions may still be.** The prompt says it, from what the device knows, and promises nothing it does not know:
  - **What a carry brought** is still in the channels it was carried from, at the relays, for as long as the device holds the secret of each generation that it left (section 3 of the record of 2026-10-04), and the command that carried it brings it in again: `cordelia sync carry <name>` for what keys that count signed, and `--from <device>`, with the phrase, for what a removed key signed. The prompt says how many more days the device holds the latest of those secrets.
  - **What was written on this device since,** by a folder mapped to the name, or over what was carried, is on this device alone in the channel, and goes from the channel for good. The store keeps no mark of which entry a carry made, so the prompt does not say how many of the versions are of each kind. It says that any written here go from the channel for good.
  - **A folder that was mapped to the name keeps its files.** Unmapping a folder forgets only what the folder had agreed with the channel (`sync::forget_what_is_not_mapped`); it deletes no file. So the words a folder wrote may still be in it, as files, and the prompt says so where a folder was mapped to the name (it is in `person.names_brought_in`, or was when its last folder was unmapped).
  - Where the device holds no secret of a generation it left, the prompt says that the versions are on this device alone.

On a device that has stopped (4.4) the same word is asked, and the prompt says that the device could not read the relays.

### 5.3 What a person reads

```
laptop$ cordelia sync unmap lab
lab is not let go: no relay that this device is set up with held 3 of its versions when it
was read just now.
  relay-one: read to its end. 3 of them wait to go there again. The relay last had no room 2 minutes ago.
  relay-two: not reached.
This device goes on sending them, and lab can be let go once a relay holds them.

Letting lab go now drops those 3 versions from this device. A version that a carry brought
into lab is still at the relays, in the channel it was carried from, for 61 more days at
most: `cordelia sync carry lab` brings in again what a device that counts wrote, and
`cordelia sync carry lab --from <device>`, with the recovery phrase, what a removed device
wrote. A version written on this device since it was carried is on this device alone, and
goes for good: this device does not keep which of the 3 those are.
  Type `discard` to let lab go with them. Anything else keeps it:
```

Where a folder was mapped to lab, a sentence follows the second: "A folder that was mapped to lab keeps its files: what it wrote may still be there."

On `discard`, on standard output, with status 0:

```
This device holds lab no longer, and 3 versions that no relay held went with it.
```

followed, where the statement lists another device, by "Your other devices keep what they hold of it."

On anything else, on standard output, with status 0, as for any yes not given: "lab is still held. Nothing was changed."

Where the node refuses the word (the read is older than ten minutes, the number differs, or the store took something since), on standard error, with status 1: "lab is still held: what was read has changed since, or is too old. Run `cordelia sync unmap lab` again."

Where the device holds no secret of a generation it left, the second paragraph is: "Letting lab go now drops those 3 versions from this device: they are on this device alone."

On a device that has stopped, the first paragraph is:

```
This device has stopped (it was removed), and sends nothing more. It cannot read the relays to
learn whether they hold lab. Its own notes say that it sent 3 versions of lab, which it wrote
or carried, to no relay. If this device is added again, it carries what it holds: what is let
go now is not among it.
```

The words in brackets are those of its status: "it was removed", "it is in no list of the last change", "it could not open the last change", "two changes to your devices were made separately, neither knowing of the other". The last sentence is said only where the device can be added again (it is in no list, or could not open a change). With no terminal there, the command says the first paragraph and "To let it go now, with them, run `cordelia sync unmap lab` at a terminal.", on standard error, with status 1.

On a device that has stopped, the second sentence of the second paragraph says what is true there, where a carry is refused, and says no days: "A version that a carry brought into lab is still at the relays, in the channel it was carried from. This device carries nothing while it has stopped: on another of your devices, `cordelia sync carry lab` brings in again what a device that counts wrote, and `cordelia sync carry lab --from <device>`, with the recovery phrase, what a removed device wrote." And on `discard` it read no relay, so the line says what its notes said: "This device holds lab no longer, and 3 versions that its own notes said it sent to no relay went with it."

### 5.4 Turned down

- **The phrase.** An agent with a shell can give a yes and not the phrase. But nothing comes in by a discard: it lets go of what one device holds. The phrase is for what lets a removed key's work in, or changes who is a device.
- **Letting go by itself after a time.** That loses what no relay holds without a person's word.
- **Beginning again,** which is all there is today. It lets go of every name, every secret and the device's key, to let go of one name.
- **Counting apart what was written here.** The store keeps no mark of which entry a carry made. `carried_up_to` marks where the store stood when the device last applied a statement, not a carry by command or a recovery's look. A mark for each entry is a step of the schema; section 11 puts it off.

### 5.5 What every device runs

Each device, for itself. `POST /api/v1/sync/unmap` gains the ID of a read, the word and a number, and a way to ask the node to read on under that ID. A command of alpha.11 does not send them to a node of this version, which it refuses (rule 6). A node of this version answers a request without them as in 4.6.

**Schema:** nothing is stored. The read is held in memory.

**Constants,** in `crates/cordelia-core/src/protocol.rs`:

- `LET_GO_READ_STANDS_SECS: u64 = CARRY_WORD_SECS as u64` (600), with `CARRY_WORD_SECS > 0` checked at compile time. It is a `u64`: it bounds a `Duration` on a monotonic clock, where `CARRY_WORD_SECS`, an `i64`, is compared with a time in seconds of the wall clock. For `parameter-rationale.md` §12.9: "How long the read that `cordelia sync unmap` shows, or the count that a device that has stopped took from its notes, stands for the `discard` that follows it (decision 2026-10-17 §5). The person reads the lines and types the word in that time. A word typed later lets go of nothing, and the command is run again. Derived: as long as a word of the phrase for a carry stands, the other act at a prompt that follows what the node read."

## 6. Alpha.11 and this version together, and what a relay sees

**Nothing on the wire changes.** No stream, no answer, no entry, no record and no statement changes form. A relay of alpha.11 serves a device of this version, and a device of alpha.11 is served by a relay of this version, as before. **No relay needs a change.**

**A person whose devices run two versions at once:**

- **Who counts is the same on both** inside the bound of 64 (2.7). Beyond the bound of 256, each keeps what its version keeps, and each shows that. A recovery made with this version reads by this version's order.
- **A recovery made with this version** reads the personal channel on (section 3). It reads channels that devices of either version wrote. A command and a node of two versions do not work together (rule 6).
- **The check before a carried name is let go, and the word,** are of the device where the name is let go (sections 4 and 5). A carried name on a device of alpha.11 is let go as alpha.11 lets it go.
- **The count before a yes** counts only a device's own entries on this version (4.5), and all of them on alpha.11. Each device says its own.

**What a relay sees of it:**

- **Of section 3:** a recovery's longer read of one channel, page after page, within what a relay hands a connection in a minute, as a carry's read is. It is a pull of a channel that a proof opened, from a place, like any pull.
- **Of section 4:** a pull of one channel of the device's own, from the start and on, for up to 615 seconds, when a person lets a name go.
- **Of sections 2 and 5:** nothing.

## 7. Who can do what

**A device that counts, in someone else's hands, while it still counts:**

- It can sign any number of records. Under the order of 2.2 those records take places only from its own share and from the shares of keys it added. Among the records the relays hold, each other adder that may add keeps its first three keys that the 64 kept out, among what a reader keeps and among a recovery's rows (property 1).
- It can add keys that count until 64 do, and each key it adds so may add in its turn. That makes at most 64 adders, and the floor of three holds with 64 adders.
- It can give a key a label. Its label is shown beside it, among every other adder's label for that key (property 3). It cannot change the words of a key's fingerprint.
- **It can fill the personal channel at a relay to its cap,** `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY`, 16 MiB. A record and its name (`added/` and a key of 70 characters) take more than `MIN_ENTRY_CONTENT_BYTES`, so each is a content of 512 bytes at least, counted at 1,536 with `ENTRY_OVERHEAD_BYTES`: some 11,000 records at most do it. The relay then refuses every later entry of that channel, whoever signs it (`relay::taken`, `Refused::ChannelFull`): a record, a word that a device syncs a name, a word that it has applied a statement.
  - **What does not hold then.** A record that comes after the channel is full reaches no reader at that relay, and no recovery that reads there. The floor of three holds only among the records the relays hold. An honest record that the 64 keep out is always late: a device does not sign one where it has seen the 64 count (`adding::add_device` refuses `NoRoom`), so it signs one only where it had not yet seen them. Nothing in this record keeps a place for it at the relay.
  - **What the person sees.** Each device whose entry the relay refused, and that syncs a folder, shows the status line "memory: a relay has no room" for as long as the refusal stands (`indicator`, `NO_ROOM_STANDS_SECS`). On each such device `cordelia devices` names the relay and says that it had no room for what the device sent, and that the relay is full or what the person's devices keep there is (`look::relays`, [decision 2026-10-19](2026-10-19-names-at-the-limit.md) §2, rule 6). It also shows the records that do not count, by the device that signed them: hundreds from one device. A name that a device maps after that is not listed there, and a device's word that it applied a statement is not seen.
  - **What the person can do:** remove that device (`cordelia remove-device`, with the phrase). The next statement makes a new personal channel, which the removed device cannot write in. Records are not carried to it (the record of 2026-10-04, section 6): a device that was refused is added again by hand after the statement.
  - A recovery reads a full channel for up to 615 seconds, and reads it to its end at a relay that hands what it may (property 10). A device whose record the relay refused has no row there, and is not counted in `no_row`.
- What holds as before: nothing it signed comes in at a recovery where it was said to be in someone else's hands, and its records are no device.

**A key that it added:** the same as the device that added it, within the same share. Where the 64 kept that key out, it does not count: no reader reads what it signs, and a key that it adds has no row (2.3).

**A relay that answers falsely or slowly:**

- It can hand less than it holds, and say that it has handed the channel to its end. A recovery and the check of 4.2 then believe it, as today: a relay is a cache. A second relay set up with the device answers for itself.
- It can hand a channel slowly. A recovery reads for 615 seconds and goes on with what it read, and says so (property 11). The check of 4.2 reads for as long, and counts what was not handed as held by no relay: the name stays held, and the person can type `discard`.
- It can say that it holds a version that it does not, only by handing that version, which it cannot forge: an entry is signed by the channel's key and its author's, and only an author that counts makes it held. A relay that handed a version can drop it a moment later. Nothing defends against that, as nothing defends against a relay dropping anything.
- It cannot change which records a reader keeps: the order goes by what the records say and who counts, and not by when they arrived. It can keep a record from every reader that reads only there, by not handing it.

**A key that holds the secret and does not count** (one that the 64 kept out, that was handed the secret): it can write entries in the name's channel at a relay. It cannot make an entry held for the check of 4.2: only an entry signed by a key that counts does (property 6).

**A device that counts, in someone else's hands, and the check of 4.2:** it can push an entry into a slot of a carried name at a relay. It makes an entry of this device's held only where that entry is a version, read as a slot is read: one that does not open, is over its bound, or is in a band above the statement moves nothing on. A real version above it is shown on every device, as any write over another's is.

**A person who types yes at the wrong prompt:**

- At the prompt of section 5, a typed `discard` drops the entries that no relay holds. A `y`, a `yes` or Enter keeps the name. The prompt says how many go, where what a carry brought may still be, that what was written here goes from the channel for good, and that a folder that was mapped keeps its files.
- At a recovery, an answer typed to a row whose labels differ is an answer about the key that the words name, under every label shown.
- A program that runs as the person can type `discard` (the threat model's T17). What is left is that the carried versions are still in the channels they were carried from, for as long as the device holds those secrets, and the command that carried them brings them in again. What was written here since is lost.

## 8. What it costs

- **Time.** A recovery whose personal channel holds more than one read takes up to about ten minutes more at step 3. In ordinary use the channel is read in the first round, and nothing changes. `cordelia sync unmap <name>`, for a carried name, waits for a read of one channel, usually a second or two, and 615 seconds at most.
- **The phrase is held longer.** A recovery holds the phrase in its process while it reads, as it does today. A longer read is longer in memory, in a guarded process (the record of 2026-10-04, section 16).
- **Bytes.** A recovery's read of a channel at its cap is 16 MiB from each relay, once. The read before a carried name is let go is the name's channel, from the start, once from each relay, and less where every version is found early.
- **Work.** A reader works out the order of 2.2 each time it keeps a record: at most 256 records and 64 adders, parsed from their rows.
- **Rows.** One key of `node_meta`. Nothing else is stored. A read before a let-go is held in memory for ten minutes.
- **What a person may meet.** A carried name that a folder was mapped to is held after the folder's unmapping where today it went: one more command lets it go. A let-go on a name that another device writes to often can be refused, and run again.

## 9. Tests

Each test is written so that taking its rule out makes it fail on an assertion. A test that runs real processes is marked so, and runs under a pseudo-terminal where a command asks.

**Property 1 (the floor of three):**

- `crates/cordelia-api/src/person.rs`, `test_a_flood_of_records_keeps_each_adders_first_three_kept_out`. Device 0 of the statement adds keys until 64 count. Device 1 of the statement then adds three keys, which the 64 keep out. Device 0 signs 300 more records, of 300 keys. Of device 1's three records, all three are kept, seen before device 0's or after them. With the oldest-first rule, the three go where they were seen first, and the test fails.
- `person.rs`, `test_an_adder_has_one_place_for_each_key`. Device 1 signs two records for one key, and one each for two more. Device 0 floods. Device 1 keeps a record for each of its three keys. Dealing records and not keys keeps two for the first key and drops the third.
- `crates/cordelia-api/src/recover.rs`, `test_a_recovery_shows_each_adders_first_three_kept_out_rows`. The same records, read by `read_generation`, with device 0 listed first and then with device 1 listed first: each of device 1's three keys has a row. With today's sort by key, a flood of keys below them cuts them from the 256 rows.
- Real processes, `crates/cordelia-node/tests/recover_e2e.rs`, `a_device_that_signs_hundreds_of_records_leaves_a_phone_its_row`. A change lists the laptop first and the desktop second. The desktop adds a phone by `cordelia add`, while few count. The test then signs, with the laptop's key, records of 62 keys, and with the key of one of those, which counts and is in no list, 300 records of 300 keys. It signs them itself and hands them to the relay, since `cordelia add` signs no record once 64 count. Every device stops. A recovery gives the laptop's records first: the 64 count without the phone, and the phone's record fails only for the 64. The flood is given last, being signed by a key in no list. The recovery shows the phone's row and asks about it. With the oldest-first rule, the phone's record is the oldest that does not count, goes first, and the phone has no row.
- `crates/cordelia-core/src/protocol.rs`: `KEPT_OUT_PER_ADDER` is 3, and the two quotients it is the lesser of are checked at compile time.

**Property 2 (the order of keeping is not the order of seeing):**

- `person.rs`, `test_the_records_kept_do_not_turn_on_the_order_they_were_seen`. Two readers are first given, in one order, the records that make 64 count. Three hundred more records of four adders are then given to them in two orders. Both keep the same 256. With the oldest-first rule they keep two sets.
- `person.rs`, `test_the_record_that_lets_a_key_add_does_not_turn_on_the_order_seen`. A key counts by a record of a device added since; two devices of the statement each sign a record for it. Two readers see the two in two orders, and then a flood. Both keep the same one in the first group, the older by its time.
- `person.rs`, `test_who_counts_does_not_turn_on_which_records_beyond_the_bound_were_kept`. One reader keeps by the order of 2.2 and one by the oldest first; a record by a device of the statement then lets a key add, and each reads its channels again. Both count the same keys.

**Property 3 (each label beside its adder):**

- `recover.rs`, `test_a_row_kept_out_by_the_64_shows_every_label_its_adders_gave`. Two adders that may add give one key two labels. The row holds both, each with its adder, in the order of the adders' rows.
- `crates/cordelia-node/src/recover_cmd.rs`, `test_what_is_said_of_a_key_added_under_two_labels`: the lines of 2.5, and an adder that may be in someone else's hands counted and not shown.

**A key that a key the 64 kept out added (2.3):**

- `recover.rs`, `test_a_key_added_by_a_key_the_64_kept_out_has_no_row`. A tablet that the 64 kept out adds a phone. The phone has no row, `no_row` does not count it, and `gone` never lists it. The tablet's row is asked about, and says that it signed a record.
- `recover_cmd.rs`, `test_a_row_kept_out_by_the_64_says_that_what_it_added_is_not_shown`: the last line of the row of 2.5, said where the key signed a record, and not where it signed none.

**Properties 5, 6 and 9 (held, and the discard):**

- `crates/cordelia-api/src/sync.rs`, `test_a_version_is_held_only_where_a_relay_read_after_the_ask_handed_it`, on the harness of several devices (`several.rs`). Each of these leaves the name held: a relay that the device is no longer set up with; a relay that refused the entry as not checking; one that holds another entry of the device's at that revision with another text; one that dropped the channel after the push; one that had no room; one read in part; the same version signed by a key that holds the secret and does not count. Each of these lets it go: the same version signed by another key that counts; an entry at a higher revision by a key that counts. Taking the read out, and counting by the notes, lets the first four go.
- `sync.rs`, `test_an_entry_that_lost_a_tie_is_held_only_where_it_was_handed`. The device's own entry loses a tie to another device's at the same revision; the read hands only the winner. The name stays held. Asking only of each slot's current version lets it go.
- `sync.rs`, `test_an_entry_that_is_no_version_moves_nothing_on`. A relay hands, above the device's entry, an entry by a key that counts in a band above the statement, and one that does not open. The name stays held.
- `sync.rs`, `test_the_read_before_a_let_go_keeps_its_own_places`: after the read, the stored place at each relay and `at_relays.sent_to` are as they were.
- `sync.rs`, `test_a_let_go_reads_on_until_each_version_is_found`. A read that hands a third of the channel at each round finds a version in the third round, and lets the name go. Taking the reading on out leaves it held.
- `sync.rs`, `test_a_let_go_lets_go_only_of_what_was_read`. A read is made, and then the store takes an entry of the name: an ordinary let-go is refused, and so is a discard. A read older than `LET_GO_READ_STANDS_SECS` on the monotonic clock is refused, and a step of the wall clock changes nothing. A number that is not the one found is refused. An ID the node does not know is refused.
- `sync.rs`, `test_the_read_before_a_let_go_does_not_hold_the_lock`: another request is answered while the read runs.
- Real processes, `crates/cordelia-node/tests/carry_e2e.rs`, `a_carried_name_is_not_let_go_while_no_relay_holds_what_it_brought`. A device carries a name through a relay whose cap leaves no room for it. `cordelia sync unmap <name>` with no terminal is refused with the lines of 4.6, naming the relay, on standard error, with status 1. The relay is given room: the device sends what waits, and the name is let go.
- Real processes, `carry_e2e.rs`, `a_relay_that_dropped_a_carried_channel_keeps_the_name_held`. The relay is sent everything, and is then started again with the channel gone from its store. Until the device has sent it again, the name is not let go.
- Real processes, `carry_e2e.rs`, `a_carried_name_that_no_relay_takes_is_let_go_on_a_typed_discard`. Under a pseudo-terminal: `yes` keeps the name, Enter keeps it, `discard` lets it go; the prompt says the number of entries, the days left, and that what was written here goes from the channel for good. With no terminal the word is never asked.

**Property 7 (a folder's unmapping keeps a carried name):**

- `sync.rs`, `test_a_name_a_carry_brought_versions_into_under_a_folder_is_held_after_the_folders_unmapping`. A folder is mapped to a name, `cordelia sync carry` brings a version in through `carrying::carry_name`, and the folder is unmapped: the name is held, and is in `person.names_carried`. The same where the look of a recovery brings it. Without the list of 4.3, the name is stopped.
- `sync.rs`, `test_only_a_version_brought_in_marks_a_name`: a look that brings nothing into a mapped name, and the carry that `cordelia sync map` makes, set no mark, and the folder's unmapping stops the name.

**Property 8 (a device that has stopped):**

- Real processes, `crates/cordelia-node/tests/carry_e2e.rs`, `a_removed_device_lets_go_of_a_carried_name_only_on_a_typed_discard`. A device carries a name through a relay with no room, and is removed from another device. `cordelia sync unmap <name>` on it asks for `discard`, and says that it could not read the relays. Today it lets go at once.
- `sync.rs`, `test_a_stopped_device_lets_go_at_once_where_its_notes_show_nothing_unsent`, and that a `discard` there with an ID older than `LET_GO_READ_STANDS_SECS`, or another number, is refused.
- `crates/cordelia-node/src/main.rs`, `test_what_unmap_says_on_a_device_that_has_stopped`: the line of 4.6 for a device that has stopped, and never "once nothing of it waits to be sent" there.

**Properties 10 and 11 (reading on):**

- `crates/cordelia-node/tests/device_entries_e2e.rs`, `a_read_of_a_left_channel_goes_on_from_a_place`, against a stand-in for a relay in the test's own process (no relay process). A read asked from a place hands what follows it, and says the place it reached. Asked under a mark that the relay no longer has, it reads from the start.
- `crates/cordelia-api/src/carrying.rs`, `test_a_read_with_proofs_says_the_place_it_reached_at_each_relay`.
- `recover_cmd.rs`, `test_a_recovery_reads_its_personal_channel_on_until_its_end`, with a read that hands a third of the channel at each round: the command reads three rounds and says "read to its end". Taking the rule out leaves it in part after one.
- `recover_cmd.rs`, `test_a_recovery_stops_reading_on_at_the_bound`, and `test_a_page_that_leaves_the_place_ends_the_reading_as_read_to_its_end`.
- `recover_cmd.rs`, `test_a_phrase_channel_not_read_to_its_end_is_said_again_before_the_yes`: the lines of 3.3 for step 1 before the yes, where another relay held a change. A relay that holds none of it is not said. Today the relay is said only while the command reads.
- `recover_cmd.rs`, `test_a_relay_not_reached_in_a_round_is_not_asked_again`, and that a relay that handed part and then holds none is read in part.
- Real processes, `recover_e2e.rs`, `a_recovery_reads_a_personal_channel_larger_than_one_read_to_its_end`. Devices that count fill the personal channel with about 6 MiB of words, and the desktop's record of a phone is among the last of them. The recovery says that it is reading on, says "read to its end", and asks about the phone. Taking the rule out, the phone has no row.
- Real processes, `recover_e2e.rs`, `a_recovery_whose_relay_stops_before_a_page_says_that_it_was_not_reached` and `a_recovery_whose_relay_stops_after_a_page_says_that_it_was_not_reached`. One relay, which goes away in the second round, before it hands a page there or after one, and is then not asked again: the reading ends with that round. The relay comes back before the yes. The command says what 3.3 says of a read in part, with "it was not reached" as the reason, takes the yes, and the look ends and carries what was read.
- `protocol.rs`: `RECOVERY_READ_ON_MAX_SECS` is 615, from the values it is made of, and `RECOVERY_READ_ON_READS` is 5.
- `recover_cmd.rs`, `test_a_relay_whose_connection_keeps_changing_costs_no_reading_beyond_the_bound`: a relay that says at every reading that its connection changed is asked in the next round each time, as one of its own readings; another relay gets its five readings, each from where the last ended, and the read ends within 615 seconds on a clock where each reading takes two minutes.
- `recover_cmd.rs`, `test_what_is_said_of_a_read_in_part_says_why_each_relay_stopped`: the line before the yes names each relay read in part with why its reading stopped, and says nothing of how long it was read.

**Property 12 (the count before a yes):**

- `crates/cordelia-storage/src/at_relays.rs`, `test_what_was_sent_to_no_relay_counts_only_this_devices_own_entries`. On a device that has stopped, entries that another key signed, taken from a relay while something else waited there, are not counted.

**Property 13 (nothing on the wire changes):**

- The tests of the wire in `crates/cordelia-network` are unchanged, and pass unchanged.

**Existing tests that change:**

- `crates/cordelia-api/src/take.rs`, `test_a_flood_of_records_drops_none_that_lets_a_key_add`: what goes beyond the bound goes by the order of 2.2.
- `recover.rs`: `test_a_recovery_shows_at_most_so_many_devices_and_takes_nothing_from_the_rest`, `test_a_recovery_counts_the_keys_whose_record_was_read_and_that_have_no_row` and `test_a_row_says_that_a_record_read_for_its_key_was_not_kept`: which rows are shown, and which records were let go.
- `recover_cmd.rs`: `test_what_is_said_of_a_key_that_only_the_bound_of_64_kept_out` (each label, and the line of what it added), `test_what_is_said_of_the_keys_whose_record_was_read_and_that_have_no_row` (the added sentence), `test_a_recovery_goes_on_with_what_it_could_read_of_the_personal_channel` (the line of a read in part).
- `recover_e2e.rs`: `a_device_that_signs_hundreds_of_records_pushes_no_device_out_of_a_recovery` (the count of keys kept as left out), `a_device_added_since_is_asked_about_where_only_the_bound_of_64_kept_it_out` and `a_device_that_the_64_kept_out_and_was_not_asked_about_is_removed_by_its_key` (the lines of a row).
- `sync.rs`: `test_a_folders_unmapping_does_not_let_go_of_a_name_that_a_carry_holds` and `test_a_name_that_a_carry_holds_with_no_folder_is_let_go`: the check reads the relays.
- `crates/cordelia-api/src/names.rs`, `test_what_was_sent_to_no_relay_is_counted_over_every_name_held`: only the device's own entries.
- `main.rs`: `test_what_unmap_says_of_a_name_that_a_carry_held`, `test_what_unmap_says_of_the_nodes_answer_to_letting_go` and `test_what_unmap_says_of_a_name_that_is_still_held_after_its_folder`: the lines of 4.6.
- `carry_e2e.rs`, `from_holds_a_name_only_once_something_is_taken_and_unmap_lets_go_of_it`: the unmapping waits for the read, and says that each version was held.

## 10. The order of building

The slices that built this record, and their order, are in the pull request that built it.

## 11. What is put off, and why

- **Reading on the personal channels of the generations before,** which are read for names. There can be eight of them, and ten minutes each is too long for a second source. A name that is missing there is said before the yes, and comes in by `cordelia sync carry <name> --from <device>`.
- **Reading on past the two minutes of the look of a recovery.** The change waits for the look, and a device that is gone writes on until the change is shown (section 14, "Turned down"). `cordelia sync carry <name> --from <device>` reads the name to its end afterwards (rule 14.13).
- **Reading on in `cordelia sync carry` without `--from`.** It reads for two minutes a name, and says what it did not read to its end. It brings in what devices that count wrote, and each of them still holds that: it comes in when that device is on again. Of one that is gone, `--from` reads it all, once the device is removed. The command says both.
- **A share of the personal channel at a relay for each signer.** It would keep a place at the relay for an honest record after a device that counts has filled the channel (section 7). It is a change to every relay, and this record changes none.
- **A mark of which entry a carry made.** It would let the prompt of 5.3 count apart the versions written here. It is a step of the schema, for a count the person can do without: the prompt says that any written here go for good.
- **The notes of what was sent** (4.2): what is offered again, what `cordelia devices` says is still to send, and when a device writes that it has sent what it carried. They keep counting what a relay refused as not checking, and what it holds in another form, as sent. Nothing that lets go of a version rests on them now but on a device that has stopped, where the word is asked. A device that writes that it has sent what it carried when a relay holds another form is worth a review of its own.
- **A label chosen by an adder elsewhere.** The prompt of the next statement and `cordelia devices` show a key added since by the label of the record that counts. That record is the first one kept, and its adder counted; the case of 2.4 is a key that the 64 kept out, which only a recovery asks about.
- **A floor of more than three.** It needs larger bounds of 256, each a cost to every reader (2.6).
- **Telling a relay's refusal for room from its refusal of a breach.** A relay resets a stream with `ERR_RATE_LIMIT` both for a pull it has no room for now, which is no breach, and for a breach of its rates, and cuts off an address at `BAN_THRESHOLD` breaches within `BAN_WINDOW_SECS`. A device cannot tell the two apart, so the read of 4.2 counts every such refusal for the relay over that window, asks again only short of `BAN_THRESHOLD` - 1, and asks a relay at that count nothing. That costs a relay that is honest and near what it may hand a connection in a minute: for ten minutes after one refusal for room, the next leaves it not reached in that round, though it would have room again within its minute, and after two it is not asked at all, so a read there ends in part where it could have read on. The count is of every request the relay refused so, a pass's among them, though a pass is not held back by it, because a pass stops its turn at a relay's refusal and keeps within the device's own pace of requests (`OWN_ENTRY_REQUESTS_PER_MINUTE`), so it makes no breach: two of a pass's pulls refused for room keep every read away from that relay for up to ten minutes, the read before a carried name is let go among them, and the let-go is then refused and the command says to run it again. That is the trade: the relay counts the pass's breaches too. The count is of refusals already made, not of requests still waiting for an answer, and that leaves a window, which is accepted. A request already in flight from another door on the same connection (a pass's pull or push, its shows, the door for a carry or the door for a typed key) can be refused at the same moment as a read's, so a read's request, sent while the count was below `BAN_THRESHOLD` - 1, can be the relay's third refusal within its window. It is accepted because a relay's refusal for room is no breach; a breach comes only from the rate of requests, which the device's own pace keeps under; and the worst it can bring is that one address is cut off for a while. If a cut-off is ever seen, counting the requests in flight with the refusals is the change to make. A code of its own for a refusal for room would let a device wait out only that; it is a change on the wire, which this record makes none of (section 6).

## 12. Where to look for faults

Where I am least sure, said plainly.

- **The order of 2.2 against `judge_again`.** A record that the order drops can be one that would have come to count after a later record. The record of 2026-10-04 relies on reading every channel again when a key comes to count or to add. I have read that `take_page` forgets every place when `came_to_count` or `came_to_add` is not 0. I have not checked that every way a record arrives (a hand-over, a recovery's reader, a statement's prompt) does the same.
- **The floor counts adders that may add.** A key can come to add after its records were dealt. Then the deal changes, and what was dropped is gone until it is given again. I believe the reading again closes it; a test should show a key whose adder comes to add after a flood.
- **The floor holds only among what the relays hold.** A device that counts can fill the personal channel at a relay, and then no later record reaches a reader there (section 7). The person sees that the relay is full, and removes the device. Until then, a device added since may be unseen by every reader that reads at that relay.
- **A key that a key the 64 kept out added (2.3)** has no row and is counted nowhere. A person whose real tablet was kept out learns only from the tablet's row that what it added is not shown. I think that is right: no device vouched for it.
- **A read from a place (3.2).** A place means something only with its mark, and a sweep frees places that are not given again (the record of 2026-10-04, section 16). I rely on that for a read that resumes. A relay that drops the channel between two rounds and takes it again under the same mark would hand the start again as what follows; I believe a new holding has a new mark, and did not prove it.
- **The read before a let-go (4.2) is under leave, with places of its own, and runs outside the lock.** It shares the pass's budget at each relay, so a large read slows the pass there while it lasts. It stores what it is handed and marks none of it sent: the next push then offers it to the relay, which answers that it holds it. A name that another device writes to often can move while it is read, and the let-go is then refused and run again.
- **A relay that holds the version for a moment.** "Held" is what a relay handed in that read. A relay that drops it afterwards loses it, and the device has let go. Nothing in this record defends against that, and nothing can short of keeping the version.
- **What was written here (5.2).** The prompt cannot say how many of the versions held by no relay were written on this device since the carry. It says that any such go for good. A person may still read "still at the relays" as covering all of them.
- **The ID of a read for a discard (5.2).** It is in memory, on the monotonic clock. A node that restarts between the read and the word refuses the word, says why, and the person runs the command again.
- **Held as a slot is read (4.2, item 5).** The check reads each slot with what one relay handed, under the statement applied and with who counts. A relay that hands an entry of another device at a higher revision, which this device's own store would not take for a reason the read does not see, would count as moving the slot on. I believe `version::read` with who counts sees every such reason, and did not prove it.
- **The bound of 615 seconds.** It assumes that a relay hands what it may in a minute. A relay that hands less leaves a channel near its cap in part, and the command goes on, as today.

## 13. Questions for the person

The questions put to the person are settled as this record's rules have them: the floor of three (2.2), no row for a key that a key the 64 kept out added (2.3), no phrase for `discard` (5.4), and one relay that holds a version (4.2, item 6).

## 14. What a thief, or one relay, can cost a recovery (added 23 December 2026)

Recovery is what a person has left when every device is lost or stolen. So it is made while a thief holds a device that still counts, and one of the person's relays may answer slowly, wrongly or not at all. **Neither may keep it from being made, or from bringing back what another relay holds.** What each can cost is time, within the bounds of rule 14.12, and the person is told what it is.

Nothing on the wire changes, and no relay needs a change. No step of the schema. One mark more is kept on a machine that recovered: the number of the change that the recovery made (rule 14.5).

### The rules

**Rule 14.1. Each relay is read by itself, beside the others.** A reading of a command (a recovery's, or a carry's) gives each relay its own time, `CARRY_READ_MAX_SECS` at most. What one relay does takes no time, and no entry, from another. Where no answer comes from one, that relay alone is not read.


**Rule 14.2. At each relay, what is read has turns.** Every channel that a reading is for (each name of a look, in each generation) is read for one turn, and then the next, the newest generation of every name first. A turn ends with the page that brings it to `CARRY_TURN_BYTES`, counted as a relay's allowance for a minute counts it: each entry's content and 1 KB. A channel goes on at its next turn from the place it reached, until it is at its end or the time is over. A short channel is read to its end in one turn.

- So what fills one name does not keep the read from the others. A relay hands a channel in the order it took the entries, so what an honest device wrote before a thief filled a name comes before the filling.
- **A relay that is away for a moment is asked again.** A channel that it did not answer for goes back into its turns there, and is asked for again after two seconds, until the time is over. So a connection that drops, a relay that starts again and a machine that slept for a moment lose nothing. A relay that has not been connected for ten minutes is asked once, and not waited for. Nor is one, before the yes, that was not connected as the command made its proofs: the command says that it is not reached, and nothing is made yet.
- **Its limit is the time.** In two minutes a relay hands at least 17 turns, and at most some 60, by how full its pages are. Where more names than that are longer than a page, or the names come to more than about 4 MiB together, the look ends with some of them read in part, and one that had no turn is not read. Each is said, with the command that reads it to its end (rules 14.8 and 14.13).

**Rule 14.3. The look of a recovery asks nothing of the new channels.** It takes what was read before the change was shown, and waits for no relay to give the machine leave. This machine made the new secret a moment before, and is the only device of the statement, so nobody else has written there.

- **Two recoveries at once** make two secrets, and neither writes in the other's channels. The two changes are made apart, and a change made on a device that holds both joins them (decision 2026-10-24 (removal), rule 21).
- **A device added while the look goes on** writes in the new channels by revision, as any two devices do. The look brings a version by the same rule.
- What a look takes from a relay that gives no leave is what it takes from any: entries of a generation that was left, each signed by a key that the person answered for. A relay can hold one back. It cannot make one.

**Rule 14.4. A later carry goes by the relays that gave it the new channel.** `cordelia sync carry`, with `--from` or `--phrase` or neither, judges what it brings against the new channel as the relays hold it. One relay that handed that channel to its end is enough. Once one has, each other relay that is connected has `FIRST_FETCH_WAIT_SECS` more. One that still did not hand it (it gives no leave, stalls, or refuses) is as a relay that is out of reach: it holds no carry up. With `--from` it is named before the yes, since a newer version may be there.

- Where no relay handed it, nothing is taken, as before, and each relay that did not is named.
- **Its limit:** a relay that hides what it holds is believed, as before. A carry then takes a slot for empty that is not. The version it brings keeps its revision, and the two are judged by revision once the device reads the other. What a person's devices wrote since the change stands over it, since every revision of a later change is above every one of an earlier. Of two versions from before the change, the one at the higher revision stands. With `--from` that can be the removed device's, which is why its yes says that the device may have changed what it wrote.

**Rule 14.5. What a recovery hands its node is bounded, and is checked before the phrase signs.** Of the lists of shared channels it hands one, which is what it takes of them all by the rules of the record of 2026-10-10, section 3.4, within the bounds of one list. Every other part has a bound of its own. Where what it hands would come to more than half of what one request holds, the command refuses before its yes.

- **What the end of the look says of the shared channels** is what the recovery brought back, and what undoes each act. What the devices still had did there, and which channels were past a bound, is said before the yes alone.
- **A recovery that the node refused is never said to be one that it may still make.** Where the answer is lost, the command asks the node. While the node makes a recovery it is waited for. Where the node makes none and keeps none, nothing was made, and the command says so.
- **Where no relay answers in the two minutes after the yes, nothing is made.** The command names the relays that did not answer, and says to run it again when one does. A change that no relay has removes nobody yet, so making it would stop no device. The copy is made once, so with nothing read each name would then need a command of its own, and the phrase each time. A relay that hands nothing, but says that it holds none of a name, has answered.
- **After the change is made nothing says that nothing was made.** A node that does not answer then is busy, or starts again: it is asked again for a minute. The copy signs a version for each file that it brings in, so it runs on a thread of its own, and lets go of the store every 50 ms.
- **After the yes, Ctrl-C stops the command and not the recovery,** and the question says so. `cordelia recover`, run again, waits for a recovery that is being made. On a machine that has recovered it says "This machine has already recovered (change N)", what the copy brought back where the node still knows it, and how what is missing is brought in. That is also what a person reads after a power cut. The machine keeps the number of that change for as long as it follows the phrase.

**Rule 14.6. Before the yes a relay is waited for only where it helps.**

- The phrase's own channel holds the change entries of a few heads. It is read for `RECOVERY_PHRASE_READ_SECS`, 30 seconds.
- The list of devices and names is read on (3.2) only at a relay that did not take all of its last reading's time to hand less than `RECOVERY_READ_ON_MIN_BYTES`, 1 MiB. An entry that a relay hands twice in one reading counts once. One that hands less in two minutes stalls, and is said to be read in part.
- **Nor is it read on at a relay that was away as its last reading ended,** whatever it had handed before (issue 482). It was asked again until then, so the reason is that it was not reached, and not that it sends too little. The node says it (`away`): its last request found no connection. A node of an earlier version does not say so, and the relay then counts as one that was there. **Its cost:** at a relay that is away for a moment just then, a list larger than one reading is read in part. The command says so before its yes. **Its limit:** a relay that is lost without a word, as with its power, is seen to be gone within `QUIC_MAX_IDLE_TIMEOUT_SECS`, 60 seconds. One lost so in the last minute of a reading still counts as slow.
- The lists of the changes before are read in one reading of two minutes, in turns, and not at a relay at which the list of the change recovered from could not be read to its end. Where that is every relay, each is asked.
- **Its cost:** on a line that carries less than 1 MiB in two minutes, a list larger than that is read in part. The command says so before its yes.

**Rule 14.7. What a device wrote does not stand between a person and what they say yes to.** The change stands last, directly above its yes, as at every command that signs one (decision 2026-10-04, section 5). Everything that a device chose the length of (the shared channels, then the names) stands before what Cordelia says for itself: from whom it takes, what it could not read, and what stops. So it is after the copy too.

- **Every name is said,** up to 1,024 in a line: twice what a recovery copies over (rule 14.15), so that names which it leaves out are said too. A name that is said nowhere is one that nobody can ask for, and any device can list names that stand before the others. What is beyond the 1,024 is counted, and `cordelia sync carry --from <device>` lists all of them (rule 14.13).
- **The entries of the list of devices and names are each looked at once.** The records of additions are judged together, once they have all been read, and not each time one is added. So what a device filled that list with costs seconds (rule 14.12), and the command says what it does meanwhile.

**Rule 14.8. A person is told which relay did not answer, and what to run.**

- While the node reads, the command says every ten seconds for which relay it waits, how much that relay has sent, of how many channels it has sent all, whether it is not reached now, and how long it waits at most.
- Before the yes, and after the look, it names each relay at which something was not read.
- **After the look it says that something of each such name is possibly missing, whatever another relay says that it sent.** A relay that says it sent all it has is believed in nothing here: it may have less, or hide some. With it stands the very command that brings in the rest, by each removed device that the look took from: `cordelia sync carry <name> --from <device>`. It never names `cordelia sync carry <name>` alone: after a recovery the new machine alone counts, and that command brings in nothing.
- **How a relay is taken out** (from `[[network.bootnodes]]` in the configuration, and then a restart) is said only of one that did not answer, or that sent less than `RECOVERY_READ_ON_MIN_BYTES` in all of its time. A relay that was sending as it should when the time was over is not one to take out. And it is never said where it would leave no relay: what there is to read is there.

**Rule 14.9. A device is in someone else's hands by who added it only where every device that added it is.** Of two records for one key, the first that is read counts, and a device that stands early in the statement can sign one for a phone that another device added. The recovery keeps, for each such key, every device that may add and that signed a record for it, and shows each. Nothing is taken from the key where every one of them was answered `hands`, or was itself added only by such.

- A key that a thief makes has a record of the thief's alone, and nothing is taken from it, as before.
- The row is shown by the label of the first adder that was not answered `hands`.

**Rule 14.10. Of two changes made apart, the work sent under the one that was not picked comes back too.** The part for the phrase of each holds its secret. The recovery hands the node both, with those before them, within `RECOVERY_MAX_LEFT_SECRETS`, the newest first. The look reads each name there, and takes only what the keys answered for signed, as in any generation before. `cordelia sync carry --from` reaches it afterwards, for as long as the machine holds the secret.

- A device that only the change not picked lists is not asked about, and nothing is taken from it, as before. It is added again by hand.
- **Its limit:** nine secrets in all. Where the two parted long ago, the oldest generations are not read.

**Rule 14.11. A limit, stated: swap and hibernation.** The process that holds the phrase cannot be dumped or traced, and overwrites it. Nothing keeps its pages out of swap, or out of the image that a machine writes when it hibernates. Whoever later has the disk, where it is not encrypted, may find the phrase there. The pages are not locked: a lock would cover some of the copies that a run makes and not others, and would not cover hibernation at all. An encrypted disk or encrypted swap is what covers both. Rule 14.6 makes the time shorter in which it can happen.

**Rule 14.12. What it can cost in time.** Each reading ends with one page in flight, which adds seconds, and 30 at most. The two rows of this machine's own work turn on how fast it is.

| Part | Both relays answer | One stalls | One does its worst, and a thief filled the list |
|---|---|---|---|
| The phrase's own channel | a moment | 30 s | 30 s |
| The list of devices and names | a moment | 2 min | 10 min, in five readings |
| Working through that list | a moment | a moment | seconds |
| The lists of the changes before | a moment | not asked there | 2 min |
| What the devices wrote, after the yes | seconds | 2 min | 2 min |
| Copying it in | seconds | seconds | seconds |

Of this machine's own work, measured in a release build: 12,000 records of additions, about as many as the list holds, take 2.6 seconds. The copy signs a version for each file: 3,000 files take 21 seconds, and the node answers meanwhile.

So a person waits for four and a half minutes where one relay stalls (measured, with real processes: 152 seconds to the first question, 120 from the yes to the change, and a second for the copy). They wait for about a quarter of an hour at most, and a few minutes more where a relay holds the last page of each reading back. There is a line every ten seconds. Before the yes Ctrl-C stops it, and nothing is made.

**Rule 14.13. `cordelia sync carry <name> --from <device>` reads a name to its end.** It is what brings in what a recovery could not read, so it does not stop where the recovery did.

- It reads in readings of two minutes, each at every relay that has more, on from the place reached there, as 3.2 does for the list. It goes on by itself for as long as a relay sends `RECOVERY_READ_ON_MIN_BYTES` in a reading that it had not sent before. After each it says how far each relay is.
- **Where the relays that have more send less than that, and after every `RECOVERY_READ_ON_READS` readings whatever they send, the person says whether it reads on.** So a slow line is waited for as long as they like, and neither a relay that sends a little at a time nor a device that writes on holds anybody. Anything but `yes` goes on with what was read, and what was not is said.
- **The word is given after the reading, for what the person was shown.** The node keeps what it read, in memory, for an hour after it was last asked for, the last three such readings, and takes from that. Nothing of the generations that were left is read again after the yes: a word of ten minutes covers a reading of any length, and what comes to a relay meanwhile does not come in unseen. Only the new channel is read again, since what comes in is judged against it. Where no relay is there for that, nothing is taken, the reading stays, and the command asks whether to try again.
- **With no name it lists the names** that the device listed, in each generation that this device left: `cordelia sync carry --from <device>`, and of every removed device where none is named. Each is on a line of its own, first those that this device does not have, and there is no bound to how many. Of a name that this device lists too it says that files can still be missing: a copy that was cut off lists every name before it brings anything in. It asks for no phrase, and takes nothing.
- **Its cost:** it takes time, about a minute for each 2 MiB at a relay, and most where a device filled the name in several changes. A relay that stalls makes a reading take all of its two minutes. Ctrl-C stops it, and nothing is copied in.

**Rule 14.14. A name that only earlier changes list is held only where the copy brought something into it.** The lists of names of earlier changes are read as before, and the copy still looks into each name that they give, within the bound of rule 14.15.

- **Why.** Anyone who once held a change's secret can write in its personal channel, and so list names there: a device that was removed among them. The new machine held and listed each such name, though nothing was in it. Each name that a machine holds takes a place on each of its connections, and time in each pass. That room is for the names that something came back in.
- **When it is held.** From the first version that the copy carries into it, in the same transaction, a delete among them. A name that the change recovered from lists is held as before, and so is a name with a folder here.
- **The person is told, before and after.** Before the yes, the names that only earlier changes list are on a line of their own, each by its name. After the copy one line says how many are not on this machine. What the copy could not take is said as for any name: what a removed device wrote there and nobody carried, with the command that brings it in; and a name that a relay did not hand to its end, with the relay and the command.
- **Its cost.** Such a name is not in the new list of names. A later recovery finds it only while it still has the earlier change's secret, which is for eight changes (`MAX_EARLIER_SECRETS`), and while a relay holds the channel, which is for 90 days after its last use. Where the copy was cut off, a name that it had not come to is not held either: `cordelia recover` says how to list the names of the removed devices.

**Rule 14.15. A recovery copies over 512 names at most, and every device has its share of them.**

- **Why 512.** It is half of the places that a connection has for channels (`MAX_CHANNELS_PROVED_ON_A_CONNECTION`). The new machine needs one for each name that it holds. The other half is for its other channels, and for what it reads of earlier changes.
- **The devices take turns** (`names_in_order`): the first name of each, then the second of each, and so on. A device that the person still has takes its turn before one that is lost or broken. So a stolen device that lists more names than there is room for does not push out what another lists.
- **The change recovered from comes first, and then earlier changes.** Of those, a name that a device lists which the copy takes from stands before one that only a removed device lists. There too the devices take turns.
- **A name that only a device in someone else's hands lists is said to be left out,** also where it lists it in an earlier change only.
- **After the copy it is said again** how many names were left out, and how the names of a removed device are listed. Where the person still has a device, one line says that its names come back when it is added again: no command lists those.
- **Its cost.** A person with more than 512 names gets the others by `cordelia sync carry <name> --from <device>`, a name at a time, or from a device that they still have.

### Turned down

- **To hold no name before something came into it, whoever lists it.** A name with nothing in it can be a person's own: the machine would forget that they sync it.
- **To pass over the lists of a removed device.** What an honest device listed before it was lost and removed is then found by nobody.
- **An end for every relay once one has handed all.** It would make the wait short beside a relay that stalls. But a relay that hands little, and says at once that it is all, would then cut short what an honest one hands. A person would lose what only that one holds.
- **A least pace for each relay in the node.** A relay that does its worst keeps just above it, and an honest one on a slow line falls below. Rule 14.6 asks it only where the reading would go on for minutes more.
- **A longer time for the look.** The change waits for it, and the thief reads on until the change is shown.
- **`--from` with the read again under the word.** The second read can end elsewhere than the first, and takes as long.
- **A reading of `--from` that ends once one relay says that it sent all.** What that relay hides is what the person is looking for.
- **Handing the lists in batches.** Every list but the one that comes of them is of no use to the node.

### Tests

- `crates/cordelia-node/tests/recover_e2e.rs`: `lists_that_a_stolen_device_plants_do_not_stop_a_recovery` (14.5); `a_relay_that_stalls_costs_a_recovery_time_and_nothing_else` (14.1, 14.6, 14.8, ignored for its length); `a_relay_that_gives_no_leave_keeps_nothing_from_a_recovery` (14.3, 14.4); `a_name_that_a_stolen_device_fills_keeps_a_recovery_from_no_other` (14.2, ignored for its length); `a_phone_that_a_stolen_device_added_too_comes_back` (14.9); `two_changes_made_apart_are_found_and_settled_at_a_recovery` (14.10); `a_relay_that_is_away_and_a_command_that_is_stopped_cost_a_recovery_nothing` (14.2, 14.5); `a_name_of_many_files_comes_back_and_the_command_says_so` (14.5); `every_name_that_a_stolen_device_listed_can_be_seen` (14.7, 14.13); `what_was_read_is_kept_where_no_relay_is_there_after_the_phrase` (14.13); `a_recovery_that_no_relay_answers_makes_nothing` (14.5, ignored for its length); `what_stands_behind_a_filled_name_comes_in_from_the_only_relay` and `what_stands_behind_a_filled_name_comes_in_beside_a_relay_that_hides_it` (14.8, 14.13, both ignored for their length); `a_relay_that_sends_a_little_at_a_time_holds_no_carry_up` (14.13, ignored for its length); `names_that_a_removed_device_lists_take_no_place_on_a_new_machine` (14.14); `a_lost_device_that_lists_many_names_takes_no_place_of_another` (ignored for its length), `a_name_of_before_comes_back_beside_many_that_a_removed_device_lists` and `a_name_that_only_a_device_in_other_hands_lists_is_said` (14.15). The first of them all also asserts what stands between the change and the yes (14.7).
- `crates/cordelia-api/src/carrying.rs`: `test_a_relay_that_stalls_takes_nothing_from_another`, `test_what_fills_one_channel_does_not_keep_a_read_from_the_others`, `test_a_relay_that_gives_no_leave_holds_no_carry_up`, `test_an_entry_handed_twice_counts_once`, `test_a_relay_that_is_away_for_a_moment_is_asked_again` (14.2), `test_a_relay_that_went_away_is_told_from_a_slow_one` (14.6, 14.8), `test_a_relay_that_was_sending_as_it_should_does_not_fall_short` (14.8), `test_what_from_takes_is_what_was_shown` (14.13).
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_turn_of_short_entries_is_one_page` (14.2).
- `crates/cordelia-api/src/kept_reading.rs`: `test_a_reading_goes_on_from_the_place_reached`, `test_a_reading_is_followed_by_another_where_a_relay_sends_as_it_should`, `test_the_last_few_readings_are_kept`, `test_what_was_handed_stays_read_in_part` (14.13).
- `crates/cordelia-api/src/recover.rs`: `test_the_look_takes_what_was_read_where_no_relay_gives_leave`, `test_a_recovery_that_no_relay_answers_is_refused` (14.5), `test_a_full_personal_channel_is_worked_through_once` and `test_the_records_of_a_device_that_counts_are_judged_once` (14.7), the end of `test_a_recovery_shows_each_device_under_the_one_that_added_it` (14.9), `test_a_name_of_before_is_held_only_where_something_comes_in` (14.14), and `test_no_device_takes_the_places_of_another_by_the_names_it_lists` (14.15).
- `crates/cordelia-node/src/recover_cmd.rs`: `test_the_largest_recovery_fits_one_request`, `test_what_became_of_a_recovery_is_asked_where_its_answer_was_lost`, `test_a_relay_that_hands_too_little_is_not_read_on`, `test_a_relay_that_was_away_as_a_reading_ended_is_not_read_on`, `test_every_name_is_said_before_what_cordelia_says_for_itself`, `test_a_node_that_does_not_answer_after_the_change_is_asked_again`, `test_a_recovery_reads_the_change_that_was_not_picked_too`, `test_what_the_look_found_is_said_at_its_end`, `test_the_names_of_earlier_changes_are_told_apart` (14.14, 14.15).
