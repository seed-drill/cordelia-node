# Decision: what a relay keeps, and for how long

**Date**: 2026-12-22
**Status**: Proposed. For R1's gate of relays with a storage cap and a retention period (issue #38). The owner rules on section 4 before anything is built. Rules 1 to 5 are built today (section 1 shows where). Rule 6 is not.
**Cited as**: "decision 2026-12-22 (what a relay keeps), rule 2".
**Amends**: nothing, if it is accepted as recommended. It takes decision 2026-10-04 §2.3 to §2.5 and the messages record §7.1 as R1's policy, and states it in one place. Choice 2b would amend decision 2026-10-04 §2.5.

Words used throughout:

- **The figures** are what `cordelia stats --json` says on a relay: `items_stored` and `content_bytes_stored`.
- **Used.** A relay counts a channel as used when a connection proves its key and the proof holds, or shows an entry that the relay holds there (decision 2026-10-04 §2.5).
- **Counted** means as a relay counts entries against its caps: the content and 1,024 bytes (`entry_cost`).
- **A generation** is the set of a person's own channels under one person secret. A removal or a `renew` starts a new one (decision 2026-10-04 §7).
- **The messages record** is decision 2026-10-09. **The shared record** is decision 2026-10-10.
- Examples say laptop and desktop. Line numbers are of main at 511a866e.

---

## 0. Why

Issue #38 (1 October) asks that relays drop what they store after a retention period. They must not drop the newest revision of a key that members still need. The rule is to be stated in the whitepaper. R1's gate 9 asks for relays with a storage cap and a retention period.

On 19 December the relays' operator asked whether a relay ever lets go of an entry. In the relays' hourly figures, `items_stored` had never gone down since October. It rose at each clean break, on 13 November and 17 December. `content_bytes_stored` dipped a few hundred bytes at a time, with the count unchanged.

Decision 2026-10-04 came after #38 was written, and built most of an answer. Section 1 answers the operator's questions from the code. Section 2 proposes the policy for R1. Section 4 is for the owner.

## 1. The questions of 19 December, answered from the code

### 1.1 What `items_stored` counts

**Every row of the relay's table of entries.** Nothing is left out by kind.

- The figure is `COUNT(*)` and `SUM(length(content))` over `entries` (`crates/cordelia-storage/src/usage.rs:95-102`), through `snapshot_of_a_device` (`usage.rs:134-148`). `cordelia stats --json` prints them as `items_stored` and `content_bytes_stored` (`crates/cordelia-node/src/info_cmd.rs:154`, `175-178`). The metrics say the same (`crates/cordelia-api/src/handlers.rs:144-157`).
- So it counts each live text, each delete (until it is swept, rule 3), each message and each entry that clears one, and each head of a change entry. It counts every entry of a channel that nobody uses any more, until that channel goes (rule 1).
- **It does not count a version that was replaced.** The table's key is the channel, the slot, the author and the head (`crates/cordelia-storage/src/baseline.sql:623-638`). A newer revision from the same author in the same slot overwrites the row (`crates/cordelia-storage/src/entries.rs:108-124`: `ON CONFLICT ... DO UPDATE ... WHERE excluded.rev > entries.rev`).
- **The dips.** Each one is a row replaced by a smaller one, so the count stays the same. A delete's content is 256 bytes (the test at `crates/cordelia-crypto/src/entry.rs:1290`). Content is padded to a power of two from 256 bytes. So a file of 512 bytes that is deleted, or a file that shrinks to a smaller power of two, takes a few hundred bytes off.
- **13 November changed what the figure counts.** Up to `v0.2.0-alpha.19`, a relay's `stats` counted the table of the older kind of channel, `items` (alpha.19's `usage.rs`, `stored`, read by its `stats` for a relay). From `v0.2.0-alpha.20` (13 November) it counts `entries`, as a device does (decision 2026-11-10 (older kind), rule 3). So the series before and after 13 November are of two tables. The rise on that day says how many more entries there were than items, not what was added that day.
- **17 December added a generation.** At the update to `v0.2.0-alpha.24` each person ran `cordelia renew`, and each shared channel was reset once (README, "From `v0.2.0-alpha.23` or earlier"). Each of those makes new channels. The old ones stay until rule 1 drops them.

### 1.2 What a relay deletes

A relay deletes entries in five ways, and no other (`entries.rs:376`, `464`, `671`, and `crates/cordelia-storage/src/relay.rs:908`):

1. A newer revision from the same author replaces the old one in its row (above).
2. A change entry made after a head replaces that head (`relay.rs:1031-1036`, decision 2026-10-24 (removal), rule 14).
3. In a device's key channel, the first entry of its key removes every other author's entry (`relay.rs:901-926`, decision 2026-12-16 (post-quantum seals), rule 8).
4. Once an hour, each slot in which every entry is a delete that the relay has held for 90 days (`sweep_deletes`, `relay.rs:2004-2054`).
5. A whole channel: once an hour, where it is unused for 90 days (`sweep_unused`, `relay.rs:1925-1962`); where the sweep of deletes leaves nothing in it (`relay.rs:2035-2038`); and at a start, where the cap came down (`make_room`, `relay.rs:1133-1166`).

The hourly sweeps run from `crates/cordelia-node/src/p2p.rs:1340-1342` and `1373-1382`, through `crates/cordelia-node/src/relay_entries.rs:886-905` and `1027-1047`.

**(a) A message past its 30 days. Not deleted. It is overwritten in its slot, at the same size.**
- A device's messages go round a ring of 64 slots. Message k is at revision 2k, and the entry that clears it at 2k + 1, in the same slot (`crates/cordelia-crypto/src/message.rs:819-828`; the messages record §2.3).
- At its 30 days the sender writes the clearing, within the hour (`crates/cordelia-api/src/sender.rs:1102-1144`; for a shared channel, `crates/cordelia-api/src/shared_sender.rs:496-503`). The 65th message replaces the first.
- So the body goes, and the count and the bytes do not change. "A relay applies no rule of time to a message" (the messages record §7.1). A device has at most 68 entries in a person's messages channel, 208,896 bytes as counted (the shared record §6.1), and 65 in a shared channel, 214,016 bytes (§6.3).
- A sender that is off, or that has sync off, clears nothing. A channel that its devices left is cleared by nobody. Its entries go with the channel (rule 1).

**(b) The entries of a channel that every member has left, or dropped. Yes, the whole channel, 90 days after its last use.**
- `sweep_unused` drops each channel last used 90 days ago or longer (`relay.rs:1942-1962`; `ENTRY_CHANNEL_UNUSED_DAYS`, `crates/cordelia-core/src/protocol.rs:1738`).
- A use is a proof that holds for a channel the relay holds (`relay_entries.rs:1323-1327`), or a show of an entry it holds (`relay_entries.rs:1170-1173`, `1266-1269`), or a show that it takes an entry from (`relay.rs:1540`).
- **Nothing has gone yet, as designed.** Channels from their secrets first shipped in `v0.2.0-alpha.9`, on 8 October. So no channel at these relays can reach 90 days unused before 6 January 2027. The channels left on 17 December can go from about 17 March 2027.
- **Anyone who holds a channel's key can keep it.** They prove it. A member who did not move does so, and so does a removed device, for the generation it was in (decision 2026-10-04 §2.5, "What is not defended"; the shared record §7). A shared channel that one person dropped stays while its other members use it: `shared drop` tells nobody (`crates/cordelia-api/src/sharing/words.rs:295`).

**(c) The older versions of a memory file. A device's own older versions, yes, at once. Another device's last version, no.**
- A relay keeps the newest revision **for each author** in each slot (`entries.rs:8-12`; decision 2026-10-04 §2.4, rule 2). It never compares one author's entries with another's.
- So a file that the laptop wrote at revision 5, and the desktop at revision 6, is two entries. The laptop's stays for as long as the channel does.
- A slot where one device's delete stands beside another device's text stays whole, with the delete (decision 2026-09-30 §4.4).
- Local history (30 days) is on each device, not at a relay.

### 1.3 Is it by design, and what happens at the cap

**Yes, by design.** A relay keeps what a channel in use holds, for as long as it is used (decision 2026-10-04 §2.4 and §2.5). The figures could not go down before January, unless a cap came down. Nothing in them points to a fault.

**At the cap a relay refuses what would make it hold more. It drops nothing for a write.**
- In `taken` (`relay.rs:928-1097`), a write that would take the relay past its cap is refused before anything is stored: the first entry of a channel it does not hold, or an entry that makes a channel larger (`relay.rs:994-996`). One that would take a channel past 16 MiB is refused too (`relay.rs:1005-1007`).
- A newer revision that is no larger is always taken. So the change entry, each message and each clearing still go through at the cap.
- The device keeps what was refused, and sends it again later (`crates/cordelia-api/src/at_relays.rs:1297-1299`). `cordelia devices` says which channel it was (decision 2026-10-19).
- The relay counts each refusal, in `cordelia_entries_refused_total` with `answer="refused_for_room"` (`crates/cordelia-core/src/load.rs:902-914`, served at `handlers.rs:87`). **It logs no line for a refusal.**
- **"over the storage cap" is no line of the code.** The nearest is "over the cap: dropped the channel this relay has held for the shortest time" (`relay.rs:1157-1161`). `make_room` logs it only at a start where the cap came down (`p2p.rs:763-766`, `relay_entries.rs:873-881`). So a check that watches the log for that line sees nothing when a relay fills. Rule 6 is for this.

## 2. The rules

The simplest robust policy is the one that is built, stated as one policy, with one gap filled (rule 6). A relay cannot read an entry. It can only go by what it sees: the channel, the slot, the author, the revision, whether it is a delete, the size, and when someone with the key last asked. So it keeps by the channel, and it judges a channel only by use.

**Rule 1. A relay keeps a channel while it is used, and drops it whole 90 days after its last use.** This is R1's retention period (`ENTRY_CHANNEL_UNUSED_DAYS`). It is built (section 1.2 (b)).
- **Why.** Each device proves every channel of its person's once a day (`CHANNEL_PROOF_AGAIN_SECS`), and each shared channel it holds, and shows its change entry on every pass. So a person's channels stay while any one of their devices is on. A device that was off for weeks catches up from them. 90 days is a season: a laptop in a drawer, a long holiday. It is as long as a delete is kept (rule 3), and it is the term of a recovery: the phrase finds what the relays hold for 90 days after the last device was on (decision 2026-10-04 §9).
- **It is robust between relays.** Two relays that work together tell each other when a channel was last used. Neither takes from the other a channel that is unused by that time (`relay.rs:1932-1939`, `relay_entries.rs:1697-1702`). So a dead channel does not pass back and forth.
- **Its cost.** Old channels are dead weight for 90 days after their last use. These are each generation a person left, each shared channel after a reset, and each channel that everyone dropped. Anyone who holds a channel's key can keep it longer, by proving it (section 1.2 (b)). Such a channel cannot grow past 16 MiB, and the relay's cap bounds them all. A person whose devices are all off for more than 90 days finds nothing at the relays. Each device still holds its own copy, and sends it again when it comes back. Only a recovery by the phrase alone loses it.

**Rule 2. In a channel that is used, a relay drops nothing for its age.** It keeps the newest entry of each author in each slot, and up to eight heads in a slot of change entries (`MAX_CHANGE_HEADS`). It is built.
- **Why.** A relay cannot tell which entries a member still needs. A new device, a recovery and a device that was off for weeks each need the newest version of every file. A memory file written once in October, and read every day since, was never written again. An age limit would drop it from every relay. A reader decides which entry of a slot is current, by who counts (decision 2026-10-04 §4.4). A relay has no list of who counts. So it keeps each author's newest, and no author can push out what another wrote.
- **Its cost.** A file that two devices wrote is two entries, until the channel goes. A slot with one device's delete beside another's text stays. So a channel holds at most one entry for each device and each file that it ever had, within its 16 MiB. It does not grow with edits.

**Rule 3. A delete goes 90 days after the relay stored it, with its slot.** A slot goes only where every author's entry in it is such a delete (`KEYED_TOMBSTONE_RETENTION_DAYS`). It is built.
- **Why.** A device that comes back within 90 days learns of the delete. The slot goes whole, so no older text of another author comes back.
- **Its cost.** A device that was away for longer can bring a deleted file back with a stale edit (decision 2026-09-30 §4.4).

**Rule 4. A message is cleared by its sender, in its slot. A relay applies no rule of time to it.** It is built (the messages record §2.3 and §7.1).
- **Why.** Each device writes in a fixed ring, at one size. So what a device writes in a messages channel never grows, and a relay needs no rule of its own. A time in clear would tell a relay when each message was written, and a relay that did not follow the rule would keep the body anyway (§7.1, the alternative turned down).
- **Its cost.** A sealed body stays at the relays while its sender is off or has sync off. A channel that its devices left is cleared by nobody, and goes by rule 1. The clearings stay until the ring comes round, so the figures do not fall when messages expire.

**Rule 5. At its cap a relay refuses what would make it hold more, and drops nothing for a write.** A relay whose cap came down drops its newest channels first, when it starts. It is built (decision 2026-10-04 §2.5).
- **Why.** Anyone can make a channel at no cost. A relay that made room by dropping would let them push out what was there. Refusing growth keeps every existing channel working: a newer revision that is no larger is always taken. Decision 2026-10-04 §2.5 chose this over the direction of 3 October ("a full relay trims its biggest channels first, and the people it is for last"). A relay has no list of people.
- **Its cost.** A full relay takes no new file, name, device, renew or reset. The device keeps what was refused, and syncs through its other relay if that one has room. An open relay can be filled by one address in hours (threat model, T3). The operator then raises the cap.

**Rule 6. A relay tells its operator when it refuses an entry for room.** Not built.
- The first entry that a relay refuses for room logs a warning at once. After that it logs at most one in each `RELAY_NO_ROOM_WARN_INTERVAL_SECS` (an hour). Each warning says how many entries it refused for room since the one before, what it holds, and its cap. It reads the counter that exists (`load.rs:902-914`): each entry refused for room in an answer to a push or a show, from a device or from a relay it works with.
- `deploy/relay/README.md` names the line, and the other lines an operator watches: the three reasons of "dropped channels of entries" (`relay_entries.rs:1052-1062`: unused, to be within the cap, nothing left once its old deletes went) and "swept the deletes that this relay has held for 90 days" (`relay_entries.rs:1038-1043`).
- **Why.** Today a relay at its cap says nothing in its log. A check that reads the log sees nothing.
- **Its cost.** One line an hour at most, and one constant. It is built with issue #105 (a relay an operator can watch), or after it, so that two branches do not change the same lines.

## 3. What a relay holds for a person, and how it grows

**It grows with people, files and devices. It does not grow with time or with edits.** An edit replaces its author's entry (rule 2). Messages go round a fixed ring (rule 4). Old channels go after 90 days (rule 1). So for a person in steady use, what a relay holds rises to a level, and then grows only as their memory gains files.

What one person costs at one relay, as counted. Two relays that work together each hold all of it.

| What | For each | As counted |
|---|---|---|
| The phrase's channel: the change entry, with room for a second head | person | 130 KiB |
| The personal channel: a word for each name, the `kem/` entry, the lists of shared channels | device | 1.25 KiB a name, 3 KiB, and a few KiB (at most 65 KiB) |
| The key channel | device | 3 KiB |
| Memory: each file, for each device that wrote it | file and device | its size, rounded up to a power of two, and 1 KiB. A typical memory file is about 6 KiB |
| Messages between the person's own agents | device | up to 204 KiB (208,896 bytes), full after its first 64 messages |
| A shared channel | device and channel | up to 209 KiB (214,016 bytes) |

**An example.** Two devices, five names, 60 memory files in all, each file written by one or two devices. Messages are in use, and there is one shared channel. That is about 130 + 25 + 6 + 540 + 408 + 418 KiB, near **1.5 MiB**. Without messages it is about 0.7 MiB.

**Growth for each month,** once the rings are full: the new memory files, about 6 KiB each for each device that writes them. At 5 to 15 new files a month, that is **about 0.1 MiB a person a month.** In the first month or two the rings fill, up to 0.4 MiB for each device. Each renew or removal leaves the person's old generation at the relays for 90 days: about 1.1 MiB for the example. A shared reset leaves the old shared channel, up to 0.4 MiB, for 90 days.

**What 1 GiB holds,** at that example: about 700 people, or about 350 where each also has a generation left in its 90 days.

**The demand model's storage table** (`docs/specs/demand-model.md` §2.3) assumed that a relay keeps every write. Under the store's rule a write replaces its author's entry. So that table is far above what a relay holds now, and is marked so (section 7).

## 4. For the owner

**Choice 1. What is R1's retention period?**
- **1a (recommended). A channel goes 90 days after its last use, and nothing in a used channel goes for its age.** Rules 1 and 2, as built. Its cost: old channels are dead weight for 90 days.
- **1b. The same, at 30 days,** the figure in #38. Old channels go 60 days sooner. Its cost: a person whose devices are all off for a month finds nothing at the relays, and a recovery by the phrase alone finds nothing once no device was on for 30 days. A device of a person whose other devices are on loses nothing.
- **1c. An age limit on entries, in a used channel too,** as #38 reads. Not recommended. A memory file that was not written within the limit goes from every relay. A new device, a recovery, and a device back from weeks off would not find it. Its writer still holds it. But a device sends again only a channel that a relay holds nothing of (threat model, T3), so the file would not come back by itself.

**Choice 2. What does a full relay do?**
- **2a (recommended). It refuses what would make it hold more, and drops nothing.** Rule 5, as built.
- **2b. It trims its biggest channels first,** the direction of 3 October. Its cost: whoever fills a relay with many small channels pushes out the largest, and those are people's personal channels and busy shared channels. "The people it is for last" needs a list of people at a relay, which it does not have.

**Choice 3. The old channels that someone still proves.**
- **3a (recommended). A stated limit for R1.** A channel stays while anyone with its key proves it. Its room is bounded by 16 MiB, and all of them by the cap.
- **3b. A signed close, before R1.** A device that leaves a generation, or makes a channel anew, writes an entry that closes the old channel, and a relay drops a closed channel after some days. It is a new kind of entry and a new rule at every relay. A member who is behind still needs the old channel for the offer to move, so the close must wait, as the 90 days do now. Any holder of a channel's key could sign a close: in a shared channel, one member could end it for the others. And anyone can still make new channels and keep them, so it frees room only from old channels.

## 5. Not done

- **No age limit on entries in a used channel** (rule 2, choice 1c).
- **No signed close of a channel** (choice 3b). After R1, if old channels are seen to cost.
- **No trimming at the cap** (choice 2b).
- **No list at a relay of the people it is for.** A relay knows keys, not people (decision 2026-10-04 §2.4, rule 1). It belongs with how relays are paid for, after R1 (`docs/vision.md`).
- **No expiry signed by an entry's writer, and no time in clear.** The messages record §7.1 turned it down. A relay that does not follow it keeps the entry anyway.
- **No warning before the cap.** The hourly `Storage:` figure gives it. An operator can alarm at a share of the cap.
- **No shrinking of the database file.** The figures fall when entries go. The file keeps its size, and SQLite uses its free pages again (`deploy/relay/README.md`, "What is counted").
- **No change to what a device sends again.** A device that proves a channel to a relay that holds nothing of it sends what it holds, as now.

## 6. Constants

**Added to `protocol.rs`, with its reason in `parameter-rationale.md`:**

- `RELAY_NO_ROOM_WARN_INTERVAL_SECS = 3600`. How often, at most, a relay logs that it refused entries for room (rule 6). *Rationale:* an operator's check reads the log once an hour. One line an hour says the relay is full and how fast it refuses, and a relay that refuses every push of every device still writes one line. Derived: `ENTRY_CHANNEL_SWEEP_INTERVAL_SECS`.

**Changed in `parameter-rationale.md`, not in value:**

- `ENTRY_CHANNEL_UNUSED_DAYS = 90`: "Chosen with that; no measurement behind it yet" becomes its reason as R1's retention period. It is a season, so that a device that was off catches up, and the phrase finds what the relays hold for a season after the last device was on. It is as long as a delete is held. It is 90 proofs at one a day (`CHANNEL_PROOF_AGAIN_SECS`).

**Under choice 1b:** `ENTRY_CHANNEL_UNUSED_DAYS = 30`, with its rationale, the whitepaper's §3.7 and its table, and the relay guide. `CHANNEL_PROOF_AGAIN_SECS` stays below it (`protocol.rs:4468` checks it). **Under 2b or 3b:** constants of their own, in a record of their own.

## 7. The whitepaper and the other documents

#38 asks that the rule be stated in the whitepaper. Under 1a, 2a and 3a:

- **WHITEPAPER.md §3.4,** the item "A relay is a cache with a cap" (`WHITEPAPER.md:278-285`), says the rule in this order:
  - A relay keeps a channel while anyone uses it, and drops it whole 90 days after its last use. A use is a proof of its key, or a show of an entry it holds.
  - In a channel that is used it drops nothing for its age. It keeps the newest entry of each author in each slot, so a device that was off, a new device and a recovery find every file.
  - A slot in which every entry is a delete goes 90 days after the relay stored it.
  - A message's sender clears it in its slot after 30 days, so a relay applies no rule of time to it.
  - At its cap a relay takes no new channel and refuses a write that makes it hold more. It drops nothing for a write.
  - So what a relay holds grows with people, files and devices, and not with time.
- **WHITEPAPER.md, the table of parameters** (`WHITEPAPER.md:700`): the row reads "A relay keeps a channel after its last use", 90 days.
- **`deploy/relay/README.md`** ("Storage", "What is counted", "At a cap"): what the figures count (section 1.1), that they fall only when a channel or an old delete goes, and the lines to watch (rule 6).
- **`docs/specs/parameter-rationale.md`:** section 6.
- **`docs/specs/demand-model.md` §2.3:** a note that a relay keeps one entry for each author in each slot, so it holds by files and devices and not by writes, pointing to section 3 here.
- **`docs/as-built/network.md`** ("What a relay keeps"): one line for rule 6, once it is built.

## 8. Tests

**What holds rules 1 to 5 now:**
- Rule 1: `test_a_channel_unused_for_90_days_goes_and_one_shown_yesterday_does_not` and `test_a_channel_that_is_told_of_is_unused_by_the_rule_of_the_sweep` (`relay.rs`); `what_a_listed_relay_tells_of_a_channel_is_kept_and_an_unused_one_is_not_taken` and `a_relay_makes_room_when_it_starts_and_sweeps_what_nobody_uses` (`relay_entries.rs`).
- Rule 2: `test_the_store_keeps_the_newest_revision_for_each_author_in_each_slot` (`entries.rs`); `a_relay_keeps_every_head_by_the_lineages` (`relay.rs`).
- Rule 3: `test_a_slot_goes_only_where_every_authors_entry_is_an_old_delete` (`relay.rs`).
- Rule 4: `a_sender_clears_its_messages_after_thirty_days` (`sender.rs`): the clearing is in the message's slot, one revision on, at the same size.
- Rule 5: `test_a_relay_at_its_cap_takes_a_newer_revision_of_an_entry_it_holds_and_no_new_channel` and `test_a_relay_over_its_cap_drops_the_newest_channel` (`relay.rs`); `a_relay_whose_cap_came_down_drops_its_newest_channels_when_it_starts` (`relay_entries_e2e.rs`).

**New, for rule 6:**
- The rule of when to warn, as a function of the last warning's time, the time now and the count since. The first refusal warns. A second within the hour does not. The first after the hour warns, with the count of both.
- A real-process test (`relay_entries_e2e.rs`): a relay with a cap of a few entries refuses a push for room, and its log holds the warning once, with the count. A relay that refused nothing holds no such line.

**To check in the build, found by reading and not yet by a test:** a used channel that holds only deletes, at two relays that work together. Where one relay sweeps it before the other, it drops the channel and pulls it again from the other, as a channel in use. The deletes then start their 90 days again there, and may go back and forth. The cost is a few small entries. A test settles whether it happens. If it does, a fix or a stated limit goes into this record before it is accepted.

## 9. Slices

1. **The documents** (section 7), this record's Status, and its line in `CLAUDE.md`'s list of records, once the owner has ruled. No code.
2. **Rule 6,** with its constant, its two tests and the guide's lines. With issue #105, or after it.

With both, #38 is met: the rule is in the whitepaper, and an operator sees the cap.
