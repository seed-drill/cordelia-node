# Decision: what a relay keeps, and for how long

**Date**: 2026-12-22
**Status**: Accepted. The owner ruled on 23 December 2026: choices 1a, 2a and 3a (section 4). It is R1's policy for relays with a storage cap and a retention period (issue #38). Rules 1 to 6 are built. Rules 1 to 5 were built before this record (section 1 shows where). Rule 6, and the change to rule 3 between relays (rule 3, "Between relays"), are built with it. Section 2.1 was amended on 23 December 2026, with decision 2026-10-04 §2.3 ("What a sweep keeps").
**Cited as**: "decision 2026-12-22 (what a relay keeps), rule 2".
**Amends**: nothing. It takes decision 2026-10-04 §2.3 to §2.5 and the messages record §7.1 as R1's policy, and states it in one place.

**Amended by** [decision 2026-12-23 (forgetting)](2026-12-23-what-a-device-forgets.md), rule 1: the 90 days of rules 1 and 3 go by a time that another node agreed to, on a relay and on a device, and never by one clock alone.

Words used throughout:

- **The figures** are what `cordelia stats --json` says on a relay: `items_stored` and `content_bytes_stored`.
- **Used.** A relay counts a channel as used when a connection proves its key and the proof holds, or shows an entry that the relay holds there (decision 2026-10-04 §2.5).
- **Counted** means as a relay counts entries against its caps: the content and 1,024 bytes (`entry_cost`).
- **A generation** is the set of a person's own channels under one person secret. A removal or a `renew` starts a new one (decision 2026-10-04 §7).
- **The messages record** is decision 2026-10-09. **The shared record** is decision 2026-10-10.
- Examples say laptop and desktop. Line numbers are of main at 178576c1, with the changes of the pull request that accepted this record (#401).

---

## 0. Why

Issue #38 (1 October) asks that relays drop what they store after a retention period. They must not drop the newest revision of a key that members still need. The rule is to be stated in the whitepaper. R1's gate 9 asks for relays with a storage cap and a retention period.

On 19 December the relays' operator asked whether a relay ever lets go of an entry. In the relays' hourly figures, `items_stored` had never gone down since October. It rose at each clean break, on 13 November and 17 December. `content_bytes_stored` dipped a few hundred bytes at a time, with the count unchanged.

Decision 2026-10-04 came after #38 was written, and built most of an answer. Section 1 answers the operator's questions from the code. Section 2 gives the policy for R1. Section 4 gives the owner's ruling.

## 1. The questions of 19 December, answered from the code

### 1.1 What `items_stored` counts

**Every row of the relay's table of entries.** Nothing is left out by kind.

- The figure is `COUNT(*)` and `SUM(length(content))` over `entries` (`stored_of_own`, `crates/cordelia-storage/src/usage.rs:117-124`), through `snapshot_of_a_device` (`usage.rs:156-174`). `cordelia stats --json` prints them as `items_stored` and `content_bytes_stored` (`crates/cordelia-node/src/info_cmd.rs:155`, `177-178`). The metrics say the same (`crates/cordelia-api/src/handlers.rs:166-194`).
- So it counts each live text, each delete (until it is swept, rule 3), each message and each entry that clears one, and each head of a change entry. It counts every entry of a channel that nobody uses any more, until that channel goes (rule 1).
- **The dips.** Each one is a row replaced by a smaller one, so the count stays the same. A delete's content is 256 bytes (the test at `crates/cordelia-crypto/src/entry.rs:1290`). Content is padded to a power of two from 256 bytes. So a file of 512 bytes that is deleted, or a file that shrinks to a smaller power of two, takes a few hundred bytes off.
- **13 November changed what the figure counts.** Up to `v0.2.0-alpha.19`, a relay's `stats` counted the table of the older kind of channel, `items` (alpha.19's `usage.rs`, `stored`, read by its `stats` for a relay). From `v0.2.0-alpha.20` (13 November) it counts `entries`, as a device does (decision 2026-11-10 (older kind), rule 3). So the series before and after 13 November are of two tables. The rise on that day says how many more entries there were than items, not what was added that day.
- **17 December added a generation.** At the update to `v0.2.0-alpha.24` each person ran `cordelia renew`, and each shared channel was reset once (README, "From `v0.2.0-alpha.23` or earlier"). Each of those makes new channels. The old ones stay until rule 1 drops them.

### 1.2 What a relay deletes

A relay deletes entries in five ways, and no other (`crates/cordelia-storage/src/entries.rs:376`, `464`, `671`, and `crates/cordelia-storage/src/relay.rs:908`):

1. A newer revision from the same author replaces the old one in its row (above).
2. A change entry made after a head replaces that head (`relay.rs:1031-1036`, decision 2026-10-24 (removal), rule 14).
3. In a device's key channel, the first entry of its key removes every other author's entry (`relay.rs:901-926`, decision 2026-12-16 (post-quantum seals), rule 8).
4. Once an hour, each slot in which every entry is a delete that the relay has held for 90 days (`sweep_deletes`, `relay.rs:2004-2054`).
5. A whole channel: once an hour, where it is unused for 90 days (`sweep_unused`, `relay.rs:1925-1962`); where the sweep of deletes leaves nothing in it (`relay.rs:2035-2038`); and at a start, where the cap came down (`make_room`, `relay.rs:1133-1166`).

The hourly sweeps run from `crates/cordelia-node/src/p2p.rs:1342-1343` and `1375-1383`, through `crates/cordelia-node/src/relay_entries.rs:921-941` and `1057-1089`.

**(a) A message past its 30 days. Not deleted. It is overwritten in its slot, at the same size.**
- A device's messages go round a ring of 64 slots. Message k is at revision 2k, and the entry that clears it at 2k + 1, in the same slot (`crates/cordelia-crypto/src/message.rs:819-828`; the messages record §2.3).
- At its 30 days the sender writes the clearing, within the hour (`crates/cordelia-api/src/sender.rs:1102-1144`; for a shared channel, `crates/cordelia-api/src/shared_sender.rs:496-503`). The 65th message replaces the first.
- So the body goes, and the count and the bytes do not change. "A relay applies no rule of time to a message" (the messages record §7.1). A device has at most 68 entries in a person's messages channel, 208,896 bytes as counted (the shared record §6.1), and 65 in a shared channel, 214,016 bytes (§6.3).
- A sender that is off, or that has sync off, clears nothing. A channel that its devices left is cleared by nobody. Its entries go with the channel (rule 1).

**(b) The entries of a channel that every member has left, or dropped. Yes, the whole channel, 90 days after its last use.**
- `sweep_unused` drops each channel last used 90 days ago or longer (`relay.rs:1942-1962`; `ENTRY_CHANNEL_UNUSED_DAYS`, `crates/cordelia-core/src/protocol.rs:1771`).
- A use is a proof that holds for a channel the relay holds (`relay_entries.rs:1385-1387`), or a show of an entry it holds (`relay_entries.rs:1227-1231`, `1326-1329`), or a show that it takes an entry from (`relay.rs:1540`).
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
- The device keeps what was refused, and sends it again later (`crates/cordelia-api/src/at_relays.rs:1319-1321`). `cordelia devices` says which channel it was (decision 2026-10-19).
- The relay counts each refusal, in `cordelia_entries_refused_total` with `answer="refused_for_room"` (`crates/cordelia-core/src/load.rs:936-948`, served at `handlers.rs:87` and on the metrics listener, `handlers.rs:105-117`). **Until rule 6, it logged no line for a refusal.**
- **"over the storage cap" is no line of the code.** The nearest is "over the cap: dropped the channel this relay has held for the shortest time" (`relay.rs:1157-1161`). `make_room` logs it only at a start where the cap came down (`p2p.rs:764-766`, `relay_entries.rs:908-915`). So a check that watched the log for that line saw nothing when a relay filled. Rule 6 is for this.

## 2. The rules

The simplest robust policy is the one that was built, stated as one policy, with one gap filled (rule 6). A relay cannot read an entry. It can only go by what it sees: the channel, the slot, the author, the revision, whether it is a delete, the size, and when someone with the key last asked. So it keeps by the channel, and it judges a channel only by use.

**Rule 1. A relay keeps a channel while it is used, and drops it whole 90 days after its last use.** This is R1's retention period (`ENTRY_CHANNEL_UNUSED_DAYS`). It is built (section 1.2 (b)).
- **Why.** Each device proves every channel of its person's once a day (`CHANNEL_PROOF_AGAIN_SECS`), and each shared channel it holds, and shows its change entry on every pass. So a person's channels stay while any one of their devices is on. A device that was off for weeks gets from them what changed (section 2.1). 90 days is a season: a laptop in a drawer, a long holiday. It is as long as a delete is kept (rule 3), and it is the term of a recovery: the phrase finds what the relays hold for 90 days after the last device was on (decision 2026-10-04 §9).
- **It is robust between relays.** Two relays that work together tell each other when a channel was last used. Neither takes from the other a channel that is unused by that time (`relay.rs:1932-1939`, `relay_entries.rs:1763-1767`). So a dead channel does not pass back and forth.
- **Its cost.** Old channels are dead weight for 90 days after their last use. These are each generation a person left, each shared channel after a reset, and each channel that everyone dropped. Anyone who holds a channel's key can keep it longer, by proving it (section 1.2 (b)). Such a channel cannot grow past 16 MiB, and the relay's cap bounds them all. A person whose devices are all off for more than 90 days finds nothing at the relays. Each device still holds its own copy, and sends it again when it comes back. Only a recovery by the phrase alone loses it (section 2.1).

**Rule 2. In a channel that is used, a relay drops nothing for its age, except old deletes (rule 3).** It keeps the newest entry of each author in each slot, and up to eight heads in a slot of change entries (`MAX_CHANGE_HEADS`). It is built.
- **Why.** A relay cannot tell which entries a member still needs. A new device, a recovery and a device that was off for weeks each need the newest version of every file. A memory file written once in October, and read every day since, was never written again. An age limit would drop it from every relay. A reader decides which entry of a slot is current, by who counts (decision 2026-10-04 §4.4). A relay has no list of who counts. So it keeps each author's newest, and no author can push out what another wrote.
- **Its cost.** A file that two devices wrote is two entries, until the channel goes. A slot with one device's delete beside another's text stays. So a channel holds at most one entry for each device and each file that it ever had, within its 16 MiB. It does not grow with edits.

**Rule 3. A delete goes 90 days after the relay stored it, with its slot.** A slot goes only where every author's entry in it is such a delete (`KEYED_TOMBSTONE_RETENTION_DAYS`). It is built.
- **Why.** A device that comes back within 90 days learns of the delete. The slot goes whole, so no older text of another author comes back.
- **Between relays.** A test in the build found that a used channel holding only deletes went back and forth between two relays that work together (`a_channel_of_old_deletes_goes_from_two_relays_and_does_not_come_back`, section 8). The relay that stored the deletes first swept them at their 90 days, and the channel went there with its places at the other relay. Its next pull then took the channel again from the other relay, which had stored the deletes later and held them still. Stored again, they started their 90 days again. Each relay would do so in turn while the channel was used. **A relay now keeps its places in a channel that the sweep of deletes empties** (`relay_entries.rs:1058-1098`). So it pulls only what the other relay stores after them, and the deletes go from both. A channel dropped as unused, or for the cap, has its places forgotten as before, so it is pulled from the start if it is taken again.
- **From a device.** The review found the same between a relay and a device (`a_device_does_not_send_back_the_old_deletes_of_a_channel_that_went_from_a_relay`, section 8). A device that holds the channel proves it, is told that the relay holds nothing of it, and sends all it holds. A device sweeps its deletes once a day (`DEVICE_DELETE_SWEEP_INTERVAL_SECS`), and a relay each hour. So the device still held the old deletes, and sent them back for 90 days more. **A device now sweeps its old deletes before it sends a relay a channel again** (`crates/cordelia-api/src/at_relays.rs:735-754`). It does so where a proof is answered no, and where a pull says that the relay holds the channel no more. It is the sweep that it makes each day, made sooner: the same deletes go, and no others. One of its own that no relay was sent stays, and is sent (decision 2026-10-04 §2.3).
- **Its cost.** A device that was away for longer can bring a deleted file back with a stale edit (decision 2026-09-30 §4.4, section 2.1). Between relays: places are kept in memory, so a relay that restarts between the two sweeps takes the deletes back once, for 90 days more. A channel that a relay takes again after such a drop lacks the old deletes that the other relay still holds: they had their 90 days there. From a device: a delete that it stored after the relay did, as one that it pulled from there, is not 90 days old on the device yet, and nor is one that it keeps for a folder that has not taken it (decision 2026-10-04 §2.3). Such a delete is sent back, and stays at the relay once more for 90 days. Then it goes, since the device has swept it by then.

**Rule 4. A message is cleared by its sender, in its slot. A relay applies no rule of time to it.** It is built (the messages record §2.3 and §7.1).
- **Why.** Each device writes in a fixed ring, at one size. So what a device writes in a messages channel never grows, and a relay needs no rule of its own. A time in clear would tell a relay when each message was written, and a relay that did not follow the rule would keep the body anyway (§7.1, the alternative turned down).
- **Its cost.** A sealed body stays at the relays while its sender is off or has sync off. A channel that its devices left is cleared by nobody, and goes by rule 1. The clearings stay until the ring comes round, so the figures do not fall when messages expire.

**Rule 5. At its cap a relay refuses what would make it hold more, and drops nothing for a write.** A relay whose cap came down drops its newest channels first, when it starts. It is built (decision 2026-10-04 §2.5).
- **Why.** Anyone can make a channel at no cost. A relay that made room by dropping would let them push out what was there. Refusing growth keeps every existing channel working: a newer revision that is no larger is always taken. Decision 2026-10-04 §2.5 chose this over the direction of 3 October ("a full relay trims its biggest channels first, and the people it is for last"). A relay has no list of people.
- **Its cost.** A full relay takes no new file, name, device, renew or reset. The device keeps what was refused, and syncs through its other relay if that one has room. An open relay can be filled by one address in hours (threat model, T3). The operator then raises the cap.

**Rule 6. A relay tells its operator when it refuses an entry at its cap.** It is built.
- The first entry that a relay refuses because it would hold more than its cap logs a warning at once, at `WARN`: "refused entries for room: this relay is at its cap", with the fields `refused` and `max_storage_bytes`. After that it logs at most one in each `RELAY_NO_ROOM_WARN_INTERVAL_SECS` (an hour), at the next such refusal after the hour. Each line counts the entries refused since the line before (`relay_entries.rs:622-651`, `2295-2316`). The hour is on the relay's monotonic clock, so a clock set back or forward moves no line.
- It counts each entry that the store refuses because the relay would hold more than its cap (`Refused::NoRoom`). Such an entry is pushed or shown by a device, passed on by a relay it works with, or pulled from one (`relay_entries.rs:1253-1255`, `1569-1573`). **It does not read the counter.** The counter's `refused_for_room` is the answer on the wire. The wire says "no room" also for an entry that would take its channel past 16 MiB, and for one that is not of the key channel it is sent to (`crates/cordelia-network/src/messages.rs:966-976`). Neither says that the relay is full, and anyone can send the second.
- What the relay holds is not in the line: reading it takes the store's lock. The hourly `Storage:` figure and `cordelia stats` give it.
- `deploy/relay/README.md` ("The lines to watch") names the line, and the other lines an operator watches: the three reasons of "dropped channels of entries" (`relay_entries.rs:1100-1119`: unused, to be within the cap, nothing left once its old deletes went), "over the cap: dropped the channel this relay has held for the shortest time", and "swept the deletes that this relay has held for 90 days" (`relay_entries.rs:1088-1092`).
- **Why.** Before, a relay at its cap said nothing in its log. A check that reads the log saw nothing.
- **Its cost.** One line an hour at most, one constant, and a small lock taken at each refusal at the cap. The count since the last line waits for the next refusal. So a relay that stops refusing does not log its last count. The counter has it.

### 2.1 A device that is off for a long time

The owner asked what happens to a device that is used rarely and is off for a long time. Each statement here is checked against the code. Section 8 names its tests. The first two exceptions hold for files deleted after every device of the person's runs a version that keeps what it swept (decision 2026-10-04 §2.3, "What a sweep keeps"). A device that swept a delete on a version before that holds no row of it, even once it is updated, and the two differ there, as they say.

- **While any other device of the person's is on, the device keeps the files it has, and gets what changed.** Each device proves, once a day on each connection, the personal channel, each name it holds, and the messages channel where sync is on (`crates/cordelia-api/src/at_relays.rs:373`, `crates/cordelia-node/src/device_entries.rs:3302`). It proves as well each name that the personal channel lists and that it does not hold (`device_entries.rs:3499`). It shows its change entry on every pass. So the relays keep every channel of the person's. There are three exceptions, below: a file deleted, a file deleted and made again, and a message.
- **A file deleted more than 90 days before a device comes back can come back from it.** The delete went from the relays and from every device after 90 days (rule 3). So the device never hears of it, and keeps the file. The file comes back to the others at an edit there (decision 2026-09-30 §4.4). It comes back with no edit at the next renew or removal too: that device carries its text into the new channels (decision 2026-10-04 §7.3).
  - Where that device sends all it holds again, the others refuse the old text. A device that swept the delete keeps its revision, and the old text is below it (decision 2026-10-04 §2.3, "What a sweep keeps"). A relay holds no such row: it takes the old text, and so does a new device or a recovery that reads it there. A device added since carries it into the new channels at the next renew or removal, and it is back on every device then (decision 2026-10-04 §2.3, what it does not cover). A device that swept the delete on a version before that holds no row, and takes the old text back too.
  - A file that the device wrote itself is deleted there, where nothing has changed since. Its own entry stays at the relays beside the delete, so the slot is not swept (rule 2).
  - After a renew or a removal, that holds no more. A device that applies a statement carries each file's version into the new channels as its own entry, the delete too (decision 2026-10-04 §7.3). So the new channel holds no entry of the device that was off beside the delete, and the delete is swept there. That device, back, never saw the delete, and carries its text (§7.3 says so).
- **A file that the device itself deleted while it was away is deleted on the others once it is back,** however long that was. It sweeps none of its own deletes before some relay was sent it (decision 2026-10-04 §2.3, "A device's own delete goes from it only once some relay was sent it").
- **A file deleted, and made again under its old name once its delete was swept, reaches the device that was off,** but for two cases. The device that swept the delete kept its revision, and the new text starts above it (decision 2026-10-04 §2.3, "What a sweep keeps"). The device that was off still holds the old text, at revision 3 say, below the new one. So it takes the new text. Its folder keeps the old text beside the file as a conflict copy, and that copy goes to every device.
  - **Two cases go the other way.** In each the old text takes the name on every device, and the new text is kept as the conflict copy, as the code before this did (`crates/cordelia-sync/src/plan.rs`).
    - **A renew or a removal in between.** The new text starts at revision 1 in the new channels, and the device that was off carries its old text into them.
    - **The file made again on a device added since the sweep.** That device holds no row, and its text is below the old one. The device that was off keeps the old text, and carries it into the new channels at the next renew or removal.
  - Where the device that made the file again swept the delete on a version before that, the new text starts again at revision 1 (decision 2026-10-04 §2.3, "Its limits"). The device that was off refuses it, as its store keeps the newest revision of each author. And where it sends all it holds again, it can put the old text back on the others.
- **A message is shown for 30 days from when it was sent, or less.** Its shown time is the earlier of when it was sent and when the device first held it (`crates/cordelia-storage/src/messages.rs:500-502`). So a device that comes back later does not show it. Its sender clears it at 30 days (rule 4). A sender writes in a ring of 64 slots (`AGENT_MESSAGE_RING`), so its 65th message takes the place of its first. A message goes sooner where its sender sends 64 more within the 30 days. **A device with sync off proves, pulls and pushes nothing of the messages channel** (`at_relays.rs:365-367`). It gets no messages, and it keeps nothing of that channel at the relays: the messages channel stays while a device with sync on is on.
- **If every device of the person's is off for more than 90 days, the relays drop the person's channels** (rule 1). Each device still holds its own copy. The first one back proves each channel, is answered that the relay holds nothing of it, and sends what it holds, less the deletes it has held for 90 days (rule 3). It shows its change entry, which the relay takes. A name that only another device held comes back with that device.
- **Only a recovery by the phrase alone, with no device, then finds nothing** (decision 2026-10-04 §9, whitepaper §3.7).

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

## 4. The ruling

The owner ruled on 23 December 2026.

**Decided:**
- **1a. R1's retention period:** a channel goes 90 days after its last use, and nothing in a used channel goes for its age, except old deletes. Rules 1 and 2. Its cost: old channels are dead weight for 90 days.
- **2a. A full relay** refuses what would make it hold more, and drops nothing. Rule 5.
- **3a. The old channels that someone still proves** are a stated limit for R1. A channel stays while anyone with its key proves it. Its room is bounded by 16 MiB, and all of them by the cap.

**Set aside:**
- **1b. The same, at 30 days,** the figure in #38. Old channels would go 60 days sooner. But a person whose devices are all off for a month would find nothing at the relays, and a recovery by the phrase alone would find nothing once no device was on for 30 days.
- **1c. An age limit on entries, in a used channel too,** as #38 reads. A memory file that was not written within the limit would go from every relay. A new device, a recovery, and a device back from weeks off would not find it. Its writer still holds it. But a device sends again only a channel that a relay holds nothing of (threat model, T3), so the file would not come back by itself.
- **2b. A full relay trims its biggest channels first,** the direction of 3 October. Whoever fills a relay with many small channels would push out the largest, and those are people's personal channels and busy shared channels. "The people it is for last" needs a list of people at a relay, which it does not have.
- **3b. A signed close, before R1.** A device that leaves a generation, or makes a channel anew, would write an entry that closes the old channel, and a relay would drop a closed channel after some days. It is a new kind of entry and a new rule at every relay. A member who is behind still needs the old channel for the offer to move, so the close must wait, as the 90 days do now. Any holder of a channel's key could sign a close: in a shared channel, one member could end it for the others. And anyone can still make new channels and keep them, so it frees room only from old channels.

## 5. Not done

- **No age limit on entries in a used channel,** except old deletes (rule 2, choice 1c).
- **No signed close of a channel** (choice 3b). After R1, if old channels are seen to cost.
- **No trimming at the cap** (choice 2b).
- **No list at a relay of the people it is for.** A relay knows keys, not people (decision 2026-10-04 §2.4, rule 1). It belongs with how relays are paid for, after R1 (`docs/vision.md`).
- **No expiry signed by an entry's writer, and no time in clear.** The messages record §7.1 turned it down. A relay that does not follow it keeps the entry anyway.
- **No warning before the cap.** The hourly `Storage:` figure gives it. An operator can alarm at a share of the cap.
- **No shrinking of the database file.** The figures fall when entries go. The file keeps its size, and SQLite uses its free pages again (`deploy/relay/README.md`, "What is counted").
- **No other change to what a device sends again.** A device that proves a channel to a relay that holds nothing of it sends what it holds, as before, but for the deletes it has held for 90 days (rule 3).
- **No test that plays out a deleted file coming back over 90 days.** Each step of it has its own test (section 8).

## 6. Constants

**Added to `protocol.rs`, with its reason in `parameter-rationale.md`:**

- `RELAY_NO_ROOM_WARN_INTERVAL_SECS = 3600` (`protocol.rs:1789-1796`). How often, at most, a relay logs that it refused entries at its cap (rule 6). *Rationale:* one line an hour says that the relay is full, and how fast it refuses. A relay that refuses every push of every device still writes one line. An operator's check that reads the log each hour sees it at its next read. Derived: `ENTRY_CHANNEL_SWEEP_INTERVAL_SECS`.

**Changed in `parameter-rationale.md`, not in value:**

- `ENTRY_CHANNEL_UNUSED_DAYS = 90`: "Chosen with that; no measurement behind it yet" became its reason as R1's retention period. It is a season, so that a person whose devices are all off for that long finds their channels at the relays. It is as long as a delete is held, and 90 proofs at one a day (`CHANNEL_PROOF_AGAIN_SECS`, which `protocol.rs:4535` checks is shorter).

## 7. The whitepaper and the other documents

#38 asks that the rule be stated in the whitepaper. Under 1a, 2a and 3a, these say it:

- **WHITEPAPER.md §3.4,** the items "A relay is a cache with a cap" and "A device that is off for a long time": rules 1 to 6 in that order, that what a relay holds grows with people, files and devices and not with time, and section 2.1.
- **WHITEPAPER.md, the table of parameters:** "A relay keeps a channel after its last use", 90 days, and the warning at the cap, at most once an hour.
- **README.md,** "Your devices": section 2.1, in plain words.
- **`deploy/relay/README.md`** ("What is counted", "What a relay keeps", "At a cap", "The lines to watch", and the metrics listener): what the figures count (section 1.1), that they fall only when a channel or an old delete goes, the lines to watch (rule 6), and what the counter counts.
- **`docs/specs/parameter-rationale.md`:** section 6.
- **`docs/specs/demand-model.md` §2.3:** a note that a relay keeps one entry for each author in each slot, so it holds by files and devices and not by writes, pointing to section 3 here.
- **`docs/as-built/network.md`** ("What a relay keeps"): the places kept after a sweep of deletes, that a device sweeps its old deletes before it sends a channel again, and the warning.
- **CLAUDE.md:** this record in the list of records.

## 8. Tests

**Rules 1 to 5, as they were built:**
- Rule 1: `test_a_channel_unused_for_90_days_goes_and_one_shown_yesterday_does_not` and `test_a_channel_that_is_told_of_is_unused_by_the_rule_of_the_sweep` (`relay.rs`); `what_a_listed_relay_tells_of_a_channel_is_kept_and_an_unused_one_is_not_taken` and `a_relay_makes_room_when_it_starts_and_sweeps_what_nobody_uses` (`relay_entries.rs`); `a_relay_drops_what_nobody_has_used_for_90_days` (`relay_entries_e2e.rs`).
- Rule 2: `test_the_store_keeps_the_newest_revision_for_each_author_in_each_slot` (`entries.rs`); `a_relay_keeps_every_head_by_the_lineages` (`relay.rs`).
- Rule 3: `test_a_slot_goes_only_where_every_authors_entry_is_an_old_delete` (`relay.rs`); `a_relay_sweeps_the_deletes_it_has_held_for_90_days_and_its_room_follows` (`relay_entries.rs`), which now keeps the place in the channel that went.
- Rule 4: `a_sender_clears_its_messages_after_thirty_days` (`sender.rs`): the clearing is in the message's slot, one revision on, at the same size.
- Rule 5: `test_a_relay_at_its_cap_takes_a_newer_revision_of_an_entry_it_holds_and_no_new_channel` and `test_a_relay_over_its_cap_drops_the_newest_channel` (`relay.rs`); `a_relay_whose_cap_came_down_drops_its_newest_channels_when_it_starts` (`relay_entries_e2e.rs`).

**New with this record:**
- Rule 6: `a_relay_says_it_refused_for_room_at_most_once_an_hour_with_the_count` (`relay_entries.rs`): the first refusal is logged, none more within the hour, and the first after the hour with every refusal since. `a_relay_near_its_cap_takes_no_new_channel_and_drops_nothing` (`relay_entries_e2e.rs`) now reads the relay's log: no line while it refuses nothing, then one line, at `WARN`, with `refused=2` and the cap, for a push, a show and a push refused in one hour. `a_relay_says_so_when_the_first_entry_it_refuses_at_its_cap_is_shown` and `a_full_channel_and_a_strangers_entry_in_a_key_channel_are_not_the_cap` (`relay_entries.rs`): a show refused at the cap is told of, and an entry refused because its channel is full, or because it is a stranger's in a key channel, is not.
- Rule 3, between relays: `a_channel_of_old_deletes_goes_from_two_relays_and_does_not_come_back` (`relay_entries.rs`). Before the change it failed: the first relay pulled the channel again from the second after its sweep.
- Rule 3, from a device: `test_a_relay_that_holds_nothing_of_a_channel_is_not_sent_its_old_deletes` (`crates/cordelia-api/src/at_relays.rs`), after a proof answered no and after a pull of no holding: a delete of 90 days goes and is not sent, and a younger one is sent. `a_device_does_not_send_back_the_old_deletes_of_a_channel_that_went_from_a_relay` (`device_entries_e2e.rs`): a relay sweeps a channel of one delete, and two devices that hold it send it nothing back.
- Section 2.1: `a_device_back_after_the_relay_dropped_all_its_channels_sends_them_again` (`device_entries_e2e.rs`). Every channel of a person's is unused for 91 days, and the relay drops them all. The first device back sends the phrase's channel, the personal channel and the name again. The other device then reads every file from the new holdings.

**Section 2.1, by tests that were there:**
- Daily proofs, of the names held and of a name listed and not held: `a_proof_is_made_once_for_a_connection_again_on_a_new_one_and_again_after_a_day` (`device_entries_e2e.rs`).
- A device sends a channel again that the relay dropped as unused: `a_second_pull_starts_where_the_first_ended_and_a_new_holding_is_read_from_the_start` and `a_relay_that_dropped_a_channel_says_so_and_is_sent_it_again` (`device_entries_e2e.rs`).
- Deletes go from a device after 90 days: `a_device_sweeps_the_deletes_it_has_held_for_90_days` (`device_entries_e2e.rs`).
- A message is shown for 30 days from when it was sent: `a_sender_clock_behind_shortens_a_messages_life_and_one_ahead_does_not_lengthen_it` and `a_message_is_not_shown_thirty_days_after_it_was_first_held` (`crates/cordelia-api/src/reader.rs`). A ring holds one lap: `a_signer_that_rewrites_its_ring_ten_thousand_times_leaves_one_lap_in_a_readers_store` (`reader.rs`). With sync off: `with_sync_off_the_messages_channel_is_neither_pushed_nor_pulled` (`device_entries_e2e.rs`).

**Section 2.1, with the rows that a sweep keeps** (decision 2026-10-04 §2.3, "What a sweep keeps"):
- The old text, sent again once its delete went, is refused: `an_older_revision_of_a_file_whose_delete_went_is_refused` (`device_entries_e2e.rs`).
- A file made again reaches a device that was off, and what it sends again puts no old text back: `a_file_made_again_after_its_delete_went_reaches_a_device_that_was_off` (`device_entries_e2e.rs`).

**Section 2.1, a file deleted while no relay was reached:** `a_delete_made_while_no_relay_was_reached_for_90_days_reaches_the_others` (`device_entries_e2e.rs`), and `test_a_delete_that_no_relay_was_sent_stays_until_one_was` (`crates/cordelia-api/src/swept.rs`).

**Section 2.1, with no test here:** the file that a device wrote itself, after a renew, and the conflict copy of the old text. The review played the first out with real relays and devices.

With these, #38 is met: the rule is in the whitepaper, and an operator sees the cap.
