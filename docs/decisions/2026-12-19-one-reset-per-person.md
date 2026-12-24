# Decision: after a removal, one reset per person

**Date**: 2026-12-19
**Status**: Accepted and built. The owner asked for it on 19 December, after the reset of a shared channel at the alpha.24 update (issue #387, and the reviewer's three findings of that day). Revised after a review the same day: rule 2 asks that one device made both the act and the entry; the late entry needs no clock and is written once; a step asks the test again after the upgrade; the words no longer point to `shared move`. Revised after a second review: rule 3 skips a reset at a removal; rule 2 asks for a `made/` entry by the maker of the act in force, and a filing of a channel held clean writes one, so a rename keeps it clean. Accepted by the owner on 19 December, and built. What the build departs from:
- Rule 3 also asks that the device holds the new channel clean now. A device added after the reset and removed later is sealed to by no offer, so the test of the seals passes, and yet it read the lists. Its removal marks the channel on the maker, so this test leaves it out.
- Rules 3 and 4 run once, at the first whole pass at which the device stands applied under a clear change, and not only at the first start. A device that is not clear then runs them later. So the last cost of section 4 goes. A key in the node's meta table (`shared.one_reset`) says that they ran. No table changes.
- A rename of a channel held clean writes its entry before its act, in one transaction: the act reads the lists at once, and asks rule 2's test.
- Each record of a channel first held, or made, keeps the device whose act in force rule 2's test was asked of. A review of the build found two ways that a move to the offer by a device that had not read the removal got through. That device can read the offer, which is in the old channel and sealed to it. Its move puts the card in a list that the removed key reads. So:
  - Where the act in force of a channel made anew comes to be another device's, the test is asked again, under whatever change the device follows now. A change that removes nobody does not stop it.
  - A mark set so, or at first holding, is cleared only by the entry of the device whose act was asked of, while that act is in force. A later act of another device, a rename say, does not clear it.
- `shared rename` refuses a channel that is not clean on the device, with the words of `shared move`. A second review of the build found that the maker's own entry still vouched for its rename after it had marked the channel.
- For a channel made (`shared new`), the test stays rule 25's: any device that counts may have signed its entry, so a rename does not change it. No device that has not read the removal can hold such a card.
- Rule 5's words are in the code (`A_RESET_ELSEWHERE`), and say it in other words: "follows" is an old word, and a person reads no "hold".
- **Rule 7 added on 23 December 2026, and built:** once a device knows of a removal, a channel whose filing in force is a take is not clean there.
**Cited as**: "decision 2026-12-19 (one reset), rule 2".
**Amends**: decision 2026-10-24 (removal), rule 23 (the person's ruling of 2 November, "made anew once on each device") and rule 25 (amended 13 November), and the shared record's item 66. It keeps every other rule of the removal record.

## 0. Why

The owner removed an old key of one of their devices at `cordelia renew`. Then each shared channel was not clean on both of the owner's devices (rule 23). One device reset each channel. The other device then took the new channel, and found it not clean again. So it had to reset each channel too. The other people got two offers to move for each channel, and a repository's channel line changed twice.

On 19 December the owner reset a channel on one device. The other device then held the new channel with a hold that names no device. `shared move` refused there, and the only way out offered was a second reset.

## 1. What the code does now

These are of main at 400c48b2, read for this record.

- From its first removal on, a device holds each channel it comes to hold not clean, until that device makes it anew itself (`crates/cordelia-api/src/shared.rs`, `follow_the_lists`, the comment at line 497).
- Two cases are clean there:
  - A channel made anew out of one that this device holds clean (`made_anew_out_of_a_clean_one`, line 640).
  - A channel made under the change that this device follows. The maker writes `made/<channel ID>` in that change's personal channel (`write_made`, line 680). Another device reads it (`made_under_the_change_followed`, line 731). This is rule 25, amended 13 November.
- The second case asks that the filing in force came as made (`filing.came != FiledAs::Made` returns false, line 732). A reset files its new channel as made anew (`FiledAs::Moved(from)`). Only `shared new` writes `made/` (`sharing.rs`, line 824). A reset does not.
- So a channel that one device of the person resets is not clean on the person's other devices. A group of channels first held after a removal has no removed device to name (issue #279). This is why the hold of 19 December names no device.
- A device keeps a row of each reset that it made (`shared_anew_made`: the old channel, the new channel, and the offer's revision). The row stays while the old channel is moved from. Only a drop or a forget removes it (`shared.rs`, lines 1159 and 1181).
- A filing as moved does not show who made the channel. A reset files its new channel as `Came::Moved` (`shared_anew.rs`, line 1337), and so does a move to another device's offer (line 2400). Each act names its maker (`cordelia-crypto/src/acts.rs`, line 344).
- When a device first holds a channel that is not clean and not made, `ask_again` drops its record of first holding in the same read (`shared.rs`, lines 878 to 881). `follow_the_lists` asks the test only when a channel comes to be held (lines 523 to 529). So nothing asks the test again later.

## 2. The rules

**Rule 1. A reset writes the record of a channel made.** Where the device knows of a removal, each reset writes `made/<new channel ID>` in the personal channel of the change that the device follows. This is the same entry, written the same way, as at `shared new` (`write_made`). It is written in `make_anew_of`, so that it covers every reset: `shared reset`, the reset at a removal, the reset owed after a recovery, and the reset after the switch. The maker keeps the new channel as first held clean under that change. A channel that no list files is filed again just before its reset (decision 2026-10-24 (removal), rule 23, amended 23 December). That filing writes no entry `made/`: the old channel is not clean, and the entry is of the new one.

**Rule 2. A channel that a device of the person made anew under the change followed is clean on the person's other devices.** `made_under_the_change_followed` and `ask_again` also take a filing in force that came as made anew, where all of these hold:
- the personal channel of the change that this device follows holds `made/<its ID>`;
- a device that counts there now signed it;
- it names that change by its number and its hash;
- that change is clear here, and this device stands applied under it;
- **the device that made the act in force that files the channel signed a `made/` entry for it that names this change.** A device that moved to the offer while it still followed an earlier change made its own act. That act puts the card in the earlier change's lists, and no `made/` entry of that device names this change. So that channel stays not clean.

So that a rename keeps a channel clean, **a device that files a channel that it holds clean under the change it follows also writes its own `made/` entry for it.** A rename is such a filing (`sharing.rs`, line 1733): it keeps `came`, and the device that runs it signs it. A device refuses to rename a channel that it holds not clean (as built): its act would take the place of the one in force, and an entry that it wrote before it marked the channel would vouch for that act. Reset it instead.

**Rule 3. A reset made before this version gets its record late, once.** At the first start of this version only, a device writes `made/<new channel ID>` for each row of `shared_anew_made` where all of these hold:
- the device holds the new channel;
- the device knows of a removal, and the change it follows is clear here (`write_made` refuses otherwise, and then rule 3 writes nothing);
- the row is not of a reset at a removal or after a recovery (`at_removal` is not set);
- the offer of that reset, as this device keeps it (`keep_offer`, with the row's `rev` and `new_channel`), seals to no key that this device knows is removed (`seals_removed`).

The last test needs no clock. `shared reset`, and the reset after the switch, seal their offer to every device of the person: they refuse where a key that stays has no ML-KEM key (`shared_anew.rs`, lines 2107 to 2116 and 1222 to 1224). So such an offer that seals to no removed key was made after the device knew of every removal that it knows now. Its card went only into the lists of a change that no removed key reads.

A reset at a removal is not so. It leaves out a device of the person whose ML-KEM key this device lacks, and resets anyway (lines 704 to 716, 977 to 1023). That device still reads the lists where the card went, and may be removed later. So rule 3 writes nothing for such a row. Where the device keeps no offer for the row (a reset past a bound keeps none), it writes nothing.

**Rule 4. Asked again after the upgrade, once.** At the first start of this version only, a device keeps a record of first holding (not clean, under the change it follows) for each channel where all of these hold:
- the device holds the channel, and the channel has a mark;
- the filing in force came as made anew;
- the device keeps no record of first holding for it already.

`ask_again` then asks rule 2's test of it in the next reads. This step makes nothing clean by itself. Only rule 2's test does that, so this step asks nothing of the mark's time.

**Rule 5. The words of the hold.** Where rule 25's words tell the person to reset on this device, they add one sentence: a reset on another of the person's devices is enough for this device. The hold's `command` stays `cordelia shared reset <name>`.

**Rule 6. A removal still marks every channel held.** A removal makes each shared channel that the person holds not clean, as rule 23 says. This includes a channel whose repository line already leaves out the removed key. The card of every shared channel carries its seed (`shared_anew.rs`, line 1394), and the card is filed in the person's lists. Every key in the devices list could read those lists until the removal. The line's `without` covers only the channel's own table of keys: it is used for other people's hand-overs and new lines. So no record shows that the removed key never read the seed. The reviewer's finding of 19 December (the hold on the MacBook) is a hold of this rule. It is not a fault.

**Rule 7. Once a device knows of a removal, a channel whose filing in force is a take is not clean there** (added 23 December). It is asked of the filing alone, at each read of the lists, and marks the channel where it has no mark. A mark kept already stays as it is.

- **Why:** rule 23 of the removal record says already that a channel taken after a removal is clean nowhere until it is reset. A device keeps no record of first holding a channel that it holds clean as made anew out of a clean one (section 1). So the filing itself is asked.
- **It marks nothing that was clean.** A removal marks every channel held when a device comes to know of it (rule 6), whoever filed it. A channel taken after it is marked where it is first held. What clears either is a reset, or rule 2's test, which asks for a filing made or made anew. So a take in force with no mark is one that came later, over a filing that was made or made anew.
- **It needs no record and no step at the upgrade.** A device of this version that finds such a take in its lists marks the channel at its first read.

## 3. Why it is safe

The argument is the one of rule 25, amended 13 November. It applies in the same way to a channel made anew.

- A reset makes a new seed. The device seals it only to the keys that stay. It leaves out each key that it knows is removed (`shared_anew.rs`: "left out, because you removed it").
- The device files the new channel's card in the lists of the change it follows. The removed key cannot read those lists: the removal made a new personal secret.
- The `made/` entry is in the personal channel of that change. A removed key cannot write there. Nothing that it signs counts there. A copy carried into a later change still names the change it was written under, so a later device does not take it as of its own change.
- A device writes the entry only while it follows that change, and only where it knows of a removal.
- A late entry (rule 3) names the change followed now, not the change the reset was made under. This is safe only because rule 3 writes it for an offer that sealed to every device of the person and to no key removed now: such a reset was made after every removal known now. A reset at a removal gets no late entry.
- Rule 2 asks that the act in force and the `made/` entry have one maker. So a device that moved to the offer under an earlier change does not make the channel clean.
- A reset by another person also files the channel as made anew on the person's devices. No device of the person wrote `made/` for it, so it stays not clean, as now.

What a removed key could still do is unchanged. It holds every seed that the person held while it counted. Each channel made before the removal stays not clean until one device of the person resets it.

## 4. Its cost and its limits

- **One reset per person, not per device.** The person's other devices follow the reset in their lists (removal record, rule 24), and hold the new channel clean. The other people get one offer for each channel. The repository line changes once.
- **Two of the person's devices may reset at once.** Each writes its entry. The other people get two offers, as now. The repository line names one of them (decision 2026-11-06 (joining)).
- **A device that moved to the offer while it followed an earlier change** makes the channel not clean on the person's devices (rule 2). Reset it again, as now.
- **A reset whose offer sealed to a key removed later** gets no late entry (rule 3). Reset it again, as now.
- **A device of the version before** reads no `made/` entry for a channel made anew. It holds the channel not clean, as now. That is safe, and it costs that device's own reset.
- **Rules 3 and 4 run once,** at the first whole pass at which the device stands applied under a clear change (as built).
- **A move that a device of the person does not see in force.** A device that has not read the removal can move to the offer, and put the card in a list the removed key reads. A device of the person does not see it where its act is dated older than the one in force, or never comes, or a later act of another device takes its place before the device reads it. Then each device that holds the channel clean writes there. Before this record, only the maker did. The move can be made only in the window of the removal record, section 8, which T16 names. But the exposure lasts: the person's devices write where the removed key reads until the channel is reset, or a removal marks it.
- **A channel made anew past its bound** gets no record at the upgrade (rule 4). Reset it again, as now.
- **A take after a removal costs a reset** (rule 7), a take in the window among them, and an honest one that crosses the filing of another of the person's devices. Each device of the person's that reads it holds the channel not clean, shows amber, and sends nothing there until one of them resets it.
- **A move in the window, of a channel held clean as made anew out of a clean one,** is not asked of (rule 7 asks of a take alone). A device that had not read the removal can make one only from the old channel, which it must itself have taken, or moved to, in that window. Rule 2's test is not asked there on purpose. `shared move` writes no entry `made/`, so two of the person's devices that each moved to one offer would mark the channel, and the person would reset it for nothing. If `shared move` wrote the entry, a device that holds the old channel not clean would take the new one as clean, on the word of a device that had not read why. Each is worse than the limit. The device that made the move marks the channel itself once it reads the removal (rule 6): it shows amber, and asks for the reset that ends the exposure. Until then the person's other devices write there.

## 5. What does not change

- The removed-device hold: amber, for 7 days, on the device that holds a channel not clean (property 16, T16).
- The words and the order of `shared reset`.
- The wire, the entries and the tables. The `made/` entry exists already. Rules 3 and 4 read tables that exist already.
- The other people. Their devices know nothing of the person's removal.

## 6. The tests that hold it

- A person has two devices, and removes a third. The first device resets a channel. The second device holds the new channel clean, with no reset. The other person's device gets one offer.
- The lists come to the second device before the `made/` entry. The channel is not clean until the entry comes, then clean.
- A device that moved to the offer while it followed the earlier change: the channel stays not clean on the person's other devices.
- A `made/` entry that a removed key signed does not make a channel clean.
- A `made/` entry carried into a later change does not make a channel clean under that later change.
- Another person's reset, which the person's device moved to, stays not clean.
- Rule 3: an entry for a reset whose offer seals to no removed key, and none for one whose offer seals to a removed key. None where the change is not clear.
- Rule 4, the upgrade: a channel that the version before marked on the second device is clean after the first start, once the first device has written its late entry.
- A rename on another of the person's devices keeps the channel clean. A rename on a device that holds it not clean makes it not clean on the others.
- Rule 3 writes nothing for a reset at a removal.
- Rule 7: a take in force marks a channel held clean as made anew out of a clean one, on the device that reset it or moved to it and on the one that followed. So it does on a database of the version before, at the first read. The time of a mark stays as it was set. A take before any removal marks nothing, and nor do two moves to one offer after one. A move in the window is marked on the device that made it, once it reads the removal.
- The words of rule 5, with their source in `PLAIN_SOURCES`.
- The threat model's T16 and property 16 tests still pass.

## 7. Slices

1. Rules 1 and 2, with their tests.
2. Rules 3 and 4 (the first start), with their tests.
3. Rule 5's words, the threat model, and the removal record's Status line.
