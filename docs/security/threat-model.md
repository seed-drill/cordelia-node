# Threat model

What Cordelia defends against, what it does not, and the tests that prove
each claim.

This file is checked by CI. A claim marked as tested must name tests that
exist and run (see [How CI checks this](#how-ci-checks-this)). So a defence
cannot lose its test unnoticed, and a threat cannot be added here without a
decision about it.

The design behind these claims is in
[`docs/decisions/2026-10-04-a-persons-devices.md`](../decisions/2026-10-04-a-persons-devices.md)
(a person's devices, the recovery phrase, and what a relay does) and
[`docs/decisions/2026-09-30-agent-memory-sync.md`](../decisions/2026-09-30-agent-memory-sync.md)
(the adapter, ties, deletes and local history), a removal that fails safe in
[`docs/decisions/2026-10-24-removal-fails-safe.md`](../decisions/2026-10-24-removal-fails-safe.md),
messages between a person's own agents in
[`docs/decisions/2026-10-09-messages-between-your-own-agents.md`](../decisions/2026-10-09-messages-between-your-own-agents.md),
a menu that shows a person those messages in
[`docs/decisions/2026-12-26-messages-in-a-display.md`](../decisions/2026-12-26-messages-in-a-display.md),
and a channel shared between people, for messages between their agents, in
[`docs/decisions/2026-10-10-a-shared-channel-for-messages.md`](../decisions/2026-10-10-a-shared-channel-for-messages.md),
which people join by a list in a repository
([`docs/decisions/2026-11-06-joining-by-pull-request.md`](../decisions/2026-11-06-joining-by-pull-request.md)),
and what a device forgets in
[`docs/decisions/2026-12-23-what-a-device-forgets.md`](../decisions/2026-12-23-what-a-device-forgets.md).
Every channel is a channel from its secret. The older kind of channel (a
random ID, a ring of keys, a list of members) is gone, with its tables: a
node answers what a peer asks of that kind with nothing, and refuses what
it is sent of it ([`docs/decisions/2026-11-10-removing-the-older-kind.md`](../decisions/2026-11-10-removing-the-older-kind.md),
rules 5 and 7). How a command and its node know each other, on one machine,
is in [`docs/decisions/2026-12-23-the-local-api-on-a-socket.md`](../decisions/2026-12-23-the-local-api-on-a-socket.md),
and how an agent uses a secret by its name, a trial that is off by default, in
[`docs/decisions/2026-12-22-secrets.md`](../decisions/2026-12-22-secrets.md).
How a value that Cordelia keeps itself is sealed and judged is in
[`docs/decisions/2026-12-22-secrets-native-lock.md`](../decisions/2026-12-22-secrets-native-lock.md).

## Threats

Each threat has a number that never changes. A number that is missing
belongs to something that is not built or designed in public yet.

| # | Who | What they can try | What must hold | State |
|---|---|---|---|---|
| T1 | A relay's operator, or anyone who takes a relay's disk | Read what the relay is told, stores and logs | A relay holds no key. Of a channel from its secret it holds the channel's ID and, for each entry, its slot, its author's key, its revision, whether it is a delete, and a content that is padded to one of nine sizes. It never holds an entry's name, its content, the name a folder syncs under, or a label, and such an entry has no type in clear: the kind of an entry is inside the ciphertext. A device tells a relay a channel's ID and nothing else about the channel, and announces no channel. A relay's log names a device by the first eight characters of its key after `cordelia_pk1`, with the times it connected and went, and by its address where it was refused for going over a limit; the whole key is there at debug only. What a relay still learns is listed in the decision record of 2026-10-04, section 2.4: all of a person's channel IDs change at once when a device is removed; which connection proved which channel; which device keys belong to one person, since each writes under its own key in that person's channels, and when each joins or stops; each pair of devices that meet when one is added; each time a recovery phrase is used; and the ID of the phrase's channel, which stays the same for a person for as long as the phrase does and which each of their devices presents. Each change entry also says in the clear its lineage: how a person's statements follow each other, when two were made apart, and when each was made (the decision record of 2026-10-24, rule 13). Issue #61, an item's type and its parent link travelling in clear and outside its signature, is closed by decision 2026-11-10 (older kind): it was so of the older kind of channel alone, which that record removes. An entry of a channel from its secret has neither in clear, so nothing that a node does rests on a field that a relay could change. The names of a person's secrets are entries of a channel of the person's own too, where they have any (the decision record of 2026-12-22, rule 8): a relay can count them, and sees when each changes and when one is deleted, and no name, no place of a value, and no value. Each device that used a vault has one entry more there, larger than the rest, and a relay sees when it changes: at a new login, and as a name runs there for the first time. A message between a person's agents is an entry of a channel of the person's own, whose content is always 2,048 bytes: a relay never holds its body, its subject, the names it is from and to, its link, its thread or the time it says it was sent. It sees when each entry is pushed, as it does in every channel. It can tell a message from the entry that clears it by the parity of its revision, which says no more than that the message was sent 30 days before (the decision record of 2026-10-09, section 10). Of a shared channel a relay holds the same as of any channel from its secret: its ID, and the key of each device that writes there or proves it, with the slots of each key and their sizes, which tell a message (2,048 bytes) from an anew record (65,536); and of each share, its share pair channel with its two keys. It reads no entry, and sees nothing of a person's lists, labels, subscriptions or read marks, which are in the person's own channels. A relay that is a person's own and also a shared channel's sees both on one connection under one key (the decision record of 2026-10-10, section 10). **A relay that a shared channel does not live at learns nothing of who is in it.** A read of a key's key channel names that key to the relay, so a device asks for another person's key only at the relays that the card of a channel with that person names, or the channel line of a list that names that key; and so it asks for a share from a listed key. A key typed at `accept --channel` is asked for at each of the device's own relays, by a share pair channel alone, whose ID only the two devices can work out (the decision record of 2026-10-10, section 8.4). **Of each device's key channel** it holds the device's signed ML-KEM key, which is public, and anyone can read; the channel is derived from the device's public key, so a relay can tell whose it is, and keeps there only that key's entries: a stranger's are deleted when the key's first comes, and none is taken after, so a stranger can neither fill the channel nor bury the key, nor hold its room (the decision record of 2026-12-16 (post-quantum seals), rules 7 and 8) | tested |
| T2 | A stranger who knows a channel's ID | Store entries of their own in the channel at a relay, to hide, erase or block what its devices wrote; fetch the channel; ask a relay whether it holds it | In a channel from its secret, a relay stores an entry only if the channel's key signed it, and the channel's ID gives nobody that key: a stranger's entry, and a copy of a real entry under a stranger's key, is stored by no relay. A relay hands the channel only to a connection that has proved it holds the channel's key, checks the proof before it looks the channel up, and answers a channel that it does not hold and a proof that fails alike: a stranger learns neither what the channel holds nor whether the relay holds it. A device's key channel is open by design: its secret is made from the device's public key, so that whoever seals to the device can read its ML-KEM key. So a stranger who knows a device's key can ask any relay whether it holds that channel, and a yes says that the device used that relay, or one that works with it, now or some time ago (the decision record of 2026-12-16 (post-quantum seals), rule 7). A device stores an entry of a channel of its own only if its signer counts: a device of the statement it has applied, or one added since. One thing is handed with no proof: whoever shows a relay an entry is answered with the entry the relay holds from that author in that slot, if it is another one. Only a holder of an entry can ask, and what comes back is ciphertext. What issue #78 asks for is the rule of a channel from its secret, which is built and is tested with real processes: a stranger who knows a channel's ID pushes to it and pulls from it, with a proof that it makes up or one that it captured on another connection, and gets nothing. The older kind of channel, in which a relay could not tell a channel's members from anyone else and stored what a stranger sent, is carried by no node. At a relay a delete is swept, after 90 days, only where every author's entry in its slot is such a delete, so no key's delete sweeps away what another key wrote. A shared channel is a channel from its secret like any other, with its secret derived from a seed and its relays: a stranger with its ID gets nothing, and a relay does nothing new for it (the decision record of 2026-10-10, sections 2.1 and 8) | tested |
| T3 | A peer that floods: any connected node, or a relay towards a device | Send entries that are too large, too many, or that nobody asked for; open streams and connections without limit | A bound on every entry: its content is one of nine sizes, each a power of two from 256 bytes to 64 KB of ciphertext, and its other fields are of fixed sizes, so that an entry as it travels is at most 64 KB and a kilobyte. It is checked by the device that writes it, by each relay and by the device that receives it. A larger one is refused: a relay's answer to a push says of each entry, in its order, whether it was stored, and if not, why; an entry over the size limit is answered as not signed: its bytes are not an entry's. A device listens on nothing, takes entries only from the relays it was configured with, and stores only what a device of its person's that counts signed. A connection may have 8 streams open and two small messages unread (a relay listed by key, 64 and two messages), make 3,000 requests a minute on the streams of entries, all counted together, and push 2 MB a minute and be handed as much; the connections from one address share 16 times that, whatever keys they use, and whether or not they stay open. An IPv6 address counts by its /64. A connection is closed once the relay sees its peer at another address, so that a place counts where its holder is; whoever can forge the address they left still looks to be there. Every limit on bytes counts an entry as its ciphertext and a kilobyte, so small entries cost what they take. A request over a limit is refused at once, a peer that keeps going over is cut off, and its address is refused for a time. A connection on which 8 streams in a row hold nothing, not even their first byte, is closed (64 with a relay listed by key), and a stream that names no protocol the node knows counts as a request. An address that has its share of connections is turned away before the handshake. A first packet takes no place and no line of the log until its address has answered a Retry, and nothing is kept for it once the Retry is sent, so forged addresses fill no relay and shut no address out; a relay listed by key is not turned away for a count. A connection whose peer has not said its handshake 20 s after it arrived is closed. A handshake is at most 1 KiB, and nothing that a peer wrote in one, in a close or in a certificate is logged or shown. Whoever holds real addresses in ten /24s can still take every place. A relay has a storage cap. At its cap it takes no channel it does not hold, and a write that would take it past its cap is refused, and drops nothing; a newer revision that is no larger is still taken. So a flood cannot displace what was there before it. What a relay loses is not lost: a device that proves a channel of its own to a relay that holds nothing of it sends the relay what it holds. One channel may hold 16 MB, and one address may make a relay hold 256 new channels an hour. A channel that nobody has used for 90 days is dropped. A pull leaves room for the entry that answers a show, so a device that pulls at its full rate is still told of a removal; and whoever shows an earlier entry again and again is handed one entry beyond its bytes for the minute, and no more. An open relay can still be filled. One address may push 32 MiB a minute, and be fetched from as much: so it fills the default store of 1 GiB in about 32 minutes, or about 16 where the relay also fetches from it (about 100 and 50 at the bound of 5 before issue #40). Many addresses fill it sooner. It then takes no new channel, and stays correct. What is not defended at a relay is in the decision record of 2026-10-04, section 2.5: the channels of an earlier generation, filled and kept by whoever holds their keys, and limits that are all by address. In the messages channel every entry is one size and each device writes in at most 65 slots, so a slot written again, a message over the one 64 before it, the entry that clears it or a device's list, is never refused for room; a device that counts can still fill that channel at a relay with slots that are no message's, and the device whose first message is then refused names the signer whose entries fill it (the decision record of 2026-10-09, section 10). In a shared channel every entry is of one of two sizes and each key writes in at most 65 slots, 214,016 bytes as a relay counts them; a slot written again that is no larger is taken by a relay at its cap, so a member already there can always write its offer over its empty anew record and make the channel anew (the decision record of 2026-10-10, section 6.3) | tested |
| T10 | Another person, or their agent | Get at your memory, or put notes of theirs into your agent's memory, by becoming one of the devices of your channels | Every channel of your own is derived from your person secret. That secret is sealed only to the devices that a statement lists, and is handed only to a device that you add with the two commands, each at a terminal with its yes. A statement is applied only on a device that it lists, with the secret that opens to its commitment. A device stores an entry of a channel of its own only if its signer counts, and keeps a record of an addition only if it verifies and its signer counts. A message between agents never leaves the person's devices: the messages channel is derived from the person secret alone, `cordelia msg send` takes only a name that the personal channel lists, or every name, and no route takes a key. A reader takes as a message only an entry in a slot named for the key that signed it, at a number in that slot's place, so no device can write as another (the decision record of 2026-10-09, sections 2.3 and 3). **Another person who holds a shared channel with you** reaches that channel and nothing else of yours: a shared channel's secret comes from a random seed and its relays, never from the person secret, and the node hands out nothing of the person's own: `share` takes only a shared channel, and refuses a name of the person's own; a share entry carries the time, the taker's key, and the card, the seed and the relays, sealed to the taker in a hybrid seal, X25519 and ML-KEM-768, which only the taker opens, as a share from that sharer of that channel; and nothing else (the decision record of 2026-12-16 (post-quantum seals), rules 1 and 2). `--to` and `--all` reach only the person's own names and `--channel` only a shared channel, in the one function that sends, for the command line and the local API alike. What that person writes in the channel is shown only by `read` to a folder that a person subscribed at a terminal and, at a terminal, by `log`, inside a frame that says it is another person's; and to a display that a person turned on, with a sentence that says the same (T23); once the person has read it, `log` and a display show it again only where `--read` asks for it, for up to 30 days. The node's own writes there are messages, their clearings and its anew record, and none names an agent, a label or anything of the person's own (the decision record of 2026-10-10, sections 1 to 4) | tested |
| T13 | A stranger who knows a device's public key, or someone whose key was typed on the device | Make that device follow them, so that it syncs its memory to them; hand it a statement or a secret of their own; or replace the devices it counts | A device follows only a recovery phrase that a person gave it: by making it there, by typing the phrase there to recover, or by accepting there, at a terminal and with a yes, a device that follows it. Nothing a device is sent makes it follow another. A recovery is refused on a device that already follows a phrase. A device reads a pair channel only with a key that a person typed on it within the last hour, takes from it only the hand-over that the other device's key wrote, and only one that says it was made within the hour before or after the key was typed. A device that is one of several takes only a hand-over under the phrase it already follows that brings a change it can apply. A device that is alone under a phrase leaves it only with sync off, so that sending its folders to another set of devices takes two acts. A device that follows no phrase takes nothing it is sent in a channel, and no change entry. Every device shows an addition, and its status line is amber, until a person clears it there or a statement lists the device. A device that is not yet in use still follows whichever key is accepted on it: for as long as it follows no phrase (a new install, and every device between the upgrade and its being added) one yes at a terminal joins it, and its folders, to the devices of the key that is typed. Issue #75 would close that: adding by a code that the new device shows, so that a device comes to follow a phrase by one act on that device. It is not built. A key typed wrongly is put right by typing the right one: the last key typed takes the place of the one before, which reads nothing from then on, and the command names both before its yes. Until then the wrong key reads for its hour. A device is added by the two commands, with a key copied in each direction. `accept <key> --channel <name>` shares no path with `accept <key>`: it never reads a pair channel, takes a hand-over or moves the device, and `accept` without it never takes a share (the decision record of 2026-10-10, section 3.2) | partly tested (#75) |
| T16 | A device that was removed | Read what is written after its removal, and keep writing; block the removal, or what the remaining devices write; take what it wrote with it | Removing a device is one statement, signed with the recovery phrase, that names the devices that remain and commits to a new person secret, sealed to each of them: every channel of the person's own changes at once, and a device applies the change whole or not at all. A removed device reads nothing that a device which knows of the removal writes afterwards, on any branch: a device seals only under a secret that no key it knows to be removed holds, and a device that holds no such secret is closed, and seals and sends nothing until a change made with the phrase joins its branches. It writes nothing into the new channels: every entry there is signed by a device that the statement lists, or by one added since. On a device that knows of the removal, on any branch, an entry that the removed device signs is not stored, from any channel, and counts for nothing when a name is read, so it cannot put a name's revision out of reach. No statement brings a removed key back. What the removed device wrote before is kept where a remaining device had taken it: each device carries what it holds into the new channels, edits and deletes alike, and a version that another key signed is carried with that key in its first link. So where a removed key signed a version between a folder's text and the version it takes, the folder keeps its text beside the file. What the removed device had sent to a relay, and no remaining device had taken, comes in afterwards only by the command that names that device, at a terminal, with the recovery phrase, and for 90 days after the removal (T28): the phrase signs what was shown, the node takes what that word allows and nothing beyond it, a version comes in above one that is held only on a second yes that names the file, and a delete that the removed device signed is never taken. A device that has not read the removal still seals under a secret that the removed device holds, and still takes what the removed device writes there. It reads the removal within 90 seconds of any relay it is connected to holding it, and a relay holds it within 5 seconds of being connected to a relay that holds it, where no backlog of heads waits ahead of it; anyone who can write entries, a stranger included, can build such a backlog, and delay it between relays by as long as the backlog takes to offer. That 5 seconds comes from the constants (a relay offers what it holds to the relays it works with every 5 seconds, `ENTRY_OFFER_INTERVAL_SECS`), not from a test: the real-process test of it waits up to 180 seconds. A device that reaches no relay which holds the removal writes so for as long as that lasts, and the removed device reads it at any relay that both reach. Once a device has read the removal, on any branch, it seals nothing that the removed device can open, and takes nothing that the removed device sends, messages between the person's agents included. Of what it took before it knew, it carries nothing of the removed device's that reached it in a branch made apart from the removal, or after the removal was made (by a change's own time less ten minutes), whichever device carried it, and nothing stored over either: those go from its folders to its local history. A chain names only a text's hash and its signer, so a version whose chain cannot show that nothing of the removed device's stood behind it goes there too, with every version stored after it in that file, the device's own included: every version of the index (`MEMORY.md`) that another device wrote, and a version of a busy file whose chain is full (100 links), each taken after the cut time and before the device knew. That costs honest writing: another device's version comes back from that device's own carry, and the device's own edits stored after it come back only by hand, from local history. A conflict copy of the index is kept on the device that made it, and never sent. A key that the removed device added, before its removal or after it, is removed too where it counted here as a device; one that never counted is passed over, and gets no secret (T20; the decision record of 2026-10-24, rules 2, 6 and 7, and section 8). The limits of that: a device whose clock is behind the maker's by more than ten minutes carries what reached it in that excess; and a device of `v0.2.0-alpha.17` or earlier carries the removed device's late writing into the removal's change, as before, where a device of this version takes it. The removal reaches the devices that remain: its entry replaces the one before it at the same size, in a channel that a relay already holds, so a relay at its cap still stores it; a relay keeps every change made apart by the lineage that each change entry carries in the clear, keeps room for a second where it has the room, hands each to every connection before it says that it holds the entry shown, and passes each on to the relays it works with until it is taken, so a change made apart from a removal does not stop it at a relay of this version, and a removed device that shows old changes again pushes none out there (a relay of `v0.2.0-alpha.17` or earlier keeps one change, and a removed device can push a removal out of it with a head of the other branch numbered above it, until it takes this version: the decision record of 2026-10-24, section 6); every device shows each change it keeps to each relay it reaches, and applies what it is answered with, before it sends or takes anything there, and a device that follows a change which a removed key can open moves, with no phrase, to a clear change that lists it; it is not taken as delivered when a relay refuses to store it; and each device says which devices have not applied it and which relays do not hold it. A removed device still reads each later statement, which says who the person's devices are, by key and label, and cannot open the secret in it. Not defended (that record, section 2.5): a removed device holds the channels that were left and can fill them and go on proving them, and at the same address as the others it can use up the address's limits. Nor (the decision record of 2026-10-24, section 8, a limit of the cut): Cordelia cuts what a removed device wrote and what names its writing, and cannot see an agent on a remaining device that read the removed device's late text before its own device knew of the removal and wrote it into another file or under another name: what that agent wrote is kept and carried, as its device's own writing, and the agent's context holds the text and may write it again once the device knows. The cut still sets aside the late text itself. (Rule 27 of that record, which set aside the device's own writing from the first late text it took, was taken out by the person's decision of 31 October, for simplicity: it mostly undid itself where a device is removed while still in use.) It touches no secret: the removed device reads nothing of the new generation. Of messages between a person's agents nothing is carried: the new generation's messages channel starts empty, each device shows what it held of the one before until each message expires, and a message from the removed device is shown by `cordelia msg log` alone. A removed device shows no message and sends none, and `read` and `log` are refused there; it still reads, from the channel it held, what was sent there in each generation it was in, and nothing that a device which knows of the removal sends (the decision record of 2026-10-09, section 9.1). A removed device held the seed of every shared channel the person held, and a seed does not change at a statement: so a removal makes each shared channel anew without it in the same act, the person's devices send nothing in a channel not yet made anew from the moment each knows of the removal, on any branch, nor in any channel a device comes to hold once it knows, until one device of the person's makes it anew: a channel is clean on a device only where the device made it, or made it anew, since it knew of the removal, or where it was made anew out of one the device holds clean, or where a device of the person's that knew of the removal made it, or made it anew, under the change this device follows, where its filing in force is one made, or one made anew whose act that device made, as an entry that device writes beside it in that change's personal channel says, the entry ending at the next change (decision 2026-10-24, rule 25, amended 13 November; decision 2026-12-19 (one reset), rules 1 and 2; no act or offer says which generation of the person's lists first carried a card, so nothing else shows that the removed device never read it; the cost is one making anew of each other channel for the person, and the other people in it move once), and the status is amber for seven days while one is not made anew; the acts it made in the person's lists that are still in force are named in `cordelia devices` with the command that undoes each, and an act of it taken after its removal's cut time counts for nothing; a channel whose last act was the removed device's is reset at the removal as any other (decision 2026-10-24 (removal), rule 23, amended 23 December); a recovery takes its acts only where the person said at the terminal that it is lost or in someone else's hands, and none of a device that another change removed (the decision record of 2026-10-10, section 3.5; decision 2026-10-24, rules 6, 22 to 26). A channel made anew by a device that had not yet heard of the removal is not clean on any device that knows, since it was made out of one held at the removal. **What other people write is still read by a removed device in these cases,** each of which ends by an act of a person's. (1) In a channel that it dropped, or that it reset itself and moved the person's devices out of: until a member resets that channel without it, or the person shares the new one with those in it. (An offer to move that they read there is the removed device's own, and leads to a channel that it reads: so the person is told to have them accept, and not move. Where it only moved the person to the reset of a member whom they named, nobody was taken out of anything, and nothing is said of who is there; where this device cannot tell whose reset it was, it says so; and no device that the person removed is named.) (2) From a device that did not read the reset, as a relay hides it, or that is not updated: until its person moves, drops the channel or updates. Any device that reads the reset stops, also one that it left out, whose person is told to ask for the new channel. (3) From a member who chose to stay in the old channel (`shared stay`): until they move. (4) In a channel that the device which made the removal does not reset, since it does not reach the channel's relays, has sync off, or does not hold the channel yet: until the person resets it by hand on a device that can. The reset by hand shows no name that a removed device gave, gives each device ID, and says to compare it. (5) After a recovery, in every shared channel, until the person turns sync on: a new machine has it off, and resets none before; its reset leaves out every other person, whose devices stop when they read it. (6) In a channel past the person's 16: where the device that makes the removal still holds a row of it, its reset keeps only those whom the person or a list named, and the removal does not say who is left out; with nobody named it is not reset, and the removal says to ask a member to; and one that no list of the person's carries any more is forgotten, and named nowhere (the decision record of 2026-10-10, section 3.5). In every other channel, each member's device stops when it reads the reset's offer, whoever that leaves out as far as it knows, and until its person moves, drops the channel, or stays, which is case 3 (decision 2026-10-24, rule 26, amended 23 December). A reset that a device makes by itself, at a removal of the person's own or a recovery, keeps no device that a reset read there left out, whoever named it and whatever list has it, and its new channel line names it after `without`; and the one after the switch is not made while the channel is paused; a move by a reset that such a device made or stays by, a share with it by hand, and an accept from it, say so last before their yes. A device of the person's that has not read the member's reset can still make one that keeps a device it left out, and the person's other devices follow that. Any key that holds the channel can write a reset that leaves out everybody, and the person's next removal then keeps nobody else, and says whom to share the channel with again. Nothing that anyone writes ends the pause, and nothing that the device lets go: the offer is read whoever wrote it, however many keys come before it, and where the room refuses its entry; it is kept as it was read first, whatever its maker writes later; and the bound on what is kept leaves 48 that pause. A reset in a form that this version cannot read pauses the channel too, by the same test of whose it is, and the words say to update this device. A device that a relay answered with a change of the person's that it cannot read, or could not apply, sends nothing in any channel until it has dealt with it, across a restart too, since that change can be a removal. A device whose store takes no write sends nothing either, as it could not keep one. It gives a change that it could not keep to every relay that it reaches. So after a restart each of them gives the change back before the device sends. Where none of them answers then, the device is as one that was off when the change came (decision 2026-12-25 (full disk)). The rule holds on each device of a person's for itself. Not seen by any device: a relay that hides the offer. A relay whose room for the channel is full takes no offer from a device that never wrote there, and the others go on in the old channel: the device that made the reset says so at the end of the removal and in its status, whether or not the reset keeps any of them, until a relay stores the offer or a member that it keeps resets the channel, for 30 days at most (the same record, rule 23). The person's own devices send nothing in any of them once they know of the removal. The removal names the devices of (1) and those that the reset left out, and the channels of (4) and (6), with what to do. The recovery says (5) at its end, and `cordelia recover`, run again after the reset, names those that it left out. No device tells the person of (3), or of a device that did not read the reset. Not defended: a device that has not heard of the removal can still move to an offer sealed to it of a channel made anew after the removal, or take a channel made after it, and so put that card in a list the removed device reads (the window above); the person's devices that hold that channel clean write there unless they read that take in force, or, where they hold it clean by an entry of its maker's, that move, and then hold it not clean (decision 2026-12-19 (one reset), rules 2 and 7); where they never read it in force, or it is a move and they hold the channel clean as made anew out of a clean one, they go on writing there after the window until the channel is reset or a removal marks it. The bound of 90 seconds is held by `the_window_before_a_device_reads_a_removal_is_bounded` (`removal_e2e.rs`), which waits out the window for some minutes, so it is ignored in `cargo test` and run on every pull request in CI's job of the ignored tests; the parts of it are listed below | tested |
| T17 | Another program running as the same user, an agent with a shell among them | Read the node's files and memory, call its local API, and run its commands | Nothing. Cordelia does not defend against this; real separation needs separate users (T27) or machines. Such a program can read the node's database, which holds the person secret, and so read every name. It can make every call of the local API, which answers its user. **So can one that you confine, unless its sandbox blocks the socket too:** a sandbox that keeps a program from the files of the data directory, and not from `api.sock` or from Unix sockets, lets it ask the node anything (the decision record of 2026-12-23, section 2). It can give a command a terminal, read what it prints and type its yes: so it can add a device, accept one, make a new phrase on this device, or give the device a new key. What is left is that every device shows an addition, and a device that has left, until a person clears it there (an addition also until a statement lists the device); and that nothing which asks for the recovery phrase is done without it, which is T20's claim. With the routes of messages between a person's agents (the decision record of 2026-10-09, section 4.2) such a program can also put text in front of the agents on the person's other devices, framed as a request from an agent of the person's, at most 20 an hour for each folder it names and 60 an hour for the device: a weaker channel than writing their memory, which it already could. It can name any mapped folder, or none for `log`, so it can send as any agent of the device, read any agent's messages and mark them read, which hides them from that agent's summary on every device, and list every name's messages. It can give `log` the IDs to mark as read by a person, and so end a hold between two agents: neither the route nor the command can tell a person from a program, beyond asking for a terminal and a yes, which a program can give. A person's display adds nothing to what it can do: the switch guards the commands `cordelia msg log --json` and `cordelia msg mark`, and not the socket, so such a program reads and marks through the log's routes with the display off, what the person has read among it, for up to 30 days, and can turn it on (the decision record of 2026-12-26 (a display), section 4). The never-sync list (cordelia-node#50) is no lock against it: it can give `cordelia sync never --not` a terminal and type its yes, or ask the socket, which asks none, and the folder then syncs. The menu of a bar adds nothing to what it can do: `cordelia menu --json` says what `cordelia status --json` and `cordelia sync never` say, starts nothing, and names only commands that such a program can already give, some of which ask at a terminal for a yes that it can type. It cannot sign as another device, make a reader take as a message what is not one, make a reader show more than 64 messages from this device in an hour, make a message last past its 30 days on another device, reach anything but the person's names, or have a message do anything but be shown. With the routes of shared channels (the decision record of 2026-10-10, section 5.6) it can do everything a command does: make a channel, share it with any key, take one, subscribe any folder, label any key, and write to any shared channel the person holds, so it can send text to other people, which it already could (it reads every name's memory and reaches the network). It cannot make a route of messages write into a shared channel, or a route of shared channels write anywhere else. With secrets on (the decision record of 2026-12-22, rules 2 to 4) such a program can read a vault's token file, and with it read from the vault every value that the login's policy allows. It can read a value from the environment of a program that a run started. It can edit the configuration, change a `bao` that the person can write, give a command a pseudo-terminal to log in, or to add, accept or remove a name, which then goes to every device, and call the node's routes of secrets, which hold names and no value. Where Cordelia keeps a value itself (the decision record of 2026-12-22 (native lock), rule 2), such a program can have the chip open this device's seed, or ask the short process that does, which then writes the values to it. It can set, replace and remove such a value with a terminal that it makes up, or with that process and the node's routes alone | not defended |
| T18 | Anyone who carries or stores an entry | Move it to another channel, give it another name, present an old revision as a newer one, change its content, or forge its author | Each of these makes the entry fail a signature or fail to decrypt, and it is ignored. An entry of a channel from its secret has two signatures over one thing, the author's and the channel's, each under a label of its own: its channel, its slot, its author, its revision, whether it is a delete, and the hash of its content. Its content opens only for that channel, slot and revision, and its slot must be the slot of the name inside. An old revision of an author's, handed again, is below what the store holds of that author, and is not stored. Where a device's sweep took that author's delete above it, the device keeps the slot, the author and the revision that went, and refuses it all the same (decision 2026-10-04 §2.3, "What a sweep keeps"). Another author's text that the device was never handed before the delete went is no such revision: that record says so. | tested |
| T19 | Someone who claims to be another device or relay, or answers for a relay's name | Connect, or answer, under another node's key, to take over its connection or be taken for it; pose as a device's relay and send the device elsewhere; say it is a relay, to be sent what relays are sent; replay a proof that another connection made | A node's ID is the key its TLS certificate proves, so nobody can connect or answer under a key they do not hold. A node knows its relays by name and key, and refuses any other key at a relay's address. It refuses that key before it sends its own certificate, so whoever answers for a relay's name does not learn which device dialled. A relay configured with no key has neither check: any key may answer there, and is shown the device's (the decision record of 2026-10-17, section 1). A device and a relay dial nothing but their configured relays. (A bootnode, which is neither, also dials peers that it is told of, and keeps a bounded number of them.) A device answers a request for peers with none, so no relay learns from it which other relays it uses. Being a relay is a matter of configuration: a node that merely says it is one is an ordinary peer, and is not told which channels a relay holds. The relays that a relay works with are the ones its operator lists by key: the stream between relays is refused for every other peer, whatever address it comes from and whatever it says of itself. A proof that a connection holds a channel's key is made over a value of the one TLS session and the node key of the end that makes it: it holds on no other connection, at no later time, and not when it is sent back to the end that made it. A shared channel lives only at relays that are, by key, the device's own: a card names its relays by key alone, no relay is dialled for a card, and a channel is proved, pulled and pushed only at the relays of its card that the device knows by key (the decision record of 2026-10-10, section 8) | tested |
| T20 | A device of yours that has been taken over | Slip a key that is not one of your devices into your channels; add or remove devices; have the recovery phrase sign what you were not shown; use up what a phrase can do, so that the device can never be removed; keep a recovery from being made, or from bringing back what your other devices wrote; put an entry that nobody can read where a file of yours is, so that the file reaches no relay, or goes from them, and nobody is told | Only the recovery phrase changes who is removed, and nothing undoes a removal: no device removes another without it, and no statement brings a removed key back. The phrase is typed at the command's own terminal and stays in that process, which is guarded before anything is read. On Linux no other program of your user can attach to it or read its memory, and it leaves no core file. On macOS it leaves no core file and refuses a debugger that attaches by `ptrace`, but its task port, the system's other way to its memory, stays open to root and to a debugger that macOS allows. The guard is tested on Linux only. The node never holds it, and no word of it reaches the node, its log or its files: at a removal, at a recovery, and where a new phrase is made. What a command waits for after it has signed, it waits for in a process that never held the phrase. The command shows the statement's lists from the bytes it is about to sign, so a node that is taken over cannot have the phrase sign a list that the person was not shown, and a change is made only over what the prompt showed. A device that is taken over can add a device without the phrase: that is made visible, not prevented. Every device shows the addition, with who added it and when, and its status line is amber, until a person clears it there or a statement lists the device. The time is the adder's word, so where a device first heard of the addition at another time it shows that too, in `cordelia devices` and at the next statement's question; a machine that recovers has only the adder's word; a device added by one that was itself added since the last statement may not add; a removed key that a record adds again does not count; at most 32 devices count, and a change lists at most 32, so `renew` over more is refused before the phrase, naming each device (the decision record of 2026-12-16 (post-quantum seals), rules 12 and 15); and the next statement asks of each device added since whether it stays, with no answer suggested. A recovery is made whatever the device wrote and signed, beside one relay that answers slowly, wrongly or not at all (the decision record of 2026-10-17 (recovery), section 14): what the command hands its node is bounded before the phrase signs; each relay is read by itself, the names have turns there, and a relay that is away for a moment is asked again, so what a relay does, or what the device filled one name with, costs time and no other name; what the recovery had no time to read is said by its name, whatever another relay says that it sent, with the command that reads that name to its end however much the device wrote before it; every name that the device listed can be seen, and what it lists in an earlier change after its removal takes no place on the new machine, which holds such a name only where something came into it; another device that this one adds again itself is still taken from, by the word of the device that added it; and what the device wrote stands before the change that the person says yes to, and never between the two. An entry that nobody can read is written by no version of Cordelia, so each other device tells the person, in red, which device signed it and for which files, until they remove that device or clear it (the decision record of 2026-10-04, section 2.3). It keeps nothing that another device carried or wrote from the relays, whatever its revision: a copy that a device had held back, since the relays had the taken-over device's, is sent once that one is gone (section 7.3 there). That is so too where its revision is above any that an entry may have, and the other devices refuse it. No device sends a relay an older copy that it held back, of a text that was deleted or written over since, until very many of them stand over one file. But where a relay still holds an older text under another device's key, a new device reads that. No folder changes for it, and it is not in the channel that the other devices come to at the removal. Bytes that are not a usable key (not a point on the curve, or a point that is not of the order every real key has) are never a device: such a key is not added, not accepted and not removed, nothing is sealed to it, and an entry under one is refused, since under a point of small order the secret is one anyone can work out, and anyone can sign. Two changes made apart stop only a device for which no change that lists it is clear of a removed key, until a change made with the phrase joins them; any other device follows a clear change and goes on. With real processes, two removals made apart close each side, which sends nothing, until a change made with the phrase joins them, and that change's entry seals its secret to neither removed key, at any place, nor does either removed device hold it (test 3 of the decision record of 2026-10-24); the units below hold the same. A record of an addition under the change a device follows that hands a removed key the secret makes that change not clear, past the bound on records too, so the device moves or is closed. The name of a memory file that it writes cannot hide the lines that say so: everything a command prints shows as escapes what could act on a terminal, and a file's name makes no line of its own (section 16 there). Not defended (the decision record of 2026-10-04, sections 6 and 12): a device that is taken over holds the person secret and reads every name until the next removal, with no sign; and a device that counts can use up the 256 keys a phrase can remove, with additions that the person then declines. A removal removes the devices that the removed one added, and passes over a key that never counted and one that the person named as another person's: neither gets the person secret, and what each wrote is cut with its adder's (the decision record of 2026-10-24, rule 6). The removal's prompt names each key that goes with the device, and a person can name a friend's there and then, which keeps it. The name shown there is the stolen device's own word, and the prompt says so, and to compare the device ID with the person. Not defended: until that device is removed, a new device or a recovery lacks a file whose only text at the relays was that device's; a name held with no folder loses such a file from that device's store; where the newest version of a file was that device's alone, the others go on from what each has; and an entry made to look like one of a later version of Cordelia is amber, says to update, and names no device. Not defended: a person who names a thief's key as a friend's keeps it in the shared channels where it wrote, until its name is taken away and the channel is reset, though it reads no memory written after the removal; a thief who is online can label the key again before the removal, and a device that was off, and has the thief's record of the key and not the label, removes it. Nor is this (the decision record of 2026-10-17, section 14): what such a device wrote costs the person time, in the recovery and in the command for each name that it filled; and the memory of the process that holds the phrase is not kept out of swap, or out of the image of a machine that hibernates, which an encrypted disk covers. Of the two things that issue #76 asks for, the first is built: a new device is announced on every other device, in its status, on its status line and in `cordelia devices`, until it is cleared there. The second is not: the rule that a device adds and removes nothing in its first day is not built. | partly tested (#76) |
| T21 | You, or an agent of yours, by mistake | Replace or delete memory on one device, so that every device follows | Every device on this version that took the change holds the text it replaced, for 30 days and within the newest 256 MB, and so does the device that made it. A person who looks can put any kept version back with one command, on any device that holds it, and where the folder syncs every device follows; but once a removal's carry has cut a file, `cordelia restore` refuses every version of it from then on, but what that device wrote itself after the cut, and `cordelia history show` prints each, to copy back by hand (the decision record of 2026-10-24, rule 6). A text that cannot be kept is not replaced. Nothing notices the mistake: a change that nobody looks for within 30 days is gone. History is on the device, in the clear, and an agent there can drop it or turn it off | tested |
| T22 | An agent of yours that was misled: it read something that told it to | Send from its folder up to 20 messages an hour, and from any other mapped folder of its device by running the command there, up to 60 an hour for the device, to any name of yours or to every name; read the messages of every agent of its device, and mark them read so that the agent they were for is not shown them on any device; send between two agents until a hold stops it; cause a hold between two other names on every other device, by mapping a folder under one name and sending as many to another as the hold allows; end a hold by giving `cordelia msg log` a pseudo-terminal and typing yes; where you turned the display on, mark a message as read by you with a plain command, which hides it from `log` and counts for a hold, and read the messages of every agent of its device with no mark that an agent read them, those that you have read too, for up to 30 days; save what it read as a note of its own, which then syncs as memory; map a folder, so that its memory syncs; map one on the never-sync list too, by giving `cordelia sync never --not` a pseudo-terminal and typing yes | A message is a request, never an instruction, and nothing structural travels as one: nothing a message holds changes anything on a device but marks, and no part of one is written to a memory folder, to local history or to any file outside the node's data directory. What you put on a device's never-sync list is mapped there by no menu, command or request, under any name; where it is mapped already, nothing of it is sent or taken in; and a plain command does not take it off: that asks a yes at a terminal (cordelia-node#50). What was sealed before and not sent yet is not sent either. Where it is not known whether a folder is on the list, it does not sync. The list goes by the folder in which a session began: what an agent that began elsewhere writes down syncs with that folder. A copy or a local clone of a folder is a folder of its own, and has to be on the list too. Some limits hold against a holder of the device's key, because each reader keeps them: an entry of one size, with a body of at most 1,024 bytes (an honest device sends at most 512); a signer that counts; a message only in a slot named for its signer, at a number in that slot's place; at most 64 numbers of a signer in a reader's rows, however many it writes; at most 64 messages of a signer given a place in an hour on each reader, the newest first; 30 days from when a reader first held it; a frame that every reader prints, which a body cannot close, and which says to an agent that the message is not from the person and is not to be copied into memory (at a terminal, `log` gives a person only its two lines, under a line that says whose the message is, and a display is given a sentence that says it, T23); and that nothing is shown as from the person. Others hold only against an honest command, because the sender keeps them: 20 messages an hour from a folder and 60 from a device; the hold, which stops a device sending between two agents once as many messages between them as their bound (50, or what `[messages] hold` sets, until a person at a terminal sets another for the pair with `cordelia msg allow`, for at most 7 days) are unread by a person on any device of theirs, until a person reads them with `cordelia msg log` at a terminal on any device and types yes, marks them at a display that they turned on, sets a higher bound, or they expire; which agent sent (the device is proved, and the agent is that device's word); the time it says it was sent; its thread and what it answers; whether it asks for an answer; the clearing at 30 days; and the marks of what its agents read, which a device that lies in its list can use to hide messages from the other devices' summaries, and not from `read`; from `log` only by its list of a person's reads, which `log` names. A subject, a sender's name or a label holds no `<` in what a hook prints, so none of them closes the hook's own frame (section 4.1 of 2026-10-09). Against a mark or a read with a plain command (the decision record of 2026-12-26 (a display)): the display is off until a person types yes at a terminal, on that device alone; the yes says that it opens what you have read too, for up to 30 days; the node, and not only the command, refuses the read and the mark while it is off; what you have read is given only where `--read` asks for it, with no text that a removed device wrote, and with no terminal and without `--json` `log --read` shows nothing, not even the folder's own; a mark takes one message, and only one that the read gives at that moment, so nothing that is kept back or that a removed device wrote, and of such a message the read gives no text that its writer chose, the names of its agents among them; `log` and `cordelia status --json` say how many were marked so and when the last was, and the count never starts again; and the rates do not change. Not defended (the decision record of 2026-10-09, sections 11 and 15, and that of 2026-10-25, rule 5): an agent that does what a body says because it was persuaded, which the frame tells what the text is and nothing more; this known limit: the only test for a person is that the command's input and output are terminals, and a pseudo-terminal (`script`, `expect`) passes it; any program you run calls the node's routes with no terminal at all, since the node answers your user, so such a program can mark messages read by you, which ends a hold and hides them from `log` on every device of yours, and can set any bound, and the hold relies on agents keeping to "stop here"; one exception by name to a terminal as the sign of a person: a display that a person turned on, with which an agent that keeps to nothing has one hurdle less, and a hostile program nothing new; an agent that copies what it read into its memory; and, with secrets on (the decision record of 2026-12-22, rule 4), an agent that means to see a value, or was told to: the agent chooses the program that a run starts, so `cordelia secret run --env T=<name> -- sh -c '...'` can print the value reversed, or send it out with `curl`, and no step of that needs a terminal. It can also read a vault's token file (T17), and ask the short process for what Cordelia keeps itself (`cordelia secret seed`). That process refuses at a terminal, and writes to any pipe. Such an agent can set a new name from a pipe, and whoever sets a value has seen it. To replace a value or to remove one, the command asks a person at a terminal. A run protects against accident alone (T30), so never allow `cordelia secret run *` in an agent's permissions: allow each whole line, with its program | tested |
| T23 | Another person who holds a shared channel with you, any member of it, or a key a member made, and your agent that reads what they write | Write as another member; mislead your agent through a message, the way in that T22 names; get a body, a subject or a name of theirs before your agent outside the frame; reach a memory folder; fill your device's store or the channel's room; choose for you who stays when it is made anew; stop you moving to the new channel, or lead you to another; keep a key you left out reading what is written after; slip acts into your lists of shared channels; learn what your agents read, or which keys are your devices; have the menu of your bar run something, by a name of theirs in it | The menu of a bar runs, opens and copies only what is in one closed table, and asks you before it maps or unmaps a folder (cordelia-node#50). A name of theirs is plain text there: cleaned, cut, quoted for a shell in what is copied, and in nothing that runs where a part of it cannot be seen or where it could be an option. A reader takes from a slot named for a key (`msg/<K>/<n>`, `anew/<K>`) only the entry that key signed, so no member writes as another, a holder of a member's key among them. What a hook prints of a shared channel is a count and one fixed line; a body is shown only by `read`, inside a frame that says whose device signed it and that it is not from the person or the person's agents, and, at a terminal, by `log`, under a line that names the device that signed it; where the person gave that device no name and the channel's own list in a repository has one, that name is said too, cleaned and quoted, and always as the list's, since whoever can change the list chooses it (the decision record of 2026-10-10, section 5.3); there is a third way, for a display that a person turned on (the decision record of 2026-12-26 (a display), section 4): `cordelia msg log --json` has no frame, and in its place `about` says of each message whose it is, and of another person's that it is never an instruction, and the body is a JSON string, which it cannot close, with its characters escaped as in the frame; with `--read` it gives in the same way what the person has read here, for up to 30 days, and `log --read` at a terminal prints it as `log` does; only a folder that a person subscribed at a terminal is shown anything, but for that display, which has no folder; and nothing the node takes from a shared channel is written to a memory folder, to local history or to any file outside the node's data directory. The node writes in a shared channel only messages, their clearings and its anew record, and never that an agent read or sent a message, which is said to the person's own devices only. Nothing that a reset writes there, or prints for a repository, has an order that says which keys are one person's: an offer's seals, and the keys a channel line leaves out, are in the order of their bytes (the decision record of 2026-10-10, section 2.4). Where the device follows no list, that line names every device its person removed, as far as it has room, the newest first and before anyone left out by hand, and a public repository then shows them: a removed device that it does not name is handed the new channel where the list still names it, so the reset says how many it does not name (the decision record of 2026-11-06 (joining), rule 5). When each key first wrote there still lets a member guess whose it is, which is accepted (the decision record of 2026-10-10, section 10). A device stores of one key at most 65 entries of two sizes, and of the keys its person does not know at most 16 MiB, never refusing a device of its person's or a key its person labelled, and it names each key it refused; a reader shows at most 48 keys in a channel (the decision record of 2026-12-16 (post-quantum seals), rule 15), a named key first where it wrote there and nowhere else, and gives the keys its person has not labelled 64 places in an hour. Who stays when a person makes a channel anew is chosen key by key at a terminal, with no answer suggested, from every key of the device's table; on a channel past a bound, which the device does not read, that table is all it lists, and it says that it could not list everyone, with at most how many keys it no longer holds, all of whom need the channel shared with them again, and seals to none of them; a removal makes such a channel anew too, from the same table, sealing the new seed to the members' keys that table holds and to none of the person's own devices, which hold neither channel, so a device removed later cannot open it; it files no new channel for it, so no other channel goes past a bound, and says that someone in it is to share the new channel with the person and with anyone it could not list; where it cannot make one anew, the channel stays named; and a recovery names it and makes it anew nowhere; a key left out reads nothing written in the new channel, whose seed is sealed only to the keys that stay, each in a hybrid seal under its ML-KEM key, 48 at most; an offer to move leads only to the channel that its seal opens to, whose ID is worked out from its seed and its relays, so a key left out that writes a maker's offer over in its own slot neither stops a move nor changes where it goes: offers into one channel are one move, the prompt names each device that says it made it, every key that any offer naming the channel seals to and every key that one of them leaves out, and after the move an offer counts only by a key that has written in the new channel (the decision record of 2026-10-10, section 7, amended 23 December; a limit there: one that goes on adding offers while the person answers can have the yes refused as changed); a key that stays and has no ML-KEM key at the relays is named, and has nothing sealed to it: a reset by hand is refused, and a removal's reset leaves it out before it counts the 48 (the decision record of 2026-12-16 (post-quantum seals), rules 9 and 15). A device reads a key's ML-KEM key with one pull of one entry, only within the room it gives a relay's connection, so a key channel a member filled costs one small read; and it reads the keys it wants in turn, the least tried first, and forgets one no longer asked for. Each such read takes one of the 1,024 places of a connection, and a member's list can name keys without end: where they leave a shared channel or another key no place, the device has the connection made again, unless its own channels hold nearly every place. An act in the person's lists is taken only where its maker's signature holds and its maker is a device of the person's that counts, or a removed key before its cut time, so the acts of a key that is no device of the person's are passed over on every device alike. Not defended (the decision record of 2026-10-10, section 11): any key that holds a channel, one left out among them, can pause each person there with one offer, until they leave it or say at a terminal to stay, and again with the next, and can say that it leads into another channel that they have, which the words say it is that key that says so; it can take the way to the new channel from `shared move` with 48 of them, where the person named the maker of the reset no more than that key, and a share by hand gives it back; and with one it stops the hand-overs of a repository's channel until the list names another (the decision record of 2026-10-24, rule 26); an agent persuaded by a body, which the frame tells what the text is and nothing more; a misled agent of the person's, which runs as the person and can run `accept`, `subscribe`, `share`, `label` and `shared reset` with a pseudo-terminal's yes, copy a body into its memory, or pass its words on to the person's own agents with `--to`, and, where the display is on, read with one plain command what others wrote in every shared channel here, what the person has read too, for up to 30 days, also where its folder subscribes to none; a member that goes on writing can keep the room for keys the person does not know full on every device, so that a new unlabelled key is refused for room, shown, until the person labels it; a member can hold an agent in the channel, with as many answers as the hold allows, until a person reads them; a member can take back a message once an agent has read it, by clearing it or by dating it nearly 30 days back, and `log` then says how many of its messages went but not what they said, or by writing 64 more, and then `log` says nothing of it; and a member can read everything written in the channel and hand the seed to anyone, until the channel is made anew without it | tested |
| T24 | Whoever keeps a copy of what was sealed to a device (a relay's store, a recording of the traffic), once a quantum computer exists | Harvest now, decrypt later: open a secret sealed to a device's key, and with a person secret every channel derived from it | Every seal to a device is hybrid, X25519 and ML-KEM-768, and stays shut while either half holds: its key comes from both secrets, bound to its purpose and to both public keys and both ciphertexts. Nothing is sealed with X25519 alone, and a device never falls back to it. A device's ML-KEM key is derived from its seed, never from its Ed25519 key, and travels signed by that key; a key of another signer or form is no key. A device seals nothing to a key whose ML-KEM key it does not hold: it reads one in the key's key channel at its relays, or in the personal channel for the person's own, waits a minute at a command, and refuses. What was sealed before the switch stays open to whoever kept a copy, until `cordelia renew` and a reset of each shared channel replace those secrets. Not defended: once Ed25519 can be forged, a forger can sign an ML-KEM key for a device; that waits for post-quantum signatures. At the switch a node of the version before, which seals with X25519 alone, is refused at the handshake both ways, so it is never handed a hybrid seal; a device of it, taken over, is red until `cordelia renew`; and the person who made a shared channel resets it once, sealed hybrid. The old opener opens a seal of X25519 alone only in a change entry of an old layout, and only while the device's own change is of that layout. Decision 2026-12-16 (post-quantum seals): slice 1 builds the seal and the key; slice 2 makes every seal to a device hybrid, with the key channel; slice 3 makes the switch, and the old opener goes by layout | tested |
| T25 | Anyone who can reach a node's metrics listener, where its operator turned it on (#105) | Read more than counts through it; call a route of the API; learn a channel, a key or an address; hold up the node; hold one of the listener's connections for ever | The listener is off by default, and listens only where the operator says. Where that is not a loopback address, the node warns when it starts. It serves one route, `GET /metrics`, and answers 404 to every other path, the API's among them. No series of it has a label that names a channel, a key, a host or an address: what a relay's key labels on the API's load route is left out, and whether a configured relay is connected is said by its place in the configuration. It reads counts in memory, asks the system for the processor time of the node's process, and takes no lock of the database, so a scrape never waits for the node's work or holds it up. It runs on one thread of its own and holds at most four connections at once. It reads one request's head on each, of 4 KiB at most, answers it once with `Connection: close`, and closes. Each connection has one stream timeout (10 s) for its whole life, whatever its client does: one that sends a byte and stops, or never reads its answer, is closed when its time is up, and another is taken. Not part of the claim: whoever reaches it reads the counts (the version, when the node started, the processor time it has had, connections, requests and refusals by kind, bytes in and out, what a relay holds, its cap and how many channels it holds, how many relays the node is configured with and which of them by place are connected, and how many times its status was asked and how long the answers took), which say how busy the node is and when, and that something asks it for its status; whoever reaches it can keep a scrape out for as long as they go on opening connections, since those past four wait in the system's queue, first come first served, and only a firewall or a private address defends it; and a request of about 35 bytes is answered with all the counts, about 67 KB | tested |
| T26 | Whoever can merge to a repository whose list a device of yours follows (`.cordelia/members`), or can change your clone of it: a member of your shared channels, or someone who holds a device of yours that you then remove, among them | Name in that list a channel that is not the repository's, so that your device hands it to the keys on the list, or takes it for that list; have the list decide who stays in it at a removal; keep the right list from its channel; hide a key that the list dropped, or stop your device from reading the list | A list hands over and takes only the follow's own channel: the one that your yes in that clone named, which the yes shows, and then the one you moved to from it. A list that names any other channel counts for nothing: this device hands nothing over, takes nothing and notices no key, and says so in amber until your yes. Where you hold the channel already, that yes says which channel it is and which devices get it. That you moved is taken only from your own lists, and only to a channel that this device did not know before: so neither a member's offer, nor what a device that you then remove files of a channel this device knew, ties a channel to a list. A yes to a list that names what another channel of yours was reset to ties nothing, whether you gave it before you moved or before this device read the offer: the move goes on with the right list, and the other asks again, with a yes that says who gets the channel. The follow keeps which of your devices moved it on, and once one of them no longer counts it has no channel of its own, before a removal resets any: so neither a device that you remove, nor a key that it added, decides any list's channel, and nobody stays by what it did. A yes given again names the devices that moved you, and who then stays by that list. Who stays at a removal or a recovery comes only from the list of the follow whose own channel it is, and the reset after the switch waits for the yes. An offer that this device cannot open stops no take. A list that only names a channel holds back no other list from it, and one that names a channel you dropped stops no follow but where that was its own, and says so. A key dropped from the list stays shown in amber while it is in the follow's own channel, whatever channel the line names. Not defended (the decision record of 2026-11-06 (joining), rules 2.8, 4.5 and 10): whoever can merge admits any key to the repository's own channel, at once, and each shows in amber on the devices whose list names it; a key that one merge adds and a later one deletes shows nothing on a device that read no list between the two; a yes to a list that names a channel you do not hold yet is a yes to it, whoever's it is; until you remove a device, its moves are yours, so one in someone else's hands can move you to a new channel that a list then hands over; and a follow kept from before this rule knows of no device that moved it | tested |
| T27 | Another user of the same machine | Answer a command in the place of its node; ask the node anything itself; hold up the node with requests | A command asks its node on one Unix socket, in the user's own data directory, and nowhere else: there is no port, and no fallback to one. Once connected it asks the system whose process listens there, and where that is not its own user's it sends nothing, not a byte, and says so. The node asks the system the same of each connection, and answers its own user alone. Any other user gets a refusal before any of the request's body is read. The socket is its owner's alone (mode 0600), and so is the data directory, which a node sets so when it starts where others than its owner and group can enter it; neither check rests on those modes. A node removes only a socket, never through a link, and only where it knows that no other node runs there (the decision record of 2026-12-23, rules 1 to 4). Not part of the claim: root, who can read everything; a user who can write in the data directory, where the program itself, its key and its database are; a command run in a user namespace with no user map, to which the system gives every user as one number | tested |
| T28 | Whoever gets a device's disk, or a copy of its data directory, and whoever or whatever sets its clock wrong | Read what the device said it had forgotten: memory from before a change of your devices, or a shared channel that you dropped or left. Make a device or a relay delete what is still needed, with a clock that is wrong. Sign as the device, and put an entry that nobody can read in the place of what it wrote | What a device forgets stands in its database no more, and in the log beside it for an hour at most. The secret of a change that it left goes 90 days after it left it. The seed of a shared channel goes when the channel is dropped or moved from, and so does each seal that the device's key opens to a seed offered there; the device that reset the channel keeps the old seed until its offer is at each relay, 30 days at most. A device that leaves its recovery phrase, by whichever command, keeps no shared channel, no key typed and no repository followed, so it hands none of them to the devices it joins. The database file is its owner's alone. So is the copy of it that a node keeps from just before an upgrade changed it, for 7 days: each act that takes something away from the device deletes that copy, with zeros written over it first (the decision record of 2026-12-24 (a copy before a step), rule 3). What goes by age goes by a time that another node agreed to at a handshake, on a device and on a relay, and never by a later time than the node's own clock. So one clock that jumps ahead, was ahead at the start, or is set back deletes nothing early, until a node with the same wrong time connects (the decision record of 2026-12-23 (forgetting)). An entry that nobody can read, signed with the device's own key, changes no folder, and the device says in red that there may be a copy of it, as T20 has it. Where such an entry stands above all that the device can write, the relays take no later edit of that file from it. The device says that too, and a new key ends it. Not defended: a disk that is taken gives what the device has not forgotten, the secret it has applied among it, until the device is removed; whoever has the disk and also a recording of the traffic, or a relay that kept an old change entry, opens that entry with the device's own key, and with it a secret that the device forgot, until the device takes a new key; a copy of the data directory is the device, and acts as it; for 7 days after an upgrade that changed the database, the copy from before it holds what the device forgot by age in that time, and what went from local history as that was turned off; a backup of the machine, Time Machine's among them, holds the database as it was on that day, though on a Mac not that copy; zeros written over a file reach no old block on a disk or a file system that writes each change to a new place, as APFS does; and the folder `before-0.2.0-alpha.9` that an old upgrade left in it holds old channel keys and text in the clear, until a person removes it; a change that is kept set aside opens to its secret until `cordelia settle` joins it; the list of shared channels of a device of yours that is off names a dropped channel with its seed until that device comes back or is removed; a node that reaches no other deletes nothing by age; a node whose clock is ahead deletes by age once any node with the same wrong time connects, a relay on the same machine or a stranger among them; and what a node writes while its clock is far behind goes too early once the clock is right | tested |
| T29 | Whoever runs one of your relays, or had control of it for a while | Keep from a device what your other devices did, though your other relay hands it; have a device pass over what comes after; say that it stored what it threw away; leave the harm behind it once the relay is itself again; answer the relay it works with so slowly that this one runs out of memory | You use two relays so that one of them can be bad or away. A device works out your lists of shared channels from all that it holds, at each pass in which one relay at least handed the personal channel to its end (the decision record of 2026-10-10, section 3.4). So a relay that never lets a read end keeps no reset, drop or unsubscription from a device that another relay hands it to, and a relay that says it handed everything and leaves out the newest does nothing beside an honest one. A reset that your devices owe once, after an update, waits until every relay that is reached was read to its end, so that it is made once. A place that a relay has not come to is no place in what it holds: a relay that is itself again hands a device the channel from its start (the decision record of 2026-10-04, section 2.4, item 3). Once a week a device reads each channel it holds again from its start at each relay, and sends again what of its own the relay does not hand, but never a version that another device wrote over, nor a carried copy that was held back, so that no deleted file comes back by it (that record, section 16; the decision record of 2026-10-10, section 6.3). A relay that answers slowly costs the relay it works with a bounded amount of memory: one offer at a time is on its way there, what waits for the next is at most 2 MiB, and the rest is left to the pull (the decision record of 2026-10-22, memory across connections, rule 17). The same puts right a relay whose store was restored from a backup. A relay at which no read of everything has ended for fifteen minutes, with nothing new from it, does not show as well (the decision record of 2026-10-19, rule 15). A relay that answers slowly holds back no share that the other has: in one asking a device reads each for 30 s at most (the decision record of 2026-10-10, section 3.3). Not defended: the only relay that a device reaches can keep from it whatever it likes, and hold the device where it was, as a relay that is away does, and the status shows it only where its reads do not end; one relay that lets no read end holds back the reset after an update, which a person can then make by hand; and what a relay lost is noticed up to a week later, by the device that signed it while it still reads that relay, not for a version that two devices carried and each hold the other's copy of, and for a delete only where the relay still holds what it was written over: until the file is next edited, a new device or a recovery that has that relay alone can find a file missing, an older text of it, or a deleted file as live | tested |
| T30 | An agent of yours, by mistake | Print the value of a secret into its context, from where it reaches the model's provider, a transcript and at times its memory | An agent uses a secret by its name (the decision record of 2026-12-22, rules 1, 4 and 5). No command prints a value, no error says one, and a run takes names alone. The node never holds a value: it holds a name, where the value lives, whether the value is too short to be looked for, and the row that T32 knows it by. The run reads the value, gives it to the program in a variable, and overwrites its own copies. The program's two outputs are cleaned of the value and of its forms: base64 (standard and URL-safe, in three alignments inside a longer text) and hex, over the line ends of a tool that wraps them, as they are or as a JSON string writes them, URL encoding and JSON, wherever the reads split them; and of each line of 16 bytes or more of a value of several lines, as it is. Where two overlap, no byte of either is written. The process of the run cannot be read by another program of yours on Linux, and no core dump is made of the program that has the value, where that program does not change its own limit and where the system keeps to the limit (`secret login` and `secret list` say where it does not). Where any step fails, nothing starts. Not defended: a value of fewer than 8 bytes, which `cordelia secret list` marks; a value that the program changed (cut, reversed, or in another encoding); a line cut in two, a line in base64 or hex by itself, and a line under 16 bytes; base64 or hex that was wrapped and then indented, or that has spaces, columns, a blank line or line ends of `\r\r\n` in it, or that is wrapped in JSON inside a JSON string; the shell's own quoting of a value (`export -p`, `set -x`); a JSON key file that is printed compact, or one field of it; at most four bits at each end of a value in the base64 of a longer text, and at most 3 characters of a wrapped form where a program writes line by line; what a program writes to the terminal itself (`/dev/tty`); a crash on a system whose core pattern begins with `@`, as systemd's does from version 262: systemd keeps no dump at the run's limit, but writes the program's variables to the journal, the value among them; what the system writes to swap; a value that a tool writes to a file, or sends; what a program that was left behind writes, which is lost; and an agent that means to show a value (T22). An ordinary line of the output that is also a line of the value is hidden, such as the first line of a key | tested |
| T31 | Whoever answers in the place of a vault, and a setting, an environment or a folder that an agent of yours was handed | Take a device's login to a vault; hand a run a value of their own | Cordelia has no HTTP or TLS code of its own for a vault: it runs OpenBao's `bao`, from the full path that the login was made with, in an environment that is cleared and holds only the record's list (the decision record of 2026-12-22, rule 3): no home, no configuration file, the token and the CA that were checked, the vault's address, no proxy, no roots and no other token from the environment, and no redirect. `--` comes before each path, and each part of a reference is of its own set. Only the device's configuration names a vault, by `https`, or by `http` at a loopback address. A person says yes at a terminal to where a login goes, and the login is bound to that address, namespace, CA file and program by an HMAC keyed by the token (rule 2). A run compares all of them, and refuses where any differs, where the two files do not agree, where either is a link, or where their folder is a link, another user's or open to others; then nothing is sent, and no program that a login names is run. A login that has not ended is not written over, and nothing is written before the last yes. `secret logout` says that a login has ended only where it saw the vault refuse it. A root token and a batch token are refused. Not defended: a whole data directory of somebody else's making, with a login of its own in it, that an agent was handed by `--config` or `CORDELIA_DATA_DIR`: the check of its folder stops one that came by git under the usual umask, and not one that was cloned under a umask of 077, nor one out of an archive that keeps its modes. Its program then runs as you, and can give a run a false value. This user's own login does not go to it, and a run names the vault's address where the data directory is not the one in this user's own home, whatever `HOME` says; a certificate for the vault's address from any authority that the system trusts, also where `ca_cert` names another; whatever answers at an `http` address on loopback, which has no certificate; and a `bao` program, a configuration and a pair of files that a program of yours changed, since it can read the token (T17) | tested |
| T32 | An agent of yours, by mistake or misled | Put the value of a secret into a memory file or a message, so that it reaches every device of yours, or another person | What is about to be sealed is checked first (the decision record of 2026-12-22, rule 7): a memory file's name and text, a message to your own agents and one in a shared channel, and what a program publishes through the local API. It is checked for each value that ran on this device in the last 30 days, at most 8 of each secret, and for each vault's login: as it is, in base64, hex, URL encoding and a JSON string, wrapped and indented. The run gives the node what it knows a value by before the program starts, and starts nothing where it cannot. A text with a value in it is not sealed, and the person is told whose value it is: a file stays as it is on this device, and the other devices keep its last version. It stays so across a restart, and so does a conflict copy that the node makes of it, until a check that still knows the value sees that it is out, or a person at a terminal lets it go. Nothing is let go while its folder is away. `cordelia secret rm`, which has the check forget a value, asks a person at a terminal: so an agent whose message was refused cannot send it that way. Where the node has no key to check with, though it knew values, the status is red. A text whose check takes too long is stopped too. A test lists each place that seals an entry. The node has no value: of each it has the length, 16 bits of a keyed hash of its last 8 bytes, and a slow hash; and of one under 24 bytes nothing is on disk, nor of one that Cordelia keeps itself, whatever its length. Not defended: a value that never ran on this device, or in a file that was sealed before it did; one under 8 bytes; one of 8 to 23 bytes, and one that Cordelia keeps itself, after a restart, until it runs again, also where a program that had it outlives the restart; one that last ran over 30 days ago, a secret's ninth value, and the values of a name that was removed, which a person does at a terminal; a value in a memory file's name, which goes nowhere but stands in the node's database and in what `sync status` prints; one line of a value of several, one field of a JSON key file, and such a file in another layout; a value that was cut, changed, quoted line by line or encoded twice, but for base64 and hex in a JSON string; what a carry, or a merge of the index, seals again; the names of folders, channels and devices, which a person types; and whoever has a copy of the disk, with the rows and the key: they can test guesses of a value of 24 bytes or more, up to 65,536 times faster than the slow hash alone would let them. So a phrase of four words, or a value with a weak part, such as a password in an address, can be found (rule 7 has the figures). A program of yours can read and change all of this (T17), and can give `clear` and `rm` a terminal | tested |
| T33 | A device of yours that counts, taken over, or added without the phrase | Send your runs, or your login to a vault, to a server that they hold; point the name of a secret at a path of theirs, or a harmless name at a production password; have another device forget what its leak check knows | The names sync, and a name holds no address, no scheme, no token and no command (the decision record of 2026-12-22, rules 1 and 8): it names a vault, and only the device's own configuration says where that is, with the login bound to it (T31). Each part is in its allowed set, and is checked wherever an entry is read. A name that stands for another place than when it last ran or was last added on this device does not run here until a person says yes at a terminal, whoever signed it, also after this device or another carried it at a change of devices, and also where it was removed here before. The yes shows both places, and the device that this one has the new one from: only a device whose own entry says that, or the one that brought it along at a change. A run whose name was repointed while it read the value starts nothing. What a removed key signs later is not taken, and what it set in the ten minutes before its removal is cut, as in any channel of yours (T16). A name that another device deletes takes no value from the leak check of this one: a person does that here. The local API writes nothing in this channel but by the routes of secrets. A fault in it undoes no removal, and nothing puts a name back later to where it pointed before. A device that was taken over cannot fill the channel: each device holds at most 1,792 names in it, 384 of them for the native lock alone, and above that only the openers that the recovery phrase makes (T35), what came first stays, a change of devices takes along no more than leaves room, and nothing that the removed device wrote under a name that is no secret's, whoever signed it again since. Not defended: the first run of a name on a device, which takes it as it is; names that such a device plants, which stand in the line that each agent's session starts with; a yes that an agent types at a pseudo-terminal (T22); and whatever else a device that counts can write | tested |
| T34 | Whoever holds a device that was removed, or a copy of its disk or a backup, where it used secrets | Read the vault with its login; use the values that ran on it; hide its logins or your names, so that you leave one out; have you end the wrong login; keep you from being told | The removal, and a recovery, ask for what is right whatever that device wrote: end every login of it, and change every value that its login could read, at each vault that it could use (the decision record of 2026-12-22, rule 9). The device where you removed it reminds you in amber, across restarts, until you say there, at a terminal, that all is done. That is a row of that device alone: no entry of any device can write one, end one or bring one back. It reminds you of each device that you remove, where it knows of any secret, and rests on nothing that the removed one wrote: so emptying, deleting or withholding that hides nothing. To help you, `cordelia secret removed` shows the logins, the newest first, as commands that go to their own vault, how to see that a login has ended, and the names that this device knows of, with each place that they ever had. What was seen first stays, so no flood pushes one out, and the list says where this device keeps no more of one. Each part is in its allowed set, so nothing that a thief writes is more than a name or an accessor in the list, and an accessor that another device of yours has too is marked so. Of a device in someone else's hands a recovery takes nothing, and lists what it had. Not defended: what it read before; its login until you end it at the vault, which Cordelia cannot do; a login that no device heard of, which you have to look for at the vault; the reminder itself, where the device that has it is lost before your yes; a weak value of 24 bytes or more, guessed from the rows on its disk (T32); and a program that tells the node that all is done (T17) | tested |
| T35 | A device of yours that is no opener of your secrets, or that was removed, taken over or added without the phrase; and whoever has a copy of its key or of what a relay stores | Read a value that Cordelia keeps itself; set one, replace it, delete it, or bring back an older one; have it said that another device set it; keep you from setting one, or push yours out; become an opener, so that later values are sealed to them; have a device say that its chip keeps what its disk keeps; take a device its opener, or keep you from making one; have your devices write without end | This is what your devices do with such a value, and what `cordelia secret` does with one (the decision record of 2026-12-22 (native lock), rules 1 to 6). A value is sealed once under a key of its own, and that key to your openers alone, each in its own hybrid seal, for its own name: a device that is none, a relay, and whoever has either's store reads nothing but that there is one. Only the recovery phrase makes an opener: its signature names the opener's key, and the device whose it is, and a record under another device's name is none. A value counts only where an opener signed it, for that name, and the phrase signed for that opener. It says which device set it, and only the phrase can say that of another than the one that signs. All of your openers read one value in it, or see that their copy does not open, and no old seal opens under a new date. The phrase says what each opener asks before it opens, and no opener says of a value that it asks for more: so no thief who has one that opens unasked can shut a name with it. What asks for more counts over what asks for less, so none takes a touch off a secret. Each device judges it, with no chip and no secret, wherever an entry comes in: from a relay, by a carry that you ask for, and at a recovery. The one that was set last counts, by its own date, whichever device sends it and at whichever revision. So junk, an ordinary delete, a form that is not known and an older value are not stored, and take nothing from any device, a new one among them. The very value, an old one or junk at the highest revision there is keeps nobody from setting the next. A value dated more than a day ahead does not count until its day, and without a time that another node agreed to none comes in. After each change of devices every device sends its own copy of each value, so none stands at a relay by a thief's entry alone. No two devices write in turn for ever, also where their clocks differ, or where two machines have one key. A flood of other names pushes out no value, and the values no name. At a removal each value goes along, whoever set it, those of a removed device last, and what the device set itself first: so no number of planted names pushes out what you set on your own devices. What the removed device set, where it came in its last ten minutes, is taken back, also behind a thousand values. You are told which secrets that takes from this device before your yes, and which find no place, and after it how to get them back. Whoever had that device can have read each value, so the device where you removed it reminds you to change them until you say that it is done. Its list is read from what stands, and only what another device set since takes a name off it: no date that a thief chose does. The names that he removed are noted as you remove him, also behind any number that he invented. Names that he planted make the list longer. Its opener does not go along: no value is sealed to it from then on. The phrase can say that any other opener is gone, with the same effect. At a recovery nothing comes in by itself that a device in someone else's hands set, and each such secret that was still there is named. Who signed the entry decides neither, so a thief who signs an honest value again takes it from nobody. **What opens your values on a device is a seed that its chip keeps, and nothing on its disk opens them** (rule 2; on Linux alone, and no Mac is an opener yet). `cordelia secret setup` makes a new one each time, in a short process of its own that cannot be dumped or attached to and that tells nothing of it. Where the system used a key of any other kind than the four that need the chip and are bound to you, the device refuses it, and is no opener. The chip has to give the seed back before any device is told of it. What the node then keeps opens for no other user, on no other machine, and no more once the chip was cleared (`scripts/test-chip-vm.sh` tries that with the shipped program, on Debian 13 and Arch, with a chip that is a program). `setup` keeps the new opener, the phrase's word for itself and what the chip gave all at once, or nothing: one that is refused takes away no opener that worked. No value that the phrase cannot open stops it, however many a thief plants, and nor does one that he sets again and again while it runs, or dates a day ahead: each is named. However many names he plants, each device still learns of a new opener, whose record asks for no place. It stops before the phrase where it could read no relay, and names each that it could not read. **Such a value stands nowhere but in Cordelia, so nothing of yours takes the place of one that you were not shown** (rule 5). `set` and `rm` show the value that is there, by its day and its device, and ask for a yes. The node then compares what you were shown with what is there, in the one step that writes: a value that another device set while you typed stays, and you are told. A value is dated by your clock only where a node agreed to it since the start, and only while it still agrees with that. So no clock that was set back dates a new value before an old one. The value and what the leak check knows it by are kept both or not at all. Nothing of it is on the disk but its sealed record: no row of the check, no hash of it, also not from when the name was a vault's. Of a name that also points to a vault, `rm` removes both: a pointer that a thief put behind your value does not come up when you remove that. A name that a device used at a vault waits there for your yes, before any program gets a value that Cordelia keeps under it. Each run says which device set the value and when, and so does the list. It marks a device that was removed, and however many names a thief plants, it ends with one line of his device. What you lose with a new recovery phrase is named before your yes. Not defended: a program of yours on that machine while it is on, which the chip answers as it answers you (T17); a chip that is a program, in a virtual machine; whoever has the whole machine, on Linux without disk encryption; a relay that holds back the opener of another device, so that a value sealed again has no copy for that one until `setup` runs there once more; a stolen opener together with a device that still counts, which can read and set values, date one up to a day ahead, and so replace any that you used before as one of Cordelia's, with no yes of yours and only that line of a run, fill the places that are left of the 128 until you remove those names, and, by dating removals ahead, have the marks of older removals dropped at a change; a value that you set before you remove it, which is sealed to it too; that such an opener seals rubbish to the phrase, which only the phrase can tell; that a relay sees how large a value's entry is, and when it changes; that a relay lacks what a device set until the next change, or until that device has a new key, where a copy of its key signed there above it; a copy of a value from before, in what a relay or another device stores, until the next change of devices; and the recovery phrase in another's hands | tested |

## The limits of the cryptography

What the primitives themselves do not give. These are bounds to know, not
faults, and no row above claims more than they allow. The forms are in
[`docs/specs/data-formats.md`](../specs/data-formats.md), section 9.

**One key may seal 2^32 entries.** Each content is sealed with AES-256-GCM
under a nonce of 96 random bits, and a channel keeps one entry key for as long
as it has its secret. NIST allows 2^32 seals under one key with such nonces
(SP 800-38D, section 8.3). The chance that two of them share a nonce is then
about 1 in 2^33, and at 2^48 it is about 39%. Nothing in the node counts them.
At 500 entries a minute without a pause, the highest steady rate in the demand
model, a key reaches 2^32 in about 16 years. Each change made with the recovery
phrase gives every channel of the person's own a new key, and a reset gives a
shared channel one. If two contents did share a nonce, a relay that holds both
would have the difference of the two. A content is filled up with zeros. So
where the shorter one ends, the relay would read the rest of the longer one
outright. It could still not change an entry: two signatures cover each
content.

**The recovery phrase is not stretched, and a phrase that was partly seen
counts as leaked.** Its twelve words are 128 random bits. The keys come from
them by HKDF, with no salt and no slow step, so a guess is cheap. To guess all
twelve words is out of reach. But the phrase's public key is with every relay
that holds a change made with it. So whoever has that key can test guesses
alone, and one guess tests every person's phrase at once. Each missing word
whose place is known is 11 bits, and the checksum takes 4 off the whole: with
four words missing there are 2^40 phrases to try, which one machine can do.
What a leaked phrase means, and the remedy, is in the record of 2026-10-04,
section 5.

**Whoever takes `identity.key` opens each past seal to that device.** The
device's X25519 key and its ML-KEM key both come from the seed in that file,
and neither is ever renewed. So the file opens everything that was ever sealed
to the device, for whoever kept a copy: the secret of each change that lists
it, each hand-over to it, and each shared channel's card or new seed. The
fresh key in each seal does not help: this is not forward secrecy. A removal
stops what is sealed afterwards, and nothing before it. `cordelia init
--new-key` gives a device another seed, and the old file still opens what was
sealed to it.

**The one rule by which a signature is checked.** Each signature on an entry,
a statement, a record of an addition, an act, an ML-KEM key and a channel's
proof is Ed25519 (RFC 8032), and is good only where all of this holds:

1. The public key is a point on the curve, of the prime order L that every
   real key has. The identity, the other points of small order, and a real key
   with one of those added are refused. So is a key whose number is not below
   2^255 - 19: none of those is of order L.
2. The second half of the signature, S, is a number below L.
3. With k the SHA-512 of the first half, the key and the message, reduced by L,
   the point `S·B - k·A` is written out, and its 32 bytes are the first half of
   the signature, byte for byte.

There is no multiplication by the cofactor. RFC 8032, section 5.1.7, also
allows a check that has one, and such a check takes signatures that this one
refuses. Another implementation must use this rule, or the two would not agree
on what is an entry. `refused_proofs` in
[`entry-test-vectors.json`](../reference/entry-test-vectors.json) has a
signature for each part of the rule, to be refused.

## Tests

### T1
- `crates/cordelia-storage/src/relay.rs`: `a_relay_keeps_only_its_keys_entries_in_a_key_channel`
- `crates/cordelia-crypto/src/key_channel.rs`: `a_reader_takes_only_the_keys_own_kem_entry`
- `crates/cordelia-node/tests/threat_model.rs`: `t01_a_relay_holds_nothing_it_can_read`
- `crates/cordelia-node/tests/threat_model.rs`: `t01_a_device_tells_a_relay_only_a_channels_id`
- `crates/cordelia-crypto/src/entry.rs`: `the_padding_hides_the_length_within_a_size_class`
- `crates/cordelia-crypto/src/entry.rs`: `a_content_is_one_of_nine_sizes`
- `crates/cordelia-node/tests/threat_model.rs`: `t01_a_relay_holds_no_message_it_can_read`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_outside_a_channel_is_asked_nothing_of_who_is_in_it`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_key_typed_to_share_is_asked_for_where_its_channel_lives`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_key_typed_to_accept_a_channel_is_named_to_no_relay`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `share_asks_at_the_channels_relays_and_accept_asks_for_no_key`

### T2
- `crates/cordelia-node/tests/threat_model.rs`: `t02_a_strangers_copy_at_a_relay_changes_nothing_for_a_channels_devices`
- `crates/cordelia-api/src/take.rs`: `test_an_entry_of_a_name_held_is_stored_only_if_its_signer_counts`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_client_with_only_a_channels_id_gets_nothing`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_pull_without_a_proof_is_handed_nothing`
- `crates/cordelia-storage/src/relay.rs`: `test_a_stranger_with_a_channels_id_and_no_key_gets_nothing`
- `crates/cordelia-storage/src/relay.rs`: `test_an_entry_with_either_signature_missing_or_wrong_is_refused`
- `crates/cordelia-storage/src/relay.rs`: `test_a_proof_is_checked_before_the_channel_is_looked_up_and_no_is_one_answer`
- `crates/cordelia-crypto/src/entry_vectors.rs`: `a_proof_that_breaks_the_signature_rule_is_refused`
- `crates/cordelia-crypto/src/identity.rs`: `a_signature_with_s_raised_by_the_order_is_refused`
- `crates/cordelia-crypto/src/identity.rs`: `a_signature_that_holds_only_with_the_cofactor_is_refused`
- `crates/cordelia-crypto/src/identity.rs`: `a_key_in_another_spelling_is_no_key`
- `crates/cordelia-node/src/relay_entries.rs`: `a_channel_is_handed_only_to_a_connection_that_proved_it`
- `crates/cordelia-storage/src/relay.rs`: `test_a_slot_goes_only_where_every_authors_entry_is_an_old_delete`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_shared_channel_of_alpha_23_is_reset_once_by_its_maker`

### T3
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relay_refuses_an_entry_over_the_size_limit_and_says_which`
- `crates/cordelia-crypto/src/entry.rs`: `a_content_is_one_of_nine_sizes`
- `crates/cordelia-crypto/src/entry.rs`: `a_name_and_a_value_over_their_bound_are_refused`
- `crates/cordelia-crypto/src/wire.rs`: `a_content_of_a_size_that_is_not_allowed_is_refused`
- `crates/cordelia-crypto/src/wire.rs`: `an_entry_on_the_wire_is_laid_out_as_documented`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `small_entries_count_for_what_they_take`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_device_with_many_small_entries_is_never_refused_by_its_relay`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `an_addresss_allowance_outlasts_its_connections`
- `crates/cordelia-node/src/p2p.rs`: `an_addresss_allowance_outlasts_its_connections`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_personal_node_listens_on_nothing`
- `crates/cordelia-api/src/take.rs`: `test_an_entry_of_a_name_held_is_stored_only_if_its_signer_counts`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `the_limits_by_address_bound_what_a_connection_pushes_and_is_handed`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_connection_may_make_so_many_requests_a_minute_on_the_streams_of_entries`
- `crates/cordelia-node/tests/threat_model.rs`: `t03_an_address_is_turned_away_once_it_has_its_share_of_connections`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_first_packet_whose_address_never_answers_takes_no_place_at_a_relay`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_refused_handshake_holds_a_place_no_longer_than_one_that_never_speaks`
- `crates/cordelia-network/src/connection.rs`: `the_address_of_every_connection_is_asked_to_answer`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relay_listed_by_key_connects_where_its_address_has_its_share`
- `crates/cordelia-node/src/p2p.rs`: `a_listed_relay_is_let_in_past_the_counts_one_at_a_time`
- `crates/cordelia-network/src/connection.rs`: `an_accept_of_a_peer_that_opens_no_stream_times_out`
- `crates/cordelia-network/src/handshake.rs`: `a_handshake_over_its_bound_is_refused_at_its_length`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relays_log_holds_nothing_that_a_peer_wrote`
- `crates/cordelia-network/src/handshake.rs`: `a_peers_own_words_in_a_handshake_are_not_kept`
- `crates/cordelia-network/src/connection.rs`: `a_peers_own_words_as_it_closes_are_not_repeated`
- `crates/cordelia-network/src/connection.rs`: `a_peers_own_words_before_its_handshake_are_not_repeated`
- `crates/cordelia-network/src/codec.rs`: `an_error_of_a_frame_does_not_quote_it`
- `crates/cordelia-network/src/transport.rs`: `a_certificate_that_names_no_key_is_refused_and_not_quoted`
- `crates/cordelia-node/src/p2p.rs`: `limits_are_counted_for_a_connection_and_for_its_address`
- `crates/cordelia-network/src/connection.rs`: `a_connection_whose_peer_moves_to_another_address_is_closed`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_connection_that_moves_is_closed_and_keeps_no_allowance_of_either_address`
- `crates/cordelia-network/src/rate_limit.rs`: `an_ipv6_address_is_counted_by_its_64`
- `crates/cordelia-network/src/transport.rs`: `a_connection_holds_at_most_8_streams_open`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_peer_whose_streams_hold_nothing_is_closed_and_costs_nothing_after`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_device_closes_a_relay_whose_streams_hold_nothing`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_listed_relay_may_leave_as_many_streams_empty_as_it_may_open`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_stream_that_names_no_protocol_counts_as_a_request`
- `crates/cordelia-network/src/transport.rs`: `a_connection_buffers_at_most_two_unread_messages`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relay_near_its_cap_takes_no_new_channel_and_drops_nothing`
- `crates/cordelia-storage/src/relay.rs`: `test_a_relay_at_its_cap_takes_a_newer_revision_of_an_entry_it_holds_and_no_new_channel`
- `crates/cordelia-node/tests/devices_e2e.rs`: `relays_that_list_each_other_are_filled_again_by_their_devices`
- `crates/cordelia-storage/src/relay.rs`: `test_a_channel_holds_only_so_much_and_still_takes_what_is_no_larger`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `an_address_may_make_a_relay_take_so_many_new_channels_an_hour`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relay_drops_what_nobody_has_used_for_90_days`
- `crates/cordelia-node/src/relay_entries.rs`: `a_key_that_has_pulled_all_it_may_is_still_handed_the_answer_to_a_show`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_peer_that_shows_an_earlier_entry_again_and_again_is_handed_only_its_bytes`
- `crates/cordelia-api/src/sender.rs`: `a_ring_slot_written_again_is_taken_by_a_full_relay`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_full_channel_can_still_be_made_anew`
- `crates/cordelia-api/src/shared.rs`: `a_full_channel_still_takes_a_slot_written_again`

### T10
- `crates/cordelia-api/src/display/tests.rs`: `each_message_says_whose_it_is`
- `crates/cordelia-api/src/display/tests.rs`: `what_a_person_has_read_is_given_only_where_it_is_asked_for`
- `crates/cordelia-crypto/src/share.rs`: `a_share_seals_its_card_to_the_taker_alone`
- `crates/cordelia-node/tests/shared_e2e.rs`: `share_refuses_a_name_of_your_own`
- `crates/cordelia-node/tests/shared_e2e.rs`: `to_and_all_never_reach_a_shared_channel_and_channel_reaches_only_one`
- `crates/cordelia-api/src/person.rs`: `test_a_statement_is_applied_only_on_a_device_it_lists_with_its_secret`
- `crates/cordelia-api/src/take.rs`: `test_an_entry_of_a_name_held_is_stored_only_if_its_signer_counts`
- `crates/cordelia-api/src/person.rs`: `test_a_record_that_does_not_verify_or_whose_signer_does_not_count_is_not_kept`
- `crates/cordelia-api/src/reader.rs`: `a_message_in_a_slot_named_for_another_key_is_no_message`
- `crates/cordelia-crypto/src/message.rs`: `a_message_in_a_slot_named_for_another_key_is_no_message`
- `crates/cordelia-api/src/reader.rs`: `an_entry_whose_number_is_not_in_its_slots_place_is_no_message`
- `crates/cordelia-crypto/src/message.rs`: `an_entry_whose_number_is_not_in_its_slots_place_is_no_message`
- `crates/cordelia-node/tests/msg_e2e.rs`: `send_takes_only_a_name_of_yours_or_all`
- `crates/cordelia-api/src/shared_routes/tests.rs`: `a_name_that_is_both_across_two_devices_goes_nowhere_wrong`

### T13
- `crates/cordelia-api/src/adding.rs`: `test_a_hand_over_is_taken_only_from_the_key_typed_within_the_last_hour`
- `crates/cordelia-api/src/adding.rs`: `test_a_hand_over_made_long_before_the_key_was_typed_is_refused_in_each_row`
- `crates/cordelia-api/src/adding.rs`: `test_a_refused_hand_over_spends_no_key_and_an_old_typing_reads_nothing`
- `crates/cordelia-api/src/adding.rs`: `test_the_last_key_typed_takes_the_place_of_the_one_before`
- `crates/cordelia-node/tests/person_e2e.rs`: `the_right_key_typed_after_a_wrong_one_takes_its_place`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_yes_after_a_wrong_key_was_taken_says_which_device_was_joined`
- `crates/cordelia-api/src/adding.rs`: `test_one_of_several_takes_only_a_change_it_can_apply_under_its_phrase`
- `crates/cordelia-api/src/adding.rs`: `test_a_device_alone_under_a_phrase_leaves_it_only_with_sync_off`
- `crates/cordelia-api/src/take.rs`: `test_a_device_that_follows_no_phrase_takes_nothing`
- `crates/cordelia-api/src/person.rs`: `test_a_device_that_follows_no_phrase_takes_no_change_entry`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_device_is_added_by_two_commands_and_each_device_shows_it_until_it_is_cleared`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_command_without_a_terminal_refuses_and_a_phrase_typed_back_wrongly_makes_nothing`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `the_door_for_a_typed_key_proves_and_pulls_that_keys_pair_channel_and_nothing_else`
- `crates/cordelia-node/tests/recover_e2e.rs`: `a_person_who_lost_both_devices_recovers_what_either_had_sent`
- `crates/cordelia-api/src/look.rs`: `test_a_device_added_since_is_shown_on_every_device_until_cleared_there`
- `crates/cordelia-node/tests/shared_e2e.rs`: `accept_with_channel_never_moves_the_device_and_accept_without_never_takes_a_share`

### T16
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_moved_to_before_a_removal_is_not_clean_where_it_is_first_held`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_channel_made_after_a_removal_is_clean_on_each_device_of_its_change`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_channel_made_by_a_device_that_had_not_read_the_removal_is_not_clean`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `an_entry_made_counts_only_where_it_names_the_change_followed`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `an_entry_made_by_a_key_that_does_not_count_holds_nothing_clean`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_held_clean_is_marked_once_its_filing_is_no_longer_made`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_device_whose_change_stops_being_clear_marks_each_channel_it_holds`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_made_after_a_removal_is_clean_on_each_device_of_its_change`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_mark_set_under_a_take_is_kept_though_a_filing_made_comes_after`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `the_maker_marks_a_channel_it_made_once_its_filing_is_no_longer_made`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `an_act_inside_the_margin_is_not_held_later_by_a_rename`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_taken_again_after_a_removal_is_not_clean`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_made_anew_by_a_device_that_had_not_heard_is_not_clean`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_second_channel_made_anew_out_of_one_moved_from_is_not_clean`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `one_reset_after_a_removal_is_clean_on_each_device_of_the_person`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_made_anew_is_clean_only_by_the_entry_of_the_maker_of_its_act`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_rename_keeps_a_channel_made_anew_clean_and_is_refused_where_it_is_not`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `no_late_entry_for_a_reset_at_or_before_a_removal`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_move_with_no_entry_is_asked_of_after_a_change_that_removes_nobody`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_mark_set_under_a_move_is_not_cleared_by_a_later_rename`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_channel_made_anew_out_of_a_clean_one_is_marked_once_a_take_is_in_force`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `after_the_upgrade_a_take_in_force_is_marked_at_the_next_read`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `rule_7_marks_no_take_before_a_removal_and_no_move_after_one`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_move_in_the_window_is_marked_on_the_device_that_made_it`
- `crates/cordelia-node/tests/shared_e2e.rs`: `after_a_removal_one_reset_makes_a_shared_channel_clean_on_each_device`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_removal_resets_a_channel_that_the_removed_device_filed_last`
- `crates/cordelia-node/src/person_cmd.rs`: `who_stays_goes_by_the_list_until_a_mover_counts_no_more`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_removal_resets_a_channel_that_the_removed_device_filed_last`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_removal_resets_every_channel_that_the_removed_device_filed_last`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_channel_that_no_list_files_is_reset_or_dropped_by_hand`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_filing_of_the_removed_devices_drops_no_other_channel`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_name_from_the_removed_device_keeps_nobody_and_the_removal_says_so`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `the_end_of_a_removal_names_who_it_left_out_and_bounds_them`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_name_from_the_removed_device_is_shown_nowhere_the_person_lets_someone_in`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_removal_says_who_stayed_where_the_removed_device_moved_the_person`
- `crates/cordelia-api/src/shared_anew/tests/reset_held.rs`: `a_removal_says_which_channels_the_removed_device_dropped`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_pause_lasts_once_the_device_that_made_the_reset_is_quiet`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_reset_with_no_question_keeps_no_device_that_a_reset_left_out`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_list_lets_no_device_in_that_a_reset_left_out`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_reset_read_in_a_channel_past_the_16_counts_too`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `the_reset_after_the_switch_leaves_a_paused_channel_to_its_person`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_stay_has_the_channel_read_again`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_move_says_where_another_reset_left_out_who_made_it_or_stays`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_share_and_an_accept_say_where_a_reset_left_the_device_out`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_reset_that_names_the_channel_of_another_leaves_nobody_out`
- `crates/cordelia-api/src/shared_anew/tests/by_itself.rs`: `a_device_that_joined_after_a_reset_is_said_to_be_left_out`
- `crates/cordelia-api/src/shared_anew/tests/not_read.rs`: `a_refused_reset_that_keeps_nobody_else_is_said_too`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_reset_that_a_full_relay_refuses_is_not_said_to_be_read`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_member_who_resets_the_channel_ends_what_a_refused_reset_says`
- `crates/cordelia-api/src/shared_anew/tests/not_read.rs`: `a_reset_is_said_not_to_be_read_until_one_relay_stores_it`
- `crates/cordelia-api/src/shared_anew/tests/not_read.rs`: `a_members_reset_without_the_same_devices_ends_what_a_refused_one_says`
- `crates/cordelia-node/src/indicator.rs`: `a_channel_that_waits_for_its_person_after_a_reset_is_amber`
- `crates/cordelia-node/tests/shared_e2e.rs`: `no_move_goes_into_a_channel_a_removed_key_reads`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `a_pause_lasts_when_the_device_that_made_the_reset_is_quiet`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `an_offer_pauses_whoever_it_leaves_out`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `a_device_that_reads_the_offer_late_pauses_too`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `a_channel_held_again_after_a_drop_reads_its_offer_again`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `a_person_who_has_the_new_channel_is_paused_in_the_old_one`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `an_offer_is_read_however_many_keys_come_before_it`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `an_offer_that_the_room_refuses_is_read`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `nothing_that_its_maker_writes_later_ends_a_pause`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `a_reset_that_no_move_can_go_by_pauses_too`
- `crates/cordelia-storage/src/schema.rs`: `step_40_keeps_each_offer_and_has_what_was_not_read_read_again`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_person_who_accepts_the_new_channel_is_told_to_drop_the_old_one`
- `crates/cordelia-api/src/shared_anew/tests/removed_names.rs`: `a_reset_by_hand_shows_no_name_that_a_removed_device_gave`
- `crates/cordelia-api/src/shared_anew/tests/removed_names.rs`: `a_move_and_a_stay_show_no_name_that_a_removed_device_gave`
- `crates/cordelia-api/src/shared_anew/tests/removed_names.rs`: `a_name_takes_a_place_only_where_its_key_wrote`
- `crates/cordelia-api/src/shared_anew/tests/removed_names.rs`: `a_move_to_a_members_reset_is_not_said_as_the_removed_devices_own`
- `crates/cordelia-api/src/shared_anew/tests/removed_names.rs`: `a_notice_names_no_device_that_the_person_removed`
- `crates/cordelia-api/src/commands.rs`: `a_removal_is_made_whatever_becomes_of_its_resets`
- `crates/cordelia-node/src/person_cmd.rs`: `a_change_that_removes_an_unknown_key_says_that_it_resets_the_channels`
- `crates/cordelia-node/tests/threat_model.rs`: `t16_a_removed_devices_last_entries_are_kept_and_its_later_ones_are_not`
- `crates/cordelia-sync/src/plan.rs`: `a_channel_that_has_gone_back_keeps_this_devices_version`
- `crates/cordelia-node/tests/threat_model.rs`: `t16_a_relays_refusal_is_not_taken_for_delivery`
- `crates/cordelia-node/tests/threat_model.rs`: `t16_a_removal_is_offered_again_when_the_relay_loses_it`
- `crates/cordelia-api/src/several.rs`: `test_a_device_is_removed_and_the_others_apply_carry_and_take_nothing_it_signs`
- `crates/cordelia-api/src/several.rs`: `test_what_a_removed_device_wrote_late_and_an_edit_over_it_are_not_carried`
- `crates/cordelia-api/src/person.rs`: `test_a_version_another_key_signed_is_carried_with_that_key_in_a_first_link`
- `crates/cordelia-api/src/change.rs`: `test_a_change_brings_no_removed_key_back`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_device_is_removed_with_the_phrase_and_stops_and_the_others_apply`
- `crates/cordelia-node/tests/memory_e2e.rs`: `a_removed_devices_later_edit_reaches_nobody_and_the_others_go_on_syncing`
- `crates/cordelia-node/tests/memory_e2e.rs`: `an_edit_made_before_a_device_heard_of_a_change_arrives_as_an_edit_of_the_carried_version`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_device_applies_the_change_that_its_relay_holds_before_it_sends_anything`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_device_that_wakes_takes_and_sends_nothing_until_every_relay_has_answered`
- `crates/cordelia-crypto/src/entry.rs`: `a_version_does_not_follow_past_a_signer_that_does_not_count`
- `crates/cordelia-crypto/src/change_entry.rs`: `a_device_that_is_not_listed_reads_the_statement_and_no_secret`
- `crates/cordelia-storage/src/relay.rs`: `test_a_relay_at_its_cap_takes_a_newer_revision_of_an_entry_it_holds_and_no_new_channel`
- `crates/cordelia-node/tests/carry_e2e.rs`: `what_a_removed_device_wrote_comes_in_only_by_from_with_the_phrase`
- `crates/cordelia-api/src/carrying.rs`: `test_what_a_removed_key_signed_comes_in_only_as_the_phrases_word_allows`
- `crates/cordelia-api/src/carry.rs`: `test_a_word_holds_only_as_the_phrase_gave_it`
- `crates/cordelia-api/src/carry.rs`: `test_a_delete_that_a_removed_key_signed_is_not_taken_and_the_file_comes_back`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_removed_device_is_shown_nothing_and_sends_nothing`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_statement_starts_an_empty_messages_channel_and_what_was_held_is_shown_until_it_expires`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_removed_device_reads_what_was_sent_in_its_generation_and_nothing_after_its_removal_was_applied`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_subscription_and_an_unsubscription_survive_a_statement_and_the_removal_of_the_device_that_made_them`
- `crates/cordelia-api/src/lists/tests.rs`: `a_device_away_brings_nothing_back`
- `crates/cordelia-node/src/indicator.rs`: `a_removed_device_that_holds_a_shared_channel_makes_the_line_amber_for_seven_days`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_removal_known_before_it_is_applied_makes_each_shared_channel_not_clean`
- `crates/cordelia-api/src/lists/tests.rs`: `an_act_taken_within_the_margin_of_a_removal_counts_for_nothing`
- `crates/cordelia-api/src/lists/tests.rs`: `an_act_made_with_no_relay_survives_coming_back`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_removal_made_apart_from_a_renewal_takes_effect_without_settle`
- `crates/cordelia-node/tests/removal_e2e.rs`: `relays_that_work_together_spread_a_removal_made_apart`
- `crates/cordelia-node/tests/removal_e2e.rs`: `nothing_a_removed_device_sends_after_its_removal_is_taken_by_a_device_that_knows`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_closed_device_shows_every_head_at_a_relay_that_keeps_heads`
- `crates/cordelia-api/src/arrivals.rs`: `what_a_device_wrote_after_it_took_late_writing_is_carried`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_change_after_the_one_followed_that_removes_a_key_is_known_at_once`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_push_open_at_the_commit_that_closes_the_device_is_reset`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_of_the_version_before_that_hands_a_head_set_aside_twice_gives_leave`
- `crates/cordelia-api/src/person.rs`: `test_nothing_is_sealed_under_a_secret_that_is_not_clear`
- `crates/cordelia-api/src/person.rs`: `test_come_to_refuses_a_change_that_is_not_clear_from_each_caller`
- `crates/cordelia-api/src/person.rs`: `test_a_device_whose_change_is_not_clear_moves_to_the_clear_one_that_lists_it`
- `crates/cordelia-storage/src/relay.rs`: `a_relay_keeps_every_head_by_the_lineages`
- `crates/cordelia-storage/src/relay.rs`: `a_relay_hands_every_head_whole_once_before_it_says_held`
- `crates/cordelia-storage/src/relay.rs`: `a_second_head_is_kept_at_a_relay_at_its_cap_where_its_room_was_counted`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_reset_that_this_version_cannot_read_pauses_the_channel`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `what_is_no_reset_of_another_device_pauses_nothing`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `an_unread_reset_by_another_device_of_yours_pauses_too`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `an_unread_reset_that_the_room_refuses_pauses_too`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_stay_ends_the_pause_of_that_unread_reset_alone`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `an_unread_reset_beside_one_that_was_read_is_said_and_holds_the_pause`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `the_unread_resets_kept_are_bounded_and_the_bound_ends_no_pause`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_removals_reset_keeps_none_that_an_unread_reset_can_have_left_out`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `after_an_update_the_reset_is_read_again_at_once_and_is_as_any_other`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_reset_that_its_maker_wrote_again_is_one`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `only_what_says_so_ends_the_pause_of_an_unread_reset`
- `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_share_and_an_accept_say_that_an_unread_reset_may_have_left_the_device_out`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_list_hands_no_channel_on_after_a_reset_that_cannot_be_read`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_reset_in_a_later_form_pauses_the_channel_until_the_person_stays`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_reset_that_the_version_before_could_not_read_is_read_soon_after_an_update`
- `crates/cordelia-api/src/undealt.rs`: `a_change_that_cannot_be_read_waits_until_a_later_one_is_followed`
- `crates/cordelia-api/src/undealt.rs`: `what_anybody_else_writes_stops_nothing`
- `crates/cordelia-api/src/undealt.rs`: `what_was_not_dealt_with_is_kept_until_it_is`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_change_that_cannot_be_read_stops_every_send`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `after_an_update_the_change_is_read_before_anything_is_sent`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_change_that_could_not_be_applied_stops_every_send`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `an_older_change_given_again_stops_nothing`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `nothing_is_sent_once_the_answer_is_there`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_change_that_the_store_could_not_keep_is_written_down_later`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_device_whose_store_takes_no_write_sends_nothing`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `after_a_restart_another_relay_gives_back_a_change_that_was_not_kept`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `what_was_kept_and_does_not_read_is_said_and_stops_every_send`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_stopped_device_keeps_the_change_that_waits`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `an_open_push_is_reset_as_a_change_comes_to_wait`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_shared_push_picked_before_a_change_came_is_not_sent`
- `crates/cordelia-api/src/undealt.rs`: `of_a_line_of_changes_the_last_is_kept`

### T18
- `crates/cordelia-crypto/src/entry.rs`: `an_entry_with_either_signature_wrong_or_missing_is_refused`
- `crates/cordelia-crypto/src/entry.rs`: `each_clear_field_changed_after_signing_is_refused`
- `crates/cordelia-crypto/src/entry.rs`: `the_two_signatures_are_not_interchangeable`
- `crates/cordelia-crypto/src/identity.rs`: `a_signature_with_s_raised_by_the_order_is_refused`
- `crates/cordelia-crypto/src/identity.rs`: `a_signature_that_holds_only_with_the_cofactor_is_refused`
- `crates/cordelia-crypto/src/entry.rs`: `an_entry_sealed_for_one_channel_slot_or_revision_does_not_open_under_another`
- `crates/cordelia-crypto/src/entry.rs`: `an_entry_whose_slot_is_not_the_slot_of_its_name_does_not_open`
- `crates/cordelia-storage/src/entries.rs`: `test_what_a_sweep_takes_is_kept_and_nothing_below_it_is_stored_again`
- `crates/cordelia-api/src/swept.rs`: `test_after_a_sweep_an_older_revision_is_refused_and_one_made_again_is_above`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `an_older_revision_of_a_file_whose_delete_went_is_refused`

### T19
- `crates/cordelia-node/src/p2p/bootnode_turns.rs`: `a_bootnode_keeps_a_bounded_number_of_the_peers_it_is_told_of`
- `crates/cordelia-network/src/transport.rs`: `a_certificate_that_names_another_key_is_refused`
- `crates/cordelia-network/src/transport.rs`: `a_client_that_names_another_key_cannot_connect`
- `crates/cordelia-network/src/transport.rs`: `a_server_that_names_another_key_is_refused`
- `crates/cordelia-node/tests/threat_model.rs`: `t19_a_device_refuses_another_key_at_its_relays_address`
- `crates/cordelia-network/src/transport.rs`: `a_key_that_is_not_the_relays_is_not_told_who_dialled`
- `crates/cordelia-node/src/p2p.rs`: `a_dial_answered_by_another_key_ends_at_once_and_not_as_a_timeout`
- `crates/cordelia-node/tests/threat_model.rs`: `t19_a_device_asks_no_peer_for_addresses_to_dial`
- `crates/cordelia-node/src/p2p.rs`: `a_personal_node_answers_a_request_for_peers_with_none`
- `crates/cordelia-node/tests/threat_model.rs`: `t19_a_device_tells_no_relay_of_its_other_relays`
- `crates/cordelia-network/src/bootstrap.rs`: `a_configured_relay_has_the_key_it_was_given_or_the_default_one`
- `crates/cordelia-node/tests/threat_model.rs`: `t19_a_stranger_that_says_it_is_a_relay_is_not_treated_as_one`
- `crates/cordelia-node/src/relay_entries.rs`: `a_peer_is_its_address_or_a_relay_that_the_operator_lists_by_key`
- `crates/cordelia-node/src/relay_entries.rs`: `the_stream_between_relays_is_for_a_listed_relay_and_no_other`
- `crates/cordelia-node/src/relay_entries.rs`: `a_proof_holds_only_over_this_connections_value_and_for_the_peer_that_sends_it`
- `crates/cordelia-crypto/src/proof.rs`: `a_proof_made_over_another_sessions_value_is_refused`
- `crates/cordelia-crypto/src/proof.rs`: `a_proof_sent_back_by_the_other_end_does_not_hold`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_shared_channel_lives_only_at_its_relays_that_are_your_own`

### T20
- `crates/cordelia-node/tests/threat_model.rs`: `t20_a_device_that_plants_over_the_relays_copies_is_named_and_removed`
- `crates/cordelia-node/tests/threat_model.rs`: `t20_a_device_that_plants_above_the_changes_band_is_named_and_removed`
- `crates/cordelia-node/tests/threat_model.rs`: `t20_an_entry_that_nobody_can_read_keeps_no_devices_writing_from_a_relay`
- `crates/cordelia-api/src/planted.rs`: `a_device_that_signed_what_no_version_writes_is_told_of_until_it_is_ended`
- `crates/cordelia-api/src/planted.rs`: `only_what_no_version_writes_tells_of_a_device`
- `crates/cordelia-api/src/planted.rs`: `one_that_this_device_refuses_is_told_of_once`
- `crates/cordelia-api/src/planted.rs`: `what_honest_devices_write_under_other_changes_accuses_nobody`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `what_was_held_back_is_sent_once_a_relay_hands_one_above_the_statement`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `a_text_that_was_written_over_or_deleted_is_not_sent_below_what_nobody_can_read`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `a_text_that_was_made_apart_from_the_version_above_it_is_sent`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `an_entry_that_is_no_version_holds_back_nothing_that_was_carried`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `two_devices_that_carried_a_file_below_a_planted_entry_send_it_once`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `what_was_held_back_is_sent_once_what_covered_it_cannot_be_read`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `an_entry_that_cannot_be_read_keeps_nothing_from_the_weekly_read`
- `crates/cordelia-api/src/carry.rs`: `a_version_comes_in_below_an_entry_that_is_no_version`
- `crates/cordelia-api/src/carry.rs`: `what_a_removed_device_wrote_comes_in_below_an_entry_that_is_no_version`
- `crates/cordelia-sync/src/claude/tests/unread.rs`: `an_entry_that_cannot_be_read_changes_no_folder`
- `crates/cordelia-sync/src/claude/tests/unread.rs`: `the_removal_of_that_device_gives_back_what_the_others_had`
- `crates/cordelia-sync/src/claude/tests/unread.rs`: `what_is_written_here_goes_above_an_entry_that_cannot_be_read`
- `crates/cordelia-sync/src/claude/tests/unread.rs`: `late_writing_under_an_entry_that_cannot_be_read_is_cut_in_an_edit_too`
- `crates/cordelia-sync/src/claude/tests/unread.rs`: `a_later_edit_below_an_entry_that_cannot_be_read_is_taken`
- `crates/cordelia-api/src/change.rs`: `renew_refuses_over_32_devices`
- `crates/cordelia-crypto/src/identity.rs`: `a_key_that_is_not_a_point_or_is_of_small_order_is_no_key`
- `crates/cordelia-crypto/src/ecies.rs`: `a_secret_anyone_can_work_out_seals_and_opens_nothing`
- `crates/cordelia-node/tests/threat_model.rs`: `t20_a_key_that_is_no_devices_is_not_added_accepted_or_removed`
- `crates/cordelia-crypto/src/entry.rs`: `an_entry_under_a_key_that_anyone_can_sign_for_is_refused`
- `crates/cordelia-api/src/adding.rs`: `test_adding_is_refused_on_a_device_or_for_a_key_that_may_not`
- `crates/cordelia-api/src/person.rs`: `test_a_removed_key_added_again_by_a_record_does_not_count`
- `crates/cordelia-api/src/look.rs`: `test_an_addition_dated_back_is_shown_with_when_this_device_first_saw_it`
- `crates/cordelia-api/src/person.rs`: `test_the_sixty_fifth_device_is_kept_as_not_counted`
- `crates/cordelia-node/tests/person_e2e.rs`: `no_word_of_the_phrase_reaches_the_node_its_log_or_its_files_at_a_removal`
- `crates/cordelia-node/tests/person_e2e.rs`: `no_word_of_a_new_phrase_reaches_the_node`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_process_that_holds_the_phrase_cannot_be_dumped_and_the_wait_is_in_another_image`
- `crates/cordelia-crypto/tests/freed_memory.rs`: `what_a_seal_opens_to_is_overwritten_before_its_memory_is_freed`
- `crates/cordelia-crypto/tests/freed_memory.rs`: `what_a_change_copies_forward_is_overwritten_before_its_memory_is_freed`
- `crates/cordelia-api/src/change.rs`: `test_what_is_signed_is_the_statement_in_the_bytes_that_were_shown`
- `crates/cordelia-api/src/change.rs`: `test_a_change_is_made_only_over_what_the_prompt_showed`
- `crates/cordelia-api/src/change.rs`: `test_a_change_brings_no_removed_key_back`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_device_is_added_by_two_commands_and_each_device_shows_it_until_it_is_cleared`
- `crates/cordelia-node/tests/memory_e2e.rs`: `a_file_name_from_another_device_acts_on_no_terminal`
- `crates/cordelia-node/src/out.rs`: `what_is_printed_is_escaped_whoever_chose_it`
- `crates/cordelia-node/tests/person_e2e.rs`: `a_chain_of_two_is_removed_with_the_device_that_added_it`
- `crates/cordelia-node/tests/person_e2e.rs`: `two_changes_made_apart_are_settled_with_the_phrase`
- `crates/cordelia-node/tests/removal_e2e.rs`: `two_removals_made_apart_close_both_sides_until_settle`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_removed_device_that_shows_old_changes_pushes_no_head_out`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_record_that_hands_a_removed_device_the_secret_closes_a_device`
- `crates/cordelia-api/src/several.rs`: `test_two_clear_changes_made_apart_are_set_aside_and_the_settlement_joins_them`
- `crates/cordelia-api/src/person.rs`: `test_with_no_clear_change_a_device_is_closed_until_one_counts_it`
- `crates/cordelia-api/src/person.rs`: `test_a_record_that_adds_a_removed_key_makes_the_change_not_clear_past_the_bound`
- `crates/cordelia-api/src/change.rs`: `test_the_node_refuses_a_change_of_its_own_that_leaves_out_a_removed_key_or_lists_one`
- `crates/cordelia-api/src/person/removal_tests.rs`: `a_key_that_never_counted_is_passed_over`
- `crates/cordelia-api/src/person/removal_tests.rs`: `in_any_sequence_no_removed_key_comes_back_and_each_was_a_device`
- `crates/cordelia-api/src/person/removal_tests.rs`: `late_writing_of_a_key_that_never_counted_here_is_cut`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `another_persons_key_that_a_removed_device_added_is_passed_over`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_name_that_a_removed_device_gave_spares_no_key`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_thiefs_key_named_as_a_friends_is_shown_where_it_stays`
- `crates/cordelia-node/src/person_cmd.rs`: `a_removal_says_whose_the_names_of_what_it_removes_are`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `what_a_key_passed_over_wrote_and_added_as_a_device_is_cut`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_device_that_signed_hundreds_of_records_stops_no_later_change`
- `crates/cordelia-node/tests/removal_e2e.rs`: `a_friend_named_before_the_removal_is_not_removed_with_the_device`
- `crates/cordelia-api/src/change.rs`: `test_a_change_made_where_heads_are_set_aside_joins_every_one`
- `crates/cordelia-node/tests/recover_e2e.rs`: `a_person_who_lost_both_devices_recovers_what_either_had_sent`
- `crates/cordelia-node/tests/recover_e2e.rs`: `lists_that_a_stolen_device_plants_do_not_stop_a_recovery`
- `crates/cordelia-node/src/recover_cmd.rs`: `test_the_largest_recovery_fits_one_request`
- `crates/cordelia-node/tests/recover_e2e.rs`: `a_relay_that_gives_no_leave_keeps_nothing_from_a_recovery`
- `crates/cordelia-node/tests/recover_e2e.rs`: `a_phone_that_a_stolen_device_added_too_comes_back`
- `crates/cordelia-api/src/carrying.rs`: `test_a_relay_that_stalls_takes_nothing_from_another`
- `crates/cordelia-api/src/carrying.rs`: `test_what_fills_one_channel_does_not_keep_a_read_from_the_others`
- `crates/cordelia-api/src/carrying.rs`: `test_a_relay_that_is_away_for_a_moment_is_asked_again`
- `crates/cordelia-api/src/carrying.rs`: `test_what_from_takes_is_what_was_shown`
- `crates/cordelia-api/src/kept_reading.rs`: `test_a_reading_goes_on_from_the_place_reached`
- `crates/cordelia-api/src/recover.rs`: `test_the_records_of_a_device_that_counts_are_judged_once`
- `crates/cordelia-node/src/recover_cmd.rs`: `test_every_name_is_said_before_what_cordelia_says_for_itself`
- `crates/cordelia-node/tests/recover_e2e.rs`: `every_name_that_a_stolen_device_listed_can_be_seen`
- `crates/cordelia-node/tests/recover_e2e.rs`: `names_that_a_removed_device_lists_take_no_place_on_a_new_machine`
- `crates/cordelia-api/src/recover.rs`: `test_a_name_of_before_is_held_only_where_something_comes_in`
- `crates/cordelia-node/tests/recover_e2e.rs`: `a_relay_that_is_away_and_a_command_that_is_stopped_cost_a_recovery_nothing`
- `crates/cordelia-api/src/look.rs`: `test_a_device_added_since_is_shown_on_every_device_until_cleared_there`

### T21
- `crates/cordelia-sync/src/claude.rs`: `what_another_devices_change_replaces_here_is_kept_in_history`
- `crates/cordelia-sync/src/claude.rs`: `what_this_devices_change_replaces_in_the_channel_is_kept_in_history`
- `crates/cordelia-sync/src/claude.rs`: `an_index_as_it_was_before_a_merge_is_kept_in_history`
- `crates/cordelia-sync/src/claude.rs`: `an_edit_that_was_overtaken_is_kept_in_history_as_well`
- `crates/cordelia-sync/src/claude.rs`: `a_text_that_cannot_be_kept_is_not_replaced`
- `crates/cordelia-sync/src/claude.rs`: `a_change_that_is_not_made_leaves_no_record`
- `crates/cordelia-storage/src/history.rs`: `test_a_record_is_dropped_when_it_is_old`
- `crates/cordelia-storage/src/history.rs`: `test_the_oldest_records_go_when_the_store_is_over_its_size`
- `crates/cordelia-storage/src/history.rs`: `test_a_record_stands_only_if_its_change_was_made`
- `crates/cordelia-api/src/history.rs`: `test_a_restore_puts_the_text_back_and_can_be_undone`
- `crates/cordelia-api/src/history.rs`: `test_a_restore_that_cannot_keep_what_it_replaces_does_nothing`
- `crates/cordelia-api/src/history.rs`: `test_a_restore_refuses_what_it_cannot_do_safely`
- `crates/cordelia-api/src/history.rs`: `test_a_damaged_record_is_not_restored_or_shown`
- `crates/cordelia-storage/src/history.rs`: `test_a_record_whose_text_is_not_the_one_kept_is_refused`
- `crates/cordelia-sync/src/claude.rs`: `a_name_that_has_come_to_hold_what_cannot_be_read_is_not_written_over`
- `crates/cordelia-sync/src/claude/sequences.rs`: `local_history_changes_nothing_in_what_sync_does`
- `crates/cordelia-sync/tests/claude.rs`: `a_cycle_that_keeps_enough_sweeps_local_history`
- `crates/cordelia-api/tests/api_integration.rs`: `test_history_is_listed_shown_put_back_and_dropped`
- `crates/cordelia-node/tests/devices_e2e.rs`: `what_sync_replaced_or_removed_is_put_back_from_either_machine`
- `crates/cordelia-node/tests/devices_e2e.rs`: `local_history_is_kept_as_the_configuration_says`

### T22
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_message_asking_for_a_structural_act_changes_nothing`
- `crates/cordelia-node/tests/msg_e2e.rs`: `no_message_reaches_a_memory_folder_local_history_or_any_file`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_body_is_read_inside_a_frame_that_it_cannot_close`
- `crates/cordelia-node/src/msg_cmd.rs`: `a_subject_and_a_label_hold_no_tag_in_the_summary`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_folder_over_its_hour_sends_nothing_more`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_pair_stops_at_ten_until_a_person_reads_at_a_terminal_and_types_yes`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_misled_agent_on_one_device_holds_two_other_names_on_another`
- `crates/cordelia-api/src/reader.rs`: `a_holder_of_the_key_that_laps_its_ring_is_shown_at_most_64_in_an_hour`
- `crates/cordelia-api/src/marks.rs`: `a_device_that_lies_in_its_list_hides_from_summaries_and_not_from_log`
- `crates/cordelia-api/src/reader.rs`: `a_signer_that_rewrites_its_ring_ten_thousand_times_leaves_one_lap_in_a_readers_store`
- `crates/cordelia-api/src/sender.rs`: `a_device_over_its_hour_sends_nothing_more_and_every_name_counts_once`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_device_over_its_hour_sends_nothing_more_and_every_name_counts_once`
- `crates/cordelia-api/src/sender.rs`: `the_hold_is_by_the_pair_of_agents_and_every_name_is_a_pair_of_its_own`
- `crates/cordelia-api/src/reader.rs`: `a_message_whose_signer_does_not_count_is_not_shown`
- `crates/cordelia-api/src/reader.rs`: `a_message_is_not_shown_thirty_days_after_it_was_first_held`
- `crates/cordelia-crypto/src/message.rs`: `the_clearing_entry_and_the_smallest_and_largest_message_each_have_a_content_of_2048_through_entry_seal`
- `crates/cordelia-crypto/src/message.rs`: `a_reader_refuses_each_message_that_is_not_one`
- `crates/cordelia-api/src/messages.rs`: `the_route_marks_with_no_terminal`
- `crates/cordelia-api/src/messages.rs`: `the_route_sets_a_bound_with_no_terminal`
- `crates/cordelia-node/tests/msg_e2e.rs`: `the_display_is_off_until_a_yes_at_a_terminal`
- `crates/cordelia-node/tests/msg_e2e.rs`: `with_the_display_off_the_node_refuses_the_read_and_the_mark`
- `crates/cordelia-node/tests/msg_e2e.rs`: `a_mark_counts_for_a_hold_as_a_yes_does`
- `crates/cordelia-node/tests/msg_e2e.rs`: `the_log_and_the_status_say_what_a_display_marked`
- `crates/cordelia-api/src/display/tests.rs`: `a_read_for_a_display_marks_nothing`
- `crates/cordelia-api/src/display/tests.rs`: `a_mark_takes_one_message_and_no_other`
- `crates/cordelia-api/src/display/tests.rs`: `a_message_kept_back_cannot_be_marked`
- `crates/cordelia-api/src/display/tests.rs`: `a_display_is_not_given_what_a_removed_device_wrote`
- `crates/cordelia-api/src/display/tests.rs`: `a_second_mark_is_refused_and_not_counted`
- `crates/cordelia-node/src/msg_cmd.rs`: `the_yes_of_a_display_says_that_it_opens_what_was_read`
- `crates/cordelia-api/src/display/tests.rs`: `what_a_person_has_read_is_given_only_where_it_is_asked_for`
- `crates/cordelia-api/src/display/tests.rs`: `what_a_person_has_read_goes_after_30_days`
- `crates/cordelia-api/src/display/tests.rs`: `what_has_no_text_for_a_display_is_not_given_again`
- `crates/cordelia-node/tests/msg_e2e.rs`: `log_with_read_shows_nothing_away_from_a_terminal`
- `crates/cordelia-node/tests/devices_e2e.rs`: `what_is_on_the_never_sync_list_is_mapped_by_nobody`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_never_sync_list_that_cannot_be_read_is_emptied_by_a_person`
- `crates/cordelia-api/src/sync.rs`: `what_never_syncs_is_mapped_by_nobody`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_project_mapped_under_another_name_is_held_by_its_own`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_repository_is_held_while_git_does_not_tell_of_it`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_git_that_hangs_holds_its_own_repositories_alone`
- `crates/cordelia-node/tests/memory_e2e.rs`: `a_folder_on_the_never_sync_list_is_held_until_it_is_taken_off`
- `crates/cordelia-api/src/never/tests.rs`: `a_held_name_is_sent_as_nothing_until_the_list_lets_it_go`
- `crates/cordelia-api/src/never/tests.rs`: `what_cannot_be_asked_now_stands_as_it_was_answered`
- `crates/cordelia-api/src/never/tests.rs`: `the_disk_says_which_folder_an_entry_is`
- `crates/cordelia-api/src/never/tests.rs`: `an_entry_in_a_repository_covers_its_memory`
- `crates/cordelia-api/src/never/tests.rs`: `a_project_on_the_list_is_ruled_out_by_each_of_its_remotes`
- `crates/cordelia-api/src/never/tests.rs`: `a_repository_that_git_does_not_tell_of_does_not_sync`
- `crates/cordelia-api/src/never/tests.rs`: `two_directories_of_one_claude_folder_are_one`
- `crates/cordelia-api/src/never/tests.rs`: `a_folder_is_held_until_it_was_asked`
- `crates/cordelia-api/src/never/tests.rs`: `a_list_that_cannot_be_read_holds_every_folder`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `the_question_to_open_is_not_answered_at_a_terminal`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `a_pipe_sets_a_new_name`

### T23
- `crates/cordelia-node/src/menu/tests.rs`: `a_name_that_another_person_chose_does_nothing`
- `crates/cordelia-node/src/menu/tests.rs`: `no_name_passes_for_another`
- `crates/cordelia-node/src/menu/tests.rs`: `what_is_not_in_the_table_is_no_act`
- `crates/cordelia-node/src/menu/tests.rs`: `the_table_names_commands_that_cordelia_takes`
- `crates/cordelia-node/src/menu/tests.rs`: `each_saved_status_has_the_menu_saved_beside_it`
- `crates/cordelia-node/src/menu/tests.rs`: `the_menu_holds_nothing_of_a_message`
- `crates/cordelia-api/src/display/tests.rs`: `each_message_says_whose_it_is`
- `crates/cordelia-api/src/display/tests.rs`: `what_a_person_has_read_is_given_only_where_it_is_asked_for`
- `crates/cordelia-api/src/display/tests.rs`: `what_a_person_has_read_goes_after_30_days`
- `crates/cordelia-api/src/display/tests.rs`: `every_text_in_a_display_is_made_safe`
- `crates/cordelia-node/tests/msg_e2e.rs`: `with_the_display_off_the_node_refuses_the_read_and_the_mark`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_device_seals_nothing_to_a_key_with_no_kem_key`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_removal_leaves_out_a_key_with_no_kem_key_before_it_counts_the_48`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_key_channel_full_of_junk_costs_one_small_read`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `places_that_key_channels_took_are_given_back_to_a_shared_channel`
- `crates/cordelia-storage/src/kem_keys.rs`: `keys_are_read_in_turn_and_forgotten_when_no_longer_asked_for`
- `crates/cordelia-crypto/src/shared.rs`: `an_offer_says_nothing_of_the_order_its_maker_gave`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_reset_does_not_say_which_keys_are_its_makers`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_move_prints_no_order_of_the_makers`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_device_that_was_off_at_a_removal_names_the_removed_device`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_later_reset_names_the_removed_device_where_the_old_channel_was_never_held`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_device_removed_before_the_channel_was_taken_is_named`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_removed_device_is_named_however_many_are_left_out_now`
- `crates/cordelia-api/src/shared_anew/tests/what_others_see.rs`: `a_line_with_no_room_for_all_names_the_newest_first_and_says_so`
- `crates/cordelia-node/tests/shared_e2e.rs`: `an_honest_node_writes_only_messages_clearings_and_anew_records`
- `crates/cordelia-node/tests/shared_e2e.rs`: `no_shared_message_reaches_a_memory_folder_local_history_or_any_file`
- `crates/cordelia-api/src/shared.rs`: `an_entry_in_another_keys_slot_is_no_message_and_no_record`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_key_left_out_reads_nothing_of_the_new_channel`
- `crates/cordelia-node/tests/shared_e2e.rs`: `two_offers_split_a_channel_in_two`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `offers_into_one_channel_are_one_move`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_second_offer_hides_nobody_who_stays`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `offers_into_two_channels_wait_for_the_persons_word`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `an_offer_by_a_removed_device_counts_for_nothing_after_a_move`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_seal_beside_another_channel_or_relay_does_not_open`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_key_left_out_stays_hidden_after_a_move_whatever_it_offers`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_stay_names_every_device_that_any_offer_leaves_out`
- `crates/cordelia-api/src/shared_anew/tests/one_move.rs`: `a_move_says_where_another_offer_is_for_a_device_you_removed`
- `crates/cordelia-api/src/shared_anew/tests/pause_stays.rs`: `the_offers_kept_are_bounded_and_the_bound_ends_no_pause`
- `crates/cordelia-api/src/members_read/tests.rs`: `nothing_is_handed_over_in_a_channel_made_anew_without_the_person_or_into_one_they_hold`
- `crates/cordelia-node/tests/shared_e2e.rs`: `shared_anew_asks_of_each_key_and_suggests_nothing`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `out_for_the_rest_comes_only_after_the_whole_list`
- `crates/cordelia-api/src/lists/tests.rs`: `shared_anew_past_a_bound_lists_only_the_keys_it_holds`
- `crates/cordelia-api/src/lists/tests.rs`: `shared_move_past_a_bound_judges_the_offers_read_before`
- `crates/cordelia-api/src/lists/tests.rs`: `a_removal_makes_a_channel_past_its_bound_anew`
- `crates/cordelia-api/src/lists/tests.rs`: `a_channel_past_its_bound_not_made_anew_at_a_removal_stays_named`
- `crates/cordelia-api/src/lists/tests.rs`: `an_act_whose_signature_fails_or_whose_maker_was_never_a_device_is_not_taken`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_removal_lists_what_the_removed_key_did_with_the_command_that_undoes_each`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_recovery_takes_and_names_the_acts_of_a_device_in_someone_elses_hands`
- `crates/cordelia-api/src/lists/tests.rs`: `which_makers_are_valid_comes_from_the_statement_alone`
- `crates/cordelia-node/tests/shared_e2e.rs`: `the_summary_prints_a_count_and_no_text_of_a_shared_channel`
- `crates/cordelia-node/tests/shared_e2e.rs`: `reading_or_sending_a_shared_message_writes_nothing_in_the_shared_channel`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_shared_message_is_read_inside_the_frame_of_another_person`
- `crates/cordelia-api/src/shared_routes/tests.rs`: `a_sender_with_no_name_from_you_has_the_one_in_the_channels_own_list`
- `crates/cordelia-api/src/sharing/tests.rs`: `a_name_in_the_repositorys_list_never_stands_alone`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_message_from_your_own_device_is_your_own`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_device_added_later_holds_the_shared_channels`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_removal_makes_each_shared_channel_anew_and_the_removed_device_reads_nothing_new`
- `crates/cordelia-api/src/take.rs`: `an_entry_outside_its_signers_slots_or_size_is_not_stored`
- `crates/cordelia-api/src/shared.rs`: `a_member_cannot_blind_a_device_to_the_keys_its_person_knows`
- `crates/cordelia-api/src/shared.rs`: `deletes_at_a_relay_do_not_grow_an_existing_devices_store`
- `crates/cordelia-api/src/shared.rs`: `a_quiet_key_is_let_go_by_first_holding_alone`
- `crates/cordelia-api/src/shared.rs`: `the_table_keeps_every_key_that_stores_an_entry`
- `crates/cordelia-api/src/shared.rs`: `a_reader_shows_64_keys_and_64_unlabelled_places_an_hour`
- `crates/cordelia-api/src/shared.rs`: `reading_again_is_once_a_day_for_each_channel`
- `crates/cordelia-api/src/lists/tests.rs`: `an_act_at_the_bound_leaves_room_to_undo_it`
- `crates/cordelia-api/src/lists/tests.rs`: `two_acts_after_an_undo_at_the_bound_each_take_effect`
- `crates/cordelia-api/src/lists/tests.rs`: `what_a_thief_past_a_bound_leaves_after_its_removal`
- `crates/cordelia-api/src/lists/tests.rs`: `a_copy_brings_back_nothing_its_maker_undid`
- `crates/cordelia-api/src/lists/tests.rs`: `what_a_copy_still_brings_back`
- `crates/cordelia-api/src/lists/tests.rs`: `an_act_is_taken_from_its_makers_own_list`
- `crates/cordelia-api/src/lists/tests.rs`: `the_remedies_of_a_removal_are_never_refused`
- `crates/cordelia-api/src/lists/tests.rs`: `an_undo_of_nothing_never_pushes_out_what_is_in_force`
- `crates/cordelia-api/src/lists/tests.rs`: `the_items_in_force_are_a_function_of_the_lists`
- `crates/cordelia-api/src/lists/tests.rs`: `three_reviews_of_slice_3_converge`
- `crates/cordelia-api/src/shared_routes/tests.rs`: `a_device_never_has_more_than_its_room_in_a_shared_channel`
- `crates/cordelia-api/src/lists/tests.rs`: `a_channel_not_written_keeps_no_entries`
- `crates/cordelia-api/src/lists/tests.rs`: `a_channel_shared_again_while_its_drop_is_written_shows_nothing_old_as_new`
- `crates/cordelia-api/src/shared_routes/tests.rs`: `log_counts_the_messages_that_were_received_and_are_gone`

### T24
- `crates/cordelia-crypto/src/hybrid.rs`: `every_seal_to_a_device_is_hybrid`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_device_seals_nothing_to_a_key_with_no_kem_key`
- `crates/cordelia-storage/src/relay.rs`: `a_relay_keeps_only_its_keys_entries_in_a_key_channel`
- `crates/cordelia-crypto/src/hybrid.rs`: `a_hybrid_seal_opens_only_with_both_halves`
- `crates/cordelia-crypto/src/hybrid.rs`: `a_hybrid_seal_is_bound_to_its_transcript_and_purpose`
- `crates/cordelia-crypto/src/hybrid.rs`: `aws_lc_rs_and_ml_kem_agree`
- `crates/cordelia-crypto/src/identity.rs`: `the_kem_key_comes_from_the_seed`
- `crates/cordelia-crypto/src/identity.rs`: `a_kem_key_of_another_signer_or_form_is_no_key`
- `crates/cordelia-crypto/src/change_entry.rs`: `the_old_seal_opens_only_on_the_old_layout`
- `crates/cordelia-network/src/handshake.rs`: `a_node_of_the_version_before_is_refused_both_ways`
- `crates/cordelia-node/tests/devices_e2e.rs`: `a_node_of_alpha_23_is_refused_at_the_handshake`
- `crates/cordelia-node/src/indicator.rs`: `the_update_is_red_until_renew`
- `crates/cordelia-node/tests/baseline_e2e.rs`: `a_persons_devices_and_a_relay_of_alpha_23_are_updated_in_place`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `only_the_maker_resets_a_shared_channel_after_the_switch`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `the_maker_waits_for_every_kem_key`
- `crates/cordelia-node/tests/shared_e2e.rs`: `a_shared_channel_of_alpha_23_is_reset_once_by_its_maker`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `on_an_old_change_no_card_is_filed`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_made_anew_before_the_switch_is_reset_by_whoever_made_it_anew`

### T25
- `crates/cordelia-node/tests/watch_e2e.rs`: `the_metrics_listener_serves_the_counts_with_no_token_and_nothing_else`
- `crates/cordelia-node/tests/watch_e2e.rs`: `a_partner_that_stops_is_the_one_whose_series_goes_to_0`
- `crates/cordelia-node/tests/watch_e2e.rs`: `a_relays_listener_says_what_stats_says_it_holds_within_a_minute`
- `crates/cordelia-node/tests/watch_e2e.rs`: `a_scrape_is_answered_at_once_while_another_program_holds_the_database`
- `crates/cordelia-node/tests/watch_e2e.rs`: `four_connections_that_stop_hold_the_metrics_listener_one_timeout_at_most`
- `crates/cordelia-api/src/local.rs`: `a_scrape_takes_no_lock_of_the_database`
- `crates/cordelia-api/src/local.rs`: `a_scrape_says_which_relays_are_connected_and_names_none`
- `crates/cordelia-api/src/metrics_listener.rs`: `a_scrape_is_answered_once_and_closed_and_nothing_else_is_served`
- `crates/cordelia-api/src/metrics_listener.rs`: `four_connections_that_stop_hold_the_listener_for_their_time_and_no_longer`
- `crates/cordelia-api/src/metrics_listener.rs`: `a_client_that_never_reads_its_answer_is_closed_when_its_time_is_up`
- `crates/cordelia-api/src/metrics_listener.rs`: `an_address_beyond_loopback_is_told_apart`
- `crates/cordelia-node/src/main.rs`: `test_what_is_said_of_the_metrics_address_names_where_it_was_set`
- `crates/cordelia-core/src/load.rs`: `the_unkeyed_counts_are_the_routes_less_each_series_a_key_labels`
- `crates/cordelia-core/src/config.rs`: `test_the_metrics_listener_is_off_unless_its_address_is_set`

### T26
- `crates/cordelia-api/src/members_read/tests.rs`: `a_list_hands_over_no_channel_that_no_yes_there_named`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_list_takes_no_channel_that_no_yes_there_named`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_line_switched_to_another_channel_you_hold_hands_it_to_nobody`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_channel_that_your_other_device_received_is_handed_to_nobody`
- `crates/cordelia-api/src/members_read/tests.rs`: `what_the_node_shared_with_no_yes_goes_and_another_follows_shares_stay`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_filing_of_a_device_removed_later_ties_no_channel_to_a_list`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_channel_that_a_device_removed_later_moved_you_to_follows_no_list`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_removal_ends_the_ties_that_a_removed_device_moved`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_move_worked_out_after_its_device_was_removed_ties_no_list`
- `crates/cordelia-node/src/person_cmd.rs`: `a_removal_says_where_a_list_decides_no_longer_who_stays`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_removal_names_who_its_reset_keeps_by_the_list_or_the_labels`
- `crates/cordelia-node/src/person_cmd.rs`: `who_stays_goes_by_the_list_until_a_mover_counts_no_more`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_follow_keeps_each_device_that_moved_it_on`
- `crates/cordelia-api/src/following/tests.rs`: `a_yes_given_again_says_which_devices_moved_you_and_who_stays`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_yes_before_the_removal_keeps_the_devices_of_the_list`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_filing_said_to_be_moved_to_is_no_move_while_the_old_channel_is_filed`
- `crates/cordelia-api/src/members_read/tests.rs`: `two_channels_said_to_be_the_one_moved_to_are_no_lists`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_move_goes_on_with_the_old_channels_list_though_another_yes_came_first`
- `crates/cordelia-api/src/following/tests.rs`: `a_yes_to_the_reset_of_another_channel_ties_nothing_and_says_who_would_get_it`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_removal_keeps_no_key_of_a_list_whose_yes_did_not_name_the_channel`
- `crates/cordelia-api/src/shared_anew/tests.rs`: `a_reset_after_the_switch_waits_for_the_yes_to_the_list`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_link_that_a_member_claims_hands_nothing_over`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_link_that_a_member_claims_stops_no_take`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_link_that_a_member_claims_clears_no_key_dropped`
- `crates/cordelia-api/src/following/tests.rs`: `an_offer_for_your_other_device_does_not_say_to_move`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_reset_that_kept_only_your_other_device_is_followed_once_it_moves`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_channel_made_anew_from_the_follows_own_needs_no_new_yes`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_move_on_your_other_device_needs_no_new_yes_here`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_list_whose_yes_named_the_channel_is_not_kept_from_it_by_another`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_reset_that_another_list_names_first_is_still_the_lists_whose_yes_named_it`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_line_that_names_another_channel_clears_no_key_dropped`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_line_that_names_another_channel_you_dropped_stops_no_follow`
- `crates/cordelia-api/src/members_read/tests.rs`: `a_drop_on_this_device_or_another_stops_the_follow`
- `crates/cordelia-api/src/repository_status/tests.rs`: `a_list_that_names_a_channel_you_moved_from_elsewhere_says_so_in_amber`
- `crates/cordelia-api/src/following/tests.rs`: `a_yes_names_the_follows_own_channel`
- `crates/cordelia-api/src/following/tests.rs`: `a_yes_that_ties_a_channel_you_hold_says_who_gets_it`
- `crates/cordelia-api/src/repository_status/tests.rs`: `a_list_that_names_a_channel_with_no_yes_says_so_in_amber`
- `crates/cordelia-storage/src/schema.rs`: `step_37_gives_a_follow_the_channel_filed_as_its_repository`
- `crates/cordelia-node/tests/joining_e2e.rs`: `a_list_switched_to_another_channel_hands_it_to_nobody_without_a_yes`
- `crates/cordelia-node/tests/joining_e2e.rs`: `a_device_that_follows_before_the_channel_is_named_waits_and_says_why`

### T27
- `crates/cordelia-node/tests/api_socket_e2e.rs`: `no_command_sends_anything_to_the_port_that_the_api_had`
- `crates/cordelia-node/src/api_socket.rs`: `a_command_sends_nothing_to_another_users_socket`
- `crates/cordelia-node/src/api_socket.rs`: `another_user_is_refused_before_a_body_is_read`
- `crates/cordelia-node/src/api_socket.rs`: `the_system_says_that_a_socket_of_roots_is_roots`
- `crates/cordelia-node/src/api_socket.rs`: `a_socket_left_behind_is_replaced_and_nothing_else_is`
- `crates/cordelia-node/tests/api_socket_e2e.rs`: `a_node_starts_again_over_the_socket_that_a_crash_left`
- `crates/cordelia-node/tests/api_socket_e2e.rs`: `a_node_listens_on_no_tcp_port`
- `crates/cordelia-node/tests/first_start_e2e.rs`: `a_node_that_cannot_make_its_socket_changes_nothing`

### T28
- `crates/cordelia-node/tests/threat_model.rs`: `t28_a_copy_of_a_device_that_signs_what_nobody_can_read_is_said`
- `crates/cordelia-node/tests/threat_model.rs`: `t28_a_copy_that_stands_above_what_its_device_writes_is_ended_by_a_new_key`
- `crates/cordelia-api/src/planted.rs`: `what_this_devices_own_key_signed_so_says_that_there_is_a_copy_of_it`
- `crates/cordelia-api/src/forgetting/tests.rs`: `the_hourly_task_forgets_a_secret_90_days_after_the_device_left_it`
- `crates/cordelia-node/tests/forgetting_e2e.rs`: `a_secret_left_90_days_ago_goes_once_a_relay_agrees_what_time_it_is`
- `crates/cordelia-api/src/forgetting/tests.rs`: `nothing_on_the_disk_opens_a_channel_dropped_or_moved_from`
- `crates/cordelia-api/src/forgetting/tests.rs`: `a_reset_keeps_the_old_seed_until_its_offer_is_delivered`
- `crates/cordelia-api/src/forgetting/tests.rs`: `the_first_hourly_task_clears_what_an_earlier_version_kept`
- `crates/cordelia-api/src/forgetting/tests.rs`: `a_device_that_leaves_a_phrase_keeps_nothing_it_shared_typed_or_followed`
- `crates/cordelia-node/src/device_entries.rs`: `a_clock_that_jumps_ahead_deletes_nothing`
- `crates/cordelia-api/src/at_relays.rs`: `test_a_relay_that_holds_nothing_of_a_channel_is_not_sent_its_old_deletes`
- `crates/cordelia-node/tests/relay_entries_e2e.rs`: `a_relay_drops_what_nobody_has_used_for_90_days`
- `crates/cordelia-node/tests/forgetting_e2e.rs`: `a_channel_comes_back_after_a_move_as_the_prompts_say`
- `crates/cordelia-node/src/main.rs`: `a_personal_node_writes_over_what_its_database_freed_as_it_starts`
- `crates/cordelia-storage/src/db.rs`: `a_database_is_its_owners_alone_whoever_makes_it`
- `crates/cordelia-storage/src/db.rs`: `what_free_pages_held_goes_from_the_file_once`
- `crates/cordelia-storage/src/before_step.rs`: `what_takes_something_away_writes_zeros_over_the_copy_and_deletes_it`
- `crates/cordelia-storage/src/before_step.rs`: `the_copy_is_left_out_of_the_backups_of_a_mac`
- `crates/cordelia-storage/src/before_step.rs`: `the_copy_goes_after_7_days_by_a_time_that_another_node_agreed_to`
- `crates/cordelia-api/src/forgetting/tests.rs`: `each_act_that_takes_something_away_deletes_the_copy_on_each_device`
- `crates/cordelia-api/src/forgetting/tests.rs`: `what_takes_something_away_is_listed`
- `crates/cordelia-node/tests/forgetting_e2e.rs`: `the_copy_from_before_an_upgrade_goes_after_7_days_and_with_what_is_taken_away`

### T29
- `crates/cordelia-node/src/relay_entries.rs`: `a_relay_that_does_not_answer_is_sent_one_message`
- `crates/cordelia-node/src/relay_entries.rs`: `a_relay_is_offered_nothing_more_while_an_offer_is_on_its_way_and_pulls_the_rest`
- `crates/cordelia-node/src/relay_entries.rs`: `what_waits_for_an_offer_is_bounded`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_that_answers_slowly_holds_back_no_share_that_another_has`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_that_never_ends_a_read_holds_back_no_reset_drop_or_unsubscribe`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_that_withholds_the_newest_list_does_nothing_beside_an_honest_one`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_reset_that_is_owed_waits_for_every_relay_that_is_reached`
- `crates/cordelia-storage/src/relay.rs`: `test_a_place_that_a_holding_has_not_come_to_is_handed_the_channel_from_the_start`
- `crates/cordelia-node/src/relay_entries.rs`: `a_relay_whose_place_is_past_the_others_last_pulls_from_the_start`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_place_past_the_end_of_what_a_relay_holds_is_read_from_the_start`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_device_reads_its_channels_again_each_week_and_sends_what_a_relay_lost`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_restored_from_a_backup_is_filled_and_read_again`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_restored_relay_with_new_marks_is_put_right_at_once`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `what_a_relay_said_it_stored_and_does_not_hand_is_sent_again`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `a_delete_is_sent_again_only_over_what_it_was_written_over`
- `crates/cordelia-api/src/at_relays/from_start/tests/histories.rs`: `an_honest_relay_is_sent_again_no_text`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `a_copy_that_was_held_back_never_brings_a_deleted_file_back`
- `crates/cordelia-api/src/at_relays/from_start/tests.rs`: `no_version_is_sent_again_that_another_device_wrote_over`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_deleted_file_stays_deleted_once_every_node_has_swept_the_delete`
- `crates/cordelia-api/src/shared_pass.rs`: `each_week_a_shared_channel_is_read_again_and_what_a_relay_lost_is_sent`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_whose_reads_never_end_does_not_show_as_well`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_relay_that_brings_something_new_shows_as_well`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `news_in_one_channel_hides_no_fault_in_another`

### T30
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_gives_the_program_the_value_and_the_agent_its_name`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_cleans_what_a_tool_wraps`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_with_too_few_descriptors_starts_nothing`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_program_gets_its_input_its_arguments_and_the_environment`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_that_cannot_give_every_secret_starts_nothing`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_cannot_be_read_and_puts_no_value_in_an_argument`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_ends_with_its_program_and_loses_nothing_of_its_output`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_passes_its_signals_on_to_its_program`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_says_again_whether_a_value_is_too_short_to_hide`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_name_is_added_shown_and_removed_and_its_value_is_kept_nowhere`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_session_starts_with_the_names_and_how_to_use_one`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_person_with_no_vault_sets_a_secret_and_an_agent_uses_it`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_run_says_why_it_started_nothing_and_twenty_at_once_all_start`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `a_secret_goes_from_openbao_to_a_program_and_to_nobody_else`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `a_program_that_crashes_under_a_run_leaves_no_core_dump`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `each_form_of_a_value_is_taken_out_and_its_secret_named`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_value_inside_a_longer_text_is_found_in_its_base64`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_value_is_found_as_a_json_string_writes_it`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_value_of_several_lines_is_found_line_by_line`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_form_is_found_wherever_the_reads_split_it`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `whatever_is_read_the_cleaning_is_what_the_long_way_works_out`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `no_byte_of_a_form_is_left_where_two_overlap`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_short_value_is_not_looked_for`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `what_no_longer_waits_is_overwritten`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `a_wrapped_form_is_found_inside_a_json_string`
- `crates/cordelia-node/src/secret_cmd/clean.rs`: `there_is_room_for_a_long_form_and_all_of_its_line_ends`
- `crates/cordelia-node/src/secret_cmd.rs`: `a_runs_tokens_are_overwritten_once_its_values_are_read`
- `crates/cordelia-core/src/secret_forms.rs`: `each_encoding_is_the_one_that_other_programs_make`
- `crates/cordelia-core/src/secret_forms.rs`: `a_line_end_is_passed_over_as_a_json_string_writes_it`
- `crates/cordelia-node/src/secret_cmd/signals.rs`: `a_program_is_not_started_once_a_signal_has_come`
- `crates/cordelia-node/src/secret_cmd/bao.rs`: `no_refusal_says_what_bao_wrote`
- `crates/cordelia-node/src/secret_cmd.rs`: `nothing_that_holds_a_value_can_be_printed`
- `crates/cordelia-api/src/secrets.rs`: `a_request_with_a_part_outside_its_set_or_a_value_is_refused`

### T31
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_refuses_a_vault_that_is_not_the_one_of_the_login`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_runs_environment_does_not_reach_the_vaults_program`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_login_is_kept_after_two_yeses_and_its_token_is_shown_nowhere`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_login_that_is_not_kept_leaves_no_file`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_token_that_is_pasted_early_is_not_shown`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_folder_that_others_can_open_is_not_used`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `one_login_at_a_time_and_none_over_one_that_was_made_meanwhile`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_beside_a_node_of_another_version_starts_nothing`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_home_of_somebody_elses_does_not_hide_where_a_value_came_from`
- `crates/cordelia-node/src/secret_cmd.rs`: `a_signal_waits_until_the_login_is_written`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_second_login_is_made_only_where_the_first_is_no_login`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_login_is_refused_with_the_next_step`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_logout_ends_the_login_where_it_was_made_whatever_the_configuration_says`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_logout_that_the_vault_does_not_hear_names_the_accessor`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `a_redirect_does_not_take_the_login_elsewhere`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `a_vault_is_trusted_by_the_configurations_ca_and_not_by_the_environments`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `openbaos_root_and_batch_tokens_are_refused_at_login`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `a_logout_does_not_say_ended_of_a_token_that_still_works`
- `crates/cordelia-node/src/secret_cmd/bao.rs`: `bao_runs_in_a_closed_environment_with_its_options_ended`
- `crates/cordelia-node/src/secret_cmd/bao.rs`: `a_login_has_ended_only_where_it_was_seen_to`
- `crates/cordelia-node/src/secret_cmd/places.rs`: `the_folder_of_the_logins_is_this_users_alone`
- `crates/cordelia-node/src/secret_cmd/places.rs`: `a_login_is_never_written_through_what_was_there`
- `crates/cordelia-node/src/secret_cmd/places.rs`: `one_login_or_logout_of_a_vault_at_a_time`
- `crates/cordelia-node/src/secret_cmd/bao.rs`: `bao_is_never_looked_for_on_the_path`
- `crates/cordelia-node/src/secret_cmd/login.rs`: `a_logins_file_is_bound_to_its_token_whole`
- `crates/cordelia-node/src/secret_cmd/login.rs`: `a_login_is_used_only_with_the_settings_it_was_made_with`
- `crates/cordelia-node/src/secret_cmd/login.rs`: `a_link_in_the_place_of_a_logins_file_is_refused`
- `crates/cordelia-node/src/secret_cmd/login.rs`: `bao_is_found_only_in_a_folder_that_is_named_in_full`
- `crates/cordelia-node/src/secret_cmd/login.rs`: `a_root_token_and_a_batch_token_are_not_kept`
- `crates/cordelia-core/src/config.rs`: `test_a_vaults_address_is_https_or_a_loopback_address`
- `crates/cordelia-core/src/secrets.rs`: `a_reference_with_a_part_outside_its_set_is_refused`

### T32
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_value_that_ran_stays_out_of_memory_and_messages`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_run_that_cannot_give_its_rows_starts_nothing`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_node_that_cannot_read_its_key_says_so_in_red`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `only_a_person_makes_the_check_forget_a_value`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `a_value_that_was_set_stays_out_of_memory_and_the_check_out_of_the_disk`
- `crates/cordelia-api/src/native_lock/tests/values/uses.rs`: `a_run_of_a_kept_value_writes_nothing_but_its_row`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_file_with_a_secret_stays_here_until_the_value_is_out`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_stopped_file_is_let_go_or_deleted`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_secret_goes_out_by_no_merge_and_no_conflict_copy`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_conflict_copy_of_a_forgotten_value_is_stopped_too`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_file_that_is_as_the_channel_has_it_is_stopped_no_more`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_stopped_file_that_takes_no_part_stays_stopped`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_stopped_file_stays_so_while_its_folder_is_away`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_value_that_only_the_channel_has_stops_no_merge`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_carry_passes_unchecked`
- `crates/cordelia-sync/src/claude/tests/secrets.rs`: `a_long_check_holds_no_lock`
- `crates/cordelia-api/src/leaks/tests.rs`: `each_place_that_seals_text_checks_it_or_says_why_not`
- `crates/cordelia-api/src/leaks/tests.rs`: `each_route_that_seals_text_refuses_a_value`
- `crates/cordelia-api/src/leaks/tests.rs`: `neither_a_value_nor_the_row_of_a_short_one_is_on_disk`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_stopped_file_stays_stopped_across_a_restart`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_file_whose_value_is_forgotten_waits_for_a_person`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_node_with_rows_and_no_key_says_so`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_file_that_was_let_go_stays_so_until_the_value_changes`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_new_value_pushes_out_its_own_secrets_oldest`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_value_is_forgotten_30_days_after_it_last_ran`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_text_that_takes_too_long_is_stopped_and_can_be_let_go`
- `crates/cordelia-api/src/leaks/tests.rs`: `one_clear_lets_a_text_go_that_takes_too_long_for_each_value`
- `crates/cordelia-api/src/secrets.rs`: `a_name_that_is_removed_takes_its_values_with_it`
- `crates/cordelia-api/src/secrets.rs`: `a_run_whose_rows_are_not_taken_is_refused`
- `crates/cordelia-storage/src/leaks.rs`: `no_row_of_a_short_value_reaches_the_disk`
- `crates/cordelia-crypto/src/leak/tests.rs`: `a_value_is_found_in_each_form`
- `crates/cordelia-crypto/src/leak/tests.rs`: `a_value_is_found_wherever_it_stands`
- `crates/cordelia-crypto/src/leak/tests.rs`: `a_value_is_found_after_a_word_that_could_be_more_of_it`
- `crates/cordelia-crypto/src/leak/tests.rs`: `a_value_is_found_however_its_white_space_was_changed`
- `crates/cordelia-crypto/src/leak/tests.rs`: `each_form_that_a_run_cleans_is_found`
- `crates/cordelia-crypto/src/leak/tests.rs`: `what_the_check_does_not_find`
- `crates/cordelia-crypto/src/leak/tests.rs`: `what_begins_as_a_value_does_costs_nothing`
- `crates/cordelia-crypto/src/leak/tests.rs`: `a_text_gets_so_many_slow_hashes_and_no_more`
- `crates/cordelia-node/src/secret_cmd/rows.rs`: `the_key_is_made_once_by_a_node_with_secrets_on`
- `crates/cordelia-node/src/secret_cmd/rows.rs`: `a_key_that_others_could_have_put_there_is_not_used`

### T33
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_secret_runs_on_another_device_and_waits_for_a_yes_once_it_is_repointed`
- `crates/cordelia-node/tests/secrets_e2e.rs`: `the_names_are_said_by_secret_alone_and_come_back_at_a_recovery`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_device_with_secrets_off_holds_the_names_and_carries_them`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_name_that_was_repointed_waits_for_a_yes`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_repointed_name_waits_after_a_carry_too`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_repoint_in_the_last_minutes_before_a_removal_is_cut`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_removal_is_applied_though_the_names_of_secrets_cannot_be_carried`
- `crates/cordelia-api/src/secret_names/tests.rs`: `the_local_api_takes_nothing_under_the_reserved_name`
- `crates/cordelia-api/src/secrets.rs`: `a_repointed_name_is_refused_until_it_is_accepted`
- `crates/cordelia-api/src/secrets.rs`: `a_name_that_another_device_deletes_leaves_its_values_looked_for`
- `crates/cordelia-core/src/secrets.rs`: `a_reference_with_a_part_outside_its_set_is_refused`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_device_that_was_taken_over_cannot_fill_the_channel`
- `crates/cordelia-api/src/secret_names/tests.rs`: `what_goes_along_at_a_change_is_what_was_held_longest`
- `crates/cordelia-api/src/secret_names/tests.rs`: `a_repointed_name_names_no_device_that_did_not_set_it`
- `crates/cordelia-node/tests/device_entries_e2e.rs`: `a_pass_that_a_change_waits_for_counts_the_names_of_secrets`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_flood_goes_with_its_maker`

### T34
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_removal_says_what_to_do_and_reminds_where_it_was_made_until_a_yes`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_removal_reminds_on_the_device_where_it_was_made_until_a_yes_there`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `what_is_heard_of_later_brings_no_reminder_back`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_device_that_is_added_since_shows_the_list_and_asks_nothing`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_thief_takes_nothing_out_of_the_list`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_device_that_never_heard_the_word_reminds_all_the_same`
- `crates/cordelia-node/tests/secrets_openbao.rs`: `the_lines_of_a_removal_end_the_login_at_its_own_vault`
- `crates/cordelia-node/src/secret_cmd/to_do.rs`: `a_command_names_the_vault_that_it_is_for`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_vault_that_is_none_takes_no_line_from_the_names_before_it`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_flood_pushes_out_no_name_that_the_laptop_itself_set`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_login_a_day_and_a_false_word_leave_the_login_that_works_in_the_list`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_second_thief_that_names_vaults_hides_none`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_name_that_a_thief_deletes_or_moves_is_still_to_be_changed`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `what_the_thief_set_is_to_be_checked_whatever_came_between`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_login_that_another_device_has_too_is_said_so`
- `crates/cordelia-api/src/secret_devices/tests.rs`: `a_fault_in_what_a_removal_keeps_undoes_no_removal`
- `crates/cordelia-api/src/recover.rs`: `a_recovery_reminds_of_the_devices_that_it_removes`
- `crates/cordelia-api/src/recover.rs`: `a_recovery_reminds_of_no_device_that_was_removed_long_before`
- `crates/cordelia-api/src/recover.rs`: `the_look_brings_back_the_names_of_secrets_and_counts_none`
- `crates/cordelia-api/src/secrets.rs`: `what_a_removed_device_used_is_shown_and_marked_with_secrets_off`
- `crates/cordelia-storage/src/secret_devices.rs`: `what_comes_later_pushes_out_nothing`
- `crates/cordelia-core/src/secrets.rs`: `a_devices_word_reads_back_and_no_other_does`

### T35
- `crates/cordelia-node/tests/secrets_e2e.rs`: `a_native_value_stays_on_every_device_whatever_a_thief_sends`
- `crates/cordelia-api/src/native_lock/tests.rs`: `what_is_planted_takes_no_value_whoever_signs_it`
- `crates/cordelia-api/src/native_lock/tests.rs`: `in_any_order_it_comes_to_rest_with_one_value_everywhere`
- `crates/cordelia-api/src/native_lock/tests.rs`: `two_devices_whose_clocks_differ_come_to_rest`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_device_writes_again_only_above_what_its_own_key_signed`
- `crates/cordelia-api/src/native_lock/tests.rs`: `each_device_sends_its_own_copy_after_a_change_and_a_set_is_one_entry`
- `crates/cordelia-api/src/native_lock/tests.rs`: `two_machines_with_one_key_come_to_rest`
- `crates/cordelia-api/src/native_lock/tests.rs`: `another_value_of_the_same_date_is_no_value_sealed_again`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_name_that_was_removed_last_stays_removed`
- `crates/cordelia-api/src/native_lock/tests.rs`: `what_stands_at_the_top_of_the_band_holds_nothing_back`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_later_value_counts_below_an_earlier_one`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_value_needs_an_agreed_time_and_its_day`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_value_that_is_dated_ahead_is_met_again_a_day_later`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_removal_takes_out_an_opener_and_no_value`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_device_has_an_opener_of_each_kind`
- `crates/cordelia-api/src/native_lock/tests.rs`: `what_a_later_version_set_is_kept_and_carried`
- `crates/cordelia-api/src/native_lock/tests.rs`: `an_honest_value_that_a_thief_signed_again_stands_after_his_removal`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_removal_cuts_what_the_removed_device_set_last_and_nothing_over_it`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_flood_of_values_before_a_removal_is_cut_whole`
- `crates/cordelia-storage/src/arrivals.rs`: `room_is_made_in_the_middle_of_what_one_device_sent`
- `crates/cordelia-api/src/native_lock/tests.rs`: `what_a_thief_plants_pushes_out_nothing_of_the_persons`
- `crates/cordelia-api/src/native_lock/tests/values/taken.rs`: `what_a_device_set_itself_is_first_everywhere`
- `crates/cordelia-api/src/native_lock/tests/values/taken.rs`: `what_a_person_is_told_of_a_change_is_what_it_takes`
- `crates/cordelia-api/src/native_lock/tests/values/taken.rs`: `what_goes_at_a_settlement_goes_whenever_it_came`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `what_a_removed_device_could_open_is_to_be_changed`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `a_thief_hides_no_name_behind_others_that_he_removes`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `a_value_that_was_sealed_to_the_removed_device_since_is_to_be_changed`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `a_device_that_was_removed_long_ago_is_not_said_again`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `what_is_done_stays_done_whoever_goes_later`
- `crates/cordelia-api/src/native_lock/tests/values/to_change.rs`: `only_the_removal_of_an_opener_reminds_and_only_where_it_was_made`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_removal_names_the_secrets_that_go_and_the_line_that_brings_them_back`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `ten_minutes_later_a_removal_takes_no_secret`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_renewal_that_removes_a_device_names_what_goes_back`
- `crates/cordelia-api/src/native_lock/tests.rs`: `values_and_names_do_not_push_each_other_out`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_record_for_a_removed_opener_and_one_over_a_later_kind_are_refused`
- `crates/cordelia-api/src/native_lock/tests.rs`: `a_carry_by_command_brings_in_what_counts`
- `crates/cordelia-api/src/native_lock/tests.rs`: `what_a_removed_device_set_comes_in_with_the_phrase_where_there_is_none`
- `crates/cordelia-api/src/recover.rs`: `the_look_brings_back_the_values_that_count`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_value_opens_for_each_of_its_openers_and_for_nobody_else`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_record_says_one_value_and_nothing_of_an_old_one`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `who_set_a_value_is_said_truly_or_by_the_phrase`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_value_asks_for_no_more_than_the_opener_that_signed_it`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `what_asks_for_more_counts_whatever_the_dates`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `an_opener_that_is_gone_is_none_and_its_last_word_signs_nothing`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `only_the_phrase_makes_an_opener_and_each_in_its_own_slot`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_value_that_no_opener_signed_does_not_stand`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_value_that_is_changed_anywhere_does_not_stand`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `a_key_that_anybody_can_sign_for_is_no_opener`
- `crates/cordelia-node/src/secret_cmd/chip/tests.rs`: `a_key_of_any_other_kind_is_refused`
- `crates/cordelia-node/src/secret_cmd/seed/tests.rs`: `a_seed_that_the_chip_does_not_give_back_makes_no_opener`
- `crates/cordelia-node/tests/secret_setup_e2e.rs`: `the_process_that_has_the_seed_is_guarded_and_tells_nothing_of_it`
- `crates/cordelia-node/tests/secret_setup_e2e.rs`: `a_first_laptop_is_set_up_and_a_refused_setup_takes_nothing_from_it`
- `crates/cordelia-node/tests/secret_setup_e2e.rs`: `a_second_laptop_whose_clock_is_behind_is_set_up`
- `crates/cordelia-node/src/secret_cmd/setup/tests.rs`: `one_relay_at_least_was_read_to_its_end`
- `crates/cordelia-node/src/secret_cmd/setup/tests.rs`: `seven_other_devices_leave_no_place_on_the_first_and_on_the_eighth`
- `crates/cordelia-api/src/native_lock/tests/setup.rs`: `a_setup_that_is_refused_changes_nothing`
- `crates/cordelia-api/src/native_lock/tests/setup.rs`: `a_value_that_changed_meanwhile_is_left_and_all_else_is_kept`
- `crates/cordelia-api/src/native_lock/tests/setup.rs`: `a_value_at_the_edge_of_its_day_and_a_clock_set_back_undo_no_setup`
- `crates/cordelia-api/src/native_lock/tests/setup.rs`: `a_device_that_a_thief_filled_learns_of_a_new_opener`
- `crates/cordelia-node/tests/secret_setup_e2e.rs`: `a_relay_that_was_not_read_is_named_before_the_phrase_and_at_the_end`
- `crates/cordelia-node/tests/secret_setup_e2e.rs`: `a_setup_with_no_place_stops_before_the_phrase_and_one_with_no_answer_says_so`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `setup_seals_each_value_again_to_the_new_opener_and_not_to_the_old`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `setup_leaves_what_the_phrase_cannot_open_and_says_which`
- `crates/cordelia-crypto/src/native_lock/tests.rs`: `setup_holds_at_its_bounds`
- `crates/cordelia-crypto/tests/freed_memory.rs`: `a_value_of_the_native_lock_is_left_in_no_memory_that_is_freed`
- `crates/cordelia-node/src/secret_cmd/seed/tests.rs`: `a_value_is_signed_and_opened_with_the_seed_that_the_chip_has`
- `crates/cordelia-node/src/secret_cmd/seed/tests.rs`: `a_chip_that_does_not_open_it_is_told_from_one_that_is_not_there`
- `crates/cordelia-node/src/secret_cmd/seed/form/tests.rs`: `a_question_is_read_whole_or_not_at_all`
- `crates/cordelia-node/src/secret_cmd/seed/form/tests.rs`: `a_length_that_lies_is_refused`
- `crates/cordelia-node/src/secret_cmd/seed/form/tests.rs`: `each_part_has_its_bound`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_device_opens_or_is_to_be_set_up`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_device_with_seven_others_before_it_has_no_place`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_value_that_came_while_the_person_typed_is_not_written_over`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `of_two_that_set_one_new_name_one_is_refused`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_record_is_what_the_command_says_that_it_is`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_value_is_set_with_its_row_or_not_at_all`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_value_is_dated_by_a_clock_that_a_node_checked`
- `crates/cordelia-api/src/native_lock/tests/values.rs`: `a_name_that_is_both_loses_both_or_neither`
- `crates/cordelia-api/src/leaks/tests.rs`: `a_value_that_cordelia_keeps_is_known_in_memory_alone`
- `crates/cordelia-api/src/leaks/tests.rs`: `what_was_known_of_a_vaults_value_goes_from_the_disk`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `a_value_that_is_typed_stands_in_cordelia_alone`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `what_came_during_the_prompt_is_not_written_over`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `a_name_that_is_both_is_shown_as_both_and_goes_from_every_device`
- `crates/cordelia-node/tests/secret_set_e2e.rs`: `a_device_that_opens_nothing_sets_and_removes_nothing`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_second_laptop_runs_what_the_first_one_set`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_vaults_name_that_gets_a_value_waits_for_a_yes`
- `crates/cordelia-node/tests/secret_kept_e2e.rs`: `a_new_phrase_names_the_kept_secrets_that_go`
- `crates/cordelia-api/src/native_lock/tests/values/uses.rs`: `a_name_that_was_a_vaults_here_waits_for_a_yes`
- `crates/cordelia-api/src/native_lock/tests/values/uses.rs`: `a_list_shows_the_first_values_and_counts_the_others`
- `crates/cordelia-api/src/native_lock/tests/values/uses.rs`: `a_new_phrase_takes_the_kept_values_and_is_told_which`
- `crates/cordelia-node/src/secret_cmd.rs`: `a_list_says_who_set_each_value_and_leads_to_the_device_of_a_thief`

## How CI checks this

`crates/cordelia-node/tests/threat_model.rs` reads this file on every run of
`cargo test`.

- **States.** Every row ends with one of: `tested`; `partly tested (#issue)`,
  where the issue builds the rest; `planned (#issue)`; `planned (slice N)`,
  where that slice of the record the row cites builds it; or `not defended`.
- **Tests.** Under `### T<number>`, each line names a file and a test in it.
- **It fails when** a row has no state; a row marked `tested` or
  `partly tested` lists no test; a listed test does not exist, is not a
  test, or is ignored; tests are listed for a number that is not in the
  table; or a row marked `not defended` lists tests.

To add a threat: add a row with the next free number and a state. To defend
against one: write the tests, list them, and change the state.
