# Cordelia: Your Agent's Memory on Every Machine You Use

**Russell Wing, Martin Stevens** -- Seed Drill (https://seeddrill.ai)
**Version 3.1 draft** -- December 2026. Supersedes v2.3 (archived at
[`docs/archive/whitepaper-v2.3.md`](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/whitepaper-v2.3.md)).
Long-term direction: [`docs/vision.md`](docs/vision.md).

---

## Abstract

AI coding agents now keep memory: preferences, decisions, the reasons behind
them. That memory lives in one folder, on one machine, filed under the path of
the directory the agent ran in. Move to another machine and it is gone; clone
the same project somewhere else and it is gone; hand it to a hosted memory
service and someone else holds the plaintext.

Cordelia keeps an agent's memory in step across a person's machines, so that
the same agent, with the same context, is there wherever they work. Memory is
never shared with another person. It is encrypted on the device
that wrote it and travels through relays that store only ciphertext and hold no
keys. Each device has its own key. A person's devices hold one secret between
them, from which every channel of that person's memory is derived, and the
person keeps a recovery phrase of twelve words: it removes a device that is
lost, and brings memory back to a new machine. Every secret sent to a device
is sealed with X25519 and ML-KEM-768 together, so a copy recorded today should
stay shut to a quantum computer later (§4). A
project's memory follows the project, matched by its git remote, not by where it
sits on disk. When two devices edit the same memory, both versions are kept.
The design is in three decision records:
`docs/decisions/2026-10-04-a-persons-devices.md` (a person's devices, the
recovery phrase, and what a relay does; its sections 1 and 12 state the
limits), `docs/decisions/2026-09-30-agent-memory-sync.md` (the sync
adapter, ties, deletes and local history; its section 9 states theirs) and
`docs/decisions/2026-12-16-post-quantum-seals.md` (the hybrid seals; its
sections 3 and 4 state what they leave out).

Version 1 does this for Claude Code's memory. This paper describes what v1 is,
how it works, and what it promises; it makes no claim beyond what is built.

---

## 1. The problem

A coding agent that remembers is more useful than one that does not. Claude
Code, for example, writes memory files as it works, one folder per working
directory, and reads them back at the start of the next session. Three things
break that memory in practice:

1. **It is per machine.** A laptop and a desktop each accumulate their own
   memory; neither knows what the other learned.
2. **It is per path.** The folder is named after the directory the agent ran in
   (`-home-sam-Work` on Linux, `-Users-...` on macOS). The same repository
   cloned at two paths, or on two machines, has two unrelated memories.
3. **It is per vendor, or per host.** Syncing it through a hosted memory
   service puts the plaintext on someone else's servers; file sync tools move
   files but do not understand projects, concurrent edits, or who may read what.

What is needed is small and specific: memory that belongs to the person, is
matched by project, stays encrypted end to end, and survives machines being
off.

## 2. What Cordelia does

```
Laptop                                Desktop
$ cordelia init                       $ cordelia init
$ cordelia phrase
    twelve words, shown once: write them down, then type them back
                                      $ cordelia id
                                        cordelia_pk1...    (copy this)
$ cordelia add-device cordelia_pk1... --name desktop
    On the other device, within the hour, run:
    cordelia accept cordelia_pk1...  (copy this back)
                                      $ cordelia accept cordelia_pk1...
$ cordelia sync claude                $ cordelia sync claude
$ cordelia sync map ~/Work/app        $ cordelia sync map ~/code/app
```

After that:

- A memory Claude Code writes on one machine appears on the other, including
  when the other machine was off at the time; it arrives when it next connects.
- Only what is mapped syncs. A mapping gives a folder's memory a name, and the
  name is what a person's devices share. A repository is named by its git
  remote, so it is matched whatever path it is cloned at; any other folder is
  given a name; home memory is mapped by asking for it (`--home`).
- A device stores only the names it maps. It could read any of them: every
  device of a person's can derive the channel of every name of that person's.
- If two machines edit the same memory before hearing from each other, one
  version stays in the file and the other is kept beside it as
  `<name>.conflict-<device>.md`, on every machine. The memory index
  (`MEMORY.md`) is merged line by line instead; where it is not, its copy
  stays on the machine that made it. (The decision records list
  the limits.)
- `cordelia sync status` lists what was found on the machine and is not
  syncing, with the command that maps it, and what the person's other
  devices sync.
- `cordelia devices` shows every device, which change each has applied, and
  whether each relay holds the latest.
- A device that is lost is removed from one that remains, with the recovery
  phrase: `cordelia remove-device`. Where none remains that the person
  trusts, `cordelia recover` on a new machine, with the phrase, brings back
  what the relays hold.

Without the twelve words a device can be added, and none can ever be removed
or recovered.

## 3. Design

A Cordelia node runs on each device. It holds the device's key and the
person secret, stores encrypted entries in SQLite, talks QUIC to relays, and
serves a local API to the command line, on a Unix socket in its data
directory that answers its own user alone.

### 3.1 Devices, the person secret and the recovery phrase

Each device generates its own Ed25519 key at `cordelia init`. Keys never leave
the device that made them. There is no account and no registration. From the
same seed a device derives an ML-KEM-768 key pair, which it signs with its
Ed25519 key and publishes, so that others can seal secrets to it (§4).

**One secret for each person.** A person's devices share a *person secret*:
32 random bytes. Every channel of that person's own is derived from it and
the channel's name (§3.2). A device is one of a person's because it holds the
secret. There is nothing to hand over for each channel, nothing to ask for,
and nothing to wait for.

**A recovery phrase.** Twelve words from the BIP39 English list, made by
`cordelia phrase` on one device and shown once. The person writes them down
and types them back before anything is made. The phrase signs the statement
of which devices are the person's, and recovers to a new machine. It is
typed for those things only, at the command's own terminal, never as an
argument and never over the local API, and no device stores it. The person
secret is never derived from the phrase: if it were, a stolen device could
not be cut off. Until there is a phrase a device has no secret, and publishes
nothing.

**The statement.** There is one for each change of the person secret. It
lists the devices that hold the secret, each by its key and the label the
person knows it by; every key removed so far; and a commitment to the new
secret. Only the phrase's key signs one. A device applies a statement only if
the phrase it follows signed it, it was made after the one the device has
applied, it undoes no removal, it lists the device, and the secret that comes
with it opens to the commitment. It applies it in one step, for every
channel, or not at all. The one other change a device applies is one made
apart from its own, where a key it knows to be removed holds the secret of
its own, and the other lists it and is clear of every such key: it moves to
it, with no phrase (§3.6).

**Adding a device** takes two commands, each at a terminal with its yes: the
new device's key is typed on a device that is in (`add-device`), and that
device's key is typed on the new one (`accept`), within an hour. The device
that adds hands over the statement, the secret and a signed record of the
addition, in a channel that only those two devices can derive; the secret
travels in a hybrid seal to the new device (§4). The phrase is
not typed to add: a device that is in vouches for the new one. So every
device shows the addition until a person clears it there, and the next
statement asks of each device added since whether it stays.

**A device follows only a phrase that a person gave it:** by making it there,
by typing it there to recover, or by accepting there, with a yes, a device
that follows it. Nothing a device is sent makes it follow another. Without
this, anyone who learned a device's public key could try to have it sync its
memory to them, or put content of theirs in the agent's memory folder.

### 3.2 A channel is its secret

A channel is a secret of 32 bytes. Three things are derived from it with
HKDF-SHA256, each under a label of its own:

- an **entry key** (AES-256-GCM), for an entry's content;
- a **slot key**, which turns an entry's name into its slot (§3.3), so a
  relay sees no names;
- a **signing key** (Ed25519). Its public half is the channel's ID, written
  `cordelia_ch1...`.

So a channel's ID is a public key, and every entry is signed with the
channel's key as well as its author's. A relay can check, with no key and no
list of members, that an entry was written from inside its channel, and
hands a channel only to a connection that proves it holds that key (§3.4).

Where each channel's secret comes from:

| Channel | Secret | Who can derive it |
|---|---|---|
| Personal | The person secret | Every device of the person. It holds what the devices tell each other: which names each syncs, the devices added since the last statement, and which statement each has applied |
| A name's (memory) | The person secret and the name | Every device of the person, for every name |
| Pair | The two devices' keys (X25519) | Those two devices. It is used for one thing: handing a device what it needs when it is added. Nothing secret travels in it outside a hybrid seal (§4) |
| The phrase's | The phrase | Whoever has the phrase. It holds, as it travels (§3.4), each statement that no later one was made after: one, or more where changes were made apart |

A channel has no key ring, no list of members and no owner, and a node has
no inbox. The channels derived from one person secret are a *generation*:
when the secret changes, every channel of the person's changes with it.

### 3.3 Entries

Everything a channel holds is an **entry**: a value under a name, at a
revision. So that every hop can check it, an entry carries in clear its
channel's ID, its slot, its author's key, its revision and whether it is a
delete; then its content; then two signatures over those and the hash of the
content, the author's and the channel's. The content is a nonce and a
ciphertext, padded so that its length is a power of two from 256 bytes to
64 KB: a relay sees a size class and no length. The encryption binds the
content to the channel, the slot and the revision, so an entry cannot be
moved to another slot or channel, or replayed as another revision. Every
node, relays included, checks both signatures before storing anything.

A memory file is edited, not appended to, so an entry replaces the one
before it:

- **Slot**: `HMAC-SHA256(slot_key, "cordelia:slot:v1:" || name)`, where the
  name is the file's name within its folder. Relays can tell that two entries
  are revisions of the same file without learning the file's name.
- **Revision**: one more than the highest revision the writer holds for the
  slot among the entries of devices that count. No wall clocks are involved,
  so clock skew between machines does no harm. A revision is one number in
  two parts, a band and a count: the band is 0 for ordinary editing, or a
  statement's number. That is what brings a name back into reach at the next
  statement, where a device had given it a revision that editing never
  reaches.
- **Inside the ciphertext**: the entry's name, its text, and its **chain**.
  The chain is what the entry was written after: for each version it
  descends from, newest first, the start of the hash of that version's text
  and the start of the key that signed it, for at most 100 versions. A text
  and its name may together be 60 KB; the rest of the 64 KB is kept for the
  chain, so what an entry says always fits.

Storage keeps the newest revision **per slot and per author**, never per slot
alone, and no storage rule compares one author's entries with another's.

Readers resolve each slot from entries whose signer **counts**: a device of
the statement the reader has applied, or one added since. The highest
revision wins. At one revision a text beats a delete, and of two texts the
one with the higher hash of the text wins, so every device that holds the
same entries picks the same one, and a tie is not drawn afresh when an entry
is sealed again. Two entries with one text at one revision are one version,
whoever signed them. The text that loses a tie is kept beside the file.

**What a version is known to follow.** A revision is a number, and a higher
one does not show that its writer had seen this device's text. A version is
known to follow a folder's text where that text's hash is in the version's
chain, and every link newer than it was signed by a key that counts. That is
what git asks of a commit and its ancestors, with a window of 100, because
nothing here keeps a history. A device takes a version without keeping its
own text only where the version is known to follow it. Otherwise it keeps its
own text beside the file first.

**Deleting** a memory publishes a delete, which is a version like any other
and replicates like one. At one revision a text beats a delete, so an edit
made apart from a delete is kept. An entry says in clear that it is a
delete, and nothing else about what it holds.

### 3.4 Network

Nodes talk QUIC (RFC 9000, TLS 1.3) with CBOR messages. A node's identity is
the key its TLS certificate carries, so nobody can connect or answer under a
key they do not hold. Two roles matter in v1:

- **Personal nodes** run on people's devices. They only dial out, so they work
  behind NAT and firewalls. A personal node dials the relays it was configured
  with and nothing else. It knows each by name and by key, and refuses any
  other key at a relay's address. It opens no listening port: nothing on a
  network the device joins can connect to it.
- **Relays** accept connections and store the ciphertext they receive. A
  relay stores and hands over only what belongs to a channel, with no key of
  its own:
  - it stores an entry only if both of its signatures hold and it is within
    the limits, and keeps the newest revision for each author in each slot,
    or, for a change entry, every change made apart (§3.6);
  - it hands a channel's entries only to a connection that has **proved** it
    holds the channel's key: a signature by that key over a value of the one
    TLS session and the prover's own node key, which holds on no other
    connection and needs no clock;
  - it tells nobody which channels it holds. A channel it does not have and
    a proof that fails are answered alike;
  - relays that their operator lists together, by key, pass entries between
    them, with how long each has held a channel.
- **A relay is a cache with a cap.** What it keeps, and for how long, is
  one rule (decision record of 2026-12-22, what a relay keeps):
  - it keeps a channel while anyone uses it, and drops it whole 90 days
    after its last use. A use is a proof of the channel's key, or a show of
    an entry that the relay holds there. Each device proves every channel
    of its person's once a day, so a person's channels stay while any one
    of their devices is on;
  - in a channel that is used it drops nothing for its age, except old
    deletes. It keeps the newest entry of each author in each slot, so a
    device that was off, a new device and a recovery find every file;
  - a slot in which every entry is a delete goes 90 days after the relay
    stored it;
  - a message's sender clears it in its slot after 30 days, so a relay
    applies no rule of time to a message;
  - at its cap it takes no channel it does not already hold, and refuses a
    write that would make it hold more. It drops nothing for a write, and
    a newer revision that is no larger is always taken. One address may add
    only so many channels an hour, and a relay whose cap came down drops
    the channels it has held for the shortest time. It tells its operator
    when it refuses for room, at most once an hour.

  So what a relay holds grows with people, files and devices, and not with
  time or with edits. Each device holds what it syncs and sends a relay
  what the relay lacks, so nothing is lost for good when a relay is
  rebuilt, or drops a channel, while a device still holds it.
- **A device that is off for a long time.** While any other device of the
  person's is on, the relays keep every channel. The device keeps the files
  it has, and gets what changed when it comes back, with three exceptions.
  The first two hold as below for files deleted after every device of the
  person's runs a version that keeps what it swept (§2.3 of the record of
  2026-10-04, what a sweep keeps):
  - a file that another device deleted more than 90 days before it comes
    back is not deleted there. It never hears of the delete, and keeps the
    file. The file comes back to the others from it at an edit there
    (decision record of 2026-09-30, §4.4), and with no edit at the next
    renew or removal, as it carries its text into the new channels (§7.3
    of the record of 2026-10-04). Where it sends all it holds again, a
    device that swept the delete refuses the old text, as it keeps the
    delete's revision. A relay keeps no such row: it takes the old text,
    and so does a new device or a recovery that reads it there. A device
    added since carries it into the new channels at the next renew or
    removal. A file that it wrote itself is deleted, as its own entry stays
    at the relays beside the delete, so the delete is not swept. That holds
    until the person renews or removes a device: the new channels hold no
    entry of its beside the delete, and it carries its text into them when
    it comes back;
  - a file deleted and then made again under its old name, once its delete
    was swept, starts above the delete's revision. The device that was off
    takes the new text, and the old text is kept beside it as a conflict
    file on every device. Two cases go the other way. After a renew or a
    removal in between, the new text starts again at revision 1 in the new
    channels, and the device that was off carries its old text into them.
    A file made again on a device added since the sweep is below the old
    text, as that device keeps no row. The device that was off keeps the
    old text, and carries it at the next renew or removal. In both the old
    text takes the name, and the new text is then the conflict file;
  - a message is shown for 30 days from when it was sent, or less where its
    sender has sent 64 more since, as each device writes in a ring of 64.
    So a device back after that does not show it. A device with sync off
    proves, pulls and pushes nothing of the messages channel.

  A file that the device itself deleted while it was away is deleted on the
  others once it is back, however long that was: a device drops an old delete
  of its own only once some relay was sent it (§2.3 of the record of 2026-10-04).

  Where every device of the person's is off for more than 90 days, the
  relays drop the person's channels. Each device still holds its own copy,
  and the first one back sends what it holds. Only a recovery by the phrase
  alone would then find nothing (§3.7).

Three things happen between a device and a relay:

- **The show.** Each statement travels as one entry in the phrase's channel,
  the *change entry*, always 64 KB: the statement, the new secret in a
  hybrid seal to each device it lists (§4), and, sealed for the phrase alone, the new secret and
  up to eight before it; and, in the clear, its **lineage**: when it was
  made, and the hash of its statement and of each statement it was made
  after. Every device shows each relay, on every pass, the change entry of
  the change it follows, then each change made apart that it keeps, and then
  each that it was handed and has not dealt with. A
  relay keeps every change that no other it keeps was made after, up to
  eight, by their lineages. Before it says that it holds the entry shown, it
  hands the device each one that the connection has not yet had, the lowest
  number first. Relays that work together pass each on, and offer it again
  until it is taken. So a change reaches every relay that any device with it
  reaches, and every device that reaches such a relay, whatever else either
  holds.
- **The show comes first.** On a connection to a relay, until a device has
  shown its change entry there and applied what it was answered with, it
  sends nothing in a channel of its own and takes nothing from one. A device
  that wakes asks every relay it is set up with before it does either, or
  waits 30 seconds at most. So a laptop that was closed over a removal sends none of
  its waiting edits where the removed device can read them, where a relay it
  reaches holds the change.
- **Pull and push.** Every 10 seconds a device pulls each of its channels
  from each relay, by the relay's own order of arrival in that channel, and
  every 2 seconds it pushes what waits. A relay that refuses an entry says
  why, and the device offers it again after a wait. A device stores an entry
  only if its signer counts.

In this version these channels travel between a device and a relay, and
between relays that work together, and nowhere else.

### 3.5 The Claude Code adapter

`cordelia sync claude` runs a cycle every 5 seconds inside the node:

1. **Decide what syncs.** A *mapping*, declared with `cordelia sync map`, says
   that Claude's memory for a folder syncs under a name. Nothing else syncs.
   - The folder is found by name alone. Claude Code keeps one folder per
     working directory under `~/.claude/projects/`, named after the path, and
     keeps a repository's memory in the folder of its main working tree, shared
     by its subdirectories and worktrees. A mapping syncs exactly that folder,
     never one chosen by reading transcripts, so it cannot come to sync a
     different folder than the one declared.
   - The name is what devices share. A repository's name defaults to its
     normalised git remote (lower-cased host and path, without scheme,
     credentials, port, or `.git`); any other folder is given one; home memory
     syncs as `~` unless it is given another name, and has to be asked for.
   - Each name has its own channel, derived from the person secret and the
     name. There is nothing to create and nothing to join: a device that maps
     a name derives its channel, and fetches it from a relay before the
     folder's first cycle there, so that a file another device has already
     sent is not published a second time.
   - Each device says in the personal channel which names it syncs, so the
     others can say what there is to map. A machine stores only the names it
     maps, and home memory reaches only the machines that map it.
   - A folder that stops syncing (it is unmapped, or sync is turned off)
     starts afresh if it syncs again: it merges with the channel, and files
     it lost in between are fetched back, never sent as deletes. A mapped
     folder whose memory directory has gone missing is reported, and nothing
     is deleted on the other devices.
2. **Plan each file.** A pure function compares the file on disk, the channel's
   current value, and what the folder last agreed with the channel. Whichever side
   changed is taken. If both changed, the channel's version goes in the file and
   this device's version is kept as a conflict file. An edit beats a delete,
   whichever side made it. `MEMORY.md` is merged: the union of both versions'
   lines, minus pointers to deleted files. A version at a higher revision is
   taken. Where its chain does not show that it follows this device's text
   (§3.3), this device's is kept as a conflict file first.
3. **Apply safely.** Files are written atomically (a temporary file, then a
   rename, which never writes through a symlink). Only plain file names are
   accepted from other devices: no separators, no `..`, no hidden files. Before
   replacing or removing a file, the adapter re-reads it; if the agent wrote to it
   during the cycle, the change is deferred to the next cycle instead of
   overwritten. A file that does not fit in one entry (60 KB with its name),
   or is not plain text, takes no part in sync: it is left as it is,
   reported, and deleted nowhere.
4. **Keep what is replaced.** Sync makes one device's mistake every
   device's, so before the adapter replaces or removes a file's text it
   keeps that text in a history on the device: the file as it was, or, for
   an edit or a delete made there, the channel's version. A text that cannot
   be kept is not replaced. `cordelia history` lists what is kept and
   `cordelia restore` puts a version back; where the folder syncs, every
   device follows. Once a removal's carry has cut a file, `cordelia
   restore` refuses every version of it from then on, but what this
   device wrote itself after the cut; `cordelia history show` prints each,
   to copy back by hand. History is kept for 30 days and up to 256 MB, on the
   device and in the clear, and is not a backup. It does not notice a
   mistake: a person has to. (Section 4.5b of the decision record of
   2026-09-30.)

### 3.6 Removing a device

`cordelia remove-device <key>` is run on any device that remains. The command
shows the lists it is about to sign, asks a yes, and then asks for the
recovery phrase. It makes one statement: the devices that remain, the
removed key among the keys removed, and a commitment to a new person secret.

- **One moment for every channel.** A device applies the statement in one
  transaction, when it is shown the change entry. It stores the new secret,
  leaves every channel of the generation before, and **carries** what it
  holds: each current version, in each name it holds, is written into the
  name's new channel as its own entry, at the revision it had, with the
  version's chain and a first link for the key that signed it. Every folder's
  record of every file means in the new channel what it meant in the old, so
  the ordinary cycle goes on from where it was, and no file changes.
- **What the removed device loses.** It reads nothing that a device which
  knows of the removal writes afterwards, on any branch: a device seals only
  under a secret that no key it knows to be removed holds. It writes nothing
  into the new channels: every entry there is signed by a device that the
  statement lists, or by one added since. A device that knows of the removal
  takes nothing it sends from then on, and a key it added after its removal
  is removed too, where that key counted as a device. One that never counted
  gets no secret. What it wrote before is kept where a remaining device had
  taken it. What it wrote after the removal was made (by the time in the
  change entry, less ten minutes), or under a change made apart from it, a
  device that took it before it knew leaves out at the removal, with
  anything written over it: those go from the folders into local history,
  whichever device carried them there. A chain names only a text's hash and
  its signer, so where it cannot show that nothing of a removed key's stood
  behind a version, the version is left out too: every version of the index
  (`MEMORY.md`) that another device wrote, and a version of a busy file
  whose chain is full (100 links), each taken after the cut time and before
  the device knew, with every version stored after it in that file, the
  device's own included. An honest device's version comes back from that
  device's own carry; the device's own edits stored after it come back only
  by hand, from local history. What it had sent to a relay, and no remaining
  device had taken, stays at the relay unless a person asks for it:
  `cordelia sync carry <name> --from <device>`, at a terminal, says what it
  found, asks a yes, and then asks for the phrase.
- **A removal can always be made, sent and seen.** The change entry replaces
  the one before it, at the same size, in a channel a relay already holds: a
  relay at its cap still stores it. A relay keeps room for a second change
  made apart from the first, from when it takes the first, where it has the
  room; it makes none by dropping channels. The command stays until every
  relay it is set up with holds the change and the device has sent what it
  carried, and says which is missing until then.
- **The limit.** A device that has not read the removal still writes where
  the removed device can read, and takes what the removed device writes. It
  reads the removal within 90 seconds of any relay it is connected to
  holding it, and a relay holds it within 5 seconds of being connected to a
  relay that holds it, where no backlog of heads waits ahead of it (anyone
  who can write entries can build one, and delay it between relays by as
  long as the backlog takes to offer). A device that reaches no relay which
  holds it writes
  so for as long as that lasts. `cordelia devices` shows which devices have
  not applied the change. A device whose clock is behind the maker's by
  more than ten minutes carries what reached it in that excess, and a
  device of `v0.2.0-alpha.17` or earlier carries the removed device's late
  writing into the removal's change, as before.
- **Only the phrase changes who is removed,** and nothing undoes a removal.
  Where two changes are made apart, by two devices that had not met, each
  device follows a change that lists it and is **clear**: no key it knows to
  be removed holds its secret. It moves to such a change by itself, with no
  phrase, and keeps the other set aside. A device for which no change is
  clear is **closed**: it seals nothing, sends nothing, keeps new content on
  the device, and asks for a change made with the phrase: `cordelia
  settle` where it keeps a change made apart, and `cordelia renew`
  otherwise. Devices on two clear changes made apart do not sync with each
  other until a change joins them. The next change made on a
  device that keeps both, with the phrase, joins them, and lists every key
  that device knows to be removed.
- `cordelia renew` makes a statement that removes nobody: it lists the
  devices, with those added since, and commits to a new secret.

### 3.7 Recovery

`cordelia recover`, on a new machine, is for a person who has no device left
that they trust. It asks the relays that the machine is set up with. With
the phrase the command can fetch the phrase's channel, which no device can.
It takes the latest statement there; shows every device, and asks of each a
typed answer: `have` (the person still has it), `lost` (it is lost or
broken) or `hands` (it may be in someone else's hands). It shows the
statement that the phrase will sign and asks a yes; makes the next statement,
with the new machine as the only device; and carries the names that the
personal channel lists, 512 at most, from the relays' copies, in one look.
It says which names it left out. Nothing is taken from a device that may be
in someone else's hands: what it wrote comes in only by `cordelia sync carry
<name> --from <device>`, with the phrase.

The command asks for the phrase first, since it reads at the relays with it,
and forgets it once it has signed. The look is made by the node, and the
command waits for it in a process that never held the phrase. A look that is
interrupted is not taken up again by itself. It reads for two minutes, so that
the change waits no longer. What it had no time for it names, and `cordelia sync
carry <name> --from <device>` reads that to its end: the node keeps what it read,
and takes from that what the person was shown and said yes to.

A recovery is made beside a thief who holds one of the devices, and beside a
relay that answers slowly or not at all. Each relay is read by itself, for a
bounded time, and at each the names have turns: what one relay does, or what
fills one name, costs time and no other name. The command names each relay
at which it could not read everything, and what brings in the rest.

Every other device stops when it hears, and each one that the person still
has is added again by hand, with the two commands. A relay is a cache, not a
backup: the phrase brings back what the relays hold, for 90 days after the
last device of the person's was on, and no longer.

## 4. Security model

**What relays, and Seed Drill as a relay operator, can see:** channel IDs, and
all of a person's change at once when a device is removed; the public keys of
the devices that connect and author entries; the network address that each
device connects from; slots and revisions, and so which entries are revisions of
the same slot; which entries are deletes; sizes by class, and timing; which
connection proved which channel; each pair of devices that meet when one is
added; each time a recovery phrase is used; the ID of the phrase's channel,
which stays the same for a person for as long as the phrase does and which each
of their devices presents; and each change entry's lineage: how a person's
statements follow each other, when two were made apart, and when each was made.
**So a relay can tell which device keys belong to one person,** since each
writes under its own key in the person's channels, and when each joins or stops.

**What they cannot see:** content, file names, project names, the labels of
devices, or any secret key. No relay holds a secret key in any form. A relay
that a shared channel does not live at is asked nothing that names a member
of it: a device asks for another person's key, or for a share, only at the
relays that the channel or its repository's list names. (One exception: a
device that is to receive a channel by hand does not know its relays yet. It
asks each of its own, for a channel whose ID only the two devices can work
out.)

**Against a quantum computer.** Whoever records Cordelia's traffic, or copies
a relay's store, may hope to open it once a quantum computer can solve
X25519: harvest now, decrypt later. So every secret sent to a device is
sealed with X25519 and ML-KEM-768 (FIPS 203) together: the person secret in
each change entry and recovery, the secret and statement key in a hand-over,
a shared channel's card in a share, and its new seed in an offer. A fresh
X25519 key and an ML-KEM encapsulation give two shared secrets. HKDF-SHA256
combines them, ML-KEM's first as in X25519MLKEM768, bound to the seal's
purpose, the ephemeral and the recipient's X25519 keys, the ML-KEM ciphertext
and the recipient's ML-KEM key, into an AES-256-GCM key. A seal stays shut
while either half holds. A device's ML-KEM key pair is derived from the seed
of its identity key, never from the Ed25519 scalar, which a quantum computer
would recover from the public key. The device signs it and publishes it in
its own key channel, where a relay keeps no other author's entries. A device
seals nothing to a key whose ML-KEM key it lacks, and never falls back to
X25519 alone. Connections between nodes and relays negotiate X25519MLKEM768
in TLS 1.3 (RFC 10024), though what they carry is sealed end to end already.

What stays classical, and why. Content is encrypted with AES-256-GCM, whose
256-bit key a quantum computer can at best halve to about 128 bits of
strength; the recovery phrase's 128 bits meet NIST's first security category.
Signatures remain Ed25519: forging one needs a quantum computer at the time,
and a recording holds nothing to forge. Once Ed25519 can be forged, a forger
could sign an ML-KEM key for a device; closing that waits for post-quantum
signatures. A pair channel's secret is still X25519 of the two devices' keys,
but nothing secret travels in one outside a hybrid seal.

Versions up to `v0.2.0-alpha.23` sealed with X25519 alone, and later versions
refuse them at the handshake. What was sealed before the switch still opens
with X25519: `cordelia renew` puts the person secret, and a reset by each
shared channel's maker puts that channel, under hybrid seals from then on.
The statement key outlives a renewal, so whoever opens an old hand-over can
read the device keys and labels of later statements, never the secret, memory
or messages.

**Who can read a person's memory:** the devices that hold the person secret,
and whoever holds the recovery phrase. Nobody else. Memory is never shared
between people: an agent reads its memory as its own notes, so another
person's text there would act with the agent's authority (decision record of
2026-09-30, §4.7).

**A removed device** keeps what it already had. It reads nothing that a
device which knows of the removal writes afterwards, on any branch, and
writes nothing into the channels that follow the removal. A device that has
not read the removal still writes where the removed device can read, and
still takes what it writes, for at most 90 seconds after a relay it is
connected to holds the removal, and for as long as it reaches none (§3.6).
A removed device can still read each later statement: who the person's
devices are, by key and label, and which of them made each change. It
cannot open the secret in it. That is a known limit of this version.

**The recovery phrase is one more thing to keep.** Whoever holds a copy of it
reads everything from then on, through every removal, with no sign. Without
it a device can be added, and none can ever be removed or recovered. It
cannot be replaced: the remedy for a phrase that has leaked, or is lost, is
to start again on every device, under a new one.

The threats Cordelia defends against, the ones it does not, and the tests
that prove each claim are in
[docs/security/threat-model.md](docs/security/threat-model.md). CI fails if a
claim loses its test. It states the limits of the cryptography too: how many
entries one key may seal, why a recovery phrase that was partly seen counts as
leaked, that a stolen device key opens everything ever sealed to that device,
and the one rule by which a signature is checked.

**On a person's own machines**, memory is as protected as their disk: the agent's
memory files are plaintext, as they are without Cordelia, and the node's data
directory holds the device key, the person secret, and the local history of
what sync replaced, in the clear (files readable only by the user). Every
device of a person's can read every name of that person's, whether or not it
maps it, so a stolen disk yields every name. Another user of the machine
reaches nothing: the node answers its own user alone, and a command sends
nothing to a process of another user's. Another program that runs as the
same user, an agent with a shell among them, can run every command that asks
only a yes. What it cannot do is anything that asks for the recovery phrase.

| Threat | Mitigation |
|---|---|
| Relay compromise | Relays hold ciphertext only; no keys. Two signatures on every entry stop them forging or relabelling one. |
| Someone answers for a relay's name, or claims another node's key | A node's identity is the key its certificate carries. Devices know their relays by key and refuse any other. |
| Stranger writes to a channel, or fetches it | A relay stores an entry only if the channel's own key signed it, and hands a channel only to a connection that proved it holds that key. A device stores an entry only if its signer counts. |
| Stranger tries to take a device over | A device follows only a phrase that a person gave it, at a terminal. It reads what another device hands it only with a key that a person typed on it within the hour. |
| Lost or stolen device | `remove-device` on a device that remains, with the recovery phrase: one statement, a new secret for every channel at once. A device that has read it writes nothing the removed device can read, and takes nothing it sends. One that has not read it still does, for at most 90 seconds once a relay it reaches holds it, and `cordelia devices` shows which those are (§3.6). |
| No device left | `recover` on a new machine, with the phrase, brings back what the relays hold, and stops every other device until it is added again (§3.7). |
| A device of yours that has been taken over adds a device | Made visible, not prevented: every device shows the addition until a person clears it, and the next statement asks whether it stays. It cannot remove a device: that takes the phrase. |
| Two removals made apart, or an old statement shown again | A statement names every statement it was made after, and its change entry says so in the clear. A relay of this version keeps every change made apart, and one that is behind pushes none out; a relay of `v0.2.0-alpha.17` or earlier keeps one, and a removed device can push a removal out of it with a head of the other branch numbered above it, until it takes this version. Each device follows a change that lists it and that no key it knows to be removed can open, moving to it with no phrase; one for which there is none is closed until a change made with the phrase joins them. No statement brings a removed key back. |
| A recording kept until a quantum computer can break X25519 | Every seal to a device is X25519 and ML-KEM-768 together, and relay connections negotiate X25519MLKEM768. What was sealed before `v0.2.0-alpha.24` stays open to it: `renew`, and a reset of each shared channel, put the secrets under hybrid seals from then on. |
| Malicious file names | Only plain names are written, only inside the memory folder. |
| Burst writes, floods | A bound on every entry (64 KB), checked at every hop. Limits for a connection and for its address; a peer that keeps going over is cut off. A storage cap at relays that keeps what was there first. |

**Non-goals for v1.** Hiding that communication happens (traffic metadata is
visible to relays); protecting a device that is itself compromised; resisting a
network-level denial of service; a relay that is full, or whose limits for an
address are used up by something at that address; replacing a recovery
phrase; a passphrase on a device's own store; public channels, open
membership, or key escrow.

## 5. What v1 deliberately is not

v1 is small on purpose. It has no public or open channels and no service that
holds keys on anyone's behalf; no token and no economic layer; no semantic search
or memory "extraction" (the agent decides what to remember; Cordelia carries it);
no hosted plaintext of any kind.

## 6. Status and roadmap

**Status (December 2026):** v1 is built and tested, including end-to-end tests
with real processes over QUIC through a relay. Two relays are running, and
alpha pre-releases are published.

The design of a person's devices in this paper (the person secret, the
recovery phrase, statements, and channels from their secrets) is the one the
code has. **There is one kind of channel, the channel from its secret:** no
node carries the channels of the design before it, and a node answers what
a node of `v0.2.0-alpha.19` asks of them with nothing. `v0.2.0-alpha.20`
takes over a device's or a relay's data from `v0.2.0-alpha.19` only; one
from an earlier release is refused, and nothing of it is changed (decision
record of 2026-11-10, older kind).

**A removal fails safe** (decision record of 2026-10-24, removal): a
device that knows of a removal, on any branch, seals nothing that the
removed device can open and takes nothing it sends; relays keep and hand on
every change made apart; and what reached a device from the removed device
after its removal is set aside into local history. Its known limits: a
removed device still reads each later statement; a device that reaches no
relay which holds the removal writes where the removed device can read for
as long as that lasts; a device whose clock is more than ten minutes behind
carries what reached it in that excess; what a remaining device wrote
itself after an agent there read the removed device's late text, before
the device knew of the removal, is kept and carried, though the late text
itself is set aside, and the agent's context keeps what it read; and
until every device of a person's has this
version, a device of `v0.2.0-alpha.17` or earlier carries
the removed device's late writing on, and cannot make a change over one made
on this version. **It also sets honest writing aside.** An index
(`MEMORY.md`) edit from another device, in the ten minutes before the
removal or later, is set aside too. `cordelia status` says when this
happens. The edit comes back when the device that made it next copies its
memory over. If that device never does, the person copies it back by hand
from `cordelia history show`. The record's rules for shared channels (rules
23 to 26) are built with them.

**Shared channels between people are built** (decision record of
2026-10-10). A shared channel carries short messages between one person's
agents and another's, and never memory. Whoever holds it reads and writes
every message in it, and it is handed to a person's device by a share and
taken with a yes. **A team can keep its channel in its repository, and join
it by pull request** (decision record of 2026-11-06, joining): a file in
the repository names the channel and each device in it, and a merged pull
request is the whole join. Each device that follows the repository reads
that file from its own clone, never from the network. A member's device
hands the channel to each device the file names, and a named device takes
it, with no one asked. The file cannot reach any other channel: a device
hands over and takes only the one that its person said yes to in that
clone.

**Not in this version:** replacing a recovery phrase; a passphrase that locks
a device's own store; adding a device by a code that the new device shows;
two of a person's devices meeting without a relay; the operating system's
keystore for the device's key and the person secret.

**Next:**

- **Secrets in channels shared between people,** which an agent uses by
  name and never sees, beside the messages they carry now. They will not
  carry memory. An agent reads its memory as its own notes, so memory stays
  with one person and moves only between that person's devices (decision
  record §4.7). Skills that people share travel in a repository, where a
  change is reviewed, and not in a channel.
- **More adapters**, starting with a second coding agent, so memory survives a
  change of agent as well as a change of machine.
- **More relays, run by others.** Anyone can run one; the configuration lists
  relays.

Longer-term direction, including how relays might be paid for (no
settlement layer is chosen), is in [`docs/vision.md`](docs/vision.md).

## References

1. RFC 9000, *QUIC: A UDP-Based Multiplexed and Secure Transport*, 2021.
2. RFC 8032, *Edwards-Curve Digital Signature Algorithm (EdDSA)*, 2017.
3. RFC 7748, *Elliptic Curves for Security* (X25519), 2016.
4. RFC 5869, *HMAC-based Extract-and-Expand Key Derivation Function (HKDF)*, 2010.
5. RFC 2104, *HMAC: Keyed-Hashing for Message Authentication*, 1997.
6. NIST SP 800-38D, *Galois/Counter Mode (GCM)*, 2007.
7. RFC 8949, *Concise Binary Object Representation (CBOR)*, 2020.
8. D. Coutts, N. Frisby, K. Coutts, *Introduction to the Design of the Data
   Diffusion and Networking for Cardano Shelley*, IOHK, 2020 (governor model).
9. Nostr NIP-01, addressable (formerly "parameterized replaceable") events,
   kinds 30000-39999, for the replaceable-item pattern.
10. BIP-39, *Mnemonic code for generating deterministic keys*, 2013 (the word
    list of the recovery phrase).
11. RFC 8446, *The Transport Layer Security (TLS) Protocol Version 1.3*, 2018
    (§7.5, exporters: the value a proof is made over).
12. NIST FIPS 203, *Module-Lattice-Based Key-Encapsulation Mechanism Standard*
    (ML-KEM), 2024.
13. RFC 10024, *Post-Quantum Traditional (PQ/T) Hybrid Key Agreement Mechanisms
    for TLS 1.3*, 2026 (X25519MLKEM768).

## Appendix: parameters

| Parameter | Value | Where |
|---|---|---|
| A device's pass at each relay | 10 s | `REALTIME_SYNC_INTERVAL_SECS` |
| A device sends what waits | every 2 s | `OUTBOX_FLUSH_INTERVAL_SECS` |
| Leave from a show | 10 s | `SHOW_LEAVE_SECS` |
| A device that wakes waits for its relays | 30 s | `WAKE_WAIT_SECS` |
| Relay limit per connection | 3,000 requests and 2 MB / min | `ENTRY_REQUESTS_PER_PEER_PER_MINUTE`, `PUSH_BYTES_PER_PEER_PER_MINUTE` |
| The same, for one address | 16 times a connection's | `MAX_CONNECTIONS_PER_IP` |
| Largest entry, as it travels | 64 KB of content and at most 1 KB more | `MAX_ITEM_BYTES`, `ENTRY_OVERHEAD_BYTES` |
| Largest synced memory file, with its name | 60 KB | `MAX_ENTRY_NAME_AND_VALUE_BYTES` |
| An entry's chain | 100 links | `MAX_ENTRY_LINKS` |
| A change entry | 64 KB, always (32 KB before `v0.2.0-alpha.24`, a layout a device still reads) | `CHANGE_ENTRY_BYTES`, `OLD_CHANGE_ENTRY_BYTES` |
| A secret sealed to a device | 1,180 bytes, hybrid | `SEALED_SECRET_BYTES` |
| Changes made apart that a relay, and a device, keep | 8 | `MAX_CHANGE_HEADS` |
| Keys a device keeps as removed | 2,048 | `MAX_KNOWN_REMOVED` |
| What a removed device wrote is cut from | the change's time, less 10 minutes | `REMOVAL_TAKEN_MARGIN_SECS` |
| One channel at a relay | 16 MB | `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` |
| A relay in total | 1 GiB unless its operator sets it | `max_storage_bytes` |
| New channels from one address | 256 an hour | `NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR` |
| A relay keeps a channel after its last use | 90 days | `ENTRY_CHANNEL_UNUSED_DAYS` |
| A relay tells its operator that it refused entries for room | at most once an hour | `RELAY_NO_ROOM_WARN_INTERVAL_SECS` |
| A relay, and a device, keep a delete | 90 days from when they stored it, and a device its own until some relay was sent it | `KEYED_TOMBSTONE_RETENTION_DAYS` |
| A device keeps the secret of a generation it left | 90 days | `LEFT_SECRET_KEPT_DAYS` |
| Devices a change lists | 32 (a statement of the old layout, still read, lists up to 64) | `MAX_CHANGE_DEVICES`, `MAX_STATEMENT_DEVICES` |
| Statements one phrase makes, and keys it removes | 256 each | `MAX_STATEMENT_NUMBER`, `MAX_STATEMENT_REMOVED` |
| A key typed at `accept` opens for | 1 hour | `PAIR_KEY_TYPED_SECS` |
| Adapter cycle | 5 s | `cordelia-sync` `CYCLE_SECS` |
| Local history kept | 30 days, and the newest 256 MB | `HISTORY_DAYS`, `HISTORY_MAX_BYTES` (`[history]`) |

What goes by age, on a device and on a relay, goes by a time that another
node agreed to at a handshake. So one clock that is wrong deletes nothing
early, until a node with the same wrong time connects, such as a relay on
the same machine.

Protocol constants live in `crates/cordelia-core/src/protocol.rs`, with
their reasons in `docs/specs/parameter-rationale.md`; the adapter's live in
`crates/cordelia-sync`.

---

*Version 3.1 draft -- Seed Drill -- AGPL-3.0-only*
