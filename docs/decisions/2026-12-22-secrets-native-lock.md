# Decision: secrets, the native lock

**Date**: 2026-12-22, rewritten 2026-12-24 after its proofs
**Status**: Accepted. The owner ruled on all four questions of section 7 on 24 December. Its first adversarial review, the same day, changed rules 1 and 3 to 6. Its second, on 30 December, changed rules 1 to 7: where a value's row is kept, where an entry is judged, and which of two seals of one value counts. It needs no third look on paper. **Slice 1 is built,** and two reviews of it, three times on 30 and 31 December, changed rules 1 and 3 to 6: the form of the records, who may say what in them, what counts over what, the bounds, and what goes to a relay. Section 9 says what the build settled. **Slice 2 is built on Linux** (31 December): the chip, the short process, and `cordelia secret setup`. Its review changed how `setup` goes, and section 10 says what its build settled. **Slice 3 is built** (1 January 2027): `set`, `rm`, a run, the list, and what a new phrase says. Its review changed rules 2 to 6, and section 11 says what its build settled. **Slice 4 is built** (1 January 2027): what is to be changed after a device is gone. Its review changed rule 6, and section 12 says what its build settled. The Mac's half moved to a slice of its own (section 5). Section 4 says what was proven, on a software TPM and on one Mac, and what was not.
**Cited as**: "decision 2026-12-22 (native lock), rule 2".
**Builds on**: decision 2026-12-22 (secrets): the channel `:secrets`, the run, the cleaning, the leak check, the removal's list. Decision 2026-12-16 (post-quantum seals): the hybrid seal. Decision 2026-12-24 (no clean break), rule 2.
**Amends**: decision 2026-12-22 (secrets), rule 1 and section 6: a native value gets a name of its own, and not a form of a reference; and rule 8: these names have places of their own in `:secrets`. Decision 2026-10-24 (removal), rule 7: of these names the cut goes by who set the value. Decision 2026-10-04 §2.3 (entries under two names are judged as they come in), §5 (one more key from the phrase), and §11 and §14 item 8 (secrets do not use the lock).

## 0. Why

The owner's rulings: "locked notes can only be read by devices that support (e.g. TPM)", and "secrets are wrapped so it fails safe". A person with no vault keeps values in Cordelia itself.

**In one line:** each device that may open values has a seed for secrets that its chip keeps, and each value syncs sealed to those seeds' public keys, and to one that the recovery phrase gives.

| Who has | Reads a value? |
|---|---|
| A copy of `~/.cordelia`, a backup, or a disk without its machine | No. The seed opens only with that machine's chip. (A Mac's backup and a quantum computer: rule 2) |
| What a relay stored, now or with a quantum computer later | No |
| A device of yours that was not set up for secrets, or has no chip | No. It holds and carries them, sealed |
| Another program of yours, while the machine is on | **Yes** (T17). The chip answers any program of yours |
| The whole machine | On Linux with no disk encryption, **yes**: it starts, and the chip answers. A Mac's chip should wait for a login after a start: that is not proven (section 4) |
| The recovery phrase, and a copy of what is stored | **Yes** (section 7) |

A **chip** is a TPM 2.0 or a Mac's Secure Enclave. An **opener** is a device with such a seed, or the phrase.

**Cordelia never hands one person's secret value to another person** (the owner, 30 December 2026). A team shares names, and its own vault gives the values. So nothing here is sealed to anybody but the devices of one person, and their phrase.

**The bar** (the owner, the same day): this lock is at least as secure as the Mac's Keychain, and that is a condition for R1. The attacks are listed, each is run on both, and it does not ship where it does worse. Without a touch it answers any program of the person's, as the Keychain does for what `security` made, and as it does not for what an app made for itself. The bar is the second, so a touch, as a choice for each secret, is in R1 (section 5). What is published compares both: with a touch, and without.

## 1. The rules

**Rule 1. A value is one entry, sealed to each opener and signed by one.**

- It stands in `:secrets` under `value/<name>`. It holds a form byte, the phrase's word for the opener that signed it (rule 3), who set it, what it asks (rule 5), the date it was set, the sealed value, its key for each opener, and that opener's signature over the name and all of it.
- **So it stands by the phrase's public key alone,** whoever was replaced or removed since.
- **The value is sealed once,** under a random key of its own. Each opener has that key in the hybrid seal that we have (`hybrid.rs`), for a purpose of its own: a label, the opener's key and the hash of the name. The record has the hash of a label, the key and the value, and whoever opens it checks that. So all who can open the record read one value, or see that their copy does not open.
- **What stands above the value is bound into its seal:** the word, who set it, what it asks and the date. So an old seal does not open under a new date, or in another's name.
- **It says who set the value.** Only the phrase can say it of another, as `setup` does (rule 3). Any other opener says whose it is itself, a device's or the person's own, or the record does not stand. So nobody can say that another set their value.
- A value is 1 byte to 4 KiB, for at most 8 openers, the phrase among them. **A reader takes a record with up to 40 copies,** one for each device that a person can have, the phrase, and keys of the person's own. So a later version can write more than 8, and this one does not refuse its values and keep the old ones with no word of it (decision 2026-12-24 (no clean break): a reader comes first). A removed name is such a record with no value and no copy, and stays.

*Reason:* one seal, which is built and reviewed, and no format of a chip's. *Cost:* 1.2 KB for each opener. A relay can tell a value from a reference by its size. A removed opener's signature stays good, so a stolen opener and a device that still counts can together set a value. So does that of one that is gone (rule 3). Who has a stolen opener can seal rubbish to the phrase, or as the value. Only the phrase can tell of its own copy. After `rm` or a new value, the sealed copies that other devices wrote before stay at each relay until the next change of devices, and a device's own old one in its store.

**Rule 2. An opener's seed is kept by its chip, and by nothing else.**

- It is 32 random bytes, for secrets alone, and new at each `setup`. The opener's keys come from it as a device's come from `identity.key`. On the disk is only the block that the chip gave back. The node keeps it in its database, in the same transaction as the opener's record, with the opener's public key beside it. *Cost:* after an older database was put back, `setup` is needed once more.
- **On Linux** Cordelia asks systemd's own service, over its socket, to keep the seed for this user. That needs no root, no group, no other program and no library. It needs systemd 256 or later.
- **On a Mac** a key made in the Secure Enclave seals the seed, through Apple's CryptoKit. That needs no developer account and no Keychain. CryptoKit speaks only Swift, so our Mac build gains one Swift file of about 60 lines. It needs Apple's Command Line Tools, as it does today.
- **A device never says that a value is locked to a chip when it is not.** Without a chip, systemd's service uses a key on the disk, and says nothing. So Cordelia reads which kind of key it used, takes the four kinds that need the chip, and refuses every other. It has the chip open the block once more, over a new connection, and compares, before it tells any device of it. `setup` always says that on a virtual machine the chip is a program, and keeps less.
- **The seed is opened only in a short process of its own,** which `secret run`, `set`, `rm` and `setup` start, and never in the node. That process cannot be dumped or attached to, and has an empty environment. What it is asked and what it answers goes by a pipe, as lengths and bytes, and each length is held against its bound before anything is read for it. It answers three questions: `make` for `setup`, `open` for a run, and `seal` for `set` and `rm`. **So the seed is in no process that speaks with a person, a node or a program.** To `open` it writes values, and no other command does: to a pipe alone, and it refuses at a terminal. Where the chip works and does not open what the device keeps, it says so, and to run `cordelia secret setup`. Where no chip can be asked any more, it says that. On a Mac it first says to log in once, if nobody has since the start. **The service takes 16 connections of one user at once, and cuts the next.** So a connection that was cut is made again each quarter of a second. **One command of a device asks the chip at a time, and the others wait for their turn,** 90 seconds at most: a chip does one thing at a time, and a real one takes some four seconds for each. Then the process has 20 seconds, by one alarm of its own, and whoever starts it has no timer. Where either time goes by, the chip is said to be busy. The turn is the lock on a file of the data directory. Where there can be none, nobody waits. **A command has its turn before it asks the node** what it is to open, or whom it seals to: a value that came as it waited is the one that a program gets, and a device that was set up then has a copy. *Cost:* the last of many waits for all the others. A command that is stopped with Ctrl-Z as it asks the chip keeps its turn until it goes on, and the others are told that the chip is busy.
- No touch is asked, on either system.

*Reason:* one rule for both systems, and nothing of either in what syncs. On a Mac, one changed byte in the file made CryptoKit end the whole process, and no code of ours can catch that. *Cost:* the seed is in the command's memory for a moment. A program of yours can take it there, and open later values with it until you set that device up again. It can also set values with it, until you remove that device.
- **What ends a seed, until `setup`:** a chip that was cleared, a new mainboard, a new Mac. On Linux also a new installation, user number, user name or machine ID, and on systemd 256 and 257 a change of Secure Boot's keys.
- **What cannot be an opener:** Ubuntu 24.04, which has systemd 255. Debian 13 needs the packages `libtss2-esys-3.0.2-0t64` and `libtss2-rc0t64` first, and `setup` says so.
- **A Mac's block is sealed with P-256 alone.** Whoever keeps a backup of it today, with what the device stored, may read those values with a quantum computer later.

**Rule 3. Only the recovery phrase makes an opener, and the phrase is one.**

- **The phrase's word** for an opener is its signature over a date (below), whose opener it is, whether it is a device's or the person's own (one byte), what keeps its seed (one byte: a TPM, a Secure Enclave, or the phrase), what it asks before it opens (one byte, the same as a value's: rule 5), and the opener's key. The record `opener/<device key>/<what it asks>` holds the word and the opener's public keys, so `opener/cordelia_pk1.../1` for one that opens unasked. One whose word names another slot does not stand, nor one that asks 0.
- **So a device can have an opener of each kind,** each with a seed of its own (section 5), and one never takes the place of another. The phrase asks for the most, 255: it is typed.
- The phrase gives a seed of its own, under a new label. Its record is `opener/phrase`. So nobody types the phrase to store a value, and no statement changes.
- **`setup` seals each value again in the phrase's own name,** since the phrase is there. The phrase's opener signs. The date, who set the value and its key stay, and so its hash (rule 1). So a value that a thief set stays his in every record, though an honest machine sealed it again. And each device sees by the hash that it is the same value.
- **Then the phrase gives two words: for the new opener, and a new one for itself.** `setup` dates both at the agreed time (rule 4), or one second after the latest word that it sees, whichever is later: among the openers' records, and in each value. Two devices' clocks can be fifteen minutes apart. With an earlier word, what a second laptop seals again would lose each tie to the first one's seal, and that laptop would get no copy, with no word of it.
- **Who gets a copy:** the phrase, and each opener that asks what the value asks, and whose device counts under the change that the writer applied. Those that ask for more would fill the 8 copies of a value that asks nothing. Without `opener/phrase`, `set` refuses. Only a removal takes a device's opener out, or the phrase's word that it is gone. Of each kind there are 7 at most, and the phrase, whose place is kept. So `setup` on an eighth chip refuses, and names the other seven. **Two devices that were set up apart can still make one too many.** Then every device leaves out the one with the latest word, and never the phrase, or nobody could seal a value. A value has no copy for that one, and `setup` there names the other seven.
- **`cordelia secret setup`**, at a terminal, has the chip keep a new seed first. Then it reads each relay to its end, and names each where it could not. **Where it could read none, it stops:** a value that is sealed again has no copy for a device that is not known here, so that device could open nothing. Then it says which devices will open the secrets, asks for the phrase, opens each value with it, and seals it again to every opener, with its date as it was. So a second laptop, a cleared chip and a new machine after a loss are one command, on one machine.
- **The two openers and the block are kept at once, or nothing is.** So a `setup` that is refused or stopped takes away no opener that worked. A value that cannot be sealed again stays as it is, and is named with why (section 10).

- **A device's opener counts for as long as the device does. The person's own counts for all their devices,** and no removal of a device takes it out. The phrase is the only one today. The byte is there so that a FIDO2 key can be the second (section 5).
- **Nothing goes by what keeps a seed.** `secret list` may show it. An opener with a byte that a device does not know is an opener all the same: the phrase has signed for it. If an older device refused it, it would refuse its values too, and write older ones above them (rule 7).
- **The phrase can say that an opener is gone,** as a key that was lost. No removal takes out one that is the person's own. It is a word whose third field is 0, dated later, under the same name, and its record is the form and that word alone. Nothing is sealed to it from then on. With a device that counts it can still set a value, by its word from before, as the opener of a removed device can. No record proves when it was made. The word is of that one opener, and no other of the same device. It goes along at each change, and a `setup` with that key can take it back. No command says it yet. It is here because every device from this release on has to know it.

*Reason:* a device can be added without the phrase, so being added must not be enough. And with one opener, its loss would be the loss of every value. *Cost:* whoever has the phrase and a copy of what is stored reads every value, as they read all your memory already. A value that was set before its writer heard of a new opener has no copy for it. `setup` there once more mends that.

**Rule 4. The value that was set last counts, and nothing takes its place but a later one.**

- **`set` dates a value by the machine's own clock,** or one second after the value that it replaces, whichever is later. So whoever sees a value can replace it. It does so only where another node agreed to that clock since the node started, and where the two are no more than five minutes apart now (`MAX_CLOCK_SKEW_SECS`). So it does not after a longer sleep, until the next connection, and not where the clock was set back or ahead by more since. Else it refuses, and says that no relay has checked this machine's clock. `rm` dates a removal in the same way. (The time that a node agreed to stands still while a machine sleeps. By that, a laptop that wakes with no network would date a value to last night, and one from this morning would win over it.)
- **What asks for more before it opens counts, whatever the dates** (rule 5): first the number itself, and then the date. Else any program that took an ordinary opener would take the touch off a secret, by a record that asks nothing. And one that took an opener for a touch that lasts for a day would bring a secret down to that.
- **Of two with one date, the one whose signer's word is later counts** (rule 3), and then the one whose bytes have the higher hash. No revision is asked: whoever counts can put any entry at any revision. `setup` keeps the value's date, so what it seals again gives way to a value set meanwhile. And nobody can bring back the seal from before a `setup`, which has no copy for the new opener. An opener's record goes by the date in its word in the same way.
- **A value dated more than a day after the agreed time does not count,** and is not stored. Nor does one whose signer's word is. The node's log says so, and names the device's key. No status does yet. A relay that handed one is read from its start again a day later, and so each day while it hands one. So the value counts within a day of its day.
- **A device judges each entry under `value/` and `opener/` wherever it comes in,** by the phrase's public key, by one function: at the door (`take.rs`), in a carry by command, and in a recovery's look (`carry.rs`). There too it goes by the date, and not by the revision, nor by whether the channel has the name. One that does not stand is not stored, an ordinary delete among them. Nor is one that is no later than what the device holds.
- **At a change of devices a value goes along whoever set it,** the removed device too, since it stands by the phrase's key alone (rule 1). The cut (2026-10-24, rule 7) takes back what a removed device set, where it came to the device that carries in the last ten minutes. It goes by who set a value, and not by who signed the entry. **And it goes by when a value came, and not by its date:** a thief can date a value as he likes. An opener's record goes along only where its device stays, and the person's own always do. So this is where a removal takes an opener out.
- **At most 128 values go along, and 128 removed names, each counted apart.** What a removed device set goes last. Else what the device that carries set itself goes first, and then what it has held longest. So names that a stolen device planted push out nothing that the person sets on their devices: each device brings its own, and they meet after. Nor do they push out what the person set with a key of their own before, which no change lists. **This is the one order, wherever only the first 128 count:** `setup`, `list` and the line of a session go by it too. By the time alone a value that is set again would stand behind all others, and the thief's names would push it out. What finds no place is named before the yes (rule 6). **Of the removed names the last ones go first,** and so of the openers that are gone, of which eight go along: a device that was off can have what was taken away last, and would bring it back. Of the openers that count 120 go along, counted in all and not by kind, the phrase first and then those with the earliest words. No command sets a new name over 128 values, and a name that was removed is none of them: `rm` makes room. The door takes what comes, within its places.
- **After a change each device sends its own copy of each value,** whoever sent one. The first to carry a value can be a thief, and he can write over his own entry.
- **A `set` is one entry:** the device writes it above what it holds, so no other device's own earlier one is read above it. Where its own earlier entry stands above a later value that was set apart, the device writes that over it.
- **What counts is what the last entry of a device's own key says, wherever that is.** A relay takes nothing of a key below its last entry. A machine that was put back from a backup meets entries of its own that it does not have, and so do two machines with one key. Where such an entry says what the device holds, the device stores it, and writes nothing. Where it counts over that, the device takes it, and writes it above its last one if its revision is too low. Where it says anything else, above the device's last one, the device writes what it holds above it. (Not where it is only dated ahead.)
- **The store of a device keeps an entry under such a name that says the value that counts,** and at most its own last one beside it, which says the same or stands below it. So what stands at a higher revision holds nothing back.
- This opens nothing, so a device with no chip does it too.
- Where a name has a value and a reference to a vault, the value counts. `set` and `add` each refuse a name that the other holds.
- **A name that last ran or was added on a device as a vault's, and has a value now, waits there for a person's yes** (decision 2026-12-22 (secrets), rule 8). Else who has a stolen opener, and a device that counts, would have each program of the person's get his value, with one line that says so. `cordelia secret accept` shows the place that it had, and who set the value. A `set` on that device is a yes too. *Cost:* who moves a secret from a vault to Cordelia says yes once on each other device that used it.

*Reason:* a native value stands nowhere else. The revision still says which entry of one key is its last, at a relay and in a store. A day, and not the five minutes of a handshake: through two relays, two honest clocks can be fifteen minutes apart.
*Cost:*
- Of two values set apart, the one with the later clock counts, and the other is lost without a word.
- A stolen opener can date a value ahead. One dated a day ahead or less counts at once over one that was set without seeing it.
- One dated further ahead stays at the relays, and makes each device read the channel from its start once a day until its day has come.
- No value is set on a machine that has reached no node since it started, or since it woke.
- **A device whose own clock was set back when a value came** takes it as late as one that is dated ahead.
- **A new machine loses every value of an old one that is removed at once,** and a device that was off loses some. What reached it in the ten minutes before the removal is cut, though the other device had set it months before. On a new machine that is everything. One that was off goes back to what it had before, and a name that was new is gone. A device that was on has the value, and brings it back. Where there is none, `cordelia sync carry :secrets --from <the lost device>` brings a name that is gone, and not a changed value. So a removal names what goes before its yes, and says to wait ten minutes where nobody else has the device (rule 6).
- **After a change each device has an entry for each value at each relay.** A value of 40 bytes for two devices and the phrase is an entry of 4 KB, and one of more than some 70 bytes has 8 KB. So 128 of them are half a megabyte, or one, for each device, of the 16 MB that a relay has for a channel. Of the most of everything (4 KB for 8 openers, an entry of 16 KB) the copies of seven devices fit.
- **A stolen opener with a device that counts can fill what is left of the 128 places.** The person then removes those names one by one, or recovers.
- **What a device that was removed long ago set goes last, past the 128 too.** Where a thief filled the places, such a value can stay behind at a change. The change names it before its yes.
- **What a stolen device set itself, and then wrote over, is at no relay** until the next change. The other devices have it.
- **A relay that lost what it had,** or was put back from an older copy, has the old value until the device that set the new one is on again. The others read it, and do nothing. A device that is added then, with that relay alone, has the old one.
- **Where a copy of a device's key signs at the top of the band,** nothing that this device sets under that name reaches a relay until the next change (2026-10-04, §2.3). A new key for the device ends it. Until then he can also keep what that device sets from a relay while it is off. So can an entry that such a copy signed above the device's last one, and dated more than a day ahead: the device writes nothing above it, and until its day no relay takes what the device sets.
- **Of two entries that another key signed,** a relay and a device keep the one at the higher revision. Where two machines write with one key, a later value can stand below that, and the others take it once one of the two has written it above.
- **A name never comes down to what asks for less,** also after it was removed: not from a touch to nothing, and not from a touch each time to one that lasts for a day. For that the person takes another name.
- **A removal is ordered by its date,** and a thief who still counts can date his a day ahead. At a change that is made while he counts he can push out the marks of real removals. At his own removal his go last.

**Rule 5. Using a value.**

- **`cordelia secret set <name>`**, on an opener, reads it at a prompt that shows nothing, or from a pipe for a new name. Over a value it asks for a yes at a terminal, and so does `rm`. It refuses an empty value, and one with a zero byte. It says which devices can open it, that they get it once a relay has it, and that until then this machine has the only copy.
- **Nothing gives way that the person was not shown,** since a value stands nowhere else. The one call that sets or removes a value has the hash of the record that they saw, or none. The node compares it in the transaction that writes, and changes nothing where another is there by then.
- **At the prompt a value is one line of at most 4,000 bytes.** Where more was typed or pasted, nothing is kept, and the rest is dropped, so that no shell runs it. Nor is one kept that has a control byte other than a tab: nothing is shown, so nobody sees what an arrow or Ctrl-Z put there. From a pipe a value of one line loses the line end behind it, as `$(...)` does, and one of several lines is kept to the byte. *Cost:* a file of one line that needs its line end cannot be kept.
- **`rm` ends the only copy, and says so before its yes.** Of a name that points to a vault too it shows both and removes both: else the reference behind the value would come up, which a thief can have put there.
- **`secret run`** uses it by its name like any other, with the same cleaning. One run takes names of both kinds, and opens all that Cordelia keeps by one question to the chip. Its line shows the day the value was set and the device that set it: `github-token (set 1 Jan on "laptop")`. **It gives the leak check the value's row, and writes nothing else:** not in what this device last ran, and not in its word of what it used at a vault (the other record, rule 9), which asks a person to change something there.
- **`secret list`** shows for each value when it was set, by which device, and whether it has a copy for this one. That says not that the chip still opens it. It marks a device that was removed: what that one set since is a thief's. It shows the first 128 (rule 4), and then one line for each device that set more, which leads to its removal. So does `setup`. It says how many changes no relay was sent, of both kinds, and `set` waits for no relay.
- **An agent learns of these names as of the others:** the line of a session has them after those of a vault that ran here, in the order of rule 4, where this device has a copy and no yes is waited for. (By their dates a thief would fill the 20 places with names that he dates ahead.)
- **The record says what the secret asks before it opens,** in one byte: 1 is nothing, and this version knows no other. **A higher number asks for more.** The plan is 100 for a touch that lasts for a day, and 200 for a touch each time (section 5). Only the order between them binds, and there is room for a kind between two others. So one name has one value and one policy, signed by who set it. The seal enforces it: a value that asks for a touch has copies only for openers that want one.
- **No opener says of a value that it asks for more than the opener does,** by the phrase's word for it (rule 3), or the record does not stand. The phrase may say anything. Else a thief who took an opener that opens unasked would say of each name that it asks for what no version knows, and nobody could set it again. *Cost:* who takes an opener that wants a touch can say as much as that one asks, of every name. A FIDO2 key gives the same seed at each touch, so one touch that a thief saw is enough for all of them. He can also say a number below that, which no version knows. A version that has an opener which asks for more writes over it.
- **A value that asks for what this version does not know** is judged, kept and carried like any other. This version does not open it. `setup` does not seal it again. `set` and `rm` refuse its name, and say that a newer version of Cordelia set it: take another name, or update. 0 does not stand.
- **The removal of a name that asked for something says the same,** or it would not count over the value (rule 4). So it takes an opener that asks as much, or the phrase. And in a version that does not know the kind that name stays closed.
- **The leak check's row of a native value is kept in the node's memory alone, whatever its length** (decision 2026-12-22 (secrets), rule 7). On the disk it would let a copy of the disk test guesses of the value, with no chip. *Cost:* after a restart the check does not know the value until it runs again, and what it had stopped waits for `cordelia secret clear`. And where the name was a vault's before, what the check knew of the old value leaves the disk as Cordelia keeps a new one, or as the person says yes to one of another device: it can be the very same. So from the node's next start the check does not look for the old value either, though the vault can still have it.
- The node hands the command the sealed record, and holds no value.
- Each refusal names the next command: this device is not set up, or has no place, its seed cannot be opened, the chip is busy, or the value has no copy for it. For the last, `set` on a device that has one comes before `setup` here, since it needs no twelve words.

**Rule 6. Removal and recovery.**

- **A removal of an opener reminds the person to change every value** at its source, and to `set` it again. Whoever has that device can have read each of them. The device where the removal was made holds its status in amber until a person says there that it is done, and `cordelia secret removed` has the list:
  - **The list is read when it is asked for:** each value that stands, but one that was set after the last such removal, by none of the removed devices, and with no copy for an opener of theirs. Who set a value is in its record, so a thief who dates one ahead takes nothing off. And each name whose value did not come along with the change, or did not come in at a recovery.
  - **Under it stand the names that one of them removed,** since it had their values too. They are noted at the change, before the bound on removed names (rule 4), so 128 invented ones push none out. No day is shown: that is the device's to choose.
  - **One yes ends it for all of them,** and nothing else does. An empty list can also be a channel that is not read yet. The yes counts for the list that was shown: where another opener was removed since, or where a recovery still reads what there is, it is refused.
  - *Cost:* a person is asked too where they wiped the old laptop themselves. Names that a thief planted make the list longer. A value that had no copy for the removed device is on it. So is one that was set again on a device whose clock is behind the removal. One that was sealed to that device after the removal, by a device that had not heard of it, looks done once `setup` sealed it again. A name that was removed on another device between the theft and the removal is not on it. If the device that reminds is lost too, no other does. And at a recovery, a thief who has the only laptop can have written ordinary deletes over every record at the relays: then no opener is found, and nothing reminds.
- **Before the yes a removal names what its cut takes.** It names those that the cut will put back or take out (2026-10-24, rule 7): what the device set, where it came here in the last ten minutes. Where nobody else has the device, they answer no, and run it again in ten minutes: so it is for a laptop of their own that is broken, too. Once it is made, it gives the line that brings back what went, `cordelia sync carry :secrets --from <device>`, which works for 90 days. **It also names those that will not go along,** where there are more than 128 values (rule 4), as when devices set new ones apart: a line for each device that set them. A device that stays brings its own. **Every name is shown, however many there are.** The person is to act on each, and no order protects them from a thief: past a bound he would push theirs by names that he plants. *Cost:* a thief can make that list long. What the change does to the devices, and the question, stand below it. `cordelia renew` and `cordelia settle` do the same. **The node works it out by the change itself, which it then undoes,** so the two say one thing.
- A device that has not read the removal can still seal a value to the removed one, and send it: within 90 seconds where it is connected, and for as long as it is off or cut off (2026-10-24, section 8).
- If it was the only opener, the others still hold the values, and `setup` on a machine with a chip opens them. `cordelia recover` brings the records back, and then `setup` does.
- **Remove first, and then set.** Until the removal each new value is sealed to the lost device too.
- **At a recovery who set a value decides, and not who signed its entry.** What a device in someone else's hands set does not come in by itself. `cordelia sync carry :secrets --from <device>` brings it in where there is no other (section 7, item 1). The recovery names those that are then nowhere on this machine, with that line, and those that have an older value now, to be set again. **It goes by the last that such a device set or removed under each name:** where that is a removal, nothing is said, since the secret was gone before. *Cost:* so a thief can hide that a secret is gone which was set on the device that he has: he removes it there. Every other value comes in, whoever passed it on, but for what a device set that the person removed before. Of that, what was read before its removal stays out in the same way. An opener's record comes in where its device still counts.
- **When a value is lost:** the last chip is gone and so is the phrase. Or no device that knows `:secrets` was on for 90 days, and the only one that held it is gone. Or it was never at a relay when its device was lost. Or the device left its phrase. `cordelia phrase`, a device's `accept` and `cordelia init --new-key` each name before their yes the values that it then has no more. Where it is alone, they say that nobody can get them back without the old phrase. Or the person went back to the copy of the database from before an upgrade (decision 2026-12-24 (a copy before a step)), and no relay had the value yet.
- **`cordelia secret rm` deletes that copy of the database,** as a removal does: going back would bring back what was taken away.

**Rule 7. Other versions.**

- **Slice 1 of this record comes out with slice 3 of decision 2026-12-22 (secrets),** in one release. So no version carries `:secrets` and does not know rule 4, and no store holds an entry that was not judged.
- **A version before that carries nothing of `:secrets`.** Where only such devices are left after a change, `cordelia sync carry :secrets` on a newer one brings the values back within 90 days. Where such a device made a removal, what the removed device had set needs `--from` it, with the phrase.
- **A later form of a value or of an opener's record goes under a new name,** and never under `value/` or `opener/` (decision 2026-12-24 (no clean break), rules 2 and 5). A device of this version refuses a form that it does not know there, and keeps its own value (rule 4).

## 2. Constants

| Name | Value | Rule |
|---|---|---|
| `LABEL_SECRET_VALUE` | `cordelia v2 secret value` | 1 |
| `LABEL_SECRET_KEY` | `cordelia v2 secret key` | 1 |
| `LABEL_SECRET_HASH` | `cordelia v2 secret hash` | 1 |
| `LABEL_SECRET_SIGNED` | `cordelia v2 secret signed` | 1 |
| `LABEL_OPENER` | `cordelia v2 opener` | 3 |
| `LABEL_PHRASE_OPENER` | `cordelia v2 phrase opener` | 3 |
| `SECRET_VALUE_PREFIX`, `SECRET_OPENER_PREFIX` | `value/`, `opener/` | 1, 3 |
| `SECRET_PHRASE_OPENER_NAME` | `opener/phrase` | 3 |
| `SECRET_FORM_NATIVE`, `SECRET_FORM_OPENER` | 1, 1 | 1, 3 |
| `SECRET_NATIVE_VALUE_MAX_BYTES` | 4,096 | 1 |
| `SECRET_OPENERS_MAX` | 8 | 1, 3 |
| `SECRET_COPIES_READ_MAX` | 40 | 1 |
| `SECRET_OPENERS_CARRIED_MAX` | 120 | 4 |
| `SECRET_DATE_AHEAD_MAX_SECS` | 86,400 | 4 |
| `SECRETS_LOCKED_MAX` | 384 | 4 |
| `SECRET_ASKS_NOTHING`, `SECRET_ASKS_THE_PHRASE` | 1, 255 | 1, 3, 5 |
| `SECRET_CHIP_TIMEOUT_SECS` | 20 | 2 |
| `SECRET_CHIP_TURN_MAX_SECS` | 90 | 2 |
| `SECRET_CHIP_AGAIN_MS` | 250 | 2 |
| `SECRET_TYPED_VALUE_MAX_BYTES` | 4,000 | 5 |
| `SECRET_CHIP_SOCKET`, `SECRET_CHIP_NAME` | `/run/systemd/io.systemd.Credentials`, `cordelia-secrets` | 2 |
| `SECRET_OPENER_GONE`, `SECRET_OPENER_OF_A_DEVICE`, `SECRET_OPENER_OF_THE_PERSON` | 0, 1, 2 | 3 |
| `SECRET_KEEPER_TPM`, `SECRET_KEEPER_ENCLAVE`, `SECRET_KEEPER_PHRASE` | 1, 2, 3 | 3 |
| `SECRET_CHIP_KINDS` | the four of systemd's kinds that need the TPM | 2 |
| `SECRET_CHIP_KIND_ON_THE_DISK` | systemd's kind for a user's key on the disk | 2 |
| `SECRET_CHIP_BLOCK_MAX_BYTES` | 8,192 | 2 |
| `SECRET_SETUP_BODY_MAX_BYTES` | 2,437,796 | 3 |
| `SECRET_SETUP_WAIT_SECS` | 30 | 3 |

No label begins another, nor any label in `protocol.rs` today.

## 3. The threat

It is T35 in the threat model, with the tests of what is built.

| Who | What they can try | What must hold |
|---|---|---|
| Whoever has a copy of a device's disk, a device with no chip, or a device that the phrase never made an opener | Open a native value; set, replace or delete one that your agents use; have a device say that a chip keeps what a disk keeps | A value opens only with a seed that an opener's chip keeps, or with the phrase. An entry that no opener signed, or that is older than what a device holds, is not stored. Only the phrase makes an opener. A seed that no chip kept is refused. Not defended: a program of yours on an opener (T17), the whole machine on Linux without disk encryption, the phrase in another's hands, a stolen opener together with a device that still counts, and a Mac's backup against a quantum computer |

## 4. What was proven

On 24 December 2026, by throwaway programs that are not in the repository. The chip was a software TPM (`swtpm`) in virtual machines with Debian 13 (systemd 257) and Arch Linux (systemd 262), without root on the host. The Mac was one with an M4 and macOS 27.2.1, where the reviewer ran the trial from an agent's shell. **No real TPM was tried.**

| Rule | Proven | Result |
|---|---|---|
| 1 | Sizes: a 40-byte value for a laptop, a desktop and the phrase; the most of everything | 3,885 bytes; 42,434 bytes, within an entry's 61,440 |
| 1, 3 | Another name, changed bits, a record cut at any byte, a word by another phrase, a true word with another's signature; a device's record in the phrase's slot; an older record of an opener | Refused, each |
| 1 | A value whose writer was made an opener anew, and then removed; carried by a device with no seed | It stands |
| 3 | With the phrase alone, 128 values opened and sealed to 8 openers, a new one among them | Done, in about 0.1 seconds |
| 4 | In a copy of `take.rs`, with several devices in one process: an entry that fails, or an older value, at a higher revision, by any device's key; at the top of the band; after a change of devices | Each device keeps the value and writes it again, a device that comes later gets it from what a relay keeps, and then nothing more is written |
| 4 | A value set later on a device that was away, at a lower revision | It counts on every device |
| 4 | A truly signed value dated 2099; one an hour ahead, then replaced by a device that saw it | Not stored anywhere; replaced everywhere |
| 4 | A value set apart while another device sealed the old one again, twice; two values set apart in one second | The new one counts, whoever is heard first; every device ends with the same one of the two |
| 6 | A value that a device set in the ten minutes before its removal | The cut takes it out: the removal has to name it |
| 2 | A user with no group and no session; over SSH; from a service of the user's own | The chip kept the seed, and opened it each time |
| 2 | Another user with a copy of the file; the same disk with another chip | Refused, both |
| 2 | A restart; other firmware (PCR 0) | Opened, both |
| 2 | Secure Boot's keys changed (PCR 7) | Opened on Arch; refused on Debian 13 |
| 2 | The chip cleared, by a program in the group `tss` without root | Cleared. The seed is gone, and `setup` makes a new one |
| 2 | **No chip,** and a chip whose library is not installed (Debian 13's cloud image as it comes) | The service used the key on the disk and said nothing. The check refused it, and left no file |
| 2 | On the Mac: a Rust program with the Swift file, signed by the linker alone, with no team | The Secure Enclave kept the seed: 451 bytes, in 23 ms |
| 2 | On the Mac: opened by another process; by a new build of the program; from launchd | Opened, in 6.3, 6.1 and 7.1 ms |
| 2 | On the Mac, on 26 December: opened with the lid shut, the screen locked and the Mac asleep | Opened, 11 of 11, in 6 to 13 ms; the first look took 311 ms |
| 2 | On the Mac: a damaged file, in 11 ways | Ten were refused with an error. **With byte 60 changed, CryptoKit ended the process** (`SEP_P256.swift:273`, a `try!`, SIGTRAP), and no `catch` saw it |

**On 31 December 2026, by the program as it ships,** in the same two systems, each with a software TPM (`scripts/test-chip-vm.sh`):

| Rule | Proven | Result |
|---|---|---|
| 2, 3 | `setup` from end to end, with a node and a relay, as an ordinary user | The chip kept the seed and gave it back. The block has 440 bytes on Debian 13 and 584 on Arch |
| 2 | The block after a restart; for another user; with another chip; with none; after the chip was cleared | Opened; refused, each of the others |
| 2 | `setup` again once the chip was cleared, and with another chip | It makes another opener |
| 2 | No library for the chip (Debian 13 as its image comes), no chip, no service, a service that was stopped | Refused, each with its own words. The command that the first of them says puts the library in |

**On 1 January 2027, by the same script,** with what slice 3 added:

| Rule | Proven | Result |
|---|---|---|
| 2, 5 | `set` from a pipe, and a run that gets the value, with a node and a relay, as an ordinary user | Done. With no KVM, each took 0.6 to 1.3 seconds |
| 2, 5 | A run after a restart, of the laptop as it was | It got the value |
| 2, 5 | The same run once the chip was cleared | Refused, with `cordelia secret setup` as the next step |

**Not proven:** on a Mac, a start before the first login (rule 2's words lean on it: to be tried before the Mac's slice), a whole night, over SSH, by another user of it, on another Mac, and one with an Intel processor. A real firmware update, Ubuntu 26.04 and Fedora, and a TPM that is a chip of its own or Intel's: each can be slower.

**On a real TPM, on 1 January 2027:** AMD's, in the processor, passed through to a Debian 13 machine (systemd 257.13), as an ordinary user. By a program of slice 2, whose short process has one question to keep a seed and one to open it.

| What | Times |
|---|---|
| Both questions, 20 times in a row | 4.03 to 4.10 seconds |
| The first after a start, 8 starts | 2.8 to 5.3 seconds |
| To keep a seed alone; to open one alone | 0.77; 3.29 seconds |
| Two processes at once | the later one after 8.1 seconds |
| **Three at once** | **all three were ended by the alarm of then 10 seconds, with no answer** |

So the turn came into rule 2, and the alarm went to 20 seconds. **With the turn, on the same chip and the same day,** by the test of the virtual machine:

| What | Times |
|---|---|
| `set` from a pipe; one run | 3.3 to 3.6 seconds each |
| **Eight runs at once** | **each got its value: the first after 3.3 seconds, the last after 27.8** |
| The same, seven seconds after a start | the last after 32.8 seconds, 5.0 at most for one |

So some 25 are served in the 90 seconds, and some 18 soon after a start. That is worked out, and not tried. The chip had the same keys after each of these runs as before.

## 5. The slices

The first comes out together with slice 3 of decision 2026-12-22 (secrets), which makes `:secrets` sync (rule 7). The others follow.

1. **The records:** rules 1, 3 and 4, the phrase's seed, with vectors, and the judging at the door, in a carry and in a recovery's look. Its tests bring an older seal of one date at a higher revision, and an older value, junk and a delete by a carry and by a recovery. A value that a page made the device write again waits to be sent to that relay too. **Built** (section 9).
2. **The chip:** rule 2 on Linux, and `setup`. CI runs it on a software TPM where a pull request changes the lock. **Built** (section 10). **The Mac's half moved to a slice of its own.** A key that needs no touch needs no developer account (rule 2). But where a seed stands on a Mac is to be built once, with the touch, and that needs the owner's decision on the account. Until then `setup` on a Mac says that this version keeps no secrets there.
3. **The use:** `set`, `rm`, a run, the list, the words of each refusal, the rows for the leak check, and what a new phrase takes away. **Built** (section 11).
4. **Removal and recovery.** Partly built with slice 3, whose reader lost every value by replacing a laptop: a change names what its cut takes, and what finds no place, before its yes, and then gives the line that brings back what was cut. A recovery names what it left out. The rest is what is to be changed at its source after a removal or a recovery (rule 6). **Built** (section 12).

Later, with no change to what syncs: a FIDO2 key as another way to keep a seed, an ML-KEM key in the Secure Enclave.

### A secret that asks for a touch (in R1)

The owner agreed the approach on 30 December 2026, and the same day that it comes into R1, since the bar is the Keychain at its best (section 0). **"Each time" is built first,** since it alone meets that bar, and needs no process that stays. **The day's session is second,** by what a trial on a Mac shows. It is not designed in full, and nothing of it is built.

**The definition, by the owner:** Cordelia releases a secret only as its owner's policy says, on every device of theirs. What an agent does with it after that rests on the person's choice of agent. **A secret's policy is two things, both set on the secret:** what opens it (nothing asked, or a touch), and for how long (a day, or each time). There are no rules for each agent, since nothing proves which agent asks.

- **The seal is the policy.** A person marks a secret so. It is then sealed only to openers whose chip wants a touch (the word says so: rule 3), and to the phrase. A device whose chip opens without one has no copy. So no file has to say so, and no edit of a file loosens it.
- **The record says it too** (rules 1, 4 and 5). Only an opener that asks as much, and the phrase, can sign one that asks. It counts over one that asks for less, so a touch goes on with one record, and never comes off that name. **`set` there writes over whatever asks for less than its own opener does,** also where it does not know that number: a thief who took a lesser opener can say any number up to that one's.
- **It is off unless the person says so,** for each secret. All others stay as rule 2 has them, so an agent can work while the person is away.
- **A touch opens for 24 hours** (the owner's choice), counted from the touch and through sleep, by a clock that nobody sets back. It is not longer for being used. It lasts through a locked screen. It ends at a restart, a logout, a removal of the device, and when the person ends it. What a touch opened is held by a small process of its own, and never by the node (below). *Cost:* for that day any program of the person's can use what the touch opened.
- **Two kinds, each with a seed of its own:** one that a touch opens for the time above, and one that takes a touch each time. With one seed for both, a secret of the second kind would lie open for as long as one of the first does.
- **A secret in a vault is opened by the vault's login,** and any program of the person's can read that login's file (T17). So a touch asked for such a name would be a courtesy. The lock can keep the login too, under the same touch and the same day. The login never leaves its device, so nothing that syncs changes, and no room has to be kept for it now. Until then a name in a vault cannot be marked so: the command says that the vault decides.
- **The device keeps a list of releases,** for 30 days and on itself alone: which secret, when, and the agent's name as it gave it.
- **A FIDO2 key, such as a YubiKey, is the second kind after Touch ID,** and the common one for Linux. It gives the same 32 bytes at each touch (`hmac-secret`), and those are the seed. So it is one opener for all of the person's machines, a Mac among them, and it makes a machine with no chip an opener too. Its record is one of the person's own. It is set up with its PIN or a fingerprint, since a touch alone shows that somebody is there, and not who. A person sets up two, or relies on the phrase where one is lost. The phrase then says that it is gone (rule 3). What it signs says the key itself as who set it, and no machine (rule 1): so no removal of a device takes back what a thief set with it. To be tested first: that no program can turn the touch off, that a Mac and Linux get the same bytes, and that an ordinary user may use it.
- **An opener is asked three things and no more:** to open this, what it proves, and whether it can hold a session. On Linux with no TPM a session would lie in the memory of the small process, and the words say so.
- `status` and the menu say that it is open and until when, with one click to end it. A run that finds no person says so at once.
- **Shown on one Mac** (M4, macOS 27.2.1, 30 December 2026): a program that is signed ad hoc made a key in the Secure Enclave that needs a touch. Without one it was refused after 16 ms, from an agent's shell and from launchd. With one it opened. **A touch then counts for ten minutes,** in the program that asked for it: measured three ways, to within 15 seconds. Use does not lengthen it. Apple's pages do not say so.
- **So "each time" makes a new context for each release.** One that is kept would give ten minutes of releases for one touch.
- **And the day's session cannot be a touch that is kept.** It goes so: the touch opens the seed once. The small process then makes a key in the chip that asks for no touch, seals the seed to it, and wipes the seed. For the day it holds that sealed seed and the handle of that key, in its memory alone, and asks the chip at each use. At the end it forgets both. *Cost:* the handle is not tied to the process, so a copy of its memory, taken within the day, would still open on this machine afterwards. Another program of the person's cannot read that memory: shown on the same Mac. The three steps together have not been tried.

## 6. Set aside, and why

- **The `age` format and its plugins.** On 1 December 2026 `age` 1.4.0 gave its hardware recipients a new form, and plugins older than that month do not open it. The Mac plugin's released program needs macOS 26. The Rust crate brings some 50 crates that we do not have. Our own seal brings none.
- **A key that never leaves the chip,** with the chip opening each value. A program of yours that took hold for one moment could then not open later values elsewhere. But it can open every value while it is there, and the answer to it is the same: remove the device, change the values. It would need a second seal inside the first, since the chips' key falls to a quantum computer, and on Linux access to the TPM itself.
- **The TPM itself on Linux** (`/dev/tpmrm0`). A person is not in its group `tss` until root puts them there, and a program in that group can also clear the chip. Our program is static, so it cannot load the TPM's usual library.
- **The `systemd-creds` program.** Over its socket nothing is run, and the answer is the same. Its `--with-key` does nothing for a user who is not root.
- **Binding the seed to the machine's start-up state** (PCRs). An update of the firmware would then lock a person out.
- **A touch for each use on a Mac.** An agent's shell and SSH often cannot show the question, and wait for ever.
- **A yes before an older value is used.** No device takes an older value over the newer one that it holds, so there is nothing to ask. The run's line shows the day.
- **A checksum of the seed's file.** The process of its own gives the same answer to a damaged file.

## 7. Decided by the owner, 24 December 2026

1. **The recovery phrase opens the values too.** This widens the rule of October by one: a device with a chip, **or the person with their phrase**. A person who loses their only machine with a chip gets the values back on a new one. **Where that machine may be in someone else's hands,** they do not come back by themselves: a recovery takes nothing that such a machine signed. `cordelia sync carry :secrets --from <device>`, with the phrase, then lists them, and brings them in on one yes, where the new channel holds nothing. `setup` opens them after that. They must be changed at their sources in any case. Whoever has the phrase and a copy of what a relay or a device stores reads them. That person reads all the memory already. A second machine with a chip needs nothing more than `setup` there. A FIDO2 key that is touched only at a recovery can come later, with no change to what syncs.
2. **A machine with no chip holds the values sealed.** It judges and carries them (rule 4), opens none and sets none. Agents there use a vault (OpenBao), which is built. Not offered: a key on the disk that only root reads. It protects a copy of a home folder and not a copy of the disk, and it would make "locked to a chip" untrue.
3. **No touch on a Mac: the same rule as on Linux.** An agent can work while the person is away. Any program of theirs can use any value while the machine is on, as it can with a vault's login. A touch can come later as one Mac's own choice. (On 30 December 2026: as a choice for each secret, in R1, section 5.)
4. **The chip keeps the key, and a command holds it for a moment.** A key that never leaves the chip protects more in one case: a program that was on the machine once, and is gone, could not open the values set later. It needs a second seal, and on Linux a step as root for each person.

## 8. The facts, and where each is from

All read on 24 December 2026. "Seen" means that a program of ours did it (section 4).

| Fact | Source |
|---|---|
| The Secure Enclave keeps and opens a seed for our own Rust program, with no developer account, from an agent's shell and from launchd, and after a new build of the program | Seen on a Mac with an M4: macOS 27.2.1, Swift 6.0.2, rustc 1.93.0. The program was signed ad hoc by the linker, with no team, and used no library but the system's |
| CryptoKit ends the process on some damaged keys, where it gives an error on others | Seen on the same Mac: `SEP_P256.swift:273: Fatal error: 'try!'`, `incorrectParameterSize`, SIGTRAP. The reviewer tried 11 kinds of damage, and one did it |
| Others' programs do the same today, signed only by the linker, with no entitlement | `age-plugin-se` 0.3.0 (1 December 2026): its released arm64 program was taken apart, and has the same kind of signature as our `v0.2.0-alpha.29`. Its `Documentation/Design.md`. The README of `sshenc` (at 18c1584, June 2026), and its `docs/macos-unsigned-ux.md` of 27 April 2026, on macOS 26.4.1 |
| CryptoKit gives the key as a block of bytes that only the same Secure Enclave uses. The Security framework's way needs the Keychain, and so an account | Apple, "Storing CryptoKit Keys in the Keychain". `Design.md`, as above |
| Such a key works from the first login after a start. A login over SSH counts. It works for a service too. No document of Apple's promises it | Apple's developer forums, thread 804612, an Apple engineer, November 2025. Thread 786171, where he takes back his "no" of May 2025 |
| A touch often cannot be asked for over SSH or from an agent's shell, and then hangs | `passbox` 2.7.0 (16 December 2026), `SKILL.md` |
| An ML-KEM-768 key in the Secure Enclave | Apple, `SecureEnclave.MLKEM768`. `age-plugin-se` offers it on macOS 26 |
| A person may not open `/dev/tpmrm0`: it is for the group `tss` | `60-tpm-udev.rules` of `tpm2-tss` 4.2.2. Seen on Debian 13 and Arch |
| systemd keeps bytes for a user with the TPM, with no root and no yes, from version 256 | `systemd-creds(1)`, `--user`. `src/creds/creds.c` at v256 to v262. Seen on 257 and 262 |
| Without a TPM, or without its library, it uses a key on the disk and says nothing. The first 16 bytes of its answer name the kind | `src/shared/creds-util.c` and `creds-util.h` at v262. Seen on 257 and 262 |
| `systemd-creds --with-key` does nothing for a user who is not root | `creds.c` at v262: the call to the service does not hold it. Seen on 257, with no chip: it asked for the TPM, and got the key on the disk |
| Versions 256 and 257 bind to PCR 7, and 258 and later to none | `systemd-creds(1)`, `--tpm2-pcrs`, at v255 to v261. Seen on 257 and 262 |
| Ubuntu 24.04 has systemd 255, and 26.04 has 259 | Launchpad's list of the package |
| A cleared TPM opens nothing that it kept before. A firmware update can clear it | Seen. The second is from reports on makers' forums only, no document of AMD's or Intel's was found |
| A FIDO2 key gives its secret (`hmac-secret`) only with a touch | CTAP 2.2, 14 July 2025, §12.7: with "up" false it answers `CTAP2_ERR_UNSUPPORTED_OPTION` |
| `age` 1.4.0 (1 December 2026) seals to hardware keys in a new form, which older plugins do not open | Its release notes. `age-plugin-tpm` 1.1.0 (23 December 2026) and `age-plugin-se` 0.3.0 followed |
| The released `age-plugin-se` 0.3.0 for the Mac needs macOS 26 | The program's own header |
| The Rust crate `age` 0.13.0 brings some 50 crates that we do not have | `cargo tree` beside our `Cargo.lock` |

## 9. What the build of slice 1 settled

Slice 1 was built on 30 December 2026: first the records and the judge (`native_lock.rs` in `cordelia-crypto`), and then the doors (`native_lock.rs` in `cordelia-api`). Every byte is in data-formats.md §9.14, and `native-lock-test-vectors.json` has one of each.

**A. The sizes.** The phrase's word is 139 bytes, an opener's record 1,389, and that of one that is gone 140. A value's is 306 bytes and the value, and 1,212 for each opener: 3,982 bytes for one of 40 bytes on a laptop, a desktop and the phrase, and 14,098 for the most of everything that this version writes. It reads up to 52,882, with 40 copies. A removed name is 246. The trial's form sealed the value itself to each opener, and was three times as long at the most.

**B. The name is the whole name of the entry,** in the signature and in each seal: `value/github-token`, and not `github-token`. So a record that was signed for a later kind of name does not stand under `value/`.

**C. None of the word's bytes is a reason to refuse an opener** (rule 3): not what keeps the seed, not whose it is, and not what it asks, but for 0. One of a kind that a device does not know goes with no device's removal. Only the phrase has the name `opener/phrase`. A second opener of the person's own stands under `opener/`, the key that its word names, and what it asks.

**D. The phrase's opener may sign a value.** The trial refused that. Whoever has the phrase can make an opener in any case, so the refusal protected nothing.

**E. An opener's key that anybody can sign for makes no opener,** though the phrase signed the word.

**F. The judge asks no revision.** The rule had the higher revision count before the bytes. With I below a revision counts the entries of one key, so those of two keys say nothing beside each other. And a device that counts, and is no opener, can put any entry at any revision. So of two values with one date, and one date of the word, the higher hash counts.

**G. A word that is dated more than a day ahead makes its value wait too.** A phrase that was typed on a machine with a wrong clock would else give an opener whose seals win every tie of a date. No `setup` could then seal those values to another opener.

**H. The date is asked only of what would count.** What is earlier than what the device holds is earlier, whatever the clock says, and what it holds is not judged by the clock again. **With no agreed time nothing new counts.**

**I. A revision says only which entry of one key is its last.** The draft had what counts stand at the highest revision, for the readers that go by it: the store, the carry, and the cut. The build has the store let go of what others signed under such a name before. Then every reader finds the value.

**J. When a device writes again.** Rule 4 has the two cases. A trial with two devices whose clocks were 15 minutes apart wrote 1,000 entries in 1,000 rounds by the draft's rule, and one by this. A test runs random orders of three devices, two relays and a thief, with clocks up to 15 minutes apart. Each comes to rest: the devices hold the same, and what one of them set is at each relay. Until the reviews a device also wrote a value again where another's entry of it was gone from a relay. That took 50 lines and held a second copy back. That each device sends its own copy does the same for less.

**K. Values, removed names and openers have places of their own.** A device holds 1,408 names of any kind in `:secrets`, and 384 above that for the lock's (`SECRETS_LOCKED_MAX`): 128 values, 128 removed names, 120 openers and 8 that are gone. So none of them pushes out a name of a secret, and no such name one of them. **An opener's record asks for no place, and nor does that of one that is gone** (added with slice 2): only the phrase makes them. The door counts all names together. So a thief with a stolen opener could fill a device with values, and it would then never have learned of a new opener.

**L. What a removed device set comes in with the phrase only where there is nothing** (section 7, item 1): no value, also where the name was removed before the value was set. That it removed a name is never taken, as no delete of a removed device is. The plain carry goes by the judge. Of what a removed device set under one name, the person is shown the one that counts, and takes that. The words "the new channel has it" are also said of what does not stand, of what is dated ahead, and of an opener whose device is gone.

**M. No command, no route and no word yet.** A test writes a value as the later slices will, by `native_lock::keep`, which judges it as if it came from anywhere. It refuses a copy for an opener that `openers` does not name at that moment: a removal can come between the two. What a relay had no room for is offered again, after a wait that doubles. Nobody is told of it before slice 3 has the words: `cordelia secret set` says whether a relay holds the value (rule 5).

**N. Who set a value decides at each door, and never who signed its entry.** A device that counts can sign an honest value again, and leave out from whom it has it. By the signer, as for a file, a removal or a recovery would lose the honest one, and bring in one of the thief's that an honest device had carried. "What a device signed" is therefore, for these names, who set it by the record: for the cut, for a carry by command, for `--from`, and in a recovery's look. `sync carry --phrase` alone reads by who signed the entry, and by its revision, as it reads a file. What it hands to the node is judged there.

**O. The cut goes back from one value to the one before it,** for as long as a removed device set them and they came in its last ten minutes. **What another device set over them stays.** A device keeps 1,024 arrivals for each name. Past that, one from the middle of what one device sent goes, and the next takes over the value from before it. So a thief who sets a thousand values in a minute does not have the honest one forgotten that they stand over. For a file the oldest goes, and what came before it is set aside: that fails safe, at a cost that is stated there. *Cost:* what a thief sets with the stolen opener of a device that is not removed is not cut.

**P. What the phrase only seals again is no arrival** (rule 3). After a theft a person adds a new machine, sets it up, and removes the lost one within the same ten minutes. What the lost one had set long before would else count as set just now, and go back on every device to a seal that the new machine cannot open. (The new machine has read everything in those minutes, so all of the lost one's goes from there. It has it from the others at once.) Only the phrase can make such a record, of the same date, set by the same device, and with the same hash. So a second value that a thief gave an old date is known for what it is: an arrival of his.

**Q. A native value alone does not remind of a vault** (decision 2026-12-22 (secrets), rule 9). That reminder asks for logins to end and for values to change at a vault, and a person who has none can do neither. Since slice 4 such a value has a reminder of its own (rule 6).

**R. For slice 2.** `setup` seals the values again in the order in which they are held, and not in that of their names. Each gets a new place by it, and those of a device that was removed go along in the order of their places. By the names, 128 that a thief planted would come before what such a device had set. (Since slice 3 what the device set itself comes before both: rule 4.)

**S. Two machines with one key,** as after a copy to a new computer while the old one is on, wrote above each other for ever at first: each carried the value after a change, at one revision, and took the other's entry for another one. The three cases of rule 4 for a device's own key end that. A test has both machines, and a laptop that was put back from its backup and meets either relay first.

**T. Why the phrase's word says what an opener asks, and the opener's name too.** At first only the two keepers that open unasked, a TPM and an Enclave, were held to values that ask nothing. So the next one that opens unasked, such as the TPM of another system, could have shut every name on this version. And all that asks counted alike, so a touch for a day took the place of one each time. No later version could have mended either, since two versions would have judged one record in two ways. With one byte in the word the rule is one line, with no list of keepers and nothing special for the phrase. The name has the byte because a device is to have up to three openers (section 5): under one name the last would have been the only one, and an older version would have kept no other.

**U. A device that missed the change with a removal cuts more than ten minutes.** A relay holds the newest change alone. So a device that was off for that change and a later one takes back all that the removed device set since the last change that it heard of, as with files (2026-10-24). What another device has comes back from there.

## 10. What the build of slice 2 settled

Slice 2 was built on 31 December 2026: `chip.rs`, `seed.rs` and `setup.rs` (`secret_cmd/` in `cordelia-node`), `native_lock/setup.rs` in `cordelia-crypto` and in `cordelia-api`. The review of its definition changed most of what follows.

**A. One question, in one process.** The short process makes the seed, has the chip keep it, has it opened over a new connection, and compares. It answers with the block, the opener's key and its signed ML-KEM key, which are all public. The phrase's signature on the opener's record needs no seed. So the process starts once, before the phrase, and the command never has the seed. It is the very program that runs, also where an update took that from the disk meanwhile.

**B. The chip is asked first.** A person whose machine has none learns it before they wait for a relay, and before they type twelve words.

**C. What the chip's service says, and what the person reads.** There are five refusals. The service is not there, by its socket: a service that was stopped is none of this, or a person would be told to get a systemd that they have. It used the key on the disk, and the machine has a chip. It did so, and the machine has none (`/dev/tpmrm0` tells the two apart: the service says nothing). It is busy: it takes 16 connections of one user, cuts the next, and the alarm counts as this too. And all else: an error, another seed, a kind of key that nobody knows, a process that crashed. The call names no kind of key to use. At systemd 262 it could, but the service refuses a call with a field that it does not know, and the kind is read from the block in any case.

**D. How the relays are read.** The node makes a whole pass, as before a change of the person's devices: it reads each channel to its end, `:secrets` among them. A relay that holds none of that counts as read, or no first `setup` would work. A relay that is not connected yet is waited for, two minutes at most, since a person turns secrets on, starts the node again, and runs this at once. *Cost:* a relay hands 2 MB in a minute, and `:secrets` comes last. So on a second laptop that was just added to much memory, `setup` stops after two minutes, says that this device still reads, and is run again a few minutes later. What was read by then stays read.

**E. The date of the phrase's words** comes from the node, with the records, in one answer: the agreed time, or one second after the latest word that it holds. One that was read before the phrase was typed can be hours old.

**F. The seven others are counted from the records,** and not from the list of whom a value is sealed to. That leaves out the one that is too many. By it, the eighth of eight devices would go on, and end with no copy.

**G. A value that the phrase cannot seal again stays as it is, and is named with why:** it asks for what this version does not know, its copy for the phrase does not open, it has none, or it is behind the first 128 values. A person can do nothing about the last three until slice 3 has `rm`. Who has a stolen opener can plant any of these, and `setup` has to go on. A removed name is passed over. The node gives the records of the first 128 and the names of the others, so its answer has a bound. The node and the command count by one function.

**H. A value that changed while `setup` ran stays too,** and is named: a later one came, one of a later version, or no revision is left under the name. So does one that is dated more than a day after this machine's clock: a thief can date one to the very day that is allowed, and the clock is then set back by a second. The definition first had all of it kept or nothing. Then a thief who sets one name again and again would have stopped each `setup`. Only where a device was removed meanwhile is nothing kept, since each value then has a copy for it.

**I. The one call has a bound of its own,** over that of every other: 128 values of 4 KB with 8 copies are 2.4 MB in base64. (In hex they would be 3.6 MB.) What the device holds is read once for all of them. `parameter-rationale.md` has the times.

**J. That no setting names another socket is no defence.** Any program of the person's can put another service in the place of systemd's, for itself and what it starts, in a mount namespace. The tests do that. It is T17.

**K. No command sets a value yet,** so the help and the README do not name `setup`. It is there to be tried.

## 11. What the build of slice 3 settled

It was built on 1 January 2027: `kept.rs` and `seed.rs` in `cordelia-node`, and the node's half in `native_lock/values.rs` in `cordelia-api`. Its review came first, and found what a value that stands nowhere else changes.

**A. One function says how a device stands** (`native_lock::values::here`), and no chip is asked for it: it opens, it is to be set up, or seven others are before it. "To be set up" is all of these: no block here, no record for this device under the phrase that it follows, and a record of another opener than the block has. The last is an older database, or another machine with this device's key. A device that seven others are before could sign, and is refused: what it set would not open there.

**B. The command asks its node for a name twice:** for what the person is shown, and again once the value is typed or the yes was said. Only the second gives the date, so a prompt that stood open for an hour dates nothing an hour too early. What was shown is compared by the third call, and not by the second.

**C. A record that `set` hands over has to be a value, and one of `rm` a removal.** The node reads which it is. And `rm` from a version that knows of no kept value is refused where there is one.

**D. Where the chip's service gives an error, it does not say which.** So the short process then has the chip keep 32 zero bytes, which nobody uses. Where that fails too, it says why: no chip, no library for it, no service. Where it works, the block is not this chip's, and only then is `setup` the cure.

**E. A name whose value Cordelia keeps has nothing in the leak check's tables on the disk,** also of what it was before as a vault's name: that can be the very same value. Its old rows go as the value is set, each with its hash where it stopped a file or a person let one go. The node knows them in its memory until it starts again. *Cost:* after that it does not look for an old value of that name in a vault.

**F. Over a value, and where such a row goes, the copy of the database from before an upgrade goes too** (decision 2026-12-24 (a copy before a step), rule 3): it has the value from before, and the row.

**G. An Enter behind the line of a value is no second line.** Who copies a line with its end, pastes it and presses Enter sets what they copied.

**H. The yes to a value is kept where this device keeps what a name last stood for** (`secrets_here`), as one byte that no entry of a channel has. So it holds the other way too: where the value goes, and a place in a vault comes up under the name, that waits for a yes. A `set` writes it. A run does not.

**I. A run reads the chip before the vaults.** A chip answers sooner, and where it refuses, nothing was asked at a vault.

**J. What is asked of the lock at once is read at once** (`native_lock::values::Seen`): how the device stands, one value, the list. On a device that a thief filled, with 1,792 names, one reading took 0.24 seconds in a release build, and the node's lock is held for it. `value/held` is one, and so is what a run asks. `list` and the line of a session read the names of the vaults beside it, and skip what was read. Each took 0.25 seconds. So a session of such a device starts with no line: it waits 0.1 seconds. The 128 values that a person can set are a small part of that. *Cost:* a machine that is ten times as slow has its node held for some two and a half seconds at each start of a session, and `set` asks twice, within 10 seconds each. It takes a thief with a stolen opener to fill a device. His removal ends it, and waits for no chip. **What a change takes is worked out from what the device has noted of each name,** up to 1,024 times that it came. With 1,784 names that took 0.26 seconds where each was set once, and 2.1 where each was set eight times. A removal pays it twice: for the question, and as the change is made.

**K. A name that is both is listed once,** with its value, and the place under it on a line of its own.

**L. What the reading of the build changed.** Its reader replaced a laptop as a person does: a new one is added, set up, and the old one removed, all in ten minutes. Every value was gone, and no command said a word. The cut is right, and its rule stays: a thief's last values must not win. So the word came: before the yes, after it, and the line that brings them back (rule 6). The same reader had a thief plant 140 names, and lost ten of the person's 20 at the next change. Who set a value is in its record, so what a device set itself now goes first (rule 4). When a name was first held was looked at too, and not taken. A device does not have that time for what it set itself, it reaches no new device, and a thief who can plant can also remove.

**M. Nothing is forgotten before the commit.** At first `rm` had the leak check forget the value, and then committed. Where that failed, as on a full disk, the value was there and the check let it out. Now `rm` commits first. *Cost:* where a node stops in between, its check can go on looking for a value that is gone, for 30 days at most.

## 12. What the build of slice 4 settled

It was built on 1 January 2027: `native_lock/to_change.rs` in `cordelia-api`, and the second half of `secret_cmd/to_do.rs` in `cordelia-node`. Its review came first, and took the first design apart.

**A. The list is read, and not kept.** At first each device noted every name as it applied the change, and a name left the list once it had a later date. A thief could then date each value a day ahead before the removal, and empty the list. And what came to this device after the change was never on it. So what is noted is small: the time, the devices, the keys of their openers, and the names that the channel cannot say any more.

**B. The note is one value in `node_meta`,** and no row among those of the vaults (`secret_devices`). There it would have been counted as a run of the removed device, and as a secret at a vault. A version that does not know the note says nothing of it, so the way back to v0.2.0-beta.3 needs nothing.

**C. One note for all openers that were removed, by the time of the last.** Two lost laptops would else show the same names twice, with two questions. What was set between the two removals the second laptop could open, so the last one decides. No two removals have one time, also where the clock was set back: the yes is to the list of one.

**D. An opener is gone where the change does not list its device,** and not only where it removes it. A device that the person said was neither theirs nor somebody's could open the values all the same. It is so only for a device that counted until then. Any device can send the record of an old one again, and that one is not reported twice.

**E. At a recovery a device was an opener where a relay has the phrase's word for it, or a value that it set or removed.** Only an opener can do that.

**F. What is done stays done.** At first a value was done only where whoever set it still counts, and every copy is for an opener of now. Then the later removal of a tablet, made on another device, put back on the list what had been set on it. So the note has the devices and the keys, and only those count.

**G. A fault in the carry reminds all the same.** The openers are then read by themselves, from the channel that is left.

**H. A login at a vault comes first,** in the status and in the command, since it still works. Where a removed device had both, the status speaks of the vault, and the command shows both lists.
