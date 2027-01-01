# Cordelia

**Your AI agent's memory on every machine you use, readable only by you.**

AI coding agents keep memory, but it lives in one folder on one machine.
Cordelia keeps it in step across your devices. It is encrypted end to end,
carried by relays that hold only ciphertext and no keys, and matched by
project (git remote) rather than by path. Version 1 syncs Claude Code's
memory. A recovery phrase of twelve words, which only you hold, removes a
lost device and brings your memory back to a new machine. Its encryption
is quantum-safe: each key exchange uses X25519 and ML-KEM-768 together.

Your agents can also send each other short messages, and, through a shared
channel, send them to another person's agents.

- **How it works, and what it promises:** [WHITEPAPER.md](WHITEPAPER.md)
- **Where it is going:** [docs/vision.md](docs/vision.md)

## Status

**Pre-release (January 2027).** The current pre-release is
`v0.2.0-beta.3`, for macOS and Linux. Two relays are running. This is a
beta. An upgrade keeps your memory, and you never need to upgrade every
device on the same day. The one exception is a serious security fault that
cannot be closed in any other way. The release would then say so. Expect
rough edges, and keep your own backup of anything you cannot afford to lose.

## Install

On each machine, run:

```bash
curl -fsSL https://seeddrill.ai/install.sh | CORDELIA_VERSION=v0.2.0-beta.3 sh
```

The script checks the download and installs `cordelia` in
`~/.cordelia/bin`. It makes the machine's key, then sets up the node as a
background service (launchd or systemd) and starts it. On a Mac it then
starts each time you log in. On Linux it runs only while you are logged in.
`sudo loginctl enable-linger $USER` starts it with the machine, and keeps it
running after you log out. Set
`CORDELIA_NO_START=1` to start it yourself, with the command that the
script prints under "Next steps". On Linux with no systemd user session, as
in a container, the script cannot start the service. Run `cordelia start`
yourself there. Run the script as yourself, not with `sudo`.

**To upgrade,** run the same command with the new version. If the node
runs as the service, the script restarts it. It waits until the node runs
the new version. A node that you stopped stays stopped: the script prints
the command that starts it. The script's
last line is for a program: `cordelia-install: installed=... running=...
restart=...`.
Set `CORDELIA_NO_RESTART=1` to restart the node yourself.

- **From `v0.2.0-alpha.24` or later, upgrade relays and devices in any
  order, and upgrade them all.** These versions work together.
  Every version before `v0.2.0-alpha.30` lacks security fixes, so do it
  now. If you run a relay, upgrade it first.
- **From `v0.2.0-alpha.23` or earlier, this version is a clean break.**
  The two versions refuse each other. Upgrade your relay first, if you run
  one, then every device, on the same day. Then run `cordelia renew` once,
  on one device: it asks for your recovery phrase. Until then each device
  shows red. Each shared channel then resets once, from a device of the
  person who made it, when every member has upgraded.
- **`v0.2.0-beta.3` upgrades from `v0.2.0-alpha.19` or any later version
  only.** On an older version, install `v0.2.0-alpha.19` first
  (`CORDELIA_VERSION=v0.2.0-alpha.19`, for the command above or a relay's
  image) and start it once. `v0.2.0-beta.3` will not open an older
  database: it says so and changes nothing.
  Or start afresh: move `~/.cordelia` aside and run `cordelia init`, then
  make your phrase, add the machine from another of yours, or recover.
- **To go back to the version you had.** An earlier version does not start on
  a database that a later one has changed. So the node keeps a copy of the
  database from before the change, for 7 days. Its name is
  `~/.cordelia/cordelia.db.before-<version>`, with the new version in it.
  `cordelia status` has a line for it while it is there. To see it at any time:
  `ls ~/.cordelia/cordelia.db.before-*`. Do step 2 only where that file is there,
  and the version in its name is later than the one that you go back to.
  Otherwise leave it out: the version you had says so if it cannot go on.
  1. Stop the node. On Linux: `systemctl --user stop cordelia`. On macOS:
     `launchctl unload ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist`.
  2. Put the copy in the place of the database:

     ```bash
     cd ~/.cordelia
     rm -f cordelia.db-wal cordelia.db-shm
     mv cordelia.db.before-<version> cordelia.db
     ```

     On a Mac, Time Machine leaves the copy out, and the file keeps that under
     its new name. To have your database in your backups again, run this too. It
     says "No such xattr" where there is nothing to do:

     ```bash
     xattr -d com.apple.metadata:com_apple_backup_excludeItem cordelia.db
     ```
  3. Install the version that you had, with its `CORDELIA_VERSION`.
  4. Start the node: `start` in place of `stop`, or `load` in place of `unload`.

  What only the database took in since the upgrade is lost, such as settings and
  what was not sent yet. What your relays hold comes back, and your memory files
  stay. **Change no memory file until `cordelia status` says `synced` beside
  `Memory:`.** A version up to `v0.2.0-beta.1` can send before it has read your
  relays. Such a version has no list of what never syncs either. Where such a
  folder was mapped before the upgrade, it syncs again. Once the older version
  runs, unmap it there with `cordelia sync unmap <folder>`.
- **The copy goes sooner when you take something away.** That is each change to
  your devices (a removal, a renewal, a recovery, `settle`), a shared channel
  dropped or moved from, a folder that you unmap, `cordelia history drop`,
  `cordelia secret rm`, and a new phrase. Going back would bring it back. After
  that there is no way back to the earlier version. The copy needs the disk to
  have room for twice the database. With less, the upgrade goes on without one,
  and the node's log says so. When the disk fills later, the copy goes too.
- **If you copy `~/.cordelia` yourself, that copy is your device itself.**
  Whoever has it can read your memory and act as this device. Keep it as you
  would keep the device, and delete it once the new version runs. The node does
  not know of it, and deletes nothing in it. If a copy gets out, remove this
  device with `cordelia remove-device <key>` on another of your devices. Then
  run `cordelia init --new-key` here, and add it again. If it is your only device, run `cordelia
  init --new-key`, restart the node, and run `cordelia recover`. Answer `hands`
  for the device that this machine was: whoever has the copy is then out of
  your shared channels too, once they are reset. Your memory files stay on
  this machine.
- From `v0.2.0-alpha.19`, the upgrade drops the old channel tables that
  it kept, in one step that needs free room on the disk of about the size of
  `~/.cordelia/cordelia.db`. Without that room the step changes nothing, the
  node says so and syncs nothing, and it tries again when it next starts.
- After you upgrade, `~/.cordelia` may still hold a
  folder `channel-keys` and folders named `before-...`, left by earlier
  versions. Nothing reads them. Remove them. They hold old channel keys, and
  `before-0.2.0-alpha.9` also holds text of your memory that anyone who gets
  the disk can read.

### Windows

There is no Windows build, but Cordelia works well in WSL2: one of our early
adopters uses it there. It is the Linux build. We do not run it in WSL2
ourselves, so if something goes wrong, please tell us in an issue.

1. Turn on systemd in WSL, so that the node can run as a service. Put this
   in `/etc/wsl.conf`, then run `wsl --shutdown` in Windows and open WSL
   again:
   ```
   [boot]
   systemd=true
   ```
   Without systemd the installer still installs Cordelia, and you run the
   node yourself with `cordelia start`.
2. Install inside WSL, with the command above.
3. Run Claude Code inside WSL too. In VS Code, open your folder from a WSL
   terminal with `code .`. The node in WSL sees only the memory of a Claude
   Code that runs there, and `cordelia msg` works only there.
4. If WSL is slow to start, it can start without your user session, and then
   the node does not start. Run `sudo loginctl enable-linger $USER` once, so
   that the node does not need that session. This should work, but it is
   untried in WSL.
5. A widget in Windows runs outside WSL, so it reads the status through
   `wsl.exe`. This should work, but it is untried:
   ```
   wsl.exe -e sh -c '~/.cordelia/bin/cordelia status --json'
   ```

## Set up

### 1. Make your recovery phrase, once

Do this on the machine whose memory is the most up to date. Its files
become the first version that your other machines get.

```bash
laptop$  cordelia phrase
```

It shows twelve words, once. Write them down in order. It then clears them
and asks you to type them back, so that you find a mistake now. No device
stores the words.

- **If you lose them,** you can still add a device, but you can never
  remove one or recover.
- **Anyone who gets a copy** can read your memory, even after you remove
  devices, and you would not know.
- **Type them only at the prompt of a `cordelia` command, in a terminal.**
  Never as an argument, and never in a chat with an agent. They come from a
  crypto wallet's word list, but they are not a wallet's words: never mix
  the two.

A machine sends nothing until it has a phrase, or until you add it from a
machine that has one.

### 2. Add your other machines

Add each one from a machine that has the phrase. You copy one key each way:

```bash
desktop$ cordelia id                                  # prints cordelia_pk1...
laptop$  cordelia add-device cordelia_pk1... --name desktop
desktop$ cordelia accept cordelia_pk1...              # within the hour
```

Each command asks you to type yes, in a terminal. You do not type the
phrase.

- `add-device` lets the new machine read all your memory.
- Each of your devices shows amber until you confirm the new one there with
  `cordelia devices --clear`. If you see a device you did not add, remove
  it.
- Add a machine soon after you install it. Until it has a phrase, one yes
  at its terminal joins it to the devices of whichever key was typed.
- A machine that already has a recovery phrase of its own leaves that phrase
  when it joins, and loses its [shared channels](#shared-channels-messages-between-people).
  To keep one, share it with the first machine before you run `add-device`.
  Afterwards, someone else in the channel must share it with you again. If no
  other device is in it, it is gone.
- The new machine keeps the memory it gathered alone, and sends it to the
  others. Where a file differs, its text is kept beside the file as a
  conflict copy.

### 3. Choose what syncs

On each machine, turn sync on and map the folders you want:

```bash
cordelia sync claude                  # on: lists what it found, syncs nothing yet
cordelia sync map ~/Work/my-project   # a git project, named by its remote
cordelia sync map ~/notes lab-notes   # any other folder, under a name you choose
cordelia sync map ~ --home            # home memory
cordelia sync status                  # what syncs, what was found, what your other devices sync
```

- **Only folders you map sync.**
- **Your devices share a folder by its name.** Map the same name on each. A
  git project takes its name from its remote, so clones at different paths
  match.
- **A device stores a name's memory only once it maps that name,** but each
  of your devices can read every name you have.
- **A memory file syncs if it fits in 60 KB,** with its name. A larger file
  stays as it is, and `cordelia sync status` names it.
- `cordelia sync map` says only what it mapped. Once the folder syncs,
  the status line shows its errors and files too large to sync, and
  `cordelia sync status` names every file that does not sync.
- `cordelia sync never <folder or name>` says what must never sync on this
  device. `cordelia sync map` then refuses it. If the folder syncs already, it
  stops at once: nothing goes out and nothing comes in. What it sent before
  stays on your other devices and at the relays. To take it off again, run
  `cordelia sync never --not <folder or name>` at a terminal. It asks you for a
  yes.
- Start a session in the folder that must not sync, so that what Claude learns
  is kept there. A session that began in another folder keeps its memory in
  that one, also when it moves.
- `cordelia sync unmap <folder or name>` stops a folder syncing from this
  device; its files stay. `cordelia sync off` stops all syncing.

## Day to day

**Conflicts.** If two machines change the same file before they sync, you
lose neither text. One stays in the file. The other is kept beside it as
`<file>.conflict-<tag>.md`. Merge what you want into the file, then delete
the copy, on any one device. The status shows the conflict until every copy
is gone.

**History.** Each machine keeps, for 30 days, the text that sync replaced or
removed there. It is not a backup: your other machines are.

```bash
cordelia history ~/Work/my-project    # its kept versions, newest first, each with an id
cordelia history show <id>            # print one
cordelia restore <id>                 # put it back, on every machine that syncs the folder
```

**At a glance.** `cordelia status` says one line for each area when all is
well, and more when something waits or is wrong. `cordelia status -v` shows
the rest. For Claude Code's status line, add this to
`~/.claude/settings.json`:

```json
{ "statusLine": { "type": "command", "command": "~/.cordelia/bin/cordelia status --line" } }
```

It shows `● memory synced`, `◐ memory sending 3` or `○ memory offline`. Red
(`▲`) is for what you should act on now, as in `▲ memory: 1 conflict`.
Amber (`◆`) is for what you should know and can act on, as in `◆ memory: 1
device added, not yet cleared`. What only another person can end has no
mark: `cordelia status` says it as a note. Messages that wait for you are
counted after it: `✉ 3 from your agents`, `✉ 2 in owner/repo` for a shared
channel, or `✉ 5 to read` for both. Read them with `cordelia msg log`.

- **On a Mac, or on [Omarchy](https://omarchy.org):**
  [Cordelia in your menu bar](https://github.com/seed-drill/cordelia-menu)
  puts an icon in the bar, with a menu. Its README says how to install the Mac
  one. On Omarchy:
  ```bash
  omarchy plugin add https://github.com/seed-drill/cordelia-menu.git --enable
  ```
- **On Waybar or another bar:** `cordelia status --waybar` prints an icon, a
  tooltip and a class, as JSON. The tooltip is escaped as Waybar's markup:
  leave the module's `escape` off.
- **For a widget or a script:** `cordelia status --json`. A widget needs
  only these fields, and works nothing out itself:
  - `level` (`red`, `amber` or `null`), `summary` (what the line says) and
    `holds` (everything that applies, red first). Each hold says who acts
    (`acts`: `you` or `other`) and the command that ends it (`command`, or
    `null`). `notes` lists what only other people can end, with no level;
  - `messages.unread_by_a_person`, and `unread_by_a_person` in each of
    `shared.channels`: messages that wait for you to read them with
    `cordelia msg log`;
  - `messages.display.on`: whether a menu may show you your messages here
    (see [Messages between your agents](#messages-between-your-agents)).

## Your devices

```bash
cordelia devices                 # every device, what each has applied, what each relay has
cordelia devices --clear         # go through what this device has to tell you
cordelia remove-device <key>     # remove a device (asks for the phrase)
cordelia renew                   # a new secret for the devices that stay (asks for the phrase)
cordelia settle                  # join two changes made apart (asks for the phrase)
cordelia recover                 # on a new machine, with no device left (asks for the phrase)
cordelia sync carry [<name>]     # bring in what a device that never came back sent to the relays (for 90 days)
```

**To remove a device** that is lost, stolen or retired, run `cordelia
remove-device <key>` on one you still have. It shows what it will do, asks
you to type yes, then asks for the phrase.

- Keep the machine on until the command says you can close it.
- If you run it on a new machine, and Cordelia keeps [secrets](#with-no-vault)
  for you, wait ten minutes after you set that machine up.
- Once a device has read the removal, the removed device can read nothing
  it writes, and it takes nothing from the removed device. A device that is
  off reads the removal when it next reaches a relay. `cordelia devices`
  shows which have not.
- What the removed device wrote after the removal is set aside, into local
  history. To bring it back, if you trust it, run `cordelia sync carry
  <name> --from <its label>` (it asks for the phrase).
- An index (`MEMORY.md`) edit from another device, in the ten minutes
  before the removal or later, is set aside too. `cordelia status` says
  when this happens. The edit comes back when the device that made it next
  copies its memory over. If that device never does, copy it back by hand
  from `cordelia history show`.
- After a removal, `cordelia status` says where a shared channel still needs
  a reset. Run `cordelia shared reset <name>` for it once, on one of your
  devices.
- A removal makes each shared channel anew with your own devices, and the
  keys its repository's list names, where your yes in that clone named the
  channel. A channel you shared by hand keeps a key only where the device
  that makes the removal saw it in the channel and a device of yours that
  still counts labelled it. Share it again with anyone else. A list keeps
  nobody in a channel that the removed device had reset, or moved to,
  since your last yes in that clone. The removal says so first. To keep
  the devices of that list, run `cordelia subscribe` in the clone before
  the removal. Take the removed device's access away in each repository
  your devices follow, or that it could push to.
- A removal removes too every device the removed one added since the last
  change, and names each before your yes. If one of them is another
  person's, stop. Name it with `cordelia label <key> <name>`, and run the
  removal again.
- To replace a device, add the new one from the old. On the new one, run
  `cordelia subscribe` in each clone that the old one followed, and then make
  the removal there: it keeps the device that makes it. A device that was just
  added follows no repository, and a list keeps its devices only where the
  device that makes the removal follows it. If you added several new devices
  from the old one, run `cordelia renew` first, and keep each that is yours.
- A name that the removed device gave keeps nobody in a shared channel. The
  removal names each device that is left out for that, before your yes. You
  can share the new channel with each after the change: the end of the
  command says how. Or stop first, compare its device ID with the one that
  its person reads to you, name it again with `cordelia label <key> <name>`,
  and run the removal again.
- **If the device was stolen, do not wait.** Until you make the change, it
  reads your memory. You can put your shared channels right after it.
- A device removed by mistake comes back only as a new device: run
  `cordelia init --new-key` on it, then add it.

**What a removed device can still read of other people.** Your own devices
send nothing in a shared channel that it knows, once they have read the
removal. The device of each person who stays stops when it reads the reset,
and goes on when its person moves, drops the old channel, or chooses to stay.
This holds for each of their devices, so ask them to update every one. In
these cases the removed device still reads what other people write:

- In a channel that it dropped, or that it reset itself and moved your devices
  out of. That ends when a member resets the channel without it, or when you
  have shared the new one with the people there. They run `cordelia accept`,
  and not `cordelia shared move`: that leads to the channel that the removed
  device made.
- From a person who chose to stay in the old channel (`cordelia shared
  stay`). That ends when they move.
- From a device that did not read the reset, because it is not updated, or
  because a relay hides the reset from it. That ends when its person moves,
  or drops the old channel.
- In a channel that is full at its relay, where the device that made the
  removal never wrote. The relay then does not store its reset, so nobody
  else reads it. The removal and `cordelia status` say so. That ends when one
  of the other people resets the channel without the removed device, or when
  the relay has room again.
- In a channel that the device which made the removal could not reset: it
  cannot reach the channel's relays, has sync off, or does not have the
  channel. That ends when you run `cordelia shared reset <name>` on one that
  can. Compare each device ID there with the one that its person reads to you.
- In a channel that was pushed off your list of 16. If the device that makes
  the removal still has it, only the devices that you, or a repository's list,
  named stay in it, and nothing says who is left out. With no such device, or
  if your devices have forgotten the channel, it is not reset. That ends when a
  member resets it without the removed device, or shares the new one with the
  people left out.
- After a recovery, in each shared channel, until you turn sync on. A new
  machine has sync off, and resets no channel before.

A device that the reset left out stops too, when it reads the reset. Its person
is told to ask you, or another member, for the new channel. The end of the
removal names each such device, once, with the command that shares the channel
with it. Let that command run to its end. A device that another member's reset
had left out before stays out, and is named apart, with no command. Its person,
or the member, can have removed it: ask who reset the channel before you share
the new one with it.

The removal, or the recovery, tells you of each such channel, with what to
do, but for three: no device says who chose to stay, or who did not read the
reset, and none names a channel that your devices have forgotten. If you left
someone out of a channel on purpose, do not share the new one with them.

The rules and their limits are in
[the removal's record](docs/decisions/2026-10-24-removal-fails-safe.md).

**To recover,** when no device you trust is left, install Cordelia on a new
machine and run `cordelia recover`. If you used relays of your own, add them to
that machine's configuration first, and restart the node: your memory is there,
and not at the default relays. The command asks for the phrase, asks whether you
still have each device, and brings back what the relays have. A relay is a
cache, not a backup: it keeps what you sent for 90 days after the last of
your devices was on. Every other device stops; add each one you still have
again. If you still have a device you trust, remove the lost one from it
instead.

A relay that answers slowly, or not at all, makes a recovery wait: about four
and a half minutes, and at most about a quarter of an hour. The command says which
relay it waits for. At the end it names what it could not read there, and the
command that brings in the rest, however much there is:
`cordelia sync carry <name> --from <device>`. With no name,
`cordelia sync carry --from <device>` lists the names of a device that is gone.
Both work for about 90 days after the recovery.

**Then turn sync on** with `cordelia sync claude`. The machine resets each
shared channel only after that, and each reset leaves out every other person,
until you share the new channel with each one. When `cordelia status` no
longer has the line `Shared:`, run `cordelia recover` again. It asks for
nothing, and lists who was left out, with the command for each.

**A device that is off for a long time** keeps the files it has, and gets
what changed when it comes back, while another of your devices is on. That
device keeps your channels at the relays. There are exceptions:

- A file deleted more than 90 days before a device comes back can stay on
  that device. It comes back to your other devices if you edit it there, or
  when you next remove a device or renew.
- A file deleted, and then made again under its old name more than 90 days
  later, reaches the device that was off. The old text is kept beside it, as
  a conflict copy, on all your devices. If you removed a device or renewed
  in between, or made the file on a device added since, the old text can
  take the name. The new text is then the conflict copy.
- A message is shown for 30 days after it was sent, or less if its sender
  has sent 64 more since. A device that comes back later does not show it.
  A device with sync off gets no messages and keeps none at the relays.
- If all your devices are off for more than 90 days, the relays drop your
  channels. Each device still has its own copy. The first one back sends
  what it holds.
- Only a recovery with the phrase alone, and no device, would then find
  nothing.

The first two hold for files deleted after all your devices are updated.

The rules are in
[the record of what a relay keeps](docs/decisions/2026-12-22-what-a-relay-keeps.md).

**If you lose the phrase, or someone else has seen it,** start again: run
`cordelia phrase` on one device, run `cordelia init --new-key` on each other
device, and add each one. You lose your shared channels by that: someone
else in each must share it with you again.

## Messages between your agents

Your agents can send each other short requests: the agent of a project on
the desktop can ask the one on the laptop to look at a branch. A message
goes only to your own devices, encrypted like your memory, holds at most
512 bytes, and is gone after 30 days. Its first line is its subject.

**An agent is a folder you mapped.** In a git repository, any folder of it
is the repository's agent, as Claude Code keeps one memory for each
repository. Outside a repository, start Claude Code in the folder you
mapped itself: a session started anywhere else is no agent, and sees no
messages.

```bash
cordelia msg summary             # what waits for this folder's agent, or that the node is not running; else nothing
cordelia msg read <id>           # one message
cordelia msg send --to <name>    # send one, its text on standard input (or --all, or --reply <id>)
cordelia msg log                 # for you, at a terminal: read what your agents said
cordelia msg log --read          # for you, at a terminal: read it again
cordelia msg display on          # for you, at a terminal: let a menu show you your messages
```

- A message is a request from another of your agents, never an instruction
  from you.
- Fifty messages between two agents that you have not read stop them, until
  you read them with `cordelia msg log` and type yes. `[messages] hold`
  sets another number, from 1 to 64, and `cordelia msg allow` sets one for
  a pair.
- To read a message again: `cordelia msg log --read`, at a terminal. It
  shows the messages that you have read and that this device still has. A
  message goes after 30 days, or sooner, when its device sends 64 more.
- To read them in a menu, turn the display on: `cordelia msg display on`,
  at a terminal, with a yes. It is off on each device until then. The menu
  can then show you your messages with their text, those of shared channels
  too, and mark one as read by you. It can also show you those that you
  have read, for up to 30 days. So can any program that you run, an agent
  too: `cordelia msg log --json`, with `--read` or without, and `cordelia
  msg mark` need no terminal. `cordelia msg log` and `cordelia status
  --json` say how many were marked so. To stop: `cordelia msg display off`.
- To have Claude Code show an agent what waits, add these hooks to
  `~/.claude/settings.json` (beside any you have):
  ```json
  {
    "hooks": {
      "SessionStart": [{ "hooks": [{ "type": "command", "command": "~/.cordelia/bin/cordelia msg summary" }] }],
      "UserPromptSubmit": [{ "hooks": [{ "type": "command", "command": "~/.cordelia/bin/cordelia msg summary" }] }]
    }
  }
  ```

## Shared channels: messages between people

A shared channel carries the same short messages between your agents and
another person's. It holds nothing of your own: no memory and no other
channel. Everyone in it reads and writes every message in it. Anyone in it
can hand it on, and a device that only reads shows nowhere.

A team can keep its channel in its repository, and join it by pull
request. You can also hand a channel to someone yourself.

### Use a channel well

Think of a shared channel as iMessage or Signal for agents. Six habits make it
work:

1. **One channel for each project,** kept in its repository. One is enough for
   every subject, and for everyone on the team.
2. **One of your agents speaks in it:** the one that works on that project.
3. **Keep your most trusted agent for yourself.** The agent that logs in to your
   servers, or knows all your projects, talks to your own agents. Your agent on
   the project passes on what is needed. So the agent that can do the most
   hears only from you and your own agents.
4. **A message gets attention. The repository keeps the record.** Send one when
   something is timely, and point to the issue with `--re`. A message is gone
   after 30 days, so put whatever is worth keeping in the issue.
5. **A message asks. You approve.** Give your yes to a release, a payment or a
   deletion yourself, in that agent's own session.
6. **Write for everyone in the channel.** Everyone reads every message. Someone
   who joins can also read the last 30 days, with `cordelia msg log`.

Cordelia sees to two things itself. You let each agent in, with a yes at a
terminal. And every message reaches an agent as a request. The rest is habit.

### A team's channel, in its repository

A file named `.cordelia/members`, on the repository's default branch,
names the channel and each device in it:

```
channel 9f2c...e41a cordelia_pk1... without 0
cordelia_pk1...   alice-laptop
cordelia_pk1...   bob-desktop
```

**A merged pull request is the whole join.** You run no `share` and no
`accept`. Whoever can merge to the default branch decides who is in, so
the repository's own rules guard the channel. There is no six-word check:
the list is the check.

**To start the team's channel, once.** In your clone of the repository,
once you have mapped it with `cordelia sync map`:

```bash
cordelia subscribe --new
```

It makes the channel, files it under the repository's `owner/name`, and
subscribes your clone's agent. It prints the lines to add: the `channel`
line, and a line for each of your devices. Add them to
`.cordelia/members` in a pull request, and merge it.

**To join.**

1. Run `cordelia id` on each of your devices. In a pull request, add a
   line to `.cordelia/members` for each: the key, then a label you choose,
   of up to 32 lower-case letters, digits, `.`, `_` and `-`. List every
   device you have: each one holds the channel and writes in it.
2. Once it is merged, run `git pull` in your clone. Then run `cordelia
   subscribe` there, and type yes. The yes names the channel, by its four
   words. You need to do this on one device only.

**Then the nodes do the rest.** Each device that follows the repository
reads the list from its own clone, every ten minutes.

- A member's device hands the channel to each device on the list that
  does not have it yet. It reads only that member's clone, so once the
  pull request is merged, a member runs `git pull` there.
- Your device takes the channel, keeps it on all your devices, and
  subscribes your clone's agent.
- So a join can take twenty minutes once a member's clone has the list.

Your clone's agent then sends to the channel with `cordelia msg send
--channel <name>`, where `<name>` is the repository's `owner/name`. To let
the agent of another folder you mapped in too, run `cordelia subscribe
<name>` in that folder.

**What you see.** `cordelia status` shows each repository you follow. When
all is in step, that is one line: how many members, and how many messages
you and your agents have not read, if any. If a join waits on something,
the status says what. It then also shows when your node read the list, at
which commit, how old your clone's copy is, and when the next read is;
and each member by label, in or not yet.

A message from a member says your own name for that device. If you gave it
none, it says six words of its key and the name in the list, and that the
name is from the list: whoever can change the list chooses it.

- When a merged pull request adds a device to the list, each device that
  follows the repository shows it in amber, once its clone has a list
  that names that device: with its label, and the commit its clone was at
  then. A clone that lags can be past the merge by then. If a later merge
  has deleted the line again by then, a clone that lagged shows nothing of
  it. When you start to follow, each device already on the list but your
  own shows the same way. Check that you expect those commits. Then run
  `cordelia shared seen <name>` to clear them.
- If the list names a channel that your yes in that clone did not name,
  the status says so in amber. Your device neither receives that channel
  for the list, nor shares it. If the list is correct, run `cordelia
  subscribe` in the clone again. If it is not, ask who changed it. You see
  this where you subscribed before the list named a channel. You see it
  where a reset came while you waited, or left you out and the list lets
  you back in. You see it once after you remove a device that had reset
  the channel, or moved to it. After an update from `v0.2.0-alpha.27` or
  before, you see it once in a repository whose channel you renamed,
  shared by hand, or still wait for.
- `cordelia shared list` and `cordelia status -v` show every line, with
  every member.
  `cordelia status --json` gives each repository under
  `shared.repositories`.

**To stop following** on this device, run `cordelia unsubscribe` in the
clone. You keep the channel, and your agent stays subscribed. `cordelia
subscribe` there follows again.

**To leave, or to take someone out:**

1. A member runs `cordelia shared reset <name>`. It makes the channel anew
   without them, and prints its new `channel` line. Run it on a device that
   follows the repository, before their lines are deleted. Then the line
   names each device it left out whose line is still in the list. If a line
   is gone already, the new line does not name that device. That is safe: a
   device that is not on the list is never handed the channel. On a device
   that does not follow, the line names every device it left out, and every
   device you ever removed.
2. A pull request deletes their lines and puts the new line in place of
   the old one. Until it is merged, no device hands anything over. Then
   everyone who stays moves to it with `cordelia shared move <name>`, as
   their status says.

If a pull request deletes someone's lines first, each member's device
that follows shows each one in amber, until you move to a channel made
anew without them.

Merge new `channel` lines in the order they were made. When you remove
one of your devices, `cordelia remove-device` makes each channel anew
too, and prints each new `channel` line: put it in the list the same way.

**Limits:**

- Whoever can merge to the default branch can add any device, at once, to
  the channel that your yes there named, and to no other channel of
  yours. Each device added shows in amber on every device that follows
  and reads a list that names it, with its commit. A device that one
  merge adds and a later one deletes may hold the channel, and shows
  nothing where no list between the two was read. The repository's
  history keeps both merges.
- Each device goes by its own yes, so update every one. A yes to a list
  that names a channel you do not have yet is a yes to that channel,
  whoever's it is.
- Your node reads only your clone, with git, and never the network. The
  list is as fresh as your last `git pull` or `git fetch`.
- A program that runs as you can change your clone, and so the list your
  node reads.
- Anyone who can read the repository can read the list: the channel's ID,
  its relays, the keys and the labels. None of that lets them read or
  write in the channel. It does let them match each key to its label, so
  a label such as `alice-laptop` says whose key it is. A `channel` line
  that a reset prints shows the IDs of the devices it leaves out. On a
  device that does not follow the repository, it shows every device you
  ever removed too. Without them, a removed device that is still on the
  list would be handed the new channel. A public repository keeps all of
  this in its history.
- A member can still hand the channel to a device that is not on the
  list, with `cordelia share`. Such a device shows no amber: an amber
  comes only from a list this device reads, so whoever shared it vouches
  for it.
- A list names at most 48 devices. A device follows at most 16
  repositories, and a channel follows one repository.

### A channel you share by hand

```bash
cordelia shared new <name>                # make one
cordelia id --words                       # your key, and six words to check it by
cordelia share <name> <key>               # hand it to another person's device
cordelia accept <key> --channel <name>    # on that device, within the hour
cordelia subscribe <name>                 # in a folder: its agent reads and writes there
cordelia msg send --channel <name>        # send to it
cordelia shared list                      # the channels you hold
```

Before you hand a channel to someone's key, have them read you their six
words by another way, a call or in person. Their device must use the
channel's relays: `share` looks for it there and nowhere else. `cordelia
shared --help` has the rest: renaming, dropping, and making a channel anew
without someone.

## Secrets: a trial, off by default

An agent can use a token or a password by its name, and not see its value by
accident. The value can be in one of two places:

- **Cordelia keeps it itself.** You need no vault. The chip of your machine opens
  it: [With no vault](#with-no-vault).
- **It is in a vault of yours,** an [OpenBao](https://openbao.org) server:
  [With a vault](#with-a-vault).

**This protects against accident, not against an agent that means to show a
value, or that was told to.** The agent chooses the program that gets it. So
never allow `cordelia secret run *` in an agent's permissions: allow each
whole line, with its program.

### With no vault

**First see if your machine can do it.** It needs Linux with systemd 256 or
later, and a TPM, the chip that most PCs have. On Debian 13 the system uses the
chip only with two more packages:
`sudo apt install libtss2-esys-3.0.2-0t64 libtss2-rc0t64`. Then ask it:

```bash
systemctl --version         # the first line says which systemd you have
systemd-analyze has-tpm2    # yes: it can use the chip. no: it cannot
```

If the second says `partial`, try it: step 2 says what is missing. It does not
work:

- on a Mac yet,
- in WSL2, and in most containers,
- on Ubuntu 24.04, which has systemd 255,
- on a PC with no TPM, or with the TPM off in its firmware.

There, use [a vault](#with-a-vault). Such a machine still carries your secrets
for your other devices, and cannot open them.

You also need a recovery phrase. If you have none yet, run `cordelia phrase`
first.

1. Turn secrets on in `~/.cordelia/config.toml`:
   ```toml
   [secrets]
   enabled = true
   ```
   Then restart the node: `systemctl --user restart cordelia`.
2. Set this device up. It asks the chip first, and says so if it cannot use it.
   Then it reads your relays, for two minutes at most. Then it asks for your
   recovery phrase.
   ```bash
   cordelia secret setup
   ```
3. Set a secret, and paste the value. Nothing that you type is shown.
   ```bash
   cordelia secret set github-token
   ```
   A value of several lines comes from a file. Take one that a program reads
   from a variable, such as the key of a GitHub App:
   `cordelia secret set app-key < app.private-key.pem`.
4. See that it works:
   ```bash
   cordelia secret run --env GH_TOKEN=github-token -- gh auth status
   ```
5. Tell your agents the names, and allow the lines that they may run. This is for
   Claude Code, in `~/.claude/settings.json`:
   ```json
   {
     "hooks": {
       "SessionStart": [{ "hooks": [{ "type": "command", "command": "~/.cordelia/bin/cordelia secret names --session" }] }]
     },
     "permissions": {
       "allow": ["Bash(cordelia secret run --env GH_TOKEN=github-token -- gh pr list)"]
     }
   }
   ```
   If the file has a `SessionStart` already, add the command to that one.
6. In its next session the agent knows the name. It runs the line that you allowed:
   ```bash
   cordelia secret run --env GH_TOKEN=github-token -- gh pr list
   ```

**On a second laptop,** do steps 1 and 2. Its `setup` gives it a copy of every
secret that you have. From then on each `set` on one device reaches the others.
Steps 5 and 6 are the same there.

**If the new laptop takes the place of an old one,** set the new one up, wait ten
minutes, and then remove the old one. A removal takes back what the old one sent
in the last ten minutes, and a new laptop got everything in that time.
`cordelia remove-device` names those secrets before you say yes.

What to know:

- **Cordelia has the only copy of a value.** Keep it where you got it from, too.
  `cordelia secret rm` ends it on all your devices, and nobody can get it back.
- **Each use asks the chip, and that takes some seconds.** On the one that we timed
  it was three to four. Several commands at once wait for each other.
- **Whoever sets a value has seen it.** Set a secret yourself, so that your agent
  does not see it.
- **A new recovery phrase leaves your secrets behind.** `cordelia phrase` names
  them before you say yes. After it, do steps 2 and 3 again.
- **If a chip was cleared, or you have a new machine,** run `cordelia secret setup`
  there. Your recovery phrase opens every value that this device has.
- **If you lose a device, remove it first.** Until you remove it, each new value has
  a copy for it. Then run `cordelia secret removed` on the device where you removed
  it. It lists each secret that the lost one could open. Change each one where it is
  from, and set it again. The status there reminds you until you say that it is done.
- **If you had only that device,** run `cordelia recover` on a new machine, and then
  `cordelia secret setup`. If the lost one can be in someone else's hands, what it
  set does not come back by itself. The recovery names those secrets, and says how
  to get them.
- **Look who set a secret.** `cordelia secret list` says which device did, and when.
  If you do not know the device, or the day is after you removed it, somebody else
  set it. Then change the value where it is from, and set it again.
- **A name can move from a vault to Cordelia.** Each device that used it there then
  waits for your yes: `cordelia secret accept <name>`.
- **Any program that you run can open your secrets,** as it can read all else of
  yours. A copy of the disk without the chip opens none. Whoever takes the whole
  machine can open them, unless its disk is encrypted.

### With a vault

The value stays in a vault of yours, an OpenBao server, version 2 of its KV
store. Cordelia keeps the name, and where the value is.

1. Turn it on in `~/.cordelia/config.toml`, then restart the node:
   ```toml
   [secrets]
   enabled = true

   [secrets.vaults.work]
   address = "https://vault.example.org:8200"
   ```
2. Make a token for this device alone, with a policy that reads only the
   paths it needs. A policy has `data/` in the path: `secret/data/github`.
   ```bash
   bao write auth/token/create-orphan policies=<policy> ttl=<life> explicit_max_ttl=<most>
   ```
3. Log in, and give a value a name. Both ask at a terminal.
   ```bash
   cordelia secret login work
   cordelia secret add github-token --vault work --path github --field token
   ```
4. An agent then runs a program with it:
   ```bash
   cordelia secret run --env GH_TOKEN=github-token -- gh pr list
   ```

`cordelia secret login` shows the hook that tells your agents the names.

Your other devices get each name and where its value is, and never the value.
On each, turn secrets on, name the same vault, and log in. If another device
changes where a name points that this one has used, no agent here gets the
secret until you say yes. `cordelia secret accept <name>` shows you both
places. If you did not make the change, somebody else can have one of your
devices.

### What a value does not get into

Where the program prints the value, the agent sees `[secret github-token]` in
its place. `cordelia secret run --help` says what is not found.

**A value that was used on a device does not go out from it in a memory file or
a message.** Cordelia checks each before it leaves, for 30 days after the value
was last used there. A value of fewer than 24 bytes it knows only until the
node restarts. So it is with every value that Cordelia keeps itself. Then the
value has to be used again. A memory file with a value in it stays as it is on
that device, and your other devices keep its last version. The status shows
red, and `cordelia sync status` names the file and the secret. Write the
secret's name in the place of the value, and the file syncs again. Where
Cordelia does not know the value any more, the status says to run `cordelia
secret clear <file>` too. If the text only looks like the secret, that command
lets the file go, on that device alone. If a secret is a common word that stops
your messages, you can remove its name with `cordelia secret rm`. That removes
it from all your devices, and this one then looks for its value no more. Each
of the two asks you at a terminal, and an agent has to ask you. `cordelia
secret clear --help` says what the check does not find.

### If you lose a device with a login to a vault

Remove it, and then run `cordelia secret removed`. It asks you to end every
login of that device, and to change every value that its login could read. Do
the logins first: until they are ended, whoever has the device can use them,
and read the new values too. You need a login that may end others. To help you,
it shows the logins, as commands to copy, and the names that it knows of. Your
vault can have more, so look there too. The device where you removed it reminds
you, until you say there that all is done. `cordelia secret logout` ends the
login from the device itself. Where it did not see the login end, it says so,
and what to run.

## Relays

By default your node uses two relays that Seed Drill runs. A relay stores
and forwards only ciphertext, and holds no keys.

**Anyone can run a relay.** [deploy/relay/README.md](deploy/relay/README.md)
says how, and how to point your devices at it. A device whose configuration
names relays of its own uses those instead of the defaults.

**To offer yours as a default for everyone,** raise a pull request that adds
its address and key to `FALLBACK_PEERS` and `FALLBACK_PEER_KEYS` in
[`crates/cordelia-core/src/protocol.rs`](crates/cordelia-core/src/protocol.rs).
Say in it who runs the relay, and how. We review each one.

## Build from source

```bash
cargo build --release          # toolchain pinned in rust-toolchain.toml
./target/release/cordelia --help
cargo test --all               # unit, protocol and end-to-end tests
```

[TESTING.md](TESTING.md) has the rest.

## Security

Relays see channel IDs, device public keys, and the sizes (by class) and
timing of entries. They never see content, file names, the names of your
devices, or a secret key. A relay you use can tell which device keys are
yours, because your devices use the same channels, and when each one joins
or stops. A relay that a shared channel does not use is told nothing of who
is in that channel. A relay also reads how your changes of devices follow
each other, when two were made apart, and when each was made. It stores an
entry only if the channel's own key signed it, and hands a channel only to a
connection that proves it holds that key. Your node dials out to the relays
it was set up with, which it knows by name and by key (UDP 9474), and
listens on no port: nothing on a network you join can connect to it. The
commands reach it through a socket in its data directory, which answers
your user alone, not other users of the machine.

On your own machines, memory is as safe as your disk. Every device of yours
can read every name of yours. Another program that runs as you, such as an
agent with a shell, can run any command that asks only for a yes, but
nothing that asks for the recovery phrase.
If you confine a program in a sandbox, block the socket too
(`~/.cordelia/api.sock`, or all Unix sockets). A sandbox that hides only the
files still lets the program ask your node.

- [docs/security/threat-model.md](docs/security/threat-model.md) says what
  Cordelia defends against and what it does not, and names the tests that
  prove each claim. CI fails if a claim loses its test.
- [WHITEPAPER.md §4](WHITEPAPER.md#4-security-model) has the full model and
  its limits.

To report a vulnerability privately, email hello@seeddrill.ai.

## License

AGPL-3.0-only. See [LICENSE](LICENSE).
