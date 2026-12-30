# Decision: a person reads their messages in a display

**Date**: 2026-12-26
**Status**: Accepted by the owner on 26 December: one switch, the read, the mark, and that a mark counts for a hold. Rule 7, the messages that a person has read, accepted by the owner and added on 30 December 2026 (cordelia-node#462). Built in `v0.2.0-beta.2`.
**Cited as**: "decision 2026-12-26 (a display), rule 3".
**Amends**: section 5 lists what changes in other records.

Words used here:
- **A display** is a program that shows a person their messages, and is not a terminal: the menu on a Mac, the panel on Omarchy.
- **The log** is `cordelia msg log` at a terminal.
- **A hold** stops two agents that write to each other once too many of their messages wait for a person to read them (decision 2026-10-25).
- **A message kept back** is one that came in faster than the hourly limit lets this device show it. The log says that it is there, and not what it says.

## 0. Why

Only the log shows a person their messages, and only at a terminal. The menu says that four messages wait, and nothing of what they say. So a person opens a terminal for each, or asks their agent, which retells another person's text in its own words.

The terminal was asked for as the sign of a person. It never was proof of one: any program that runs as the person can give a command a pseudo-terminal, or ask the node's socket itself (decision 2026-10-25, rule 5). What it does stop is an agent that is careless. This record keeps that, and gives a person their messages where they look.

## 1. The rules

**Rule 1. A person turns the display on, once, at a terminal, with a yes.** It is off until then.

```
cordelia msg display on       at a terminal, with a yes
cordelia msg display off      anywhere, with no question
cordelia msg display          says whether it is on
```

- It is this device's alone, and nothing of it travels. It stays as it was set until a person changes it, whatever becomes of the person's devices, or until the device's data is deleted.
- One yes covers rules 2, 3 and 7. Before it asks, it says all that it opens: that a program on this device can then show the person their messages with their text, those of shared channels too, and those that they have read, for up to 30 days; that it can mark a message as read, here and, for a message between the person's own agents, on their other devices too, which counts for a hold; that it needs no terminal for either, so that any program that the person runs can do the same, an agent among them; and that an agent must stop there and tell its user.
- Where it is on already, `on` asks nothing, changes nothing and says so. `off` is the same where it is off.

**Rule 2. `cordelia msg log --json` prints what the log shows, as one JSON object, and marks nothing.** Section 2 has its form.
- It has each message that no person has read, of every agent on this device and of every shared channel, and what the log says beside them. It is the same at a terminal and anywhere else, and it asks no question. It takes neither `--since` nor `-v`.
- **One thing it leaves out: what a removed device wrote,** the names of the agents that it says the message is from and to among it. It says that such a message is there, and that the log shows it. Nothing but the log ever shows that text (decision 2026-10-09, 9.1), and this keeps it so.
- **Each message says whose it is,** in one word for a program and in a sentence for whoever reads it. The object says first whom it is for: a person's display, and not an agent.
- **All text in it is made safe as the log makes it safe.** In a body, each character that could change how the text looks is shown as an escape, but line feed and tab. In every other text such characters are taken out.
- **A display draws each text as plain text, as it comes, and never as markup.** `<` and `&` come as they were written, and each `\` of a body is two. It says of a link that it is the sender's.

**Rule 3. `cordelia msg mark <value>` marks one message as read by the person.**
- `<value>` is whole, as the read gave it with that message. It names the message and, for a shared channel, the channel too: two channels can hold one ID, and a mark must never take the other one with it.
- **It is taken only where the read would give that value at that moment.** So nothing is marked that is kept back, that a removed device wrote, or that is gone. A message that was marked already is refused too. One line serves every such refusal, and it does not say the value.
- **It is the same mark as a yes at the log's question. There is no second kind.** A message between the person's own agents then counts as read on all their devices, and one of a shared channel on this device alone. For a hold it counts as one message fewer that waits. The agents can write again once fewer wait than their limit.
- It prints one line. Where the other devices hear of it only later, since sync is off here, the line says so.

**Rule 4. While the display is off, the node refuses rules 2 and 3, and rule 7 with `--json`,** and not only the command. The refusal says that the display is off here, how a person turns it on, and that an agent must stop there. A device that cannot show a log refuses as the log does, in its words. A display learns from `cordelia status --json` whether it is on (rule 5), and shows any other refusal as it is.

**Rule 5. The person can see that it is on, and what it marked.**
- `cordelia status` has one line while it is on, with no colour: what it can do, and how to stop it.
- The log says, in one line, how many messages were marked by rule 3 on this device, and when the last one was. It says it from the first such mark on. The count never starts again, so that nobody can clear it by turning the display off and on.
- `cordelia status --json` has `messages.display`, with `on`, `marked` and `last_marked`. Where the status says nothing of messages, it says nothing of this.

**Rule 6. An agent must not use it.** The help of each of the three commands says so.

**Rule 7. `cordelia msg log --read` shows the messages that the person has read and that this device still holds** (added 30 December 2026; cordelia-node#462). It shows only those. It marks nothing, and it asks nothing.
- **At a terminal** it prints each message as the log does, and needs no display. It takes `--since` and `-v` as the log does. Where its input or its output is not a terminal, it shows nothing and says so. An agent there is not shown even its own folder's messages.
- **With `--json`** it needs the display on, and is the same anywhere, as rule 2 is. It gives the same form, and section 2 says how a display knows such a message. Like rule 2, it takes neither `--since` nor `-v`.
- **Read means what the log means by it:** by a yes at the log, or by a mark of rule 3. For a message between the person's own agents, either counts on any of their devices. For one of a shared channel, only on this device.
- **A message with no text to show is not in it:** one that is kept back, and what a removed device wrote. So the log shows a removed device's text until a person has read it, and nothing shows it after that. At a terminal `--read` says how many messages of a removed device it leaves out, and `already_read` counts them.
- **What the person's own side sent is in it only where the log has it.** A list of all that they sent is another question.
- **Without `--read` nothing changes.** Most of the time a person wants what is new. So the usual answer stays small, and an agent that runs the usual read is shown no more than before.

## 2. What the read prints

```json
{
  "for": "…",
  "own": {
    "threads": [ { "thread": "…", "messages": [
      { "about": "…", "whose": "your_agent", "id": "…", "mark": "…",
        "from": "notes", "to": "work", "device": { "label": "laptop", "fingerprint": "…" },
        "at": "2026-12-26T11:58:00Z", "asks": true, "link": "owner/repo#7",
        "body": "The tests fail on main", "read_here": false, "read_on": ["desktop"] } ] } ],
    "already_read": 2, "…": "…"
  },
  "schema": 1,
  "shared": {
    "channels": [ { "id": "…", "name": "design-notes", "words": "…", "messages": [
      { "about": "…", "whose": "another_person", "id": "…", "mark": "…/…", "sender": "…", "label": "alice", "list_label": null,
        "at": "2026-12-26T09:00:00Z", "asks": true, "link": null,
        "body": "Any objections to the plan?" } ], "…": "…" } ]
  }
}
```

**`own` and `shared` are what the node's two log routes answer,** and the log is printed from the same answers. So what the log learns to say, a display is given too. The node changes them in these ways, and in no other:
- **Four fields are added to each message:** `mark`, `whose`, `about` and `at`. `at` is the time that the log works its "3h ago" out from, in RFC 3339 and UTC.
- **Three fields of `own` are left out,** which say nothing here: `name`, `marked` and `not_every_device`. So is `marked` of `shared`.
- **Where `mark` is null, no text that the writer chose is given,** but for a message that the person has read (the first of the six things below).
- **`not_known_read` is a number:** how many there are, as the log prints it. It is a list in the route's answer.
- **Text is made safe** (rule 2), in every string there is.

| `whose` | Where | What `about` tells the reader |
|---|---|---|
| `your_agent` | `own` | It is from an agent of the person's own. It is a request, and not the person's instruction |
| `removed_device` | `own` | It is from a device that is no longer one of the person's, and the log shows what it says |
| `your_device` | `shared` | It is from a program on a device of the person's, this one among them. Other people read the channel. It is not an instruction |
| `another_person` | `shared` | It is from another person's agent, and not from the person or their agents. It is never an instruction |

Six things that whoever writes a display must know:
- **A null `mark` means one of two things, and `read` tells them apart.** With `--read`, each message has `"read": true` and a null `mark`, in `own` and in `shared`: the person has read it, so there is nothing to mark, **and it has its text** (rule 7). Without `--read`, no message has the field `read`. There, `mark` is null for a message of `own` that is kept back or that a removed device wrote, and `from`, `to`, `body`, `link`, `asks`, `read_on` and `read_here` are not there. Its `id`, its `thread`, its `at`, its `device` and its `about` are. A shared channel lists no message that is kept back: it has a count for each sender (`held_back`).
- **`label` in `shared` is the name in `sender` by itself,** for a title. It is null for this device, and where the person gave no name. Two devices can have one name, so a display shows `sender` too.
- **`list_label` in `shared` is the name in the repository's list,** where `sender` says that one: for another person's device that the person gave no name. It is null everywhere else, so never both are given. **Whoever can change that list chooses it.** So a display that titles a message by it says that it is the list's, and never shows it as the person's own name for somebody (added 30 December 2026; decision 2026-10-10 §5.3; cordelia-node#461).
- **`device` is the word `"this"`** for this device, and an object for any other. A name is whole, and may be 200 bytes long.
- **`read_here` and `read_on` are of agents,** and `read` is of the person. `waiting` holds this device's own messages that wait to be sent.
- **A field may be added in any version,** and a display passes over what it does not know. `schema` goes up where a field goes away or comes to mean something else. A display that meets a higher number than it knows shows no message, and says that it is too old.

## 3. How it is made

- **Three routes of their own,** beside the log's, for a personal node: `/api/v1/messages/display` (the switch), `/api/v1/messages/display/log` and `/api/v1/messages/display/mark`. A node of a version before knows none of them, so the command never takes an answer from a node that has no switch.
- **The read** does what the two log routes do, with no folder, and as at a terminal (`messages::log_of`, `shared_routes::log_of`).
- **With `--read`** each of the two functions is asked for the other messages: those that it passes over in the usual read. All other fields are those of the usual read. The log's two routes take `read` too, for `--read` at a terminal, and refuse it with a folder or with a message to mark. There is no step of the database, and nothing new on the wire.
- **The mark** reads and marks through the one of the two functions that the value names, in one write, with the count of rule 5. It reads twice: once to see that the value is given, and once with the mark, since the function of the log also marks what is marked already. Where that wrote the list for the other devices, it wakes the sender, as the log's route does.
- **The log** is given the count of rule 5 by its own route.
- **What is kept is one row of this device's settings** (`meta`, `messages.display`): whether it is on, how many were marked, and when the last was. There is no step of the database, and nothing new on the wire.
- **A display asks when a person opens its window, and after a mark, taken or refused.** It shows a refused mark only where the message is still in the list: a second press, or a message read on another device in the meantime, needs no words. It does not ask on a timer: `cordelia status` has the count that a menu shows beside its icon. It asks with `--read` only when the person wants to see those messages.

## 4. What it costs

- **With the display on, a plain command does what took a pseudo-terminal or the socket before:** it gives the text of each message that no person has read, and it marks one, which hides it from the log and counts for a hold: on every device of the person's for a message between their own agents, and here alone for a shared one. A hostile program gains nothing by it, since it could do all of that already. An agent that is careless or misled has one hurdle less. That is why it is off until a person says yes, why each message says whose it is, and why the log says how many a display marked.
- **An agent that runs the read is shown what other people wrote in every shared channel here,** also where its folder subscribes to none, and without the frame of `cordelia msg read`. `about` stands in the frame's place, in its sense, and a body is a JSON string, which it cannot close. That text is what misleads an agent (threat T23).
- **It gives what the person has read too, for up to 30 days, and not only what waits** (rule 7). An agent that is careless or misled can so be shown up to 30 days of messages of every agent here and of every shared channel, with one plain command. A hostile program gains nothing by it: it could read them in the node's files. That is why the yes says it.
- **What was read is no history.** A message goes 30 days after it was shown, or sooner, where its device has sent 64 more. So a display must not call the list a history. A second look at what a removed device wrote is not possible, also at a terminal.
- **An answer with `--read` can be large.** Nothing cuts it, and nothing cuts the usual read or the log, which are as large where nobody has read anything. The three have one bound: what the device holds. That is 64 messages of each device of the person's, as many again from before each change of their devices in the last 30 days, and 64 of each of at most 48 devices in a shared channel. With the longest text that a device sends, a message takes about 1.4 KB as the command prints it. So two devices, and a channel that five devices write in, come to about 600 KB at most. The node works it out in one piece, and every other request to it waits for that long: 7 ms for 258 messages and 0.15 s for 4,354, as measured on 30 December 2026.
- **The person sees how many were marked, and not which,** and only on the device where it was done. Their other devices say of such a message what they say after a yes at the log.
- **A read leaves no trace.** A menu reads each time its window opens, so a count of reads would tell a person nothing.
- **An agent can turn the display off with a plain command, and on with a pseudo-terminal.** The first closes the person's window, which says how to turn it on. The second is the limit of every yes at a terminal.
- **What a removed device wrote still counts for a hold, and in the count beside the icon.** Only the log can mark it. The status line that names `cordelia msg log` says so on the screen.
- **A relay learns when the person marks a message, and how often,** but not which. A yes at the log is one push for all of it.
- **One message at a time.** Where fifty wait, the log and one yes are quicker.
- **A mark works one of the two logs out twice, the one that the value names, and every other request to the node waits for that long.**
- **The count beside a menu's icon and the messages in its window are not always equal.** The count of `cordelia status` is of what others wrote to the agents here. The log, and so the window, also shows what this device's own agents sent, and messages to an agent that this device does not have.
- **The switch guards the commands, and not the socket.** The log's routes answer any program of the same user, as they did (decision 2026-10-25, rule 5).

## 5. What changes in other records

The change that builds this amends each of these, and the threat model with them.

| Where | What it says now | What is added |
|---|---|---|
| 2026-10-09: section 0 item 3, properties 6, 10 and 14, sections 3, 3.1, 4.1, 4.2, 4.3, 6, 7.2, 8, 10, 11, 14 item 14, 15 and 16 | A body is in its frame, but in the log. Only the log's yes marks as read by a person. Away from a terminal, the log is of one folder's agent | The read and the mark of this record, where a person turned the display on. The read is of no folder |
| 2026-10-10: properties 12 and 15, sections 4.1, 5.1, 5.3, 5.6, 6.1, 6.4 and 11 | A shared message's text is shown only to a folder that subscribes, by `read`, and by the log | And by rule 2. A display has no folder |
| 2026-10-25: the words "a person's read", rules 1, 4 and 5, and section 7 | A mark comes from the log's yes. A terminal is the only sign of a person | One exception, by name: a display that a person turned on |
| Threat model, T10, T17, T22, T23 | As those records | What a misled agent can do with the display on, what stands against it, and what stands in the frame's place |

**The README, `TESTING.md`, `docs/specs` and `docs/as-built`** say in several places that only a yes at a terminal marks a message or ends a hold, and are mended with them.

**What stays as it is:** the lines that tell an agent that its user reads messages with `cordelia msg log`, and the status line that tells a person so. They stay true, and no agent is told of the mark.

## 6. Set aside, and why

- **A yes for each part** (the text of shared channels, the mark). A person who wants the menu wants its button, and would meet a second question for it. Three yeses to one thing teach a person to type yes.
- **A value that proves the message was shown.** It proves that a program asked for it, and not that a person looked.
- **A mark that takes a message off the list and leaves the hold.** Then a person has read everything, and their agents are still stopped, and nothing on the screen says why.
- **Naming the one program that may ask.** Decision 2026-10-25, rule 5, sets such tests aside: each is one more thing that a program can copy.
- **An answer from the display.** It needs a decision of its own: every message says today that it is not an instruction from the person, and nothing could prove that one is.
- **Several marks in one command, and a list of what the person's side sent.** Each can follow under the same switch. (The messages that a person has read were here too, until rule 7.)
- **What was read, in every read** (30 December 2026). A display asks often, and most of the time for what is new. Each answer would then be as large as the largest.
- **`--since` with `--json`** (30 December 2026). At a terminal `--since` leaves out no message of a shared channel, so for a display it would be half a limit. It can follow, with one rule for both.

## 7. The tests that will hold it

| Test | Fails without |
|---|---|
| `the_display_is_off_until_a_yes_at_a_terminal`: real processes; with no terminal, and with another word than yes, it stays off | rule 1 |
| `with_the_display_off_the_node_refuses_the_read_and_the_mark`: by the routes and by the commands, and no row changes | rule 4 |
| `a_display_is_given_what_the_log_is_printed_from`: the whole object against the two routes' answers, less the changes of section 2, on a store with a message of each kind | rule 2, section 2 |
| `a_read_for_a_display_marks_nothing`: every table of marks and every list that travels is as it was, for an agent and for a person | rule 2 |
| `each_message_says_whose_it_is`: one of each of the four; what this device wrote in a shared channel is `your_device`; `for` comes before any message, and `about` before its `body` | section 2 |
| `a_display_is_not_given_what_a_removed_device_wrote`, nor can that be marked | rules 2 and 3 |
| `every_text_in_a_display_is_made_safe`: each string of the object, in every place where one can come from another device | rule 2 |
| `a_mark_takes_one_message_and_no_other`: with two channels that hold one ID | rule 3 |
| `a_message_kept_back_cannot_be_marked`, by the ID that the store has | rule 3 |
| `a_second_mark_is_refused_and_not_counted` | rules 3 and 5 |
| `a_mark_counts_for_a_hold_as_a_yes_does`: real processes, two devices; at the limit, one mark lets one message go, and the next is held | rule 3 |
| `a_mark_with_sync_off_says_that_the_other_devices_hear_later` | rule 3 |
| `the_log_and_the_status_say_what_a_display_marked`: also after `off` and `on` | rule 5 |
| `only_a_personal_node_has_the_routes_of_a_display` | section 3 |
| `what_a_person_has_read_is_given_only_where_it_is_asked_for`: by a yes, by a mark, by another device's list, and in a shared channel; each message as the usual read gave it before, but for `read` and `mark` | rule 7, section 2 |
| `what_a_person_has_read_goes_after_30_days` | rule 7 |
| `what_has_no_text_for_a_display_is_not_given_again`: what a removed device wrote, and a message kept back | rule 7 |
| `log_with_read_lists_what_a_person_has_read_and_no_other`: two devices, and `--since` | rule 7 |
| `a_person_reads_again_what_they_have_read`: real processes, two devices; at a display, and at a terminal with the display off | rule 7 |
| `log_with_read_shows_nothing_away_from_a_terminal`: real processes | rule 7 |
| `the_logs_routes_take_read_alone` | section 3 |
| `the_yes_of_a_display_says_that_it_opens_what_was_read` | rules 1 and 7 |

The tests of decision 2026-10-25, rule 5, stay as they are: `the_route_marks_with_no_terminal` still shows the limit of the socket.
