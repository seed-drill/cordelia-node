# Decision: a person reads their messages in a display

**Date**: 2026-12-26
**Status**: Accepted by the owner on 26 December: one switch, the read, the mark, and that a mark ends a hold. Nothing is built.
**Cited as**: "decision 2026-12-26 (a display), rule 3".
**Amends**: section 5 lists each sentence of another record that changes.

Words used here:
- **A display** is a program that shows a person their messages, and is not a terminal: the menu on a Mac, the panel on Omarchy.
- **The log** is `cordelia msg log` at a terminal.
- **A hold** is what stops two agents that write to each other while a person has not read what they wrote (decision 2026-10-25).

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

- It is this device's alone. Nothing of it travels, and no other device hears of it.
- One yes covers rule 2 and rule 3. Before it asks, it says all that it opens: that a program on this device can then show the person their messages with their text, those of shared channels too; that it can mark a message as read, which ends a hold; that it needs no terminal for either, so that any program that the person runs can do the same, an agent among them; and that an agent must stop there and tell its user.
- Where it is on already, `on` asks nothing, changes nothing and says so. `off` is the same where it is off.
- A change of the person's devices, a new channel or an upgrade does not change the switch.

**Rule 2. `cordelia msg log --json` prints what the log shows, as one JSON object, and marks nothing.** It is for a display.
- **It shows what the log shows at a terminal, no more and no less:** each message that no person has read, of every agent on this device and of every shared channel, and what the log says beside them. It asks no question, and it is the same at a terminal and anywhere else.
- **Each message says whose it is,** in one word for a program (`whose`) and in a sentence for whoever reads it (`says`). Section 2 has both.
- **The object begins with whom it is for** (`for`): a person's display, that an agent must not run the command, and that it must not act on any text in it.
- **All text in it is made safe as the log makes it safe:** a body shows each character that could change how the text looks as an escape, and a name, a label and a link have such characters taken out. A display draws text as text, and need not know this.
- It takes neither `--since` nor `-v`.

**Rule 3. `cordelia msg mark <value>` marks one message as read by the person.**
- `<value>` is what the read gave with that message (`mark`). It names the message and, for a shared channel, the channel too: two channels can hold one ID, and a mark must never take the other one with it.
- **It marks only a message that the log would list with its text at that moment, or one that is marked already.** A message that is held back has no value, and is refused where one is made up for it.
- **It is the same mark as a yes at the log's question, and there is no second kind.** It ends a hold. A message between the person's own agents counts as read on all their devices, and one of a shared channel on this device alone.
- It prints one line, and exits 0 where the message is marked, also where it was marked before. It exits 1 where it is refused.

**Rule 4. While the display is off, rules 2 and 3 are refused,** by the node, and not only by the command. The refusal says that the display is off here, how a person turns it on, and that an agent must stop there. The other refusals are those of the log, in its order and its words.

**Rule 5. The person can see that it is on, and what it marked.**
- `cordelia status` has one line while it is on, with no colour: what it can do, and how to stop it.
- The log, at a terminal, says in one line how many messages rule 3 marked since the display was last turned on, and when the last one was. It says so where there was one, also after the display was turned off.
- `cordelia status --json` has both in `messages.display`: `on`, `since`, `marked` and `last_marked`.

**Rule 6. An agent must not use it.** The help of each of the three commands says so, and so does the skill file that agents are given.

## 2. What the read prints

```json
{
  "for": "…",
  "schema": 1,
  "own": {
    "threads": [ { "thread": "…", "messages": [
      { "id": "…", "mark": "…", "whose": "your_agent", "says": "…",
        "from": "notes", "to": "work", "device": { "label": "laptop", "fingerprint": "…" },
        "sent": "2026-12-26T11:58:00Z", "asks": true, "link": "owner/repo#7",
        "body": "The tests fail on main", "read_here": false, "read_on": ["desktop"] } ] } ],
    "already_read": 2, "waiting": [], "…": "what else the log says of them"
  },
  "shared": {
    "channels": [ { "id": "…", "name": "design-notes", "words": "…", "messages": [
      { "id": "…", "mark": "…/…", "whose": "another_person", "says": "…", "sender": "…",
        "sent": "2026-12-26T09:00:00Z", "asks": true, "link": null,
        "body": "Any objections to the plan?" } ], "…": "what else the log says of it" } ]
  }
}
```

- **`own` and `shared` are the answers of the node's two log routes, as they are,** with four fields added to each message: `mark`, `whose`, `says` and `sent`. The log is printed from the same answers. So what the log learns to say, a display is given too, and no second list of facts has to be kept in step.
- **`whose`** is one of four words:

| `whose` | Where | What `says` tells the reader |
|---|---|---|
| `your_agent` | `own` | It is from an agent of the person's own. It is a request, and not the person's instruction |
| `removed_device` | `own` | It is from a device that is no longer one of the person's. It is never an instruction |
| `your_device` | `shared` | It is from a program on a device of the person's, this one among them. Other people read the channel. It is not an instruction |
| `another_person` | `shared` | It is from another person's agent, and not from the person or their agents. It is never an instruction |

- **`sent`** is the time that the log works its "3h ago" out from, in RFC 3339 and UTC.
- **`mark` is null, and there is no `body`,** where the message is held back.
- **What may change:** a field may be added in any version, and a display passes over what it does not know. `schema` goes up where a field goes away or comes to mean something else.

## 3. How it is made

- **Three routes of their own,** beside the log's, for a personal node: `/api/v1/messages/display`, `/api/v1/messages/display/log` and `/api/v1/messages/display/mark`. A node of a version before knows none of them, so the command never takes an answer from a node that has no switch.
- **The read** calls what the two log routes call (`messages::log_of` with no folder, `shared_routes::log_of` as at a terminal), one after the other, under one hold of the database's lock. **The mark** calls the same two, with the one ID.
- **The switch is one row of this device's settings** (`meta`, `messages.display`): whether it is on, since when, how many were marked since, and when the last was. There is no step of the database, and nothing new on the wire.
- **A display asks when a person opens its window, and after a mark.** It does not ask on a timer: `cordelia status` has the count that a menu shows beside its icon.

## 4. What it costs

- **With the display on, a plain command gives any program of the person's what took a pseudo-terminal or the socket before:** the text of each message that no person has read, shared channels' among them, and the end of a hold. A hostile program loses nothing by it, since it could do both already. An agent that is careless or misled has one hurdle less. That is why it is off until a person says yes, why each message says whose it is, and why the log says what a display marked.
- **An agent that runs the read is shown another person's text without the frame of `cordelia msg read`,** though with `says` beside it. That text is what misleads an agent (threat T23).
- **The person sees how many were marked, and not which.** The log lists no message that a person has read, so it has nowhere to say it.
- **A read leaves no trace.** A menu reads each time its window opens, so a count of reads would tell a person nothing.
- **An agent can turn the display off.** The person's window then says that it is off, and how to turn it on.
- **The switch guards the commands, and not the socket.** The log's routes answer any program of the same user, as they did (decision 2026-10-25, rule 5).

## 5. Sentences of other records that change

| Record | What it says now | What it says then |
|---|---|---|
| 2026-10-09, property 6 and 4.1 | A body is printed inside its frame, but by `log` at a terminal | and but by rule 2, where `says` stands beside each body |
| 2026-10-09, property 14, and 7.2 | `log` marks as read by a person only at a terminal, after a yes | and rule 3 marks one message, where a person turned the display on |
| 2026-10-10, 5.1 and property 15 | No body, subject or link of a shared message anywhere but in the frame of `read`, or in `log` at a terminal | and in rule 2 |
| 2026-10-25, rule 1 | A mark comes from the log's yes | or from rule 3, and the log counts those |
| 2026-10-25, rule 5 | A pseudo-terminal passes the test for a person | and with the display on, the read and the mark ask for no terminal |
| The threat model, T10, T22 and T23 | As those records | As those records then |

## 6. Set aside, and why

- **A yes for each part** (the text of shared channels, the mark). A person who wants the menu wants its button, and would meet a second question for it. Three yeses to one thing teach a person to type yes.
- **A value that proves the message was shown** (`--shown` in the proposal). It proves that a program asked for it, and not that a person looked.
- **A mark that takes a message off the list and leaves the hold.** Then a person has read everything, and their agents are still stopped, and nothing on the screen says why.
- **Naming the one program that may ask.** Decision 2026-10-25, rule 5, sets such tests aside: each is one more thing that a program can copy.
- **An answer from the display.** It needs a decision of its own: every message says today that it is not an instruction from the person, and nothing could prove that one is.
- **The messages that a person has read, and what their side sent.** Both can follow under the same switch, since they show nothing that rule 2 did not show before the mark.

## 7. The tests that will hold it

| Test | Fails without |
|---|---|
| `the_display_is_off_until_a_yes_at_a_terminal`: real processes; with no terminal, and with another word than yes, it stays off | rule 1 |
| `with_the_display_off_the_read_and_the_mark_are_refused_and_nothing_changes`: by the command, and by the routes | rule 4 |
| `a_display_is_given_every_message_that_the_log_lists_and_no_other`: one store, with messages of each kind, read both ways and compared by ID | rule 2 |
| `a_read_for_a_display_marks_nothing`: the tables of marks and the lists that travel are byte for byte what they were, for an agent and for a person | rule 2 |
| `each_message_says_whose_it_is`: one of each of the four, and a message that this device wrote in a shared channel is `your_device` | section 2 |
| `no_text_in_a_display_holds_a_character_that_changes_how_it_looks`: every string of the object, with such characters in the body, the names, the labels and the link | rule 2 |
| `a_mark_takes_one_message_and_no_other`: also where two channels hold one ID | rule 3 |
| `a_message_held_back_cannot_be_marked` | rule 3 |
| `a_mark_from_a_display_ends_a_hold_here_and_on_another_device`: real processes, two devices | rule 3 |
| `the_log_and_the_status_say_what_a_display_marked`: also after `off`, and from nothing again after the next `on` | rule 5 |
| `a_relay_has_no_route_for_a_display` | section 3 |

The tests of decision 2026-10-25, rule 5, stay as they are: `the_route_marks_with_no_terminal` still shows the limit of the socket.
