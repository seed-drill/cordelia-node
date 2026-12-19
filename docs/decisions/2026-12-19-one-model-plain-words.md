# Decision: one model of what holds, and its words in ASD-STE100

**Date**: 2026-12-19
**Status**: Accepted and built. The owner asked for both on 19 December, and to build them now. Revised after a review the same day: the simpler shape (keep `holds`, words where they are, the scan extended), and the shared hold of a removed device stays amber. The owner agreed the design, and rule 1's departure, the same day. Slices 1 and 2 are built. In the last step `STE_SOURCES` went: once it named every source, the scan checks each item of `PLAIN_SOURCES` by rule 5. Rule 5's second check, that `PLAIN_SOURCES` names every source of a person's words, stays with review. A probe found 59 more sources with sentences in them, nearly all SQL, the log and internal faults, which a scan cannot tell from a person's words. Two of them were a person's (the config file's refusals, and an entry too large), and they joined `PLAIN_SOURCES`. A limit found in the build: the reset's listing reads two keys at each pass, so where many keys are missing, some can come after its minute; the check after the yes refuses then.
**Cited as**: "decision 2026-12-19 (one model), rule 2".
**Amends**: decision 2026-12-16 (post-quantum seals), rule 13 (the maker's amber, for another person's device); the owner's ruling of 6 November on the joining record's ambers (`repository_status.rs`), for `left_out` and `left_out_of_it`; decision 2026-11-11 (plain words) §4 and §8 (the records quote the words; the scan); decision 2026-10-10 §13 (the commands' words test). It keeps decision 2026-11-11's rules 1 to 6 and its glossary, and adds to them.

## 0. Why

The owner, on 19 December: "all user feedback to be simplified to ASDSTE100", and "use a single state machine for all Cordelia transitions and use that to emit feedback for the user".

What the alpha.24 update showed:
- A device showed amber for a shared channel that waited on another person (#386).
- `cordelia shared reset` asked every question and a typed yes, and only then said that it could not go on (#385).
- The owner said that the reset's words were "close to impenetrable for a human".

## 1. What is there

The status already has one model. `indicator.rs` gathers the device's state into `Facts`. `holds(f)` works out what holds, in two lists, red and amber. `shown(f)` takes the gravest. The plain status, `--line` and `--json` read `Shown`. A panel draws the level that `--json` gives it.

What is missing:
1. A hold does not say who acts. So a hold that only another person can end is amber.
2. The plain status says some things outside the model: `reset_by_its_maker` (`status_cmd.rs`, near line 467).
3. A command works out its own refusals, and `shared reset` does so after its questions.
4. The records quote the words byte for byte, and tests hold the two together. So each change of words costs a record, the code and a test.
5. Many words are the records' terms, not a person's.

## 2. The rules

**Rule 1. One model.** What a person is told of the device's state comes from `indicator::holds`. The plain status says nothing of that state outside it: `reset_by_its_maker` moves into it, as a note (rule 2). Each hold gets two fields:
- `acts`: `you`, or `other` with `others`, the names of the devices of other people that it waits for;
- `command`: the command that ends it, where there is one. It is optional: `added` has two ways out, and `stopped` has none.

The parts of the state keep their own states: the person's devices and the update, the relays, each folder, each shared channel, each repository followed, the messages. The model is the one place that reads them all for a person.
*Stated cost, and a departure from the owner's words:* there is no single flat state machine. A machine of every combined state would have too many states to test, and the parts change apart. The owner's word is asked for this departure.

**Rule 2. Who acts sets whether there is a level.**
- A hold whose `acts` is `you` keeps its level, red or amber, from the two lists as today.
- A hold whose `acts` is `other` is a **note**. It has no level. The plain status says it, under the lines that have a level, and `--json` gives it in `notes`. The status line and the bar do not show it.

The holds that are `other`:
- `shared_reset_waits`, where every device it waits for is another person's. Where one of the person's own devices waits, it is `you`: update that device. (This amends rule 13 of decision 2026-12-16.)
- The repository lines `left_out` and `left_out_of_it`. (This amends the ruling of 6 November.)
- `reset_by_its_maker`, which has no level today.

The shared hold of a removed device (`shared_removed_device_holds`) stays `you` and amber, for seven days, as decision 2026-10-10 §9, property 16, and threat T16 say. A removed device can still read new messages there, and the person can end that now: reset, and type out for each device that is not updated. Its words say both ways out: reset and leave that device out, or wait until it is updated.
*Stated cost:* in the case of #386, the person sees amber for up to seven days.

Every other hold stays `you`, with its level as today.

**Rule 3. A command checks before it asks.** `cordelia shared reset`:
- The listing (the first request, without `keep`) asks for each key that it does not have, and waits once, as other commands wait (`kem::waited_for`).
- It refuses at once, before any question, where one of the person's own devices is not updated. Those are kept without a question.
- The listing gives, for each device it asks about, whether it is updated. At the question of a device that is not updated, the words say so, and say that only out goes on now.
- The check after the yes stays: a key can arrive, or go, between the two.

**Rule 4. The words follow ASD-STE100.** Each line that a person reads at a prompt follows these writing rules: status lines, command output, questions, refusals, and the API's error texts that a command prints.
- One instruction in each sentence. An instruction uses the imperative: "Run `cordelia renew`."
- A sentence has 20 words or fewer. A placeholder or a command counts as one word.
- Use the active voice, and the simple present, simple past and future tenses. A past participle can be an adjective: "is updated".
- Do not use the -ing form of a verb, except in a technical name.
- One word, one meaning. Use everyday words, the glossary of decision 2026-11-11 §2, section 3, and the technical names of section 3.
- Do not leave out words, such as "the" or "a", to make a sentence shorter.
- Do not use semicolons, or "please".

Out of scope this time: the `--help` text from clap, and the node's log.
The words stay in the code that says them, as now: there is no new words module.
*Stated cost:* a machine cannot check voice, tense or meaning, so review checks those. The ASD-STE100 dictionary is licensed, so it is not in the repository. Our glossary is the list that the test checks.

**Rule 5. The scan checks the rules.** The test of decision 2026-11-11 §8, `the_plain_lines_use_no_old_words` (`main.rs`), reads the sources that hold a person's words (`PLAIN_SOURCES`). It gets a second list, `STE_SOURCES`. For each source in it, the test checks:
- every sentence of every string literal against the length limit;
- no semicolons, and no "please";
- none of the old words of the glossary and of section 3.

Each area adds its sources to `STE_SOURCES` when its words are written. When every area is done, a test checks that `STE_SOURCES` is the same as `PLAIN_SOURCES`, and that `PLAIN_SOURCES` names every source that holds a person's words.

**Rule 6. The records stop quoting words.** A record says what is said and when. The words are in the code.
- The assertions that hold the records to the node's words byte for byte go: each `include_str!` of a record with `RECORD.contains`, `says(` or `as_written(`. These are in `shared_cmd.rs`, `msg_cmd.rs`, `person_cmd.rs`, `main.rs`, `cordelia-api/src/sharing/words.rs`, `cordelia-api/src/following/tests.rs`, `cordelia-api/src/repository_status/tests.rs`, and `SWITCH_RECORD.contains` in `cordelia-api/src/shared_anew/tests.rs`.
- The assertions go, not the test functions. The threat model names some of those functions.
- A test of what a command prints stays, and asserts the new text.
- Each record that quoted words gets one line: "The words are now in the code (decision 2026-12-19 (one model), rule 6)."
- CLAUDE.md's engineering rule 5 says so.

The threat model test `how_it_stands` (`threat_model.rs`) compares `notes` too. So a note is bound by the same properties as a hold: decision 2026-10-09 §8, C13, and property 16.

## 3. The words

The glossary of decision 2026-11-11 §2 stands. These are added:

| Do not use at a prompt | Use |
|---|---|
| new key, ML-KEM key, post-quantum key (of a device) | is updated / is not updated |
| key (a device) | device |
| a hold, held (a shared channel) | paused; this device sends nothing there |
| owed, owes | (say what is to be done) |
| refused (by a relay, for want of room) | the relay has no room |

The typed answers stay, as decision 2026-11-11 §3 says. The words of the question are: "Keep <device> in <channel>? Type keep or out." Once, before the first question: "Type out for the rest to leave out this device and every device after it."
Fingerprint words show as decision 2026-11-11 rule 4 says.

**Technical names:** device, device ID, name, label (the command), channel, shared channel, relay, recovery phrase, memory, folder, message, agent, repository, member, list, pull request, node, change, conflict, update, reset, offer.

## 4. `--json`

- Each item of `holds` gets `acts` (`"you"` or `"other"`), `others` (a list of names, empty for `you`) and `command` (a string, or null).
- A note goes in a new array, `notes`, with the same fields.
- `level` stays the gravest level of `holds`.

The holds that rule 2 makes notes leave `holds`. Nothing else changes in the present fields and values. The Omarchy panel reads `level`, `holds` and `summary`, and the Mac app reads `--json` leniently, so the added fields break neither.

## 5. The slices

1. **The model** (#385, #386).
   - `acts`, `others` and `command` on each hold, and `notes`.
   - The API gives what `acts` needs: for each device that `shared_reset_waits` waits for, whether it is one of the person's own; for each repository line, its kind; for each device that the reset's listing asks about, whether it is updated.
   - `reset_by_its_maker` into the model.
   - The reset's order (rule 3).
   - `how_it_stands` with `notes`.
   - Tests: the `acts` of each `what`; a note sets no level and is not on the line; the reset's order.
2. **The words.**
   - First: the record-binding assertions of rule 6 go; the line of rule 6 goes in each record that quoted words; CLAUDE.md rule 5 changes; and the scan of rule 5 gets `STE_SOURCES`, empty.
   - Then four areas, in parallel. Each writes its words in ASD-STE100, updates its tests, and adds its sources to `STE_SOURCES`:
     - the status and the indicator;
     - shared channels and repositories;
     - the person's devices (`renew`, `add-device`, `accept`, `remove-device`, `settle`, `recover`, `phrase`);
     - sync, history, messages, carry, `init`, `start`, `info`, `channels`.
   - Last: the test that `STE_SOURCES` is `PLAIN_SOURCES`, and the threat model's quoted lines and `docs/operations.md` brought in line.

## 6. What does not change

- The names and flags of commands, and the typed answers.
- What each hold means, and when it holds. Only `acts`, the level of a hold that only another person can end, and the words change.
- The present fields of `--json`, and the values of every hold that stays in `holds`.
- The panel and the Mac app. They can read `notes`, `acts` and `command` later. Their own words are theirs.

## 7. The test that holds it

- For each `what`, its `acts`, and that a hold of `other` is a note with no level.
- `shared_reset_waits` for an own device is amber, and for another person's device is a note.
- The reset with a member that is not updated: the device is named at its question, before any yes. Out goes on, and the device is named as left out. Keep stops at once. An own device that is not updated stops the reset before the first question.
- The scan of rule 5, over every source in `STE_SOURCES`.
