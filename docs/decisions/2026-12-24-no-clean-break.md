# Decision: no clean break

**Date**: 2026-12-24
**Status**: Accepted, and built with this record. The promise holds from `v0.2.0-beta.1` on.
**Cited as**: "decision 2026-12-24 (no clean break), rule 6".
**Amends**: decision 2026-10-24 (removal), rule 26 (a reset that a device cannot read pauses too); decision 2026-10-10 §2.3 and §7 (the same); decision 2026-10-04 §2.3 (what follows an entry's chain); decision 2026-12-16 (post-quantum seals), rule 11 (a node that is refused reads why); decision 2026-11-06 (joining), rule 4.1 (a reset that cannot be read stops the handing over by a list).

**Read this before you change anything that two versions share:** a message on the wire, an entry, a list, a statement, a seal, a slot or a name.

## 0. The promise

**From `v0.2.0-beta.1` on, an upgrade keeps your memory, and never needs every device on the same day.** Relays and devices upgrade in any order. A device that is off for a month comes back and works with those that went ahead.

`v0.2.0-alpha.24` broke with every version before it, and each person had to upgrade everything on one day. That is what this record rules out.

**Security is the one exception** (the owner, 24 December 2026). A serious security fault that only a clean break can close is closed by one. The release then says so plainly: what broke, why, and what each person has to do, and on which day. It is no way round the rules for anything else.

Two things make the promise true:

- **A later version keeps to rules 1 to 5.** They say how to add something without a break.
- **This version meets something newer in a safe way** (rules 6 to 8). It passes over what it need not know. Where it cannot know whether to go on, it stops and says to update.

## 1. The rules for a later version

**Rule 1. A relay gives a peer that speaks today's version only today's forms, answers and reasons.** A device of today cannot read an answer with a new reason in it, so it gets nothing from that relay. A new answer goes only to a peer that asked in a new way, or that says a newer version in its handshake.
- **And the other way round: a later device gives an older relay only what that relay knows.** A relay of today refuses an entry in a new form, or a stream that it does not know. So a later device goes by what the relay says of itself in the handshake, and does without the new thing at a relay that does not say it. Without this, a person's own relay would have to be upgraded before their devices.

**Rule 2. A new kind of thing goes under a new name.** It never goes inside a list, a statement or a record that exists. An older device ignores a name that it does not know. It passes over a whole list with one item that it does not know, and with it everything else that the list says.

**Rule 3. A new form that several devices read is used only once each of them says that it reads it.**
- **Your own devices.** This is how the ML-KEM keys came in: each device publishes its own, and nothing is sealed the new way to a device that has none. A device that is off holds the new form back until it updates, or until you remove it.
- **A shared channel.** The members are other people's devices, and nobody can see which version they run. So a new form is used there only once each member's device has said that it reads it. A later version says so in a slot of its own. An older device refuses that slot and counts it, and says nothing itself. So a device that has said nothing is taken for an older one.
  - *An example:* a channel at three relays. A card holds one or two today, and an older device cannot read a reset that names three. So a later version puts no third relay in a channel before each member's device has said that it reads one.
  - *Its cost:* one member who does not update holds the new form back for everybody in that channel.

**Rule 4. A new device key gets a channel of its own.** An older device reads the first entry of a key channel, and nothing after it.

**Rule 5. A form that exists is never stretched.** A field with a new meaning, a longer record or a value outside its range is a new form, with a new number. An older reader refuses the whole record, or reads it wrongly.
- The two places that may say more are what follows an entry's chain (rule 7), and a new field in a message between nodes, which an older node ignores. A reader of today acts on neither, so a later version may not need one to be read.
- **What a node keeps for itself goes by the same rule,** such as the resets that it could not read (`shared.resets_unread`). The database is the same for both versions, so a person can go from one to the other and back. A value that a later version writes is still read by this one, or it stands under a new name. A field that a version does not know is ignored, and one that is missing counts as if it said nothing. An older version that writes the value again drops the fields that it does not know.
- In a shared channel, a device's `anew/` slot holds one of two things: today's empty record, or a reset. Both have today's size, whatever their form. An older device takes a record there that it cannot read for a reset (rule 6).

## 2. What this version does with something newer

**Rule 6. A reset that a device can see and not read stops its writing in that channel, until its person updates, moves, drops the channel or stays.** A reset tells everybody that somebody may no longer read here. A device that sees one and goes on writing hands its messages to whom the reset left out.
- **What counts:** a record in the signer's own `anew/` slot, of today's size, whose signatures hold and which this version cannot read. Whose it is goes by the test of rule 26 of the removal record: this device's own does not count, nor does one by a device that the person removed. One by another device of the person's does.
- **It pauses as a reset that was read does.** The send and the status say who wrote it, that this version cannot read it, and to update Cordelia on this device. The level is amber. `cordelia shared stay` ends the pause of that one, also where its maker writes it again, and a later one pauses the channel again. Where a reset that was read stands beside it, the pause holds while either asks for it.
- **`cordelia shared move` cannot go by it,** as nothing says where it leads. Nothing is said either of whom it leaves out.
- **It counts as a reset that was read for whom the device lets in.** After one, also where the person stayed, the device hands the channel to nobody new by a repository's list (decision 2026-11-06 (joining), rule 4.1). `cordelia share` and `cordelia accept` say before the yes that it may have left out the device they let in.
- **After the update it is read at once.** The device keeps which records it could not read, and with which version. Once it runs another version, it has those channels read again from their start, in its first passes. The channel stays paused until then, and the reset is then as any other. A reset that is read takes with it each older one by the same maker that could not be read: a relay keeps only the last. A record that turns out to be no reset ends its own pause.
- **Where the update does not change it,** the words say to ask whoever made the reset. The person can also drop the channel or stay.
- **It is bounded:** 48 for each channel, as the resets that are read. The bound ends no pause.

**Rule 7. What follows an entry's chain is passed over.** An entry says its name, its value and the versions that it follows. A later version may say more after that. Before, one more field took the entry its chain, and each edit by a later version left a conflict file on an older device.
- Both signatures cover what follows, and the entry's ID does too. No device compares it, and none copies it: a device that carries another's version seals the name, the value and the chain again in today's form. So the rest is lost there. A later version may say there only what it can do without.
- **There is always room for 861 bytes there, and no more is certain:** that is what is left with the longest name and value and a full chain. A signature of ML-DSA-65 takes 3,309 bytes and does not fit.

**Rule 8. Where a relay and a device speak no version that both know, the device says so, and what to do:** "This relay and this device run versions that do not work together. Update Cordelia on this device." For a relay that does not come with Cordelia it adds "or on the relay". It stands in the relay's line in `cordelia peers`, and in the status, amber, at once.
- **In the status line it comes first only where no relay is connected.** Beside a relay that is, everything still syncs, and it can last for good. So it comes last there, and hides nothing.
- Nothing in the refusal says which of the two is older, and the words do not guess.
- **A node that refuses a handshake closes the connection once the refusal has arrived.** Before, it closed at once, and the other end read "connection lost". It waits until the other end has the refusal or closes, and at most for the handshake's own 10 seconds. All that time the connection counts in the limits for each address, for each subnet and for the node. So a stranger who never acknowledges gains nothing over one who never speaks.
- No byte of the handshake changes. The words show beside a relay of `v0.2.0-alpha.30` or later. An earlier relay closes at once, and its line then says that the connection was lost.

## 3. What an older device does with something newer

"Older" is this version, and "newer" is something that no version writes today.

| Something newer | What the older device or relay does |
|---|---|
| A protocol byte that it does not know | Refuses that stream. The connection goes on |
| A field in a message, or a role in a handshake | Ignores it. A handshake may name 8 roles, in 1,024 bytes |
| An answer or a reason that it does not know | Cannot read the whole answer, and takes nothing from it (rule 1) |
| An entry on the wire in another form | A relay answers that it is not signed. A device refuses the whole page that it came in |
| A new kind of value in a memory file | Keeps the entry, and the file keeps its old text, until somebody edits the file there. That text then goes over the newer value, and nothing is said of a conflict. So a later version uses a new kind of value for a file only once each of the person's devices reads it (rule 3) |
| More after an entry's chain | Takes the entry, and passes over the rest (rule 7) |
| A name in the personal channel that it does not know | Ignores it (rule 2) |
| A device's list with an item or a form that it does not know | Passes over the whole list, and says nothing (rule 2) |
| A new device's records in another form | Does not count that device as added |
| What a device being added is handed, in another form | Refuses it, and the device is not added |
| A share in another form | Does not see a share |
| A reset in another form | Pauses the channel, and says to update (rule 6) |
| A slot in a shared channel that it does not know | Refuses the entry, and counts it |
| A message in another form, or with a flag that it does not know | Does not show it. `cordelia msg log` counts it |
| A line in a repository's `.cordelia/members` that it does not know | Refuses the whole list, and keeps to the last one that it read. It skips a line that starts with `#` |
| A name kept for a later use, such as `:secrets` | Counts it as a name that it cannot show |
| A section in `config.toml` | Ignores it |
| A database that a later version changed | Changes nothing in it, and says so. It syncs nothing |
| A command of another version than the node's | The command changes nothing, and says to restart the node |

## 4. Going back to an earlier version

A later version may change the database, and an earlier one then refuses it. So a person can go back in one of two ways:

- **With a copy of `~/.cordelia` made before the upgrade.** The device returns to that moment. The settings made since, the local history since, and what was not sent yet are lost. The memory files stay as they are. What the relays hold comes back from them.
- **Without a copy.** The device starts afresh, with a new key, and must be added again. The memory files stay.

Today the person makes that copy by hand. A later version that changes the database keeps one itself for 7 days, of the database alone (decision 2026-12-24 (a copy before a step)).

## 5. What it costs

- **Rules 1 to 5.** A later version carries the old way beside the new one, for as long as the promise lasts. A new form waits for the slowest device of each person.
- **Rule 6.** A device that is not updated writes nothing in such a channel until its person acts. Any key that holds the channel can write such a record, as it can write a reset (decision 2026-10-24 (removal), rule 26). The person can say to stay.
- **Rule 6, its limits.**
  - A record of another size does not count, as empty records of an earlier size stand in old channels.
  - Where no relay hands the record any more after the update, the pause lasts until the person moves, drops the channel, resets it or stays.
  - While a reset that was read pauses a channel, the device hides the messages of each device that it left out. Here it does not know which those are. So it still shows the messages of all of them.
  - A person who stayed after a reset, and then goes back to a version that cannot read it, is paused once more and says so again.
- **Rule 7.** What a later version says after the chain is lost where an older device carries the entry on.
- **Rule 8.** A refused connection holds its place for longer than before: for one round trip as a rule, and for 10 seconds at most. The words can stay for up to 15 minutes after the relay was updated: that is the longest wait between two tries at a relay.

## 6. Turned down

- **A new field in the handshake that says which end is older.** The words of rule 8 do without it, and nothing on the wire changes.
- **To pause for any record that cannot be read, of any size.** Channels made before `v0.2.0-alpha.24` hold empty records of an earlier size, and each would pause for nothing.
- **To stop the whole device for one shared channel that it cannot read.** The other channels are not touched by it.

## 7. Tests

Each uses a form that no version writes.

- Rule 6, `crates/cordelia-api/src/shared_anew/tests/unread_resets.rs`: `a_reset_that_this_version_cannot_read_pauses_the_channel`, `what_is_no_reset_of_another_device_pauses_nothing`, `an_unread_reset_by_another_device_of_yours_pauses_too`, `an_unread_reset_that_the_room_refuses_pauses_too`, `a_stay_ends_the_pause_of_that_unread_reset_alone`, `an_unread_reset_beside_one_that_was_read_is_said_and_holds_the_pause`, `an_unread_reset_gives_no_move_and_goes_with_a_drop`, `the_unread_resets_kept_are_bounded_and_the_bound_ends_no_pause`, `a_removals_reset_keeps_none_that_an_unread_reset_can_have_left_out`, `a_reset_by_hand_says_that_another_could_not_be_read`, `after_an_update_the_reset_is_read_again_at_once_and_is_as_any_other`, `after_an_update_that_does_not_read_it_the_words_say_to_update`, `one_that_this_version_cannot_read_is_enough_to_say_to_update`, `a_reset_that_its_maker_wrote_again_is_one`, `only_what_says_so_ends_the_pause_of_an_unread_reset`, `a_share_and_an_accept_say_that_an_unread_reset_may_have_left_the_device_out`, `what_was_noted_goes_when_the_channel_is_forgotten` and `what_was_noted_goes_when_the_device_leaves_its_person`; and `a_device_that_an_unread_reset_can_have_left_out_is_said_to_be_left_out` (`by_itself.rs`).
- Rule 6 and a repository's list: `a_list_hands_no_channel_on_after_a_reset_that_cannot_be_read` (`members_read/tests.rs`) and `a_reset_that_cannot_be_read_says_to_update` (`repository_status/tests.rs`).
- Rule 5, what a node keeps for itself: `what_another_version_keeps_of_an_unread_reset_is_read` (`unread_resets.rs`).
- Rule 6 with real processes, `shared_e2e.rs`: `a_reset_in_a_later_form_pauses_the_channel_until_the_person_stays` and `a_reset_that_the_version_before_could_not_read_is_read_soon_after_an_update`.
- Rule 7: `an_entry_whose_chain_cannot_be_read_lacks_what_it_should_say` and `an_entry_that_lacks_what_it_should_say_follows_nothing` (`entry.rs`), and `an_edit_that_says_more_after_its_chain_leaves_no_conflict_file` (`claude.rs`).
- Rule 8, the words: `a_relay_of_another_version_is_listed_with_what_to_do` (`p2p.rs`), `a_relay_of_another_version_is_amber_at_once_and_says_to_update` and `a_relay_of_another_version_hides_no_other_line_while_a_relay_is_connected` (`indicator.rs`), and with a real device `a_relay_of_a_later_version_is_said_in_the_status_and_in_its_line` (`devices_e2e.rs`).
- Rule 8, the refusal arrives: `a_node_that_is_refused_reads_why` (`connection.rs`), and beside alpha.23 `a_node_of_alpha_23_is_refused_at_the_handshake` (`devices_e2e.rs`). It costs no more than silence: `a_refused_handshake_holds_a_place_no_longer_than_one_that_never_speaks` (`relay_entries_e2e.rs`).
