# Decision: no clean break

**Date**: 2026-12-24
**Status**: Accepted, and built with this record. The promise holds from `v0.2.0-beta.1` on. Rule 9 amended by decision 2026-12-25 (full disk), and built.
**Cited as**: "decision 2026-12-24 (no clean break), rule 6".
**Amends**: decision 2026-10-24 (removal), rule 26 (a reset that a device cannot read pauses too); decision 2026-10-10 §2.3 and §7 (the same); decision 2026-10-04 §2.3 (what follows an entry's chain); decision 2026-12-16 (post-quantum seals), rule 11 (a node that is refused reads why); decision 2026-11-06 (joining), rule 4.1 (a reset that cannot be read stops the handing over by a list); decision 2026-10-04 §4.2 and decision 2026-10-10 §8.4 (what a device sends that has not dealt with a change).

**Read this before you change anything that two versions share:** a message on the wire, an entry, a list, a statement, a seal, a slot or a name.

## 0. The promise

**From `v0.2.0-beta.1` on, an upgrade keeps your memory, and never needs every device on the same day.** Relays and devices upgrade in any order. A device that is off for a month comes back and works with those that went ahead.

`v0.2.0-alpha.24` broke with every version before it, and each person had to upgrade everything on one day. That is what this record rules out.

**Security is the one exception** (the owner, 24 December 2026). A serious security fault that only a clean break can close is closed by one. The release then says so plainly: what broke, why, and what each person has to do, and on which day. It is no way round the rules for anything else.

Two things make the promise true:

- **A later version keeps to rules 1 to 5.** They say how to add something without a break.
- **This version meets something newer in a safe way** (rules 6 to 9). It passes over what it need not know. Where it cannot know whether to go on, it stops and says to update.

## 1. The rules for a later version

**Rule 1. A relay gives a peer that speaks today's version only today's forms, answers and reasons.** A device of today cannot read an answer with a new reason in it, so it gets nothing from that relay. A new answer goes only to a peer that asked in a new way, or that says a newer version in its handshake.
- **And the other way round: a later device gives an older relay only what that relay knows.** A relay of today refuses an entry in a new form, or a stream that it does not know. So a later device goes by what the relay says of itself in the handshake, and does without the new thing at a relay that does not say it. Without this, a person's own relay would have to be upgraded before their devices.

**Rule 2. A new kind of thing goes under a new name.** It never goes inside a list, a statement or a record that exists. An older device ignores a name that it does not know. It passes over a whole list with one item that it does not know, and with it everything else that the list says.

**Rule 3. A new form that several devices read is used only once each of them says that it reads it.**
- **Your own devices.** This is how the ML-KEM keys came in: each device publishes its own, and nothing is sealed the new way to a device that has none. A device that is off holds the new form back until it updates, or until you remove it. **Above all, this goes for a change to the devices themselves.** An older device that is given one in a new form stops altogether (rule 9), so a later version makes none before each device has said that it reads it.
- **A shared channel.** The members are other people's devices, and nobody can see which version they run. So a new form is used there only once each member's device has said that it reads it. A later version says so in a slot of its own. An older device refuses that slot and counts it, and says nothing itself. So a device that has said nothing is taken for an older one.
  - *An example:* a channel at three relays. A card holds one or two today, and an older device cannot read a reset that names three. So a later version puts no third relay in a channel before each member's device has said that it reads one.
  - *Its cost:* one member who does not update holds the new form back for everybody in that channel.

**Rule 4. A new device key gets a channel of its own.** An older device reads the first entry of a key channel, and nothing after it.

**Rule 5. A form that exists is never stretched.** A field with a new meaning, a longer record or a value outside its range is a new form, with a new number. An older reader refuses the whole record, or reads it wrongly.
- The two places that may say more are what follows an entry's chain (rule 7), and a new field in a message between nodes, which an older node ignores. A reader of today acts on neither, so a later version may not need one to be read.
- **What a node keeps for itself goes by the same rule,** such as the resets that it could not read (`shared.resets_unread`). The database is the same for both versions, so a person can go from one to the other and back. A value that a later version writes is still read by this one, or it stands under a new name. A field that a version does not know is ignored, and one that is missing counts as if it said nothing. An older version that writes the value again drops the fields that it does not know.
- In a shared channel, a device's `anew/` slot holds one of two things: today's empty record, or a reset. Both have today's size, whatever their form. An older device takes a record there that it cannot read for a reset (rule 6).
- **A change to the person's devices keeps a size that an entry may have today:** 65,536 bytes of content at most. An entry above that is no entry to an older relay or device. A device that is handed one does not know that a change was made, and goes on (rule 9).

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

**Rule 9. A device that a relay answered with a change to its person's devices, and that has not dealt with it, sends nothing anywhere until it has.** Such a change can be a removal. A device that goes on sending hands its memory and its messages to the device that was removed. Before, a device could go on sending in places.
- **It is so for a change that this version cannot read, and for one that it read and could not apply,** as on a full disk. It holds for the device's own channels and for shared ones. The device takes nothing in either meanwhile.
- **A device whose store takes no write sends nothing, since it could not write down a removal either.** So a node tries one write at its first pass after a start, of the size of a change. Where that fails it sends nothing, says so in red, and tries again in each pass. Where the disk fills later, the device learns so as it is answered with a change. It holds that change, gives it to every relay that it reaches, and writes it down as soon as the store takes it (decision 2026-12-25 (full disk)).
- **What a folder writes meanwhile is kept, and goes afterwards** in the channels of the change that the device then follows, from the next pass on. A message that waits in a shared channel goes too, where that channel stays as it was.
- **A message is refused meanwhile, between your own agents and in a shared channel alike,** with the reason and the next step. A change carries no message over (decision 2026-10-09 §9.1), so one that waited would be lost after the command said "Sent". One that was sent before the change came, and did not go yet, is lost as at any change.
- **Only a change of the person's own counts:** the entry is signed with the key that only the recovery phrase gives. So nobody else can stop a device by one.
- **An older change stops nothing, however often a relay gives it.** The lineage of an entry is in the clear and signed. Where it says that the change which the device follows was made after the one given, there is nothing to deal with.
- **It ends in one of three ways.** The device is updated and reads the change. The device can apply it. Or another device of the person's makes a change after it, in a form that this one reads. No other answer of a relay ends it.
- **It outlives a restart.** The change itself is kept. Of a line of changes, each made after the one before, the last is kept, as dealing with it deals with the others. At most 8 that were made apart are kept. A device that was removed, or is in no list, keeps it too. So a device that starts while that relay is out of reach still sends nothing. After an update the device reads the kept change first, before it sends anything, and needs no relay to give it again.
- **The status says so, in red:** "memory sync stopped: this version cannot read a change to your devices. Update Cordelia on this device. If that does not change this, run cordelia devices." That command says more: to install the version that the person's other devices run.
- **Where no version reads the change,** as after a fault in one, the way out is a new recovery phrase: `cordelia phrase` on one device, and the others added there. The words say so. Where what the device kept does not read, the status is red too, with the reason, and the way out is the same.

## 3. What an older device does with something newer

"Older" is this version, and "newer" is something that no version writes today.

| Something newer | What the older device or relay does |
|---|---|
| A protocol byte that it does not know | Refuses that stream. The connection goes on |
| A field in a message, or a role in a handshake | Ignores it. A handshake may name 8 roles, in 1,024 bytes |
| An answer or a reason that it does not know | Cannot read the whole answer, and takes nothing from it (rule 1) |
| An entry on the wire in another form | A relay answers that it is not signed. A device refuses the whole page that it came in |
| A new kind of value in a memory file | Keeps the entry, and the file keeps its old text, until somebody edits the file there. The status is amber and says to update, and `cordelia sync status` names the file. An edit there goes over the newer value, and nothing is said of a conflict. So a later version uses a new kind of value for a file only once each of the person's devices reads it (rule 3) |
| A content in an entry of today's form that does not open under today's key | Takes it for an entry that no version writes, and tells the person that somebody else may use the device that signed it (decision 2026-10-04 §2.3). So a later version never writes one: another key or cipher is another form (rule 5) |
| An entry in a name's channel at a revision above the band of the change | Refuses it, and tells the person the same. So a later version never writes one: revisions keep the rule of decision 2026-10-04 §2.3 |
| More after an entry's chain | Takes the entry, and passes over the rest (rule 7) |
| A name in the personal channel that it does not know | Ignores it (rule 2) |
| A device's list with an item or a form that it does not know | Passes over the whole list, and says nothing (rule 2) |
| A change to the person's devices in another form | Sends nothing anywhere, in red, and says to update (rule 9) |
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

- **With the copy of the database that the node made before the upgrade changed it,** which it keeps for 7 days (decision 2026-12-24 (a copy before a step)), or with a copy of `~/.cordelia` that the person made. The device returns to that moment. The settings made since, the local history since, and what was not sent yet are lost. The memory files stay as they are. What the relays hold comes back from them.
- **Without a copy.** The device starts afresh, with a new key, and must be added again. The memory files stay.

The versions up to `v0.2.0-beta.1` make no copy: there the person makes it by hand.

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

- **Rule 9.** A device that is not updated stops altogether once a newer device changes the person's devices in a new form. By rule 3 a later version does not do that before each device says that it reads it. This rule is for where it happens all the same.
- **Rule 9, its limits.** A relay that hides the change stops nothing, and no device can tell. The relays are asked at once, so what one takes before another has answered has gone. A change that `cordelia accept` is handed, and that the store cannot take, holds the device only once a relay shows it. A change that came while the store took no write is forgotten where the node stops before there is room. The device then asks its relays again, for 30 seconds at most. Each relay that it reached has the change by then, as the device gave it to them (decision 2026-12-25 (full disk)). Where none of those answers and another relay does, the device sends there, as one that was off when the change came.
- **Rule 9, on a full disk.** A device that nothing was handed stops too, once its node was started again on a disk with no room. Where not one write succeeds, the database does not open and the node does not start: nothing is sent, and the status says that the node stopped.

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
- Rule 9, `crates/cordelia-api/src/undealt.rs`: `a_change_that_cannot_be_read_waits_until_a_later_one_is_followed`, `what_anybody_else_writes_stops_nothing`, `what_was_not_dealt_with_is_kept_until_it_is`, `of_a_line_of_changes_the_last_is_kept` and `whether_the_store_takes_a_write_is_tried_and_leaves_nothing`. With real relays, `device_entries_e2e.rs`: `a_change_that_cannot_be_read_stops_every_send`, `after_an_update_the_change_is_read_before_anything_is_sent`, `a_change_that_could_not_be_applied_stops_every_send`, `an_older_change_given_again_stops_nothing`, `nothing_is_sent_once_the_answer_is_there`, `what_a_change_held_goes_at_the_next_pass_of_the_timer`, `what_is_held_in_the_middle_of_a_pass_goes_at_the_next`, `a_change_that_the_store_could_not_keep_is_written_down_later`, `a_device_whose_store_takes_no_write_sends_nothing`, `what_was_kept_and_does_not_read_is_said_and_stops_every_send`, `a_message_is_refused_while_a_change_waits`, `a_stopped_device_keeps_the_change_that_waits`, `a_new_phrase_ends_the_wait_for_a_change_that_no_version_reads`, `an_open_push_is_reset_as_a_change_comes_to_wait` and `a_shared_push_picked_before_a_change_came_is_not_sent`.
- Rule 7: `an_entry_whose_chain_cannot_be_read_lacks_what_it_should_say` and `an_entry_that_lacks_what_it_should_say_follows_nothing` (`entry.rs`), and `an_edit_that_says_more_after_its_chain_leaves_no_conflict_file` (`claude.rs`).
- Rule 8, the words: `a_relay_of_another_version_is_listed_with_what_to_do` (`p2p.rs`), `a_relay_of_another_version_is_amber_at_once_and_says_to_update` and `a_relay_of_another_version_hides_no_other_line_while_a_relay_is_connected` (`indicator.rs`), and with a real device `a_relay_of_a_later_version_is_said_in_the_status_and_in_its_line` (`devices_e2e.rs`).
- Rule 8, the refusal arrives: `a_node_that_is_refused_reads_why` (`connection.rs`), and beside alpha.23 `a_node_of_alpha_23_is_refused_at_the_handshake` (`devices_e2e.rs`). It costs no more than silence: `a_refused_handshake_holds_a_place_no_longer_than_one_that_never_speaks` (`relay_entries_e2e.rs`).
