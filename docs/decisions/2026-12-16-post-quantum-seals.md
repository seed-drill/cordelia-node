# Decision: post-quantum hybrid seals

**Date**: 2026-12-16
**Status**: Proposed. The owner agreed on 16 December: hybrid seals before secrets (`docs/vision.md`), both before R1. Revised after review the same day, which settled 32 devices, 48 keys, red until `renew`, and rule 8. The owner ruled on question 2 the same day: no new phrase at the switch. Built: slices 1 to 3 of section 5 (the seal and the key; every seal to a device hybrid, the key channel and the relay's rule 8, rules 9, 15 and 16; the switch, rules 10 to 14). Amended on 23 December 2026: where another person's key is asked for, and `accept --channel` asks for none (rules 7 and 9). Amends decision 2026-10-04 §4.1, §4.6, §6; decision 2026-10-10 §3.1, §6.3, §7; decision 2026-10-24 (removal), rule 13; decision 2026-11-06 (joining), rule 1. Rule 11 amended on 24 December 2026 by decision 2026-12-24 (no clean break), rule 8, and built: a node that is refused reads why.
The words are now in the code (decision 2026-12-19 (one model), rule 6).
**Cited as**: "decision 2026-12-16 (post-quantum seals), rule 5".

## 0. Why

Every seal to a device is X25519, from its Ed25519 key, and every pair channel's secret is X25519 of two public keys. Whoever keeps a copy (a relay's store, a recording) can open them once a quantum computer exists: harvest now, decrypt later. An opened person secret opens every channel derived from it.

## 1. Where a secret goes to a device's key

| What | Where | A harvest opens |
|---|---|---|
| A change entry seals the new person secret to each listed device | `change_entry.rs: build`, `open_sealed`; `change.rs: Prepared::sign_at`; `person.rs: first_entry` | That generation's person secret: every channel of the person's, and in `shared/` every shared channel's card |
| A recovery: the same, to one machine | `change.rs: prepare_recovery` | The person secret from then on |
| A hand-over: the secret and the statement key, clear in the pair channel | `adding.rs: add_device`, `hand_over_written` | The person secret; the statement key, so every statement after |
| A share (by `share`, and for a list): a card, clear in the share pair channel | `sharing.rs: make_share`; `shared.rs: judge_share` | The shared channel's seed: its messages |
| An offer (a reset) seals the new seed to each key that stays | `shared.rs` (crypto): `Offer::make`, `Offer::open` | The new channel |
| Pairwise derivation | `derive.rs: pair_secret`, `share_pair_secret`, `pair_secret_from` | Both pair channels' secrets, from two public keys: the hand-overs and shares |

Nothing else: the rest derives from the person secret or the phrase by HKDF alone. `ecies_encrypt` is called only by tests.

## 2. The rules

### The seal

**Rule 1. Every seal to a device is hybrid: X25519 and ML-KEM-768.** A fresh X25519 key and an ML-KEM encapsulation give two secrets, combined by HKDF-SHA256, salt empty: key material the ML-KEM secret, then the X25519 one (as `X25519MLKEM768` in TLS); info `cordelia v2 hybrid seal`, the purpose's length (2 bytes) and purpose (rule 2), then the transcript: the ephemeral X25519 key, the device's X25519 key, the ML-KEM ciphertext (1,088) and the device's ML-KEM key (1,184). The output keys AES-256-GCM, unchanged; the envelope adds 1,148 bytes. It stays shut while either half holds. An X25519 secret anyone can work out is refused, as in `ecies.rs`.

**Rule 2. Each seal names its purpose.** As today: `cordelia v2 change secret`, the number and the phrase's key; `cordelia v2 anew seal`, the old and new IDs. New: `cordelia v2 hand-over seal` with the adder's and new device's keys; `cordelia v2 share seal` with the sharer's and taker's keys and the channel's ID.

**Rule 3. The crate is `ml-kem` (RustCrypto) 0.3,** pinned at 0.3.8 with `zeroize` and `hazmat`: it makes a key from a seed (rule 5) and takes given randomness, which the seal draws from ring, as the X25519 half does. Registry, 16 December: 0.3.8, 23.6 million downloads, Apache-2.0 OR MIT; never independently audited. So X25519 holds if it fails, FIPS 203's vectors run, and aws-lc-rs must agree. Not aws-lc-rs (in the build through rustls): random keys only, no given randomness. Not X-Wing: its combiner leaves out ML-KEM's ciphertext and key.

**Rule 4. Nothing is sealed with X25519 alone after the switch.** `ecies_encrypt` and `ecies_encrypt_for` leave the running code; the opener stays for rule 14 alone.

### The keys

**Rule 5. A device's ML-KEM-768 key pair is derived, not stored:** 64 bytes of HKDF-SHA256 of the seed in `identity.key` under `cordelia v2 kem seed`, d then z (FIPS 203's seed form). From the seed, never from the Ed25519 scalar, which a quantum computer gets from the public key.

**Rule 6. It travels signed.** Its value is a form byte, 1, naming ML-KEM-768, then the key. The device signs `cordelia v2 kem key`, its Ed25519 key and that value. A bad signature, another form, or a key that fails FIPS 203's check: no key. A person still copies and checks only the short key.

**Rule 7. Where it is published.** **In the device's key channel**, whose secret is HKDF-SHA256 of its public key under `cordelia v2 key channel`: one entry, `kem`, written at its first start on this version at each of its relays, and proved as its own channels are. A device not yet added, and other people's, read it there with a pull that keeps only that key's entries, as `Leave::pair` keeps only the typed key's. Enough: the handshake needs an exact version (`handshake.rs`), so version 2 never meets a relay without rule 8. **In the personal channel**, as `kem/<key>`, for the person's own devices; one of them whose `kem/` entry is missing there (it stopped before it wrote it) is read in its key channel, as another person's is. **Not in `.cordelia/members`:** 48 signed keys are some 80 KB, five times its 16 KiB. **What it tells a stranger** (said here since 23 December 2026): whoever knows a device's key can prove its key channel, and a relay then says whether it holds it. A yes says that the device used that relay, or one that works with it, now or some time ago. It tells no name, no memory and no other channel. **Why it stands:** whoever seals to a device reads its key there first, with no leave from anyone, and a relay cannot tell such a reader from a stranger. A reader's proof counts as use of the channel, as any proof does, so that a device that is off for more than 90 days can still be sealed to while others need its key. That costs a relay one small entry.

**Where it is read** (amended 23 December 2026). Whoever knows a key can work out its key channel's ID, so a read of that channel names the key to the relay that is asked. **Another person's key is asked for only at the relays of a channel that shows it, or of the channel line of a repository's list that names it;** a key typed at `share`, at the relays of the channel that is handed over. The person's own devices, and a key typed at `add-device`, are asked for at each relay of the person's, which carries the person's own channels and sees those keys there. A device pushes its own key at each of its relays, so a member that can use the channel is found at the channel's relays. **The cost:** a device that is at none of them is not found, though another relay has its key. It could not take the channel either, and `share` names the relays and says so. Where this device is itself connected to none of them, `share` says that, and to try again later.

**Rule 8. A relay keeps in a key channel only its key's entries.** The check is in `relay.rs: taken`, which every store goes through (a push, `shown`, a listed relay). An entry of any slot whose channel is its author K's key channel marks the channel: the relay deletes every other author's entry there, with its `relay_head_rooms` rows, recounts the channel's bytes (`held_cost`), and only then counts room; it takes no other author's entry there again. *Amended 23 December:* it goes through the channel so once, as the first entry of the key is stored (`a_key_channel_is_gone_through_once`). So a stranger cannot fill it, bury `kem`, or hold its room with change-shaped entries.

**Rule 9. A device seals nothing to a key with no ML-KEM key, and never falls back.** When a key is typed to seal to it (`add-device`, `share`), it fetches that device's, waits up to a minute, then refuses, and says what that device needs. `accept --channel` seals nothing, so it fetches no key and does not wait (amended 23 December 2026). A change refuses before the phrase, and `shared reset` refuses, naming each such key that stays; a removal's reset leaves it out and names it; a list's key waits a read. Each of the person's devices without one shows amber on the others: `memory: <name> has not updated yet` (`have`, for more than one).

### The switch

**Rule 10. One clean switch** (the owner, 24 November: "no retro compat needed for alpha"): one version seals only hybrid and raises `PROTOCOL_VERSION` to 2. Relays first, then every device, the same day.

**Rule 11. An alpha.23 node is refused at the handshake,** both ways (`IncompatibleVersion`), so it is never handed a hybrid seal; it would refuse one as no change entry (not 32,768 bytes), share or offer. Its person sees `memory offline`, then amber `memory: no relay for <n> minutes`; their updated devices name it (rule 9).

**Rule 12. `cordelia renew` ends the update, for the person's own secret only.** A device is red until it is on a hybrid change: `memory: finish the update: run cordelia renew`. Until then it files no shared channel's card, since its personal channel's secret was sealed with X25519 alone: `shared new`, `accept --channel`, `shared reset`, `shared move` and `subscribe --new` refuse, `Finish the update first: run cordelia renew. Nothing was done.`, and a share or a list's hand waits. It is today's renewal: a new secret, sealed hybrid, and every device copies what it has into the new channels. An old change may list 64 devices, a hybrid one 32: over 32 it refuses, naming them, for the person to remove some. The switch makes no new phrase (the owner's ruling of 16 December: "if we avoid a new phrase it would be good"). Its cost is in section 4: the statement key outlives the switch.

**Rule 13. After the switch, a shared channel is reset once, by the person who made it:** any device of theirs on a hybrid change (so the new card is not filed under the old secret), where the person made the channel or made it anew, and only when every key that stays has a `kem` key. Until then the maker's devices show amber, naming who lacks one; the first time a device of the maker's finds it waiting, it asks for each such key as a command asks (rule 9), so a read made just before such a device wrote its key does not hold the reset back ten minutes. Every other member resets nothing: it moves when a hybrid offer reaches it. A repository's channel gets its new line in `.cordelia/members` by pull request, as after any reset. Where the maker's person has left it, a member may reset it by hand (`cordelia shared reset`), as the status says. A channel that a list kept from before names, with no yes of the person's there, waits for that yes, since the reset would leave out the keys on that list (decision 2026-11-06 (joining), rule 2.8). The cost: two devices of the maker that reset before either reads the other's reset make two offers (the limit of decision 2026-10-24 (removal), rule 25), and a channel whose maker never updates waits for a hand reset. The channels owed a reset are those held, or past a bound, when this version took the database over (schema step 36); a new database owes none. The maker's amber is on the line `Shared:`: `shared: "<name>" is not reset yet: <devices> has not updated` (`have`, for more than one), each device as a sender is named. A member's devices say, with no level, until an offer they may move to is read there: `"<name>" waits for the person who made it to reset it after the update. If they left it, reset it: cordelia shared reset <name>`.

**Rule 14. The old opener goes by layout and the device's own state.** It opens a 92-byte seal only in a change entry of the old layout, and only while the device's own change is of the old layout: never once it is on a hybrid change, and never by a time a maker writes. It makes none, and goes before R1.

### Sizes and limits

**Rule 15. These limits change,** each with its reason in `parameter-rationale.md`:

| | Today | Hybrid |
|---|---|---|
| `SEALED_SECRET_BYTES` | 92 | 1,180: 1,088 more a device |
| A change entry (`CHANGE_ENTRY_BYTES`, `..._DEVICES_PART_BYTES`) | 32 KiB; part 28,672, 26,704 used at 64 devices | 64 KiB, an entry's most; part 61,440, 55,440 used at 32; 64 would need 96,336 |
| `MAX_STATEMENT_DEVICES` and what derives from it | 64 | 64 for the old layout, which a device still reads (`statement.rs` refuses more); 32 for the hybrid (36 fit) |
| `SHARE_VALUE_BYTES` | 407 (content 512) | 1,943 (content 2,048); 1,286 used |
| An anew record (`SHARED_ANEW_CONTENT_BYTES`) | 16 KiB; 8,043 used at 64 keys | 64 KiB; 58,283 used at 48; name and value fit 50 |
| `SHARED_MAX_KEYS`, `SHARED_MAX_LABELS` | 64 | 48: 12.0 MiB of a channel's 16 at a relay; 64 is over |
| `.cordelia/members` | 16 KiB | unchanged: 48 lines |
| A key channel | none | one 2,048-byte entry a device a relay |

The tie `SHARED_MAX_KEYS` = `MAX_COUNTED_DEVICES` is broken (48 and 32), with its test; `SHARED_MAX_LABELS` stays equal to `SHARED_MAX_KEYS`. `Offer::make` refuses above 48 keys.

**Rule 16. The hand-over seals the secret and the statement key in one hybrid seal** (1,212 bytes, for 64 in the clear). The 64 KiB change entry no longer fits in it (a value is at most 60 KiB): it goes beside it, in three entries named by its hash, each of 32 KiB (16 KiB with a change entry of the old layout). The hand-over is at most 22,495 bytes (`MAX_HAND_OVER_BYTES`), with a statement of the old layout of 64 devices, which a device hands over until it renews; 19,359 with one of 32; it was 54,275. At a relay it is an entry of 2 to 32 KiB, by its statement, where it was 64 KiB.

## 3. Not in scope

**Signatures** (Ed25519): a forgery needs the computer at the time; a recording holds nothing to forge. **The transport**, on its own branch (`X25519MLKEM768` in TLS): what it carries is sealed end to end already. **AES-256-GCM:** a quantum computer at best halves a symmetric key's strength; the phrase's 128 bits stay at NIST's first category. **The pair channels' derivation** stays X25519, a meeting place: after rules 1 and 16 nothing secret is in one outside a hybrid seal.

## 4. Threats

- **After the switch,** a copy opens nothing sealed after it: X25519 falls, ML-KEM stands. A pair channel still shows who met, when, and a hand-over's statement.
- **It still opens what was sealed before:** each earlier change entry and hand-over, that generation's person secret and its channels; each earlier share and offer, that channel's seed. So `renew` covers the person secret, and rule 13 every shared and repository channel. History up to the switch stays open to whoever kept a copy; relays drop old channels after 90 days unused.
- **The statement key outlives a renewal** (rule 12, the stated cost): whoever opens an old hand-over can read every later statement's device keys and names, never the secret, memory or messages. A new phrase would close it. It waits for post-quantum signatures, when the phrase changes anyway.
- **A downgrade:** there is no X25519-only seal to fall back to (rules 4, 9, 11). No stranger can fill or bury a key channel (rule 8), and own devices read keys in the personal channel, so no one outside blocks a change. A relay can withhold `kem` as any entry: a denial, never a weaker seal.
- **Not defended:** once Ed25519 can be forged, a forger can sign an ML-KEM key for a device. That needs post-quantum signatures: a later record.

## 5. The slices

Each test fails when its rule is taken out, run so once by hand ("check").

1. **The seal and the key** (nothing on the wire): `hybrid.rs` beside `ecies.rs`; `identity.rs` derives, signs and checks the key; vectors in `docs/reference/encryption-test-vectors.md`. Tests: `a_hybrid_seal_opens_only_with_both_halves` (check: drop either secret); `a_hybrid_seal_is_bound_to_its_transcript_and_purpose` (drop a field); `the_kem_key_comes_from_the_seed` (use the scalar); `aws_lc_rs_and_ml_kem_agree`; `a_kem_key_of_another_signer_or_form_is_no_key` (skip a check). Threat model: row T24, `planned (#<issue>)`.
2. **Every seal hybrid, and the key channel** (a format change, its own branch): the channel's door (as `Leave::pair`), the relay's rule 8, `kem/` in the personal channel, rules 9, 15, 16. Tests: `every_seal_to_a_device_is_hybrid`, four sites (check: one seals the old way); `a_device_seals_nothing_to_a_key_with_no_kem_key` (fall back); `a_relay_keeps_only_its_keys_entries_in_a_key_channel`, after a stranger fills it (keep other authors); `renew_refuses_over_32_devices`; the real-process tests. Threat model: T1 (key channels), T10 (the share sealed), T20 (32), T23 (48).
3. **The switch** (the version bump in its own pull request): rules 10 to 14; the as-built pages; `ecies-envelope-encryption.md` §12.5 points here. Tests: `a_node_of_alpha_23_is_refused_at_the_handshake`, alpha.23 as `CORDELIA_TEST_BINARY_BEFORE` (check: keep version 1); `the_update_is_red_until_renew`; `only_the_maker_resets_a_shared_channel_after_the_switch`: a member left out for want of `kem`, and one shared after the reset, are never asked to reset, and move to the offer (check: let a member reset); `the_maker_waits_for_every_kem_key` (reset with one missing); `the_old_seal_opens_only_on_the_old_layout` (open after a hybrid change). Threat model: T24 `tested`. Built with these besides: `a_node_of_the_version_before_is_refused_both_ways` (the handshake alone); `a_device_with_no_new_key_is_named_until_it_updates` (rule 9's amber); `step_36_notes_each_shared_channel_held`; and, alpha.23 to this build in place, `a_persons_devices_and_a_relay_of_alpha_23_are_updated_in_place` (rules 12 and 14: a device on change 1 opens change 2 of the old layout after the restart, and both are red until `renew`) and `a_shared_channel_of_alpha_23_is_reset_once_by_its_maker` (rule 13, of a channel made anew on alpha.23); `on_an_old_change_no_card_is_filed` (rules 12 and 13: no card filed, and no reset, before `renew`); `a_channel_made_anew_before_the_switch_is_reset_by_whoever_made_it_anew` (rule 13, as built); `a_reset_that_waits_reads_its_keys_at_each_pass_for_an_hour` (rule 13: a key read just before its device wrote it).

## 6. Where the code and a doc disagree (the code wins)

`ecies-envelope-encryption.md`: §4.2 has one label, `cordelia-key-wrap-v1`, where the code binds each seal to its purpose; §4.1 and the v1 note seal a channel's key to inboxes, where the code seals the person secret and new seeds, with no inboxes; §4.6 claims forward secrecy, where the device's key is static and opens every envelope sealed to it. `docs/as-built/messages.md` puts a share in "a pair channel": it is a share pair channel.

Rule 11, as built: the node dialled refuses the version (`IncompatibleVersion`) and closes the connection, in this version and in alpha.23 alike; the node that dialled finds the connection lost before it reads the refusal, and connects nowhere there. It reads a refusal that does come, or an accept of another version, as `IncompatibleVersion` (`handshake.rs: validate_accept`). From `v0.2.0-alpha.30` the node dialled closes only once the refusal has arrived, so the other end reads it (amended 24 December 2026; decision 2026-12-24 (no clean break), rule 8).

Rule 13, as built: **who made it is who made the channel as it is now.** A channel made anew, at a removal or by `shared reset`, is filed as moved to, on the maker's devices too (`shared_anew.rs: make_anew_of`). The person made it where it is filed as made, where this device keeps that it made it anew, or where the offer that made it, read in the channel it was moved from, is by one of the person's own devices (`made_by_the_person`). An offer is in its maker's own slot, which no other key writes, so a channel another person made anew is never taken as the person's. A device resets only at a whole pass that read every channel of its own, once the lists are worked out (`device_entries.rs`), so a second device of the maker's has followed the first's reset by then. **No member is left out for want of `kem` at this reset:** it waits for every key that stays (`the_maker_waits_for_every_kem_key`); only a removal's reset leaves one out (rule 9). The test's member "left out for want of `kem`" is one with no key while the maker waits.

## 7. Settled with the owner

- **Questions 1, 3 and 4** were settled at review: 32 devices per person, 48 keys per shared channel, red until `renew`, and the key channel with rule 8.
- **Question 2, a new phrase at the switch:** no (16 December). The statement key is symmetric, from the phrase (`phrase.rs: statement_key`), and every harvested hand-over holds it. Without a new phrase, later statements (device keys and names) stay open to whoever opens an old hand-over. A new phrase does nothing against forgery, because the phrase's signing key is public as every change entry's author. Both wait for post-quantum signatures, a later record.
