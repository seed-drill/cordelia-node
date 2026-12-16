# Decision: post-quantum hybrid seals

**Date**: 2026-12-16
**Status**: Proposed. The owner agreed on 16 December: hybrid seals come before secrets (`docs/vision.md`), and both before R1. Not built: section 5 builds it. Amends decision 2026-10-04 §4.1, §4.6 and §6; decision 2026-10-10 §3.1, §6.3 and §7; decision 2026-10-24 (removal), rule 13; decision 2026-11-06 (joining), rule 1.
**Cited as**: "decision 2026-12-16 (post-quantum seals), rule 5".

## 0. Why

Every seal to a device is X25519, from the device's Ed25519 key, and every pair channel's secret is X25519 of two public keys. Whoever keeps a copy (a relay's store, a recording) can open them once a quantum computer exists: harvest now, decrypt later. An opened person secret opens every channel derived from it.

## 1. Where a secret goes to a device's key

| What | Where | What a harvest opens |
|---|---|---|
| A change entry seals the new person secret to each listed device | `change_entry.rs: build`, `open_sealed`; made by `change.rs: Prepared::sign_at` and `person.rs: first_entry` | That generation's person secret, so every channel of the person's; its personal channel's `shared/` lists hold every shared channel's card |
| A recovery seals it to the one machine | `change.rs: prepare_recovery`, then `build` | The person secret from then on |
| A hand-over: the secret and the statement key, in the clear in the pair channel | `adding.rs: add_device`, `hand_over_written` | The person secret, and the statement key: every statement, later ones too |
| A share (by `share`, and for a repository's list): a card in the clear in the share pair channel | `sharing.rs: make_share`; `shared.rs: judge_share` | The shared channel's seed: all its messages |
| An offer (a reset) seals the new seed to each key that stays | `shared.rs` (crypto): `Offer::make`, `Offer::open` | The new channel |
| Pairwise derivation | `derive.rs: pair_secret`, `share_pair_secret`, `pair_secret_from` | Both pair channels' secrets, from two public keys alone: the hand-overs and shares above |

Nothing else: the rest derives from the person secret or the phrase by HKDF alone. `ecies_encrypt` is called only by tests.

## 2. The rules

### The seal

**Rule 1. Every seal to a device is hybrid: X25519 and ML-KEM-768.** A fresh X25519 key and an ML-KEM encapsulation give two secrets, combined by HKDF-SHA256, salt empty: key material the ML-KEM secret then the X25519 secret (as `X25519MLKEM768` orders them in TLS); info `cordelia v2 hybrid seal`, the purpose's length (2 bytes) and the purpose (rule 2), then the transcript: the ephemeral X25519 key (32), the device's X25519 key (32), the ML-KEM ciphertext (1,088) and the device's ML-KEM key (1,184). The output keys AES-256-GCM, unchanged, random nonce. The envelope adds 1,148 bytes to the text. It stays shut while either half holds. An X25519 secret anyone can work out is refused, as in `ecies.rs`.

**Rule 2. Each seal names its purpose.** As today: `cordelia v2 change secret`, the number and the phrase's key (`change_entry.rs: bound_to`); `cordelia v2 anew seal`, the old and new IDs (`shared.rs: seal_info`). New: `cordelia v2 hand-over seal` with the adder's and the new device's keys; `cordelia v2 share seal` with the sharer's and taker's keys and the channel's ID.

**Rule 3. The crate is `ml-kem` (RustCrypto) 0.3,** features `zeroize` and `getrandom`. It makes a key from a 64-byte seed, so no key file is added (rule 5), and takes given randomness, for vectors. Pure Rust. The registry, 16 December: 0.3.8 of 12 December, 23.6 million downloads, Apache-2.0 OR MIT, Rust 1.89. Its README says it was never independently audited; 0.3.5 and 0.3.7 fixed timing on small cores. So: X25519 holds if it fails, FIPS 203's vectors run, and aws-lc-rs must agree. Not aws-lc-rs (in the build through rustls; ISC AND (Apache-2.0 OR ISC)): it makes keys only at random, keeps them expanded (2,400 bytes), and takes no given randomness. Not X-Wing: its combiner leaves out ML-KEM's ciphertext and key.

**Rule 4. Nothing is sealed with X25519 alone after the switch.** `ecies_encrypt` and `ecies_encrypt_for` leave the running code; the opener stays for rule 12 alone.

### The keys

**Rule 5. A device's ML-KEM-768 key pair is derived, not stored:** 64 bytes of HKDF-SHA256 of the seed in `identity.key` under `cordelia v2 kem seed`, d then z (FIPS 203's seed form). From the seed, never from the Ed25519 scalar, which a quantum computer gets from the public key. It changes only with the device's key.

**Rule 6. It travels signed.** The device signs `cordelia v2 kem key`, its Ed25519 key and its ML-KEM key. A key whose signature fails, or that fails FIPS 203's check, is no key. A person still copies and checks only the short key.

**Rule 7. It is published in the device's key channel,** whose secret is HKDF-SHA256 of the device's public key under `cordelia v2 key channel`: one entry, `kem`, revision 1, written at its first start on this version (before `phrase` or `accept`) at each of its relays, and proved as its own channels are. Whoever knows the short key reads it where the two meet today, takes only the entry that key signed, and keeps it: one place for own devices, members and anyone. **Not `.cordelia/members`:** 48 signed keys are some 80 KB in base64, five times its 16 KiB, unreviewable in a pull request. **Not the personal channel:** another person cannot read it. A device that follows no phrase publishes this and nothing else.

**Rule 8. A device seals nothing to a key with no ML-KEM key, and never falls back.** When a key is typed (`add-device`, `share`, `accept --channel`), it fetches that key's, waits up to a minute, then refuses: `<device> has no new key at your relays yet: update and start it, then try again. Nothing was done.` A change refuses before the phrase, naming each device that stays and has none; a reset leaves such a key out and names it; a list's key waits for the next read. The person's other devices show amber for each of theirs with none: `<name> has not updated yet`.

### The switch

**Rule 9. One clean switch** (the owner, 24 November: "no retro compat needed for alpha"). One version seals only hybrid and raises `PROTOCOL_VERSION` to 2. Relays first, then every device, the same day.

**Rule 10. An alpha.23 node is refused at the handshake,** both ways (`IncompatibleVersion`), and never handed a hybrid seal; one would be refused as no change entry (not 32,768 bytes), share or offer. Its person sees `memory offline`, then amber `memory: no relay for <n> minutes`; their updated devices name it (rule 8).

**Rule 11. The update ends with `cordelia renew`.** A device is red until it is on a change of the new layout: `memory: finish the update: run cordelia renew`. It is today's renewal: a new secret, sealed hybrid to each listed device, and every device copies what it has into the new channels. This one also resets every shared channel in the same act, as a removal does (decision 2026-10-24 (removal), rules 23 to 25); a repository's channel prints its new line for a pull request (decision 2026-11-06 (joining), §5).

**Rule 12. Until then,** a device stays on the change it had and shows it, and opens an X25519 seal only to apply a change made before the switch. It makes none. That reader goes before R1.

### Sizes and limits

**Rule 13. These limits change,** each with its reason in `parameter-rationale.md`:

| | Today | Hybrid |
|---|---|---|
| A sealed secret (`SEALED_SECRET_BYTES`) | 92 | 1,180: 1,088 more a device |
| A change entry (`CHANGE_ENTRY_BYTES`; `..._DEVICES_PART_BYTES`) | 32 KiB; part 28,672, 26,704 used at 64 devices | 64 KiB, an entry's most; part 61,440, 55,440 used at 32. 64 devices need 96,336 |
| `MAX_STATEMENT_DEVICES`, and what derives from it | 64 | 32 (36 fit) |
| A share (`SHARE_VALUE_BYTES`) | 512 | 2,048 (1,286 used) |
| An anew record (`SHARED_ANEW_CONTENT_BYTES`) | 16 KiB; 8,043 used at 64 keys | 64 KiB; 58,283 used at 48. A value and its name are at most 61,440: 50 fit |
| `SHARED_MAX_KEYS` (a channel, a list) | 64 | 48: at 263,168 bytes a key, 12.0 MiB of a channel's 16 at a relay; 64 is over |
| `.cordelia/members` | 16 KiB | unchanged: 48 lines |
| A key channel | none | one entry of 2,048 bytes a device, at each relay |

**Rule 14. The hand-over seals the secret and the statement key in one hybrid seal** (1,212 bytes, for 64 in the clear). The 64 KiB change entry no longer fits in it (a value is at most 60 KiB): it goes beside it, in three 32 KiB entries named by its hash. The hand-over is 19,359 bytes at its bound, for 54,275.

## 3. Not in scope

- **Signatures** (Ed25519): a forgery needs the computer at the time; a recording holds nothing to forge.
- **The transport**, on its own branch (`X25519MLKEM768` in TLS): what it carries is already sealed end to end.
- **AES-256-GCM:** a quantum computer at best halves a symmetric key's strength. The phrase's 128 bits stay at AES-128's level, NIST's first category.
- **The pair channels' derivation** stays X25519, a meeting place: after rules 1 and 14 nothing secret is in one outside a hybrid seal.

## 4. Threats

- **After the switch,** a recorded copy opens nothing sealed after it: X25519 falls, ML-KEM stands. A pair channel still shows who met, when, and a hand-over's statement.
- **It still opens what was sealed before:** each earlier change entry and hand-over gives that generation's person secret, and so its channels; each earlier share and offer, that channel's seed. So the renewal must cover the person secret, every shared channel and every repository channel (rule 11). The history up to the switch stays open to whoever kept a copy; relays drop old channels after 90 days unused.
- **The statement key comes from the phrase and outlives a renewal.** An old hand-over opened later gives it, and so every later statement's devices and names. Not the secret.
- **A downgrade:** there is no X25519-only seal to fall back to (rules 4, 8, 10). A relay that withholds a `kem` entry, or a stranger who fills a key channel first, can deny a seal, not weaken one.
- **Not defended:** once Ed25519 can be forged, a forger can sign an ML-KEM key for a device. That needs post-quantum signatures: a later record.

## 5. The slices

Each test fails when its rule is taken out, run so once by hand ("check": the mutation).

1. **The seal and the key** (nothing on the wire): `hybrid.rs` beside `ecies.rs`; `identity.rs` derives, signs and checks the key; vectors in `docs/reference/encryption-test-vectors.md`. Tests: `a_hybrid_seal_opens_only_with_both_halves` (check: drop either secret from the key material); `a_hybrid_seal_is_bound_to_its_transcript_and_purpose` (check: drop a field of the info); `the_kem_key_comes_from_the_seed` (check: derive from the scalar); `aws_lc_rs_and_ml_kem_agree`; `a_kem_key_signed_by_another_key_or_label_is_no_key` (check: skip the signature); `the_hybrid_seal_vector` (check: swap the secrets). Threat model: row T24, `planned (#<issue>)`.
2. **Every seal hybrid, and the key channel** (a format change, its own branch): the channel's door (as `Leave::pair`); rules 8, 13, 14. Tests: `every_seal_to_a_device_is_hybrid`, at all four sites (check: one seals the old way); `a_device_seals_nothing_to_a_key_with_no_kem_key`, with its words (check: fall back); `a_key_channel_takes_only_its_keys_entry`; the real-process tests, updated. Threat model: T1 (a relay sees each key channel), T10 (the share is sealed), T20 (32 devices), T23 (48 keys).
3. **The switch** (the version bump in a pull request of its own): rules 9 to 12; the as-built pages; `ecies-envelope-encryption.md` §12.5 points here. Tests: `a_node_of_alpha_23_is_refused_at_the_handshake`, with alpha.23 as `CORDELIA_TEST_BINARY_BEFORE` (check: keep version 1); `the_update_is_red_until_renew`; `after_renew_nothing_is_sealed_the_old_way` (check: skip the reset). Threat model: T24 `tested`.

## 6. Where the code and a doc disagree (the code wins)

- `ecies-envelope-encryption.md` §4.2 seals under `cordelia-key-wrap-v1`; the code binds each seal to its purpose (rule 2).
- Its §4.1 and its v1 note say seals carry a channel's key, to inboxes; they carry the person secret and new seeds, and there are no inboxes.
- Its §4.6 says each envelope has forward secrecy; the device's key is static, so whoever later gets it, by theft or a quantum computer, opens every envelope sealed to it.
- `docs/as-built/messages.md` puts a share in "a pair channel": it is a share pair channel.

## 7. Open questions for the owner

1. Are 32 devices a person and 48 keys a shared channel enough? Keeping 64 moves the seals out of the change entry: a wire change.
2. Should the switch also make a new phrase, since the statement key outlives a renewal?
3. Red until `renew` (rule 11), or amber?
4. The key channel is the first channel anyone can write in, though readers take only its key's entry. Accept?
