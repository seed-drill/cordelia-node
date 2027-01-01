# Channels API Specification

**Status**: Draft
**Author**: Russell Wing, Claude (Opus 4.6)
**Date**: 2026-03-10
**Scope**: Phase 1 (Encrypted Pub/Sub MVP)
**Implements**: WP3 (Pub/Sub API Endpoints)
**Depends on**: specs/ecies-envelope-encryption.md, [decisions/2026-03-09-mvp-implementation-plan.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/decisions/2026-03-09-mvp-implementation-plan.md)
**Reference**: cordelia-core/docs/reference/api.md (existing node API, pre-pivot)

> **v1 status.** A node serves one of two sets of routes, by its role
> (`crates/cordelia-api/src/lib.rs`). No node serves the Channels API of
> the older kind (§3.1 to §3.13), or carries a channel of that kind
> ([decision record of 2026-11-10 (older kind)](../decisions/2026-11-10-removing-the-older-kind.md),
> rules 1 and 2): `subscribe`, `listen`, `list`, `info`, `unsubscribe`,
> `dm`, `list-dms`, `group`, `group/invite`, `group/remove`, `list-groups`,
> `rotate-psk`, `delete-item` and `search` are gone.
>
> - **A personal node** serves four routes under `/api/v1/channels/`, for
>   the names the device holds: `publish`, `entries`, `delete-key` and
>   `identity` (§3.16); the routes of shared channels, under
>   `/api/v1/shared/` (§3.19); and those of secrets, under
>   `/api/v1/secrets/` (§3.21).
> - **A relay or a bootnode** serves, under `/api/v1/channels/`, `identity`
>   alone (§3.14), with `GET /api/v1/status`, `GET /api/v1/metrics` (§3.15)
>   and `GET /api/v1/metrics/load` (§3.15a). It counts the channels it holds
>   (`relay::count_held`) and what it stores as a device counts it, the
>   entries of channels from their secrets (rule 3).
> - **Every node** serves the routes of a person's devices, of a carry that
>   a person asks for and of recovery (§3.17), sync and local history (§3.18;
>   `/api/v1/history/{list,show,restore,drop}`, decision 2026-09-30 §4.5b),
>   `GET /api/v1/health` and `GET /api/v1/peers`.
> - **Gone from every node:** `/api/v1/devices/remove` and
>   `/api/v1/invites/{list,process}`. A device is removed by a statement that
>   the command signs with the recovery phrase (`/api/v1/change/*`), and
>   nothing arrives in an inbox.
>
> Of the rest of this spec, what is of the older kind is gone with it:
> channel IDs and names (§4, §5), PSK distribution and discovery (§6, §11),
> the SDK mapping (§8), the rate limits and quotas of its routes (§9.1 to
> §9.3), its delivery model (§10) and its resolved questions (§12).

---

## 1. Overview

The Channels API is the developer-facing REST interface for Cordelia's encrypted pub/sub system. It sits alongside the existing node API (L1/L2/groups) and provides higher-level abstractions for channel operations.

### 1.1 Design Principles

1. **All POST** (one exception: `GET /metrics` for Prometheus convention, §3.15). Consistent with existing node API. No verb-based routing.
2. **The node's own user alone.** The API is a Unix socket that answers no other user (§1.3).
3. **JSON in, JSON out.** Request and response bodies are `application/json`.
4. **Node encrypts.** The API accepts and returns plaintext. Encryption is transparent.
5. **Channel names, not IDs.** Developers work with human-readable names. The node resolves to internal IDs.

### 1.2 Base URL

HTTP on the Unix socket `api.sock` in the node's data directory, with paths under `/api/v1/channels/`. It has no port ([decision 2026-12-23](../decisions/2026-12-23-the-local-api-on-a-socket.md), rule 1).

```bash
curl --unix-socket ~/.cordelia/api.sock -X POST http://localhost/api/v1/channels/identity
```

### 1.3 Authentication

No endpoint takes a token, and none is made. The node asks the system which user is at the other end of the connection, and answers its own user alone. Any other user gets `403 not_authorized`, before any of the request's body is read ([decision 2026-12-23](../decisions/2026-12-23-the-local-api-on-a-socket.md), rules 2 and 3). This is not repeated in individual endpoint error lists.

---

## 2. Error Format

The Channels API returns structured JSON errors (an upgrade from the existing API's plain text errors):

```json
{
  "error": {
    "code": "not_found",
    "message": "Channel 'research' not found"
  }
}
```

**Base format:**

```json
{"error": {"code": "<string>", "message": "<string>"}}
```

**Status-specific extensions:**

- `413` responses add `used_bytes` (integer) and `quota_bytes` (integer) to the error object.
- `429` responses add `retry_after_seconds` (integer) to the error object.

Clients MUST handle unknown fields by ignoring them.

### Error Codes

| HTTP Status | Code | Meaning |
|-------------|------|---------|
| `400` | `bad_request` | Invalid request body, missing required fields |
| `403` | `not_authorized` | Another user of the machine (§1.3), or insufficient access (e.g., private channel) |
| `404` | `not_found` | Channel or item not found |
| `409` | `conflict` | Channel name already exists with different parameters |
| `413` | `payload_too_large` | Content exceeds maximum size |
| `429` | `rate_limited` | Too many requests (keeper-enforced) |
| `500` | `internal_error` | Storage or crypto failure |

Error codes are stable identifiers. Once published, a code is never removed or changed in meaning. New codes may be added. Clients MUST handle unknown codes as `internal_error`.

### 2.1 Error Retryability

| Status | Code | Retryable | Guidance |
|--------|------|-----------|----------|
| 400 | `bad_request` | No | Fix request |
| 403 | `not_authorized` | No | Permission denied |
| 404 | `not_found` | No | Resource doesn't exist |
| 409 | `conflict` | Yes | Exponential backoff, max 3 retries |
| 413 | `payload_too_large` / `quota_exceeded` | No | Reduce payload or free storage |
| 429 | `rate_limited` | Yes | Use `retry_after_seconds`, else exponential backoff |
| 500 | `internal_error` | Yes | Exponential backoff, max 5 retries |

---

## 3. Endpoints

### 3.1 POST /api/v1/channels/subscribe

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.2 POST /api/v1/channels/publish

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this. What a
device serves at this path is its local API for the names it holds (§3.16).

---

### 3.3 POST /api/v1/channels/listen

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.4 POST /api/v1/channels/list

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.4.1 POST /api/v1/channels/list-dms

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.4.2 POST /api/v1/channels/list-groups

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.5 POST /api/v1/channels/unsubscribe

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.6 POST /api/v1/channels/info

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.7 POST /api/v1/channels/dm

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.8 POST /api/v1/channels/group

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.9 POST /api/v1/channels/group/invite

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.10 POST /api/v1/channels/group/remove

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.11 POST /api/v1/channels/rotate-psk

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.12 POST /api/v1/channels/delete-item

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.13 POST /api/v1/channels/search

Gone (decision 2026-11-10 (older kind), rule 2): no node serves this.

---

### 3.14 POST /api/v1/channels/identity

Return the node's identity information (public keys, entity name).

**Request:**
```json
{}
```

**Response (200):**
```json
{
  "entity_id": "russwing",
  "ed25519_public_key": "cordelia_pk1...",
  "x25519_public_key": "cordelia_xpk1...",
  "node_id": "cordelia_pk1...",
  "channels_subscribed": 5,
  "peers_connected": 3
}
```

**Notes:**
- Answered to the node's own user alone, as every endpoint is (§1.3)
- `node_id` is the Ed25519 public key in Bech32 encoding (`cordelia_pk1...`), same as `ed25519_public_key`
- `channels_subscribed` is the names a personal node holds, or the channels a relay holds (decision 2026-11-10 (older kind), rule 3)
- `entity_id` is the human-readable name set during `cordelia init`
- SDK field mapping: the SDK transforms `ed25519_public_key` -> `publicKey` and `x25519_public_key` -> `encryptionKey` (custom mapping, not simple snake_case -> camelCase). See [sdk-api-reference.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/sdk-api-reference.md) §7.1.

---

### 3.15 GET /api/v1/metrics

Prometheus exposition format metrics endpoint.

> **v1 status.** `cordelia_items_total` is gone (decision 2026-11-10 (older
> kind), rule 3). A relay's `cordelia_channels_subscribed` counts the
> channels it holds, and its `cordelia_items_stored` and
> `cordelia_content_bytes_stored` the entries it stores, as a device counts
> them; nothing of the older kind is counted on any node. Of the example
> below, `cordelia_items_pushed_total` and `cordelia_items_synced_total`
> (of the older kind's push and sync), `cordelia_replication_lag_seconds`
> and `cordelia_bandwidth_bytes_total` are not served.
> `cordelia_sync_errors_total` is gone (#105): nothing counted it, so an
> alert on it could never fire. A monitoring host scrapes the metrics
> listener instead (operations.md §8.2).

**Response (200):** `text/plain; version=0.0.4`

```
# HELP cordelia_peers_hot Number of peers in Hot state
# TYPE cordelia_peers_hot gauge
cordelia_peers_hot 5

# HELP cordelia_peers_warm Number of peers in Warm state
# TYPE cordelia_peers_warm gauge
cordelia_peers_warm 12

# HELP cordelia_channels_subscribed Number of channels this node is subscribed to
# TYPE cordelia_channels_subscribed gauge
cordelia_channels_subscribed 7

# HELP cordelia_storage_bytes Total storage used by SQLite database
# TYPE cordelia_storage_bytes gauge
cordelia_storage_bytes 2457600

# HELP cordelia_replication_lag_seconds Seconds since last successful sync per channel
# TYPE cordelia_replication_lag_seconds gauge
cordelia_replication_lag_seconds{channel="fe028fda"} 12.5

# HELP cordelia_bandwidth_bytes_total Cumulative P2P bandwidth
# TYPE cordelia_bandwidth_bytes_total counter
cordelia_bandwidth_bytes_total{direction="in"} 1048576
cordelia_bandwidth_bytes_total{direction="out"} 524288

# HELP cordelia_uptime_seconds Node uptime
# TYPE cordelia_uptime_seconds gauge
cordelia_uptime_seconds 86400

# HELP cordelia_items_pushed_total Items pushed to peers (realtime channels)
# TYPE cordelia_items_pushed_total counter
cordelia_items_pushed_total 97

# HELP cordelia_items_synced_total Items received via anti-entropy sync
# TYPE cordelia_items_synced_total counter
cordelia_items_synced_total 45
```

**Notes:**
- This is the only GET endpoint (Prometheus convention). All other endpoints are POST.
- Channel labels use the first 8 hex characters of channel_id, never channel names, to prevent metadata leakage if the metrics port is exposed.
- `cordelia_replication_lag_seconds` is computed as `now() - last_successful_sync_at` per channel. High values indicate replication problems.
- SPOs already run Prometheus/Grafana for Cardano nodes. Same stack, zero learning curve.

### 3.15a GET /api/v1/metrics/load

> **v1 status.** The counters of the scale test
> ([decision 2026-10-22](../decisions/2026-10-22-a-scale-test-for-r1.md)
> §1.1, rule 3; §7.3; `crates/cordelia-core/src/load.rs`). Served by every
> role.

The same text form as §3.15. It is
answered while a node is held up, as every GET is. **It takes no lock:**
it reads atomics, and asks the system for the processor time, so a read
neither waits for the node's work nor holds it up. Each counter counts from
the node's start; a gauge is what it was when last set. The metrics
listener serves this less each series that a relay's key labels, and four
series of its own (operations.md §8.2).

- `cordelia_process_cpu_seconds_total`: the processor time that the node's
  process has had, user and system together. It is absent where the system
  does not say.
- `cordelia_status_answers_total`, `cordelia_status_answers_kept_total` and
  `cordelia_status_answer_microseconds_total`: the answers given to
  `GET /api/v1/status`; of them, those kept from a moment before
  (STATUS_ANSWER_KEPT_SECS); and the time from asked to ready of all of them
  together, the waits for the lock among it.
- `cordelia_lock_wait_microseconds` and `cordelia_lock_hold_microseconds`:
  histograms of the node's lock on its database, `kind` one of `show_whole`,
  `show_short`, `proof`, `pull`, `push`, `relays`, `sweep`, `checkpoint`,
  `pass`, `cycle`, `api` and `other`; buckets of powers of two from 1 µs to
  16 s, with `_sum`, `_count`, `_max` and `_over{ms="1"|"5"|"10"|"50"|"100"|"250"}`.
  A take that tries the lock until its time is up (`cordelia msg summary`,
  for at most 100 ms) has its wait counted from its first try.
- `cordelia_lock_given_up_total{kind}`: the takes that tried until their time
  was up and were not had; each is a summary that printed nothing.
- `cordelia_lock_nested_wait_microseconds{mutex="rates"|"room"}`: the waits
  for a relay's rates and room while the lock is held.
- `cordelia_requests_total{kind}`, `cordelia_answers_total{kind,answer}`
  (`answered`, once the answer is written; `not_now`, `refused_for_rate`,
  `not_served`, `stray`, and `large_later`, a frame over a small message for
  which no large permit came, of which only the length was read),
  `cordelia_entries_refused_total{kind,answer}` (`refused_for_room`,
  `refused_for_new_channels`, each entry refused in an answer given) and
  `cordelia_stream_bytes_total{kind,direction}`: what a relay is asked on the
  streams of entries. A request is counted as it is read, with its bytes in.
- `cordelia_connections_open`, `cordelia_connections_closed_total` (gone for
  any reason; a relay's warm churn closes none, issue #68),
  `cordelia_connections_turned_away_total{why="bound"|"address"|"subnet"|"refused_for_a_time"}`
  and `cordelia_relay_link_closures_total{relay}`.
- `cordelia_governor_ticks_total`, the governor's ticks, which go on while
  the P2P loop turns (#105).
- `cordelia_churns_total`, `cordelia_closed_by_warm_churn_total{peer="device"|"relay"}`
  and `cordelia_governor_peers{state="hot"|"warm"|"cold"|"banned"}`, the
  governor's own count at its tick.
- `cordelia_device_requests_total{relay,kind}`,
  `cordelia_device_request_bytes_total{relay,kind}`,
  `cordelia_device_held_back_total{relay}` and
  `cordelia_device_refused_for_now_total{relay}`: what a device asked of
  each relay, by its key in hex. Refused for now is what the relay reset
  with `ERR_RATE_LIMIT`, which a relay's `refused_for_rate` and `not_now`
  both are: a device cannot tell them apart, and its count is checked
  against the two together.

---

### 3.16 The Local API of a Device, for the Names It Holds

> **v1 status.** What a personal node serves under `/api/v1/channels/`
> (decision 2026-10-04 §2.3, §16; `crates/cordelia-api/src/local.rs`). There
> are four routes. Nothing is created, joined or subscribed to: a request
> names a name that this device holds, and the channel is the name's, derived
> from the person's secret.

A device holds a name once it follows a recovery phrase and a folder of its
own is mapped to the name (`cordelia sync map`), or a carry that a person
asked for, or a recovery, brought the name in (§3.17). A request for a name that it
does not hold is `404`, and says how to hold one. On a device that follows no
recovery phrase each route below but `identity` is `400`, with the way on in
its message: such a device has no secret, and publishes nothing. A device
that has stopped (it was removed, is in no list, is closed, or could not
open a change) publishes nothing either: `publish`, and a `delete-key` of a
key that holds a version, are `400`. `entries` still answers there, with
what the device holds.

**A publish here goes through the path that the sync adapter's goes through,**
and so does a delete: one path for every entry that a node writes in a name.
So an entry written through the local API says what it was written after, as
the adapter's does.

#### POST /api/v1/channels/publish

**Request:**
```json
{ "channel": "github.com/owner/repo", "key": "notes.md", "content": "..." }
```

| Field | Type | Required | Description |
|-------|------|----------|-------------|
| `channel` | string | yes | The name, which this device holds |
| `key` | string | yes | What the value is published under: for a memory file, the file's name. There is no publishing without one |
| `content` | any | yes | A string is published as a text, which is what a memory file holds. Any other JSON is published as bytes that are no text: the sync adapter takes it for no version of a file |

**Response (200):**
```json
{
  "channel": "github.com/owner/repo",
  "key": "notes.md",
  "rev": 7,
  "entry": "<hex: the entry's ID>",
  "author": "cordelia_pk1...",
  "over": { "rev": 6, "kind": "text", "entries": ["<hex>"] }
}
```

`over` is what the entry was published over: the version that the slot held
when the request was read (its revision, which of `text`, `delete` and
`other` its value was, and the entries that the device held of it), or `null`
where the slot held no version. The read and the publish are made under one
hold of the database's lock.

**Errors:**
- `400` if `key` is missing, or the key and what is published under it are
  more than 60 KB together.
- `404` if this device does not hold the name.
- `409` if no revision is left under that key until the next change of
  devices (decision 2026-10-04 §2.3): nothing was written.

#### POST /api/v1/channels/entries

**Request:** `{ "channel": "github.com/owner/repo" }`

**Response (200):** the current version under each key, in order of key, as
the device's own store has it under the statement it has applied.

```json
{
  "channel": "github.com/owner/repo",
  "entries": [
    { "key": "notes.md", "rev": 7, "kind": "text", "deleted": false,
      "content": "...", "authors": ["cordelia_pk1..."], "conflicts": 0 }
  ]
}
```

A deleted key is listed, with `deleted: true` and `content: null`. `authors`
is every key that signed an entry which is that version. `conflicts` is how
many other versions stand at that revision: they lost the tie.

#### POST /api/v1/channels/delete-key

**Request:** `{ "channel": "github.com/owner/repo", "key": "notes.md" }`

A delete is published over the version that the slot holds, as any value is,
and the answer is the answer of a publish. `404` where the key holds no
version, or a delete already.

#### POST /api/v1/channels/identity, GET /api/v1/status, GET /api/v1/metrics

As §3.14 and §3.15, of the device's own channels: the channels counted are
the names that it holds, and what waits to be sent is what waits in a channel
of the device's own. Nothing of the older kind is read.

---

### 3.17 A Person's Devices

> **v1 status.** The routes behind `cordelia phrase`, `add-device`, `accept`,
> `devices`, `remove-device`, `renew`, `settle` and `init --new-key` (decision
> 2026-10-04 §5 to §8; `crates/cordelia-api/src/commands.rs`), and behind
> `cordelia sync carry` and `cordelia recover` (§7.3, §9;
> `crates/cordelia-api/src/carrying.rs`, `recover.rs`). Every node serves
> them.

- **No route takes a recovery phrase, and none is given one.** A command
  that needs the phrase reads it at its own terminal, signs and seals in its
  own process, and hands the node what it made: a change entry; for a new
  phrase and at a recovery the statement key; for a carry and for the look
  of a recovery a word that the phrase signed (below); proofs of a channel's
  key, each made for one connection; and at a recovery the secrets of the
  generation recovered from and of those before it, which the machine keeps.
  An entry and a statement travel as hex of their bytes.
- **No route asks a yes.** Every yes is asked by the command, at a terminal.
  A program that runs as the user can make these calls itself. What it
  cannot do is have a phrase sign what a person was not shown (decision §5,
  and the threat model's T17).
- **Every route here is `409` once the device was given a new key** and the
  node has not been started again.
- **A node that is held up** (§3.18) answers none of them: it answers
  `GET` requests alone, and these are `POST`.

| Route | What it does |
|-------|--------------|
| `POST /api/v1/devices/list` | Everything `cordelia devices` and `cordelia status` say of this device and its person: where it stands (`state`: `no_phrase`, `applied`, `fork` (closed among changes made apart: it follows no clear change, decision 2026-10-24 (removal), rule 10; stored under the old name `fork`), `closed` (it stands applied under a change whose secret a key it knows to be removed holds, rule 4), `removed`, `not_listed`, `not_opened`); the devices of the statement it has applied, each with whether it has applied the statement and sent what it carried; the devices added since, with who added each, when (`at`, the adder's word) and when this device first saw it (`first_seen`); the removed keys, each with the label that this device knew it by; the keys that are in neither list of the last change; the devices that have said they left; for each relay, whether it holds the latest change entry; the keys typed at `accept`; the notices that a person has not cleared, each with `id`, `kind` and `says`, and `device`: for an `added` notice the device it says was added, with its `key`, `label` and `words`, and null for any other (decision 2026-11-11 (plain words)); the names that no device lists yet; and what this device has still to send. Where the person removed a device here that may have used a vault, and has not said that all is done, `secrets_to_do` has each such device (decision 2026-12-22 (secrets), rule 9). Each device is shown with its label and the first four words of its key's fingerprint. What a status goes by for its level is here too: for each relay `holds_latest`, `heard_since_woke`, `connected_secs` (for how long the node has been connected to it, by the node's own clock), `no_room_at` (when it last refused something for room, or for the address's allowance) and `read_short_since` (since when no whole pass has read every channel of the device's own to its end there, though it is reached, once that has lasted fifteen minutes with nothing new from it, with the same in words as `read_short`; decision 2026-10-19, rule 15); `applied_at` (when this device applied the change) and `removed_a_key` (whether that change removed a key that the statement before had not), with `newly_removed`, those keys, each as `removed` gives one (empty where it removed none, or where this device applied the change before it kept which; decision 2026-11-11 (plain words)); `moved` (the moves the device made with no phrase, to a clear change made apart, decision 2026-10-24 (removal), rule 9: each the change entry it left, as `from`, and what `cordelia change-made` says of it, as `says`); `set_aside` (each change made apart that this device sets aside, the highest number first, rules 1 and 11: its lists, `set_aside_at` by this device's clock, `clear`, `lists_removed` (each removed key it lists), and what is said of it, as `says`); `apart` (the lists of the first of those, the one with the highest number); `edits_set_aside` (how many edits a carry set aside, rule 7, for seven days from the last, and only while the device stands applied; otherwise 0); `names` (`sent`, `to_go`, and `to_go_since`, since when the first of them has waited); `not_reached` (the relays it is set up with and is not connected to); and `waiting` (for each connected relay, how many of the device's channels have something still to send there, with the address it is reached at as `relay` and, as `name`, the name that the configuration gives it, where the connection is that relay's own: by its key, or for a relay given none, the connection that the dial loop made to it (decision 2026-10-24, rule 2); and, as `names`, every relay whose own connection it is, where two relays given no key share one, the row then having no `name`. `cordelia devices` lists a relay once, by its name, with both things said on its line, and no line that a person reads says `relay`); and, only where the request's body carries `"sent_to_no_relay": true`, `sent_to_no_relay` (`versions` and `names`: how many versions, of how many names, this device holds that it signed and has sent to no relay, however the device stands; what another key signed came from a relay, and is not counted, decision 2026-10-17 §4.5). `cordelia phrase`, `cordelia init --new-key` and `cordelia accept` on a device alone under a phrase ask for it, and say it before their yes; a status does not ask, since it calls this route every few seconds and the count reads every entry of every name |
| `POST /api/v1/devices/clear` | `{ "notice": "<hex>" }`: a person clears a notice on this device. `404` where it shows no such notice |
| `POST /api/v1/devices/add/look` | `{ "device": "cordelia_pk1...", "label": "desktop" }`: what adding that key would do, with nothing written: `would` is `add`, or `hand_again` for a key that the statement already lists |
| `POST /api/v1/devices/add` | The same body with `would`, which says what the yes was for. The device writes the hand-over in the pair channel and, where a record is made, the record in the personal channel. `409` where adding the key would by then do the other |
| `POST /api/v1/devices/accept` | `{ "key": "cordelia_pk1...", "row": "no_phrase" }`: a person typed a key. It is kept with its time and the row of the record's 5.1 that the yes named (`no_phrase`, `alone`, `several`, `not_listed`), and the node asks its relays for what that device hands over until it is taken or the hour is gone. It takes the place of a key typed before it that no hand-over was taken with. Answers `typed_at` and `until`. Refused where no hand-over could be taken as the device stands |
| `POST /api/v1/phrase/make` | `{ "entry": "<hex>", "statement_key": "<hex>", "from": "no_phrase" }`: the device starts alone under a new phrase. It is handed the first statement's change entry and the statement key, and never the words. `from` is where the device stood when the command asked its yes (`no_phrase`, `alone`, `several`) |
| `POST /api/v1/change/prepare` | `{ "settle": false }`: the device shows its change entry to each relay and fetches, for two minutes at most, runs a sync cycle, and hands the command what it signs over and shows: the statement applied and the change entry kept, as their signed bytes; the record of each device added since, and when this device first saw each (`first_seen`, by key); each head set aside (`heads`: its statement, its entry, and what the entry is named by), which any change made there joins (decision 2026-10-24 (removal), rule 21); every key the device knows to be removed (`removed`), which the change lists as removed and none of which it lists as a device (rule 20); each key the person named as another person's (`anothers`: the key, the name, and the device that gave it), which a removal passes over (rule 6); each device added since that the list of a repository this device follows names (`in_lists`: the key, the name, and the repository); each other person's device that a removal keeps in each shared channel (`shared_kept`: the channel's `name`; the person's devices whose moves took a repository's list there, `movers`; who stays by that list, `by_the_list`, null where it is no list's own; and who stays by the labels, `by_labels`; each device by its key and as it is shown, with the device whose label keeps it, `by`, and `unnamed` where the person gave it no name, so that a repository's list alone keeps it. The list's answer holds where the change lists every mover, and the labels' otherwise); the names that the personal channel lists, each with the keys that list it; how much each device wrote that this one received in the last day and week; and what it could not fetch |
| `POST /api/v1/change/make` | `{ "entry": "<hex>", "over": "<hex>", "heads": [] }`: the node's half of a change that a command made with the phrase. One transaction, in which what the prompt showed is checked again: `409` where a statement arrived meanwhile, or the heads set aside are not those named, and nothing is made. `400` where the change does not list as removed every key the device knows to be removed, lists one as a device, or does not have every head set aside on its chain (decision 2026-10-24 (removal), rules 20 and 21). Answers the change's number, how much was carried, and the files whose record could not be carried; and `secrets`, what it took of the secrets that Cordelia keeps itself, as `/change/secrets` says it, or `null` where no secret came along |
| `POST /api/v1/change/secrets` | `{ "statement": "<hex>" }`, the statement that the command prepared and nobody has signed: what its change would take of the secrets that Cordelia keeps itself, were it made now (the decision record of 2026-12-22 (native lock), rules 4 and 6). `back`, what the cut of a removal takes back: each with `name`; `by`, the device that set it, or that removed the name; `then`, what is there after: `nothing`, `older` (an older value), `removed` (that it was removed before) or `again` (the value that the device had removed); and `stays_later`, whether the same change, made ten minutes later, leaves it. `past`, each value that finds no place among the 128 that go along, with `name` and `by`. The node does what the change would do, and undoes it: nothing is written |
| `POST /api/v1/devices/leave` | What a device owes the devices it leaves, before it is given a new key: its word that it has left, and a delete over each hand-over that a relay was sent |
| `POST /api/v1/devices/leave/sent` | For each relay the node is connected to, how many of the device's channels still have something waiting to be sent there |
| `POST /api/v1/devices/leave/back` | The device takes back its word that it has left: for `cordelia init --new-key` that a person stops at its second yes |
| `POST /api/v1/devices/forget` | The device forgets what it holds of its person, and then follows no phrase: for a device that is given a new key |

A refusal says the way on in its message: "this device follows no recovery
phrase yet", with the three ways on that a status names, each on a line of
its own (make a phrase here, add this machine from one that has the phrase,
or recover here with `cordelia recover`), and so on. What a person did that
is refused is `400`, and what changed under a prompt is `409`.

**A carry that a person asks for, and recovery** (decision 2026-10-04 §7.3,
§9). The command reads the recovery phrase, as the commands above do. What a
removed key signed, and what a command read in a generation that this device
never held, comes in only under **a word that the phrase signed:**

```json
{ "what": "{\"from\":{\"name\":\"lab\",\"keys\":[\"<hex>\"],\"above\":[]}}",
  "until": 1791000600, "signature": "<hex>" }
```

- `what` is the text that was signed, and the node reads what it is to do
  from that text and from nothing beside it. It is one of `{"from": {"name",
  "keys", "above"}}` (`sync carry --from`: the removed keys, and the files
  that a second yes named), `{"handed": {"name"}}` (`sync carry --phrase`) and
  `{"look": {"names", "takes"}}` (`recover`: the names that are carried, and
  the keys that the look takes from).
- The phrase's key signs it under the label `cordelia v2 carry word`, with
  this device's key, the ID of the change entry that the device keeps, and
  `until`. It stands for ten minutes (`CARRY_WORD_SECS`), for that device and
  under that change entry: a change that reaches the device meanwhile ends
  it. A program that runs as the user cannot make one.

| Route | What it does |
|-------|--------------|
| `POST /api/v1/carry` | `{ "name": "lab" }`: carry one name, with no phrase. The device comes to hold the name, fetches its new channel, and reads the name's channel at each relay in each generation that it left and still holds the secret of, for two minutes at most. What keys that count signed comes in, each version as this device's own entry at the revision it had, where the new channel holds neither that version nor an entry at a higher revision. Answers `name`; `held_anew` (the device came to hold the name by this); `generations` (for each, its `number`, `relays`, each with its `relay`, how it was `read`: `whole`, `part`, `not held`, `not reached` or `not read: <why>`, `entries`, how many entries of the channel that relay handed, and `bytes`, what those come to as a relay counts them against a channel's cap, each entry's content and 1 KB (decision 2026-10-17 §3.3); and `by_other_keys`); `carried`, `held` (the new channel held that version already) and `higher` (it holds a higher revision), as counts; `ties` and `above`, by file; `deletes`; `by_other_keys` (entries that other keys signed, which are left); `swept` (entries left out as older than a delete that this device swept, whoever signed them: decision 2026-10-04 §2.3) and `swept_names`, the files that they are of; `read_all`; `new_not_at`, the relays that are connected and did not hand the new channel to its end; `short`, the relays that fell short in the read; and `nothing`, which says why where nothing was tried |
| `POST /api/v1/carry/from/look` | `{ "name": "lab", "from": ["desktop"] }`: read what `sync carry --from` looks at, for two minutes at most (decision 2026-10-17 §14, rule 14.13). Nothing is taken. Each of `from` names a removed key by the label that this device knew it by, or by the first six words of its key's fingerprint: `400` where it matches two removed keys, or none. With no `name` the lists of names are read. Answers `read`, what the reading is named by; `readings`, how many were made; `relays`, for each how many `bytes` it handed, how many of them it `sent` in this reading that it had not before, and whether it has `more`; `goes_on`, whether a relay that has more sent as much as one that keeps up does; and `may_go_on`, whether it sent anything. `{ "on": 7 }` reads on, from the place reached at each relay that has more. The node keeps the last three readings, each for an hour after it was last asked for: any other is `400`. `{ "found": 7 }` reads nothing, and answers what was found. With no name that is `devices`: each removed key that was named, or each that listed a name, with the names that it listed, those that this device does not have (`not_here`) and those that it lists too (`here`). With a name it is `signed`: each removed key that signed there, with its `key` (hex), `words` (the six), `shown` (the four that a device is shown by), `label` and `entries`. With keys named it also answers `keys`; `empty` (how many versions would go into slots where the new channel holds nothing); `above` (the files of which a version stands above one that the new channel holds); `held`, `higher`, `ties` and `deletes`; `has_folder` (whether a folder of this device's is mapped to the name); and `under`, the ID of the change entry that the device keeps, which the word is given under |
| `POST /api/v1/carry/from` | `{ "word": { ... }, "read": 7 }`: take what the word allows of what that reading holds, and nothing beyond it. What was left is not read again: only the new channel is. Where that could be read at no relay nothing is taken, `kept` is true, and the same word and reading can be sent again. With no `read` the node makes one reading of its own. For each file the newest version among the named keys is judged once: it comes in where the new channel holds nothing in that slot, and above a version that it holds only for a file that the word names. A delete that a removed key signed is never taken. Answers as `/carry` does. Refused, with nothing taken: a word that does not hold; a key that the statement applied does not list as removed; and a file named to come in above a version, for a name that no folder of this device's is mapped to |
| `POST /api/v1/carry/phrase/look` | `{ "name": "lab" }`: what `sync carry --phrase` is handed before it asks for the phrase. The device comes to hold the name, and fetches its new channel. Answers `entry`, the change entry that the device keeps (hex), whose part for the phrase the command opens in its own process, and `under`, its ID; `held`, the ID of the name's channel in each generation whose secret the device holds, which the plain command reads; `counts`, the keys that count; and `sessions`, each relay by its name with the value of its connection's session (hex, or null where it is not reached), over which the command makes its proofs |
| `POST /api/v1/carry/read` | `{ "channel": "<hex>", "proofs": [{ "relay": "relay1.example:9474", "proof": "<hex>" }] }`: read, at each relay, a channel whose secret the node does not hold, with proofs that the command made. The node proves and pulls, and is handed no secret. It is how a command reads the phrase's own channel, and a channel of a generation that this device never held. With `"from": [{ "relay": "relay1.example:9474", "mark": "<hex>", "place": 4 }]`, the read goes on at each relay named from that place, and at any other from the start (decision 2026-10-17 §3.2). Answers `relays` (what is said of each, as above; and of one read in `part`, `out_of_time`: true where the time was over, and `away`: true where the relay was not reached when it was last asked, on which a recovery does not read on: rule 14.6 of that record), `entries` (how many were handed), `reached` (for each relay where it read, whole or in part, the `mark` of the relay's holding and the `place` the read reached, which a later read is asked `from`) and `read`, what the reading is named by. A relay that is not in `reached` read nothing (it was not reached, refused the proof, or did not answer), and whoever asked keeps the place it had there. A relay that holds none of the channel says so to the proof (`not held`, and is not in `reached`); one that took the proof and holds none of the channel by the time of the pull answers under no mark, and is in `reached` as read `whole`, with a `mark` of all zeros and a `place` of 0: whoever reads on takes that as holding none. A place means something only with its mark: a relay whose holding has another mark reads from the start. A relay given two places is `400` |
| `POST /api/v1/carry/read/part` | `{ "read": 7, "from": 0 }`: a part of that reading, from the entry numbered `from`: as many entries as fit 512 KB (`CARRY_PART_MAX_BYTES`), each as hex of its bytes, and `next`, where the next part begins, or null. Only the last reading is kept: an older one is `400` |
| `POST /api/v1/carry/handed` | `{ "word": { ... }, "versions": [{ "name": "notes.md", "rev": 7, "text": "...", "signer": "<hex>", "chain": ["<hex>"] }] }`: the versions that the command read in generations whose secret this device never held, in the clear. `text` is null for a delete, and `chain` is each link as hex, or null where the entry lacked its chain. Each is judged as `/carry` judges a version that the node read itself. One whose signer does not count is counted, and not taken. Answers as `/carry` does |
| `POST /api/v1/recover/look` | What `cordelia recover` asks before anything else: `this_device`; `follows_a_phrase` (a recovery is refused where the device does); `making`, whether a recovery is being made here now; `recovered`, the number of the change that a recovery made here, or null, and `cut_off`, whether the node stopped before its look had ended; and `sessions`, each relay that the device is set up with, with the value of its connection's session. A relay with no session is not reached |
| `POST /api/v1/recover/make` | `{ "entry": "<hex>", "from": ["<hex>"], "statement_key": "<hex>", "left": [{ "number": 3, "secret": "<hex>" }], "gone": [{ "key": "<hex>", "label": "laptop" }], "removed_apart": [], "still_have": [], "word": { ... } }`: the node's half of a recovery, in one transaction. `entry` is the change entry of the recovery's statement, which the command made; `from`, which may be left out, the change entries that it is made from, in hex, of which the machine notes whom they removed; `left` the secrets of the generation recovered from and of those before it, which the machine keeps as a device keeps a secret it left; `gone` the keys that the person said are gone, `hands` those of them that someone else may have, `removed_apart` the devices of the generation recovered from that another change the recovery read removed, of which nothing was asked (the recovery seals without both, and takes the acts in the person's lists of `gone` alone, decision 2026-10-24 rules 6 and 22), and `still_have` the devices that the person still has, each with the label it was shown by; `only_before`, which may be left out, how many of the word's names, the last ones, only the generations before list; `left_out`, which may be left out, how many names the person was shown that the look leaves out; and `word` the phrase's word for the look, under this very entry. The statement is applied, the names of the look but those that only the generations before list are held and listed in the new personal channel, and the node is woken: it shows the change entry to every relay before anything is carried. Answers `{ "change": <number> }`. The look is begun, and goes on after the answer. Refused with `400`, with nothing made, where no relay answers for any name within two minutes |
| `POST /api/v1/recover/progress` | `{ "look": ... }`: how far the look is. While it runs: `change`, `finished: false`, `names` (how many it reads) and `read` (how many it has read). Once it has ended, also `carried` and `carried_names`; `held` and `higher`; `ties`; `not_read`, each name that could not be read to its end, with the `change` (the generation), the `relay` and how it was `read`; `relays`, how many the machine is set up with, and `short`, those of them that did not answer or sent too little; `taken_from`, each removed key that the look takes from; `not_held`, the names that only the generations before list and that this machine does not hold, since nothing came into them; `left_out`, as the command handed it, and `still_have`, whether the person said that they still have a device; `failed`; and `lacking`, for each removed key how many `versions` that key signed in what was read that the new channels lack, with the `names` they are in, its `key` and its `label`; and, where there are any, `secrets_left`: each secret that Cordelia keeps itself and that the look did not copy in, since a device in someone else's hands set it, with its `name` and the device's `key` and `label`; and `secrets_older`, the names of those of which an older value came in, which another device had set. What such a device had itself removed is in neither. `null` where this node has made no look since it started: one that was interrupted is not taken up again by itself. Beside `look`, `reading` is how far a read that goes on for a command is, a relay each: its `relay`, how many channels are `done`, `of` how many, the `bytes` it sent, and `away`, whether it was not reached when it was last asked |

**What binds what a command hands the node** (decision 2026-10-04 §16):

- **A word is taken once.** The node keeps a taken word's signature until the
  word is void (ten minutes), and refuses it a second time.
- **A batch is signed by the key of its run.** The word names a key that the
  command makes for that one run. `POST /api/v1/carry/handed` takes
  `{ "word", "number", "signature", "versions" }`: the signature is that key's,
  under a label of its own (`cordelia v2 carry batch`), over the batch's number
  and the hash of its versions as they are handed, and the node takes each
  number once. A version at a revision that no entry may have under the
  applied statement refuses the batch whole. A batch holds 512 KB of versions
  at most (`CARRY_HANDED_MAX_BYTES`), and the body of any request to a device's
  routes 2 MB (`LOCAL_API_BODY_MAX_BYTES`): a larger body is refused and not
  read.
- **A proof goes with its session.** `POST /api/v1/carry/sessions` answers
  each relay that the device is set up with and the value of its connection's
  session, as `/recover/look` does. Each proof in `/carry/read` carries the
  `session` it was made over. Where the connection has changed since, that
  relay is answered "not read: the connection changed", and the command makes
  its proofs again (twice at most, `CARRY_PROOFS_MADE_AGAIN`); where a
  connection has no place left for a proof it is "not read: no room left for a
  proof", and the node makes the connection again. Neither is ever "the relay
  holds none".
- **Nothing is taken where the new channel was not fetched whole.**
  `/carry/from/look` answers `new_read`, whether it was; a recovery's progress
  answers `new_not_read`. Keys in both carry `by_words`, how to name them to
  `--from` where a label would not tell them apart (a key written whole is
  taken too).
- **A recovery that could not show every row** hands `not_shown` to
  `/recover/make`, the keys it did not show, and `/devices/list` then carries
  each as left out with its `key`. A name that a carry or a recovery brought in
  and has not yet sent is in `/devices/list` as `carried_to_go`, with
  `carried_to_go_since`.
- **`POST /api/v1/sync/unmap`** with a name that no folder maps and that a carry
  holds lets go of it, and answers `let_go`. On a device that sends, it first
  reads the name's channel at each relay that the device is set up with
  (decision 2026-10-17 §4.2), outside the database's lock, a round at each
  request: where the read goes on, the answer carries `reading`, with `read`,
  the read's ID as hex, and `relays`, each relay still read in part with the
  `bytes` it has handed so far, and the command asks again with `"read":
  "<hex>"` beside the name. Once the read has ended, the name is let go where a
  relay handed each entry of the name that this device signed, or what moves
  its slot on, and the answer carries `let_go_versions`, how many such entries
  there were. It is refused with `409` where an entry is held by no relay
  (saying, of each relay, how its read ended), where the store has taken
  anything of the name's channel since the read ended, where a folder was
  mapped to the name while it was read (saying that the folder holds it
  now, and not to run the command again, which would unmap the folder),
  and where the node keeps no read by that ID. **Where an entry is held by
  no relay, the name is let go with it only on the word `discard`** (decision 2026-10-17 §5):
  a command that asks at a terminal sends `"asks": true`, and is answered in
  place of the refusal with `not_let_go`: `read`, the ID the word is bound
  to, as hex; `versions`, how many versions no relay held; `said`, the lines
  of the refusal but the last; and `where`, where those versions may still
  be. The word comes back as `{ "folder": "<name>", "read": "<hex>",
  "versions": n, "word": "discard" }`, and the answer carries `let_go` and
  `let_go_discarded`, how many went, with `let_go_stopped`, whether the
  device has stopped, so that what went is what its own notes said. It is refused with `409` where the read
  no longer stands (`LET_GO_READ_STANDS_SECS` from its end, on the node's
  monotonic clock), the number is another, or the store has taken anything
  of the name's channel since, where a folder was mapped to the name since,
  and with `400` for any other word. **A
  device that has stopped reads no relay** (§4.4): where its own notes say
  that it sent a version of the name that it signed to no relay, it is
  refused with `409`, saying why it stopped, or with `"asks": true` it
  answers `not_let_go` with the count it took from its notes under an ID,
  for the same word; where they say none, the name is let go at once. With
  a folder that was mapped to a name which a carry or a recovery holds, or
  into which a carry brought versions while the folder was mapped
  (`person.names_brought_in`, decision 2026-10-17 §4.3), the folder is
  unmapped and the name stays held: the answer carries `still_held`, the
  name, and `still_held_stopped`, whether this device has stopped.

---

### 3.18 Sync, and a Node That Is Held Up

> **v1 status.** `/api/v1/sync/{claude,map,unmap,never,status}`, per the
> decision record of 2026-09-30 §4.5, with what the decision record of
> 2026-10-04 §10.1 changes. `/api/v1/sync/seen` is gone, with the notice of
> the folders that stopped syncing at an earlier version's first start, and
> so is the first start itself (decision 2026-11-10 (older kind), rule 9).

- **Only what is mapped syncs.** A folder syncs because `map` declared it,
  and for no other reason. A request to `sync/claude` that turns on a scope
  of everything found (`all`) is refused. `exclude` and `home`, which a panel
  of the version before may still send, are accepted and stored as before:
  there is nothing left to exclude. A request that turns sync off is never
  refused.
- **`map`** forgets what the folder it adds had agreed, and its first cycle
  in the name's channel waits until a relay has handed that channel. Where
  the device comes to hold the name by it, it carries the name first
  (decision 2026-10-04 §7.3), and the answer has what was carried under
  `carried`, in the form that `/api/v1/carry` answers.
- **`never`** changes the never-sync list, the folders and the names that
  this device never syncs (cordelia-node#50). The body is `{"add": [...]}`,
  `{"remove": [...]}` or `"clear"`. **`map` refuses what is on the list,**
  whoever asks. **A mapped folder that is on it is held at once:** nothing of
  it is sealed, sent, asked for or written, and `/api/v1/channels/publish`
  answers 409 for its name. It stays mapped, and goes on from where it was once
  it is off the list. Other devices are told nothing.
  - An entry is `~` for home memory; a folder by its whole path, with every
    folder in it; or a name, with every name under it. A `*` at the end
    stands for any ending, and `*` alone for everything.
  - Whether a folder may sync is answered by one function of the node
    (`never::Asks::rules_out`), at a `map`, before each cycle seals anything,
    and before a publish. It asks the disk about the folder and each one
    above it, and goes by the repository's root, by each of its remotes, and
    by every directory whose memory Claude Code keeps in the same folder
    (`docs/as-built/memory-sync.md`). A name goes by its path, whatever the
    host. **Where that cannot be told, the folder does not sync.** A list that
    cannot be read holds every folder.
  - A request is done whole or refused whole. To add what is there changes
    nothing, so a bar can hand over a list of its own again.
  - The list unmaps nothing. The status is red while it holds a folder
    (`never_held`, below). Where a folder was unmapped and its name is still
    held, `map` refuses that name for another folder.
  - The route asks no yes, as no route does. The command does: `cordelia sync
    never --not` and `--clear` ask one at a terminal, and refuse without one.
    What loosens a guard of the person's asks, and what tightens it does not.
- **`sync/status`** answers, as `claude`, `map`, `unmap` and `never` do:

  | Field | What it is |
  |-------|------------|
  | `enabled`, `dir` | Whether sync is on, and the Claude Code directory it is on for |
  | `all` | Always `false`: only the declared mappings sync |
  | `mappings` | The declared mappings, each a `folder` and a `name` |
  | `exclude`, `home`, `home_name` | The stored list of exclusions, which nothing reads to say what syncs; the switch for home memory; and the name that home memory syncs under, or last did |
  | `never` | The never-sync list: `read`, false where this version cannot read it; its `entries`; `held`, each folder that does not sync here for it (below); `home`, whether it covers home memory, mapped or not; and `names`, those that only other devices sync and that it covers. Where it cannot be read, `stored` is what stands there. Whoever shows the list compares nothing by itself. A node before 0.2.0-beta.2 does not give it |
  | `generation` | How many times the settings have changed since the node started. A report carries the generation it was made under |
  | `report` | The last cycle's report, once one has run: each folder that syncs, what was found and is not mapped (`unmapped`, each a found entry, below), and the cycle's errors. A folder whose channel is read for the first time has `files_so_far`, how many of its files came; no other folder has it |
  | `no_report_secs` | For how long the node has stored no report, by its own clock, which does not run while the machine sleeps: since the later of its start and the last report. A status says by it that the cycle has stalled |
  | `last_change_at` | When a cycle last sent or received a memory |
  | `stands` | Where the device stands under a recovery phrase: `no_phrase`, `applied`, or why it has stopped (`fork`: closed, it follows no clear change, decision 2026-10-24 (removal), rule 10; `closed`: it stands applied under a change whose secret a key it knows to be removed holds, rule 4; `removed`, `not_listed`, `not_opened`) |
  | `held` | Why the node is held up, in words, where it is. It is not seen now: a node that is held up refuses this request (below) |

  `moved_on` and `notice` are gone with the first start (decision
  2026-11-10 (older kind), rule 9).

  **A folder that the never-sync list holds** has its `folder` and `name`;
  `mapped`, false for one that was unmapped and whose name this device still
  has, of which nothing is sent either; `why`; `says`, the same in words; and
  `since`, in seconds since 1970. No level goes by one that is not mapped. `why` is `{"by":
  [entry, what]}` where an entry covers it, with `what` else than the folder and
  its name it goes by, or null; `{"not_told": [repository, reason]}` where git
  did not say which project it is; `"not_read"` where the list cannot be read;
  or `"not_asked"` for the moment until it was asked.

  **A found entry** is a folder that was found and is not mapped:

  | Field | What it is |
  |-------|------------|
  | `folder` | Claude Code's folder for it |
  | `cwd` | The directory to map to sync it. It is carried only where `cordelia sync map`, given this directory, would sync this folder |
  | `directory` | The directory it belongs to, where one is known and `map` would not sync this folder: to show, and never to map |
  | `name` | The name it would sync under, or did: `~` for home, the remote for a git project, none for any other folder |
  | `mappable` | Whether `map`, given the directory under `cwd`, would sync this folder |
  | `needs_name` | Present and true where it can be mapped only under a name that a person gives it |
  | `home` | Present and true where it is the home directory's own folder |
  | `mapped` | Present and true where a mapping syncs it now. What a cycle's report lists as found never is |
  | `why_not` | Why `map` would not sync it, in a word: `another_claude_dir`, `laid_out_by_hand`, `no_directory`, `home_not_set`, `outside_home`, `path_too_long`, `directory_gone`, `through_a_link`, `git_not_run`, `memory_elsewhere`, `never` (it is on the never-sync list), `never_not_told` (it may be: git did not say which project it is) or `never_not_read` (that list cannot be read) |
  | `says` | Why not, or why a name is needed, in words |
- **`GET /api/v1/status`** answers `status`; `version`, so that a command
  can tell a node of another version; `uptime_secs`; `peers_hot` and
  `peers_warm`; `channels_subscribed` (the names a device holds, or the
  channels a relay holds); `sync_errors`, always 0, as nothing counts
  them in this version; `outbox_waiting`; `held`, which
  is null, or by what the node is held up (`by`: `later_database`;
  `earlier_database` for a database from before 0.2.0-alpha.19; or
  `step_failed` for a step of the schema that did not finish) and why
  (`why`); `no_relay_secs`, for
  how long no relay has been connected, by the node's own clock, or null
  while one is; `relays_of_another_version`, each relay that the node cannot
  use since the two speak no version that both know (`relay`, the name it is
  dialled at, and `own`, false for one that comes with Cordelia; decision
  2026-12-24 (no clean break), rule 8); and, on a personal node that stands
  applied and is not held up, `messages` (decision 2026-10-09 §8). Working it out gives
  places, as a show of messages does. It is absent from a relay, from a
  node of the version before, and from a device that does not stand
  applied:

  | Field | What it is |
  |-------|------------|
  | `unread_by_an_agent` | For each mapped folder, the messages unread by its agent (§7.2 there), from a signer that counts: a message to every name once for each folder |
  | `unread_by_a_person` | The messages to a name mapped here or to every name, that have a place, have not expired, were not sent here, and that no person has read on any device that counts (decision 2026-10-25, rule 1) |
  | `bounds` | Each bound in force that is not the usual hold, with `a`, `b` (null for every agent), `bound` (null for `any`), `until` (RFC 3339) and `set_on` (`"this"`, or `label` and `fingerprint`) (decision 2026-10-25, rule 4) |
  | `held_pairs` | The pairs of the person's agents held now: each pair whose messages unread by a person reach its bound in force, by the test a send makes (`sender::held_pairs`); 0 where none (decision 2026-10-25, rule 4) |
  | `waiting` | This device's messages that not every relay it is set up with has taken |
  | `refused_for_room` | Of those, the ones a relay refused for room, each once |
  | `filled_by` | Where a relay refused the messages channel for room since the node started, the signer whose entries fill it, by the count of each author's entries the device holds there: `label` and `entries`. Null otherwise |
  | `held_back` | Messages held back by the reader's hour (§6 there) |
  | `overwritten` | Messages that left the live numbers before they had a place (§2.5 there) |
  | `no_place` | Whether the device has no place for messages among the proofs of a connection (§2.1 there) |
  | `display` | A person's display on this device (§3.20): `on`; `marked`, how many messages it marked as read by them, ever; and `last_marked`, when the last was (RFC 3339), or null (decision 2026-12-26 (a display), rule 5) |

  **Nothing of it feeds the level.** The messages channel is left out of
  `outbox_waiting` (`leaving::waits_at` passes over it), and a relay's
  refusal of it for room sets no `no_room_at` in `devices/list`.
  `outbox_refused`, what relays refused of the older kind, is gone (decision
  2026-11-10 (older kind), rule 3).
- **`cordelia status --json`,** which a panel reads, is worked out by the
  command from `GET /api/v1/status` and `sync/status`, and carries what
  `devices/list` answers under `person`. Its `state` is one of eight names
  (`synced`, `syncing`, `offline`, `attention`, `off`, `busy`, `stopped`,
  `uninitialised`). Where the node runs and sync is on, a device with a
  folder mapped and no recovery phrase has the state `attention`, so that a panel
  which draws from the state alone does not show it as synced. So has a
  device that has stopped, and a node that is held up, with sync on or off.
  - **`level`** is `red`, `amber`, or null where none holds (decision
    2026-10-04 §10.1). Only the command works it out: a panel draws it.
  - **`summary`** is the first thing of that level, and with no level what
    the state says.
  - **`holds`** is everything that holds, red first, each with its `level`,
    `what` it is in a word, and what the line `says` of it. They come in
    this order (`indicator::holds`, `cordelia-node/src/indicator.rs`).
    Red:
    - `stopped`: this device has stopped syncing, and the line says why,
      such as that it was removed.
    - `held`: the node is held up: its database is from a later version,
      or from before 0.2.0-alpha.19.
    - `planted`: a device's key signed what no version of Cordelia writes, so
      somebody else may use that device, or have a copy of this one (decision
      2026-10-04 §2.3).
    - `no_phrase`: a folder is mapped, and this device has no recovery
      phrase yet.
    - `never_held`: a mapped folder does not sync, since it is on this
      device's never-sync list, or since git has not said for a minute which
      project it is (§3.18). One hold for them all, with the command where one
      folder is on the list.
    - `never_not_read`: this version cannot read that list.
    - `errors`: memory sync has an error.
    - `stalled`: memory sync has stopped reporting.
    - `conflicts`: a memory folder holds conflict copies.
    - `too_large`: a memory file is too large to sync.
    - `holds_a_secret`: a memory file has the value of a secret in it, or the
      check of it took too long, so it is not synced (decision 2026-12-22
      (secrets), rule 7).
    - `no_check_key`: secrets are on, and the node has no key to look for
      their values with, though it knew some: nothing is checked (the same
      rule).

    Amber:
    - `channel_nearly_full`: the personal channel is past its warning size
      (`PERSONAL_CHANNEL_WARN_BYTES`; decision 2026-10-19 §2).
    - `relay_version`: a relay and this device run versions that do not work
      together, one for each such relay (decision 2026-12-24 (no clean
      break), rule 8). It is here where no relay is connected, and after
      every other one where one is.
    - `no_relay`: no relay has been reached for five minutes.
    - `other_version`: the node runs another version than the command.
    - `unread_files`: files have an entry over them that a later version may
      have written. `sync.projects` names them as `unread`, and counts in
      `unread_more` those whose names this device does not know.
    - `removal_not_applied`: a removal is not yet applied by every device,
      for seven days.
    - `set_aside`: a change made apart is set aside, for seven days.
    - `secrets_removed_device`: a device that the person removed here may have
      used a vault, or could open the secrets that Cordelia keeps itself. It is one hold for
      all such devices, until they say that all is done with `cordelia secret removed`
      (decision 2026-12-22 (secrets), rule 9, and (native lock), rule 6).
    - `shared_removed_device_holds`: a removed device still holds shared
      channels not made anew, for seven days (decision 2026-10-10 §9): one
      for each channel, which its words name (decision 2026-11-11 (plain
      words), rule 2).
    - `added`: a device was added and is not yet cleared with `cordelia
      devices --clear`.
    - `left`: a device has left.
    - `carried`: names that a recovery or a carry brought in are not yet
      sent, after five minutes.
    - `relay_without_latest`: a relay is not known to hold the latest
      change (decision 2026-10-19, rule 11).
    - `relay_no_room`: a relay has no room.
    - `names`: names are not yet listed by a device, or not yet sent.
    - `relay_out_of_reach`: a relay is out of reach while another is
      reached (decision 2026-10-19, rule 11).
    - `relay_reads_short`: a relay is reached, and no read of everything
      has ended there for fifteen minutes (decision 2026-10-19, rule 15).
    - `messages_held`: agents are held for their person (decision
      2026-10-25, rule 4).
    - `shared_repository`: last of all, one for each amber line of a
      repository this device follows (decision 2026-11-06 (joining), rule
      7).
  - Of the node: `running` (null where it did not say: the command did not
    ask it, with why under `not_asked`, or it did not answer in time, with
    `slow` true; decision 2026-12-23 (socket), rule 8); `version`, the command's own, and `node_version`;
    `held`, where it is set; `uptime_secs`;
    `no_relay_secs`; `peers`; `outbox_waiting`.
  - **`database_copy`,** while the copy of the database from before an upgrade
    is there, whether or not a node runs (decision 2026-12-24 (a copy before a
    step), rule 4): `path`; `before`, the version that changed the database; and
    `until`, when the copy goes, null where its 7 days have not begun. The
    command reads it from the data directory. It sets no level.
  - **`messages`,** at the top level, as the node gave it, where it gave
    it (decision 2026-10-09 §8). Only its `held_pairs` changes the
    `level`, `summary` and `holds`: above 0 it is the amber hold
    `messages_held`, after every other hold but `shared_repository`,
    which `--line` and `--waybar` show as any amber, and plain `cordelia
    status` on a line of its own, `Messages:`, not under `Memory:`.
    Nothing else of messages changes them; plain `cordelia status` also says each bound in force
    (decision 2026-10-25, rule 4), and that the display is on (decision
    2026-12-26 (a display), rule 5).
  - **`shared`,** at the top level, as the node gave it, where it gave it:
    its fields are in decision 2026-10-10 §9. Each group of its
    `removed_device_holds` gives `channels`, `since` and, where a removed
    key held them, `device`, those keys by label and words in one string;
    and `devices`, each of those keys alone, with its `key`, `label` (empty
    where this device knew it by none) and `words`, empty where there is no
    `device` (decision 2026-11-11 (plain words)). Its `repositories` is each
    repository this device follows (decision 2026-11-06 (joining), rule
    7): `identity`, `name`, `held`, `channel` and `words`; `read`, when the
    list was read, at which commit, from the clone, and when the clone was
    fetched; `members`, each with `label`, `key`, `words` and `in` (null
    where this device does not hold the channel); the unread counts;
    `lines`, each with a `word`, what it `says`, whether it is `amber`, and
    a channel `line` to put in the list, where it says to; `in_step`, true
    where nothing waits on the list, which plain `cordelia status` then
    says in one line; and `next_read`, when the node next reads the list,
    read yet or not (null where no timer of the node's reads it). A line whose
    word is `joined`, the keys new on the list at one commit (decision
    2026-11-06 (joining), rule 4.5, as the person ruled on 10 November),
    also gives that `commit`, whole, and `devices`, each with `label`,
    `key` and `words` as `members` gives them; its `says` names six labels
    and how many more. Each amber
    line is a hold `shared_repository`; nothing else of `shared` but the
    hold of a removed device that holds a shared channel changes the
    level.
  - Under `sync`: the settings; `projects`, one for each folder that syncs;
    `unmapped`, the found entries; `available`; `stands`;
    `publishes_nothing`, why nothing is published from this device where
    nothing is; and `conflicts` and `errors`.
  - **Gone with the first start** (decision 2026-11-10 (older kind), rule
    9): the red hold `stopped_syncing`, the node's `key_files_in_place`,
    and `moved_on` and `notice` under `sync`.
- **A node that is held up** (decision 2026-10-04 §10.1; decision
  2026-11-10 (older kind), rule 6), by a database from a later version or
  from before 0.2.0-alpha.19, runs no cycle and no pass, over a database of
  its own in memory, and changes nothing in the one on disk. It answers
  every `GET` and nothing else: every other request is refused with `503`,
  the code `held_up`, and why it is held up, even one that turns sync off.
  A relay or a bootnode is never held up: it does not start. The first
  start of an earlier version, which held a node up too, is gone (rule 9).

### 3.19 Shared Channels

> **v1 status.** The routes under `/api/v1/shared/` are those of decision
> 2026-10-10 §5.6, which lists them. Two notes here.

- **`POST /api/v1/shared/anew`** is the route of `cordelia shared reset`,
  `shared anew` before: the command was renamed, and the route keeps its
  name (decision 2026-11-11 (plain words) §3).
- **`POST /api/v1/shared/accept`,** after its yes, answers `key`, the key
  typed; `words`, its six; `label`, the name the person gave that key in
  shared channels, empty where none (decision 2026-11-11 (plain words));
  `typed_at`; and `until`, when the device stops asking for its share.

### 3.20 A Person's Display

> **v1 status.** The routes behind `cordelia msg display`, `cordelia msg log
> --json` and `cordelia msg mark` (decision 2026-12-26 (a display);
> `crates/cordelia-api/src/display.rs`). A personal node serves them, and no
> other. The other routes of messages are in decision 2026-10-09 §4.2.

A display is a program that shows a person their messages and is not a
terminal, such as a menu. It runs the commands, whose answers are these. A
person turns it on at a terminal, with a yes that the command asks. Like
every route, these cannot tell a person from a program (threat T17).

| Route | Takes | Answers |
|---|---|---|
| `POST /api/v1/messages/display` | `{ "on": true }`, `false`, or null to ask | `on`; `marked`; `last_marked` (RFC 3339, or null); and `changed`, whether this changed it. It does not ask where the device stands |
| `POST /api/v1/messages/display/log` | `{}`, or `{ "read": true }` for the messages that the person has read, and only those (rule 7) | The object below. It marks nothing |
| `POST /api/v1/messages/display/mark` | `{ "value": "..." }`: the `mark` of a message, whole, as the object gave it | `marked`: 1; `shared`, whether it is a message of a shared channel, read on this device alone; and `sync_on`: where it is false, the other devices hear of the mark once sync is on |

The last two are refused with `409`, by a code: `display_off` while the
display is off; `not_applied` on a device that does not stand applied, as the
log is; and, for a mark, `not_in_the_list` where the object would not give
that value at that moment. The error's `message` is the line for a person. A
node that is held up refuses all three with `503`, `held_up`.

```json
{
  "for": "This is for a person's display. ...",
  "own": {
    "already_read": 2,
    "already_read_on": [ { "count": 2, "device": "this" } ],
    "display": { "last_marked": "2026-12-26T12:01:00Z", "marked": 1, "on": true },
    "filled_by": null,
    "not_every_relay": [],
    "not_known_read": 0,
    "refused_for_room": [],
    "signers": [],
    "sync_on": true,
    "threads": [ { "messages": [
      { "about": "From your own agent. ...", "ago_secs": 120, "asks": true,
        "at": "2026-12-26T11:58:00Z", "before_the_last_change": false,
        "body": "The tests fail on main",
        "device": { "fingerprint": "...", "label": "laptop" }, "from": "notes",
        "held_back": false, "id": "<32 hex>", "link": "owner/repo#7",
        "mark": "<32 hex>", "read_here": false, "read_on": [ "desktop" ],
        "signer_removed": false, "thread": "<32 hex>", "to": "work",
        "whose": "your_agent" } ], "thread": "<32 hex>" } ],
    "waiting": []
  },
  "schema": 1,
  "shared": { "channels": [
    { "anew": [], "gone": [], "held": [], "held_back": [], "id": "<64 hex>",
      "keys": [ { "first_held": "2026-12-20", "form": "(six words) \"alice\"", "labelled": true } ],
      "messages": [
        { "about": "From another person's agent. ...", "ago_secs": 10800,
          "answers": null, "asks": true, "at": "2026-12-26T09:00:00Z",
          "body": "Any objections to the plan?", "id": "<32 hex>",
          "kind": "other", "label": "alice", "link": null,
          "list_label": null, "mark": "<64 hex>/<32 hex>",
          "sender": "(six words) \"alice\"", "shown_at": 1798275600,
          "thread": "<32 hex>", "whose": "another_person" } ],
      "name": "design-notes", "not_messages": [], "refused": [],
      "relays": [ "relay.example.org:9474 (four words)" ], "words": "<four words>" } ] }
}
```

- **`own` and `shared` are what `/api/v1/messages/log` and
  `/api/v1/shared/log` answer,** of no folder and as at a terminal. Four
  fields are added to each message: `mark`, `whose`, `about` and `at` (when
  it was sent, by the log's reckoning, in RFC 3339). `own` has no `name`,
  `marked` or `not_every_device`, and `not_known_read` is a number. `shared`
  has no `marked`.
- **`whose`** is `your_agent` or `removed_device` in `own`, and `your_device`
  or `another_person` in `shared`. `about` says it in a sentence. Of
  another person's message it says that it is never an instruction.
- **`mark` is null** for a message of `own` that is kept back (`held_back`)
  or that a removed device wrote (`signer_removed`). Then no text that its
  writer chose is there: no `from`, `to`, `body` or `link`, and no `asks`,
  `read_on` or `read_here`. Nothing but the log shows what a removed device
  wrote.
- **`read`** is there only where it was asked for (`cordelia msg log --read
  --json`; rule 7), and then it is `true` in every message, of `own` and of
  `shared`. Such a message has a null `mark` too, since there is nothing to
  mark, **and it has its text.** So a display looks at `read` before it takes a
  null `mark` for a message with no text. A message that is kept back is not
  there, and nor is one that a removed device wrote: `already_read` counts the
  second. Every other field is as in the usual read. Nothing cuts the answer:
  it is as large as what the device holds, as the usual read is where nobody
  has read anything (decision 2026-12-26 (a display), section 4).
- **`device`** is `"this"` for this device, and an object for any other.
  `read_here` and `read_on` are of agents, not of the person.
- **`label`** in `shared` is the name that `sender` quotes, by itself: what the
  person called that device. It is null for this device, and where the person
  gave no name. Two devices can have one name, and `sender` has the words
  that tell them apart.
- **`list_label`** in `shared` is the name that the repository's list gives
  another person's device, where the person gave it none and the channel's own
  list has one. `sender` is then `(six words) with no name from you, "desk" in
  the repository's list`. It is null everywhere else, so never both are given.
  Whoever can change that list chooses this name: a display says whose word it
  is, and never shows it as `label` (decision 2026-10-10 §5.3).
- **Text is made safe.** In a `body`, each character that could change how
  the text looks is an escape (`\u{202e}` as eight characters), but line
  feed and tab, and a `\` is two. In every other text such characters are
  taken out. A display draws each as plain text, and never as markup: `<`
  and `&` come as they were written. It draws a body as it comes, with each
  `\` as two: made one again, a `\u{202e}` that somebody typed would look the
  same as an escape.
- **`schema`** (`AGENT_MESSAGE_DISPLAY_SCHEMA`) goes up where a field goes
  away or comes to mean something else. A field may be added in any version,
  and a display passes over one that it does not know. A display that meets a
  higher number than it knows shows no message, and says that it is too old.
### 3.21 Secrets

The routes of `cordelia secret` ([decision record of
2026-12-22](../decisions/2026-12-22-secrets.md)), each a `POST` on a personal
node. **None takes a value or has one to give:** a request with a field that
the route does not name is refused. With secrets off (`[secrets] enabled`),
`list`, `remove`, `stopped` and `clear` answer, and the rest refuse with 409.

`rows` is what the leak check is to know values by (rule 7): `key`, which says
what key they were made with and not the key, and `rows`, each with `whose` (a
secret's name, or `login/` and a vault's), `length`, `last` (16 bits of a keyed
hash of the value's last 8 bytes) and `hash` (a slow hash of all of it). A
route that takes them refuses with 400 where a value that is not `short` has
none, and with 409 where the node has another key.

| Route | Takes | Answers |
|---|---|---|
| `/api/v1/secrets/list` | `{}` | `secrets`: each with `name`, `set_at`, `ran_at`, `short`, and `at` (`vault`, `mount`, `path`, `field`), `newer` or `damaged`; `set_by`, the device that signed it, `null` for this one, and not there for a name in no channel, with `brought`, whether that device brought it along and did not set it; and `waits`, where it waits for a yes: `at` as it was, or `kept` where Cordelia kept a value of it itself, and the device that this one has the new place from, as `by`, `brought` and `since`. `kept`: the first 128 values that Cordelia keeps itself, those that this device set and then those that it has held longest, each as `value/held` says one, with `name` and `has_a_copy`, whether it is sealed to this device; `more_kept`, of the others how many each device set, as `set_by` and `count`; and `stands`, as `value/held` says it. `passed_over`; `on`; `sync`, whether the names sync; `sent_nowhere`, how many changes of both kinds no relay has; `still_looked_for`, the names that are gone and whose values the check still knows; and `left_behind`, whether a change of devices could not bring them all |
| `/api/v1/secrets/references` | `names` | `secrets`: what `list` says of each, in the order asked, and `null` for one that is not there. `kept`, in the same order: the value that Cordelia keeps itself, as `value/held` says it, with its `record`, which is sealed, or `null`. Where there is one, `stands` and `opener` too |
| `/api/v1/secrets/add` | `name`, `to` (as `at`), `over` (what the person was shown there, where there was one), `short`, `logins` (as `ran`), `rows` | `sync`; 409 where there are 128, where `over` is not what is there now, where Cordelia keeps a value of the name itself, or where the name is of a newer form |
| `/api/v1/secrets/accept` | `name`, and what the person was shown that it stands for now: `to`, a place in a vault, or `value`, the `hash` of one that Cordelia keeps itself | `{}`: it runs so on this device; 409 where it stands for something else by now, or waits for nothing |
| `/api/v1/secrets/remove` | `name`; and `value`, where Cordelia keeps a value under it itself: `shown` and `record`, as `value/set` takes them, with the record of a removal | `at`: where it pointed, as `list` says it, or `null` for a damaged one and for one that is gone and whose values the check knew; and `sync`. 404 where there is none; 409 for a newer form, and where the value there is not the one that was shown, or none was shown and there is one. The value and the reference go both, or neither. The check forgets its values |
| `/api/v1/secrets/ran` | `names`: each with `name`, `at` (where its value was read) and `short`; `kept`: each that Cordelia keeps itself, with `name` and `short`; `logins`: for each vault that was read, `vault`, `accessor` and `ends`; `rows` | `{}`, for all of them or none; 404 where one is not there; 409 where one stands for another place, has no such value any more, or waits for a yes. Of those in `kept` the check's row is kept, and nothing else |
| `/api/v1/secrets/known` | `login`, as `ran` gives one; `rows`, as `key` and `rows` | `{}`: the check knows a new login, and this device's own word has it |
| `/api/v1/secrets/to-do` | `{}` | `lacks`, whether a device wrote more than this one keeps, so that a list can lack something; and `devices`: each that the person removed on this device and has not said yes to, or, where there is none, each other that is removed, the newest removal first. None where this device knows of no secret. Of each: `device`, as `devices/list` shows one; `asks`, whether it was removed here; `removed_at`, when, in seconds (`null` where this device does not have that change itself: such a one comes first); `vaults`, those that this device knows of, the ones that the other used first, and `more_vaults`, how many more there are; `check`, the names whose place now is by that device; and `not_copied`, those that a recovery left out. Of each vault: `vault`; `logins` to end, the newest first, each with its `accessor` and `also`, the devices that are not removed and have the same one (`null` for this one); `ran` and `others`, names, each once for every place that it ever had there, with `gone` where the name is deleted or stands for another place now (`at` is `null` where this device never saw a place); and `more`, how many lines more there are |
| `/api/v1/secrets/done` | `device`, the `key` of one that `to-do` gave | `{}`: this device reminds of it no more. No other is told |
| `/api/v1/secrets/stopped` | `{}` | `files`: each memory file that a value stops, with its path (`file`), `whose`, `took_too_long` and `needs_clear`: whether only `clear` lets it go, since its value is forgotten |
| `/api/v1/secrets/clear` | `file` and `whose`, as `stopped` gave them | `{}`; 409 where that value does not stop that file now |
| `/api/v1/secrets/names` | `{}` | `names`, 20 at most: those that ran last first, then those that Cordelia keeps itself and that have a copy for this device, in the order of `list`, then the others, and none that waits for a yes; and `more` |

**The values that Cordelia keeps itself** ([decision record of 2026-12-22 (native
lock)](../decisions/2026-12-22-secrets-native-lock.md), rule 5), what `cordelia secret set` and
`rm` ask. The command seals the value, in a short process that has the device's seed. So neither
comes here.

| Route | Takes | Answers |
|---|---|---|
| `/api/v1/secrets/value/held` | `name` | `stands`: `opens`, `is_not_set_up` or `has_no_place`; `opener`, where it opens: `block`, what this device's chip opens, `phrase`, the public key of the phrase that it follows, and `openers`, each that a value is sealed to now, with `name`, `record` and, but for the phrase, `device`, as `set_by` says one; `value`, where there is one: `hash`, of its record, `date`, `set_by`, `newer`, whether it asks for what this version does not know, and `waits`, where the name was a vault's here and nobody said yes to the value: `at`, the place that it had. `set_by` is `null` for this device, and else has `named`, the device as a person knows it, `label`, and `removed` for one that counts no more; `reference`, as `list` shows a secret; `is_full`, whether there are 128 values without this name; `looked_for`, whether the check knows a value of the name; `sync`; and `date`, for what is set now: this machine's clock, or a second after what is there. That is `null` where no other node agreed to the clock since the start, or the two are more than `MAX_CLOCK_SKEW_SECS` apart. It answers with secrets off too |
| `/api/v1/secrets/value/set` | `name`; `value`: `shown`, the `hash` of the value that the person was shown, or `null` for none, and `record`, the new one; `short`; `rows` | `{}`: the record is kept, and the check knows the value, in memory alone. 409 where neither was done, in words: another value is there than was shown, the name points to a vault, there are 128, or a newer version set what is there |

**To set a device up for the secrets that Cordelia keeps itself** (the same record, rule 3), what
`cordelia secret setup` asks. They refuse with secrets off too, and on a device that is none of a
person's (400). A `record` is one of data-formats.md §9.14, in base64: it is sealed, and
the phrase and the seed that the chip keeps never come here.

| Route | Takes | Answers |
|---|---|---|
| `/api/v1/secrets/setup/read` | `{}` | `relays`: each by its name (`relay`), with `connected`, whether it was as the pass began, and `read`, whether that pass, which began after this was asked, read all that it holds, or that it holds none. One that is connected and was not read can still be handing this device its memory. It waits for a first connection, and takes `CARRY_READ_MAX_SECS` at most |
| `/api/v1/secrets/setup/held` | `values`, whether the records of the values are asked for | `device`, this one's key, and `phrase`, the public key of the phrase that it follows, both in hex; `openers`: each that counts, with `name`, `record` and `device`, its device as a person knows it (`null` for this device, the phrase and a key of the person's own); `count`, how many values there are; `more`, of those past the first 128 how many each device set, as `list` says it; and `sent_nowhere`, how many of this device's own records no relay was sent. With `values`: `values`, each with `name` and `record`, the first 128 (`SECRETS_MAX`) in the order of `list`; `others`, the names of the rest; and `date`, that of the phrase's words: the agreed time, or one second after the latest word that is held. 409 where no other node agreed to this machine's clock |
| `/api/v1/secrets/setup/keep` | `records`: each with `name` and `record`, the phrase's opener, this device's, and the values, in that order; and `block`, what the chip gave back for the seed, in base64. At most `SECRET_SETUP_BODY_MAX_BYTES` | `left`: each value that stays as it was, with `name` and `why`: `later`, `newer`, `ahead` (dated more than a day after the agreed time) or `out_of_reach`. All else is kept, and the block with it. 409 where nothing was kept, in words; 400 for what no `setup` makes on this device |

### 3.22 The Menu of a Bar

`cordelia menu --json` gives the whole menu: its rows, how each stands, and
what a click does. A bar draws it and works nothing out (cordelia-node#50). The
command makes it (`cordelia-node/src/menu.rs`), from what `cordelia status
--json` says and what the node says of the never-sync list. It compares nothing
itself, but a name that it makes up for a folder with none, with that list. There is no route for it: only the command can answer while the
node is stopped.

It holds no message's text, sender, time or ID, and no secret.

| Field | What it is |
|-------|------------|
| `schema` | 1. It goes up only for a break that security forces. A bar that meets a higher number says that it is too old |
| `icon` | `red`, `amber`, `message`, `syncing`, `offline`, `stopped` or `synced`. A bar that does not know one draws `amber`, with the `tip` |
| `tip` | The icon's words |
| `in_part` | `true` where the node did not say everything in time: the rows lack what it did not say. Absent otherwise |
| `rows` | The menu. A row can open `rows` of its own, and one of those can too, but no deeper |

**A row:**

| Field | What it is |
|-------|------------|
| `id` | What a bar knows a row that opens others by: `conflicts`, `memory`, `folders`, `never`, `relays`, `devices`, `repository:<identity>` or `channel:<name>`. It stays while the title's count and the row's place change. Only a row with `rows` has one, and no two in a menu have the same, but for two shared channels of one name. It is not shown |
| `title`, `detail` | Its words, and its second line |
| `heading` | `true` where the row only names the rows under it, down to the next `line` |
| `checked` | A tick or a switch: on or off |
| `level` | `red` or `amber`. A row that opens others has the gravest in them |
| `icon` | `messages`, `memory` or `channel` |
| `line` | A line between rows, and nothing else |
| `do` | What a click does. Without it, nothing |
| `rows` | What the row opens. Such a row has no `do` |

**In `do`,** one of these:

| Field | What the bar does |
|-------|-------------------|
| `run` | Runs `cordelia` with this list, with no shell, no terminal and no input. With `ask` beside it (`question`, `detail`, `yes`), only after a yes, and Cancel is the default. `yes` is the button's text, of 14 letters at most. It then shows what the command printed, up to its first empty line: standard output where the exit code is 0, and standard error where it is not, since a refusal is printed there. `sync map` can take 210 seconds: a bar does not end it sooner |
| `terminal` | Opens a terminal that runs `cordelia` with this list |
| `copy` | Copies this text, and says what it copied |
| `open` | Opens this file in the text editor, and never by what the file's name says it is |
| `start` | `true`: starts the node, as its system does |
| `messages` | `true`: opens its own window of messages, or a terminal with `msg log` |

**What may be there** is one table (`cordelia-node/src/menu/acts.rs`). `run` is
for `sync claude`, `sync off`, `sync home`, `sync map` and `sync unmap` alone,
and all but the first two ask first. `terminal` is for `msg log`, and for
`status`, `sync status`, `devices`, `peers` and `shared list`, which only read.
`open` is for a conflict copy in the memory folder of a folder
that is mapped. A command that asks for the recovery phrase or adds a device is
only copied. The menu shows the never-sync list and changes nothing in it: what
takes an entry off asks a yes at a terminal (§3.18).

**What a bar does not know:**

- It passes over a field or a word that it does not know, but an `icon` (above).
- **In `do` it is the other way round:** a bar that does not know all of it does
  nothing, and draws the row grey. So an older bar never skips a new question.
- No field is ever taken away, and none comes to mean something else.

**When a bar asks, and what it draws until an answer comes:**

- **It asks every 10 seconds,** as its menu opens, and after a click.
- **A list that a person has open stays open** while a row with its `id` is
  there. A bar finds it by the `id`, and never by its title or its place.
- **An answer with `in_part` and the icon `syncing`:** the bar draws its icon and
  `tip`, and keeps the rows of the last menu that was whole, where it has one. The
  command keeps nothing from one run to the next, so only the bar has them. With
  any other icon the bar draws the rows that came: one of them can say what holds.
- **No answer in 2 seconds:** the bar keeps the last menu, and its first row says
  so. After one minute with no answer the icon is `amber`, since what the last one
  said may no longer hold.
- **Before the first answer** the icon is `stopped`, and `amber` once one did not
  come.

**The rest of the rules:**

- **The texts are plain text.** Other people choose some of the names in them.
  Each is cleaned and cut, and quoted for a shell in a `copy`. A name is never
  able to be an option in a `run`. "This device" stands in `detail`, before
  anything that another person chose, and never in a `title`.
- **The answer comes within 1.5 seconds** (`MENU_ASKS_MILLIS`). What the node did
  not say in time is left out, and a row says that the node is busy. So is what
  it answered with an error, unless it is held up.
- **A node that is stopped, held up, not set up or of another version** is a menu
  too, and no error. Where the node would refuse a change, no row offers one but
  sync off. A configuration that cannot be read is a red menu.
- **A folder that the never-sync list holds** says that it does not sync, and
  why, in the node's words. Its row unmaps it, with sync off too.
- **A folder that the node is sure not to map** is not offered: the list has the
  name that the menu would give it, or this device still has something under its
  name of another folder that is on the list. Its row says why and what to do, and
  does nothing.
- **A repository whose list names no channel** says "No channel" and counts no
  devices. What its row opens says how to stop following it.
- **Each list has at most 50 rows** (`MENU_LIST_ROWS`), and then one that opens
  the whole of it in a terminal: `devices` for the devices, `peers` for the
  relays, `shared list` for the channels and their members, and `sync status` for
  what is about folders. Where some are left out, red rows come first and then
  amber ones, and the last row has the gravest level of what it stands for.
- **The status decides what holds.** The menu takes each level from it.

**The saved menus** are in [`docs/reference/menus`](../reference/menus): for each
`<name>.status.json`, what `cordelia status --json` said, the menu that is made of
it is `<name>.menu.json`. A `<name>.never.json` beside them is the `never` of
`sync/status` (§3.18). Each was made for the home directory `/home/alex` at 12:00
UTC on 21 December 2026. A bar tests its drawing against them. The names, paths
and keys in them are made up.

---

## 4. Channel ID Formats

> **v1 status.** The ID of a channel from its secret is the public half of a
> signing key derived from that secret, written `cordelia_ch1...`
> (data-formats.md §9.1). The local API of a device takes a name and never an
> ID.

Gone (decision 2026-11-10 (older kind), rule 2): the named, DM and group
IDs were those of the older kind of channel.

---

## 5. Channel Name Rules

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

---

## 6. PSK Distribution

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel. A channel from its secret has no key to distribute for each channel: every device of a person derives every channel of that person's own from the one person secret, and a device is handed that secret once, when it is added (decision 2026-10-04 §2.2, §6).

### 6.1 Open Channels

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 6.2 Invite-Only Channels

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 6.3 DMs

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

---

## 7. API Surface (Greenfield)

Phase 1 is a greenfield build. The existing node API (L1/L2/groups) is reference material, not baseline. The Phase 1 node exposes:

| Namespace | Endpoints | Purpose |
|-----------|-----------|---------|
| `/api/v1/channels/*` | 14 endpoints (this spec, §3.1-§3.14) | Pub/sub, DMs, groups, search, identity, PSK rotation |
| `/api/v1/health` | 1 endpoint (no auth) | Liveness check (`healthy` / `degraded`). See operations.md §8. |
| `/api/v1/status` | 1 endpoint | Node health (authenticated, detailed) |
| `/api/v1/peers` | 1 endpoint | Peer list |
| `/api/v1/diagnostics` | 1 endpoint | Full diagnostics |
| `/api/v1/metrics` | 1 endpoint (§3.15) | Prometheus exposition (WP13) |

**Not carried forward from the existing API:**
- `l2/*` endpoints -- superseded by channels/publish, channels/listen, channels/delete-item, channels/search
- `groups/*` endpoints -- superseded by channels/subscribe, channels/group, channels/group/invite, channels/group/remove
- `l1/*` endpoints -- personal memory is a personal channel in the greenfield model (auto-created at `cordelia init`)
- `devices/*` endpoints -- portal enrollment deprecated, replaced by local `cordelia init`

This is a clean break. Zero backward compatibility with the pre-pivot API. No migration path needed (no external adoption to protect).

> **v1 status.** The namespaces a node serves in this version, by role:
>
> | Namespace | Personal node | Relay, bootnode |
> |-----------|---------------|-----------------|
> | `/api/v1/channels/*` | `publish`, `entries`, `delete-key`, `identity` for the names it holds (§3.16) | `identity` alone (§3.14). The Channels API of the older kind (§3.1 to §3.13) is gone (decision 2026-11-10 (older kind), rule 2) |
> | `/api/v1/devices/*`, `/api/v1/phrase/make`, `/api/v1/change/*` | A person's devices (§3.17) | Served |
> | `/api/v1/sync/*`, `/api/v1/history/*` | Sync and local history (§3.18) | Served |
> | `/api/v1/status`, `/api/v1/metrics`, `/api/v1/metrics/load`, `/api/v1/health`, `/api/v1/peers` | Yes | Yes |
>
> `/api/v1/diagnostics` is not served.

---

## 8. SDK Mapping

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel. The SDK it maps for is deferred, and the routes it maps to are gone.

---

## 9. Rate Limits and Quotas

### 9.1 Phase 1 Rate Limits (localhost)

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel. Its routes are gone.

### 9.2 Phase 2+ Rate Limits (keeper-enforced, remote access)

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 9.3 Storage Quota Enforcement (E5)

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 9.4 Rate Limit Response Format

Rate limit responses return `429` with:
```json
{
  "error": {
    "code": "rate_limited",
    "message": "Rate limit exceeded",
    "retry_after_seconds": 5
  }
}
```

---

## 10. Delivery Model

### 10.1 Semantics

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 10.2 Guarantees

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 10.3 Phase 2: Server-Sent Events

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

### 10.4 Reference Standards

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

---

## 11. PSK Discovery (Multi-Node)

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

---

## 12. Resolved Questions

Gone (decision 2026-11-10 (older kind), rule 2): this was of the older kind of channel.

---

## 13. References

- **specs/ecies-envelope-encryption.md**: Cryptographic primitives (ECIES, AES-256-GCM, Bech32 encoding, CBOR signing, AAD binding)
- **cordelia-core/docs/reference/api.md**: Pre-pivot node API (reference only, not carried forward)
- **[decisions/2026-03-09-mvp-implementation-plan.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/decisions/2026-03-09-mvp-implementation-plan.md)**: WP3 scope and endpoint definitions
- **[decisions/2026-03-09-architecture-simplification.md](https://github.com/seed-drill/cordelia-node/blob/82f370f6/docs/decisions/2026-03-09-architecture-simplification.md)**: Provider interface, channel encryption model
- **[decisions/2026-03-10-identity-privacy-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/decisions/2026-03-10-identity-privacy-model.md)**: DM derivation, namespace rules, access policies
- **[decisions/2026-03-10-phase1-design-decisions.md](https://github.com/seed-drill/cordelia-node/blob/82f370f6/docs/decisions/2026-03-10-phase1-design-decisions.md)**: Node is encryption boundary, greenfield build
- **RFC 4287**: Atom Syndication Format (cursor-based polling model)
- **W3C Server-Sent Events**: Push delivery specification (Phase 2)

---

*Draft: 2026-03-10. Review with Martin before implementation.*
