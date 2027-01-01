# The network

One binary, `cordelia`, runs in one of three roles (`[network] role`; any
other word is refused when the file loads, in
`crates/cordelia-core/src/config.rs`). Nodes talk over QUIC. Each node has
an Ed25519 key, and its certificate carries it, so a peer's key is whatever
its certificate says (`crates/cordelia-network/src/transport.rs`).

## Roles

- **personal** (the default): a person's device, such as a laptop or a desktop. It dials out and does not listen. It dials only the relays it is set up with, and shares no peers with anyone (decision 2026-10-14). It keeps entries of its own channels in its own database.
- **relay**: listens, dials any peer, shares peers, and keeps the entries of channels for devices. It holds no key to read them. It is the only role that answers the entry streams below.
- **bootnode**: listens and shares peers. It keeps nothing and is never made a hot peer.

A node says its role in the handshake; a relay also says `heads`
(`handshake_roles` in `crates/cordelia-node/src/p2p.rs`). A node refuses
inbound connections if it is personal (`p2p_loop`).

The handshake names protocol version 2 (`PROTOCOL_VERSION`), and a node
takes no other. A node of alpha.23 or before says 1: it is refused, both
ways: the node it dials refuses the version (`incompatible version
range`), waits until the refusal has arrived, at most for the handshake's
10 s, and closes the connection, so it is never handed a seal it cannot
open. This version tells its person so, in the status and in the relay's
line, with the words of `versions_apart` in `crates/cordelia-api/src/look.rs`
(decision 2026-12-24 (no clean break), rule 8). Its devices show `memory offline` (`crates/cordelia-network/src/handshake.rs`;
decision 2026-12-16 (post-quantum seals), rules 10 and 11).

A personal node names its relays under `[[network.bootnodes]]`: an address
and, usually, the key that must answer there. With none named it uses the
two default relays compiled into the binary. A key that does not match is
refused. It learns of no relay from DNS or from a peer (`relays_dialled` in
`crates/cordelia-network/src/bootstrap.rs`; decision 2026-10-17 §1).

## Connections and the governor

Every peer is cold, warm, hot or banned. The governor ticks every 10 s and
returns what to connect and what to close
(`crates/cordelia-network/src/governor.rs`, function `tick`). Targets come from `[governor]` in the
configuration. The defaults are hot 2, warm up to 10, cold up to 50, and at
least one hot peer a relay; a relay's own file may set more.

- It promotes warm peers to hot at random, never a bootnode, so a peer cannot choose its place.
- A peer silent for 90 s (three missed pings, 30 s apart) is reaped.
- Once an hour, with up to five minutes of jitter, churn swaps one hot peer. On a bootnode it also closes a fifth of the warm peers. A relay's warm churn closes nothing (decision 2026-10-22 §7.6, issue #68).
- A breach of a rate limit, a bad identity or abuse bans a peer for 15 minutes, an hour or 8 hours, doubling each time up to 7 days.
- `governor_for` in `p2p.rs` is where the role decides. A personal node dials only relays, and **churn never closes one of its relays** (decision 2026-10-17 §2). A relay's warm churn **closes no connection** (decision 2026-10-22 §7.6). A bootnode churns as before.

The loop also dials each configured relay that is not connected, again and
again: the wait doubles from one tick to 30 s while none is connected, and
to 15 minutes while another is (`relay_backoff`).

On a device a relay has two addresses at most, the first IPv4 and the first
IPv6 of its name (decision 2026-12-31, `crates/cordelia-node/src/p2p/relay_addresses.rs`).
One dial tries the one where the relay last connected, then the other. A
device that does not listen has a new UDP socket for each address that it
dials (decision 2027-01-01).
Where a dial fails and no relay is connected, it looks the names up again,
once in 30 s at most. A relay whose name fails in a lookup keeps its last
addresses. Of the relays due a dial, the one tried the longest ago is first
(`relay_turns` in `p2p.rs`).

Every stream opens with a protocol byte, then length-prefixed CBOR, and
every read and write has a 10 s timeout
(`crates/cordelia-network/src/codec.rs`). Streams in use: handshake,
keep-alive, peer sharing, and four for entries: show, prove, pull and push,
plus one between relays that an operator lists together. The older streams
for channels of the older kind are refused or answered with nothing
(decision 2026-11-10 (older kind), rule 7).

## The loop's turns

`p2p_loop` runs one `select!` over timers. For a device the turns are:

- **The whole pass**, every 10 s and when a command asks for one.
- **The send pass**, every 2 s and as soon as something is written.
- **Hourly**: messages clear what expired; and every 10 minutes the node reads the repository lists it follows (see `messages.md`).
- **Governor tick**, every 10 s, and the redial turn each second.

A node starts its loop after a short wait fixed by its key, up to 5 s, so
nodes do not all begin together.

## Passes and pulls between a device and its relays

`DeviceEntries::pass` in `crates/cordelia-node/src/device_entries.rs`. Only a
personal node that follows a phrase has any of it. Each relay has its own
turn, one at a time, so a slow relay holds up only itself.

A whole pass, at each relay:

1. **Show** the change entries (the entries that say who your devices are, see `devices.md`) and deal with what comes back. A relay may answer "show it whole" or hand another entry; a relay that gives no leave is asked again after a doubling wait.
2. With leave, for each channel of its own: **prove** that it holds the channel's key (once per connection and again after a day), **pull** pages from the place it keeps, and **push** what that relay has not been sent. Once a week it reads each channel again from its start, and sends again what of its own the relay does not hand (`crates/cordelia-api/src/at_relays/from_start.rs`).
3. Shared channels have a pass after these, within a quarter of the byte budget, so your own channels always keep three quarters.

A device that wakes shows on every connection first and waits up to 30 s
for each relay to answer, then pulls at once. A pull is allowed only on a
channel proved on that connection. A relay that is not listed by key hands
small pages (128 KiB of entries). What a device takes goes through one door,
`crates/cordelia-api/src/take.rs`.

## What a relay keeps

`crates/cordelia-storage/src/relay.rs` and
`crates/cordelia-node/src/relay_entries.rs`.

- **Entries, not meaning.** It checks both signatures of an entry and keeps the newest revision for each author in each slot (function `take`). It needs no list of members. For change entries it keeps up to eight heads for an author in a slot (decision 2026-10-24 (removal), rules 14 to 16).
- **Room.** A channel may hold 16 MiB. The relay as a whole holds `node.max_storage_bytes` (1 GiB by default); at its cap it takes no new channel and drops nothing. One address may bring only 256 new channels in an hour.
- **Each holding has a mark** (8 random bytes). A place means something only within one mark, and up to the highest that the relay has given out there. Asked from any other, it hands the channel from the start.
- **Use.** A proof or a show of an entry it holds counts as use. Uses are written once a minute. An hourly sweep drops a channel unused for 90 days (`sweep_unused`) and a slot whose entries are all deletes held 90 days (`sweep_deletes`). A channel that the sweep of deletes empties keeps its places at the relays it works with, so the same deletes are not pulled back. A device that holds the channel, told that the relay holds nothing of it, sweeps the deletes it has held for 90 days before it sends the channel again (`cordelia_api::at_relays`). A delete that the device stored later than the relay, or keeps for a folder, is sent back, and goes from the relay 90 days later. In a used channel nothing goes for its age, except old deletes (decision 2026-12-22 (what a relay keeps)). It goes by a time that a node which connected has agreed to, never by the relay's clock alone (decision 2026-12-23 (forgetting), rule 1).
- **At the cap, a warning.** The first entry refused at the cap is logged at once, at `WARN`, and then one line an hour at most, with the count since the last (`RELAY_NO_ROOM_WARN_INTERVAL_SECS`; function `refused_for_room`).
- **Relays that work together** (listed by key) pass entries to each other every 5 s and pull every 10 s, with how long each has held a channel.

A relay never reads an entry. A removal is the device's act: the relay only
stores what passes its checks.
