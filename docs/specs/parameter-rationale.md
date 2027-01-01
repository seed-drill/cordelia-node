# Parameter Rationale

> Every configurable parameter in Cordelia with its value, rationale,
> trade-off, and what happens if you change it. No magic numbers.

**Principle:** If you can't explain why a number is what it is, it's a guess
pretending to be a design decision. Every parameter here has a derivation
or a reference.

---

## 1. Transport Parameters

### keep_alive_interval = 15s

**Rationale:** The QUIC transport sends PING frames at this interval to prevent
idle disconnection. Must be less than `max_idle_timeout / 2` to ensure at least
2 PINGs arrive before timeout. With `max_idle_timeout = 60s`, any interval
< 30s works. 15s gives a 4x safety margin.

**Reference:** Quinn default is None (no keepalive). Cardano uses TCP with
30s keepalive at the application layer.

**If you increase to 30s:** 2 PINGs per idle window. One lost PING = 50%
coverage. Risk of false idle timeout on lossy networks.

**If you decrease to 5s:** More bandwidth (1 PING every 5s per connection).
With 15 connections, that's 3 PINGs/s. Negligible but wasteful.

### max_idle_timeout = 60s

**Rationale:** How long a QUIC connection survives with zero traffic (no PINGs,
no data). This is a safety net -- if keepalive PINGs stop (endpoint frozen,
network black hole), the connection closes after 60s. Must be > 2x
`keep_alive_interval` to avoid false positives.

**Reference:** Quinn default is 60s. Cardano's TCP has no idle timeout
(relies on keepalive exclusively).

**If you increase to 120s:** Dead connections take 2 minutes to detect.
Acceptable for production. Increases convergence time after partition.

**If you decrease to 30s:** Aggressive. A single lost keepalive PING (at 15s
interval) could close the connection. Not recommended on lossy networks.

### incoming_handshake_timeout = 10s

**Rationale:** Maximum time to complete the QUIC/TLS handshake for inbound
connections. BV-23 showed that without this timeout, a stalled handshake
blocks the entire select loop. 10s is generous for a LAN handshake (~1ms)
and sufficient for high-latency WAN (~500ms RTT × multiple round trips).
It is `STREAM_TIMEOUT_SECS`. Cordelia's own handshake has
`HANDSHAKE_TIMEOUT_SECS` after it, the wait for its first stream included
(decision 2026-10-22 (memory), rule 14), so a connection holds a place for
at most 20 s before its peer has said its handshake. The wait for a refusal
to arrive is within that too (decision 2026-12-24 (no clean break), rule 8).

**If you increase to 30s:** Stalled handshakes block accept for longer.
Other operations (push, sync, peer-sharing) are delayed. Not recommended.

**If you decrease to 3s:** May reject legitimate connections on slow networks.

### address_validation = always, by Retry; tokens for later connections = 0

**Rationale:** A first packet can say that it comes from any address. So a
node answers each with a QUIC Retry, and keeps a place for a connection only
once its address has answered (decision 2026-10-22 (memory), rule 13).
A node hands no token for a later connection (quinn's
default is two, good for two weeks): each connection's own Retry is what
says that its address answers.

**What it costs:** one round trip on each new connection.

**If you validate only past a threshold:** the round trip is saved in quiet
times, for a second way in that only an attack uses, and a count of
unanswered packets for each address.

**If you hand tokens:** a connection made again from the same address saves
the round trip, and whoever was at an address once can take its places for
as long as a token is good, from anywhere.

### PROTOCOL_VERSION = 2

**Rationale:** The version a node names in its handshake, as both ends of
its range: it takes no other (`handshake.rs`). Version 2 is the switch to
hybrid seals (decision 2026-12-16 (post-quantum seals), rules 10 and 11):
a node of version 1, alpha.23 and before, seals with X25519 alone, and
would refuse a hybrid change entry, share or offer as malformed. So the
two refuse each other at the handshake, and a node of version 1 is never
handed a seal it cannot open, nor hands one that a quantum computer
opens. One clean switch, relays first and every device the same day (the
owner, 24 November: "no retro compat needed for alpha").

**If you keep 1:** a node of alpha.23 connects, and refuses each hybrid
change entry, share and offer it is handed as no entry of its kind (rule
11), and its person is not told why: its status does not say `memory
offline`.

**If you offer a range (1 to 2):** the same, by negotiation.

### max_concurrent_bidi_streams = 8, no unidirectional streams

**Rationale:** How many streams a peer may have open on one connection at
once (`QUIC_MAX_BIDI_STREAMS`, decision 2026-10-22, memory across
connections, rule 9). Each exchange (a push, a sync, an announcement) is
one stream, and a node handles the streams a peer opens one at a time
(`handle_peer_streams`), so a stream beyond the first only waits; and each
open stream may hold 268 KiB of quinn's reassembly beyond its data (below),
so 64 streams make that about 17 MiB a connection, and 8 about 2 MiB. The protocol uses no unidirectional streams, so a peer may open
none.

**What opens streams on one connection at once.** A device: one for its
pass at each relay, one for a waking show, one for a hand-over ask, and
one for each read a command asks of it (a carry or a recovery): about
four. A relay to a device: its own fetch, one at a time. Between relays,
which keep 64 when they list each other by key (rule 12, §13): a pass on
and a pull. An opening that waits for a stream waits at most `STREAM_TIMEOUT_SECS`
(`open_bi`), and fails as it would on a connection lost.

**The handshake's stream.** The end that dials holds one of its streams
for as long as the connection lasts: quinn frees a stream that a peer
opened once both its halves are done, and the half that the accepting end
writes in the handshake is stopped by the dialler after its handle has
gone, and so is never freed. So the dialler may have 7 open where 8 are
allowed (63 of 64 before). It was so before change F; what a device
opens at once to a relay is about four. **Streams come back two at a
time:** quinn tells a peer it may open more only once more than an
eighth of the limit has been freed (quinn-proto 0.11's
`queue_max_stream_id`), so at 8 a stream that closes gives the peer
nothing until a second does (at 64 it was nine at a time). An opening
that finds every stream in use waits for two to end.

**History:** It was 1000, raised from Quinn's 100 after BV-22, where
streams that were never closed used the allowance up. Those are closed
now. 1000 streams, each with its own buffer, let one connection hold
over a gigabyte of a node's memory. It was then 64, until change F.

**A connection whose streams hold nothing** is closed after 8 in a row
(`MAX_EMPTY_STREAMS_IN_A_ROW`, derived: `QUIC_MAX_BIDI_STREAMS`), each
counted before its first byte is read (rule 9). A peer that gives up every
stream it has open leaves 7 at most, because the handshake holds one. So a
lower number would close honest peers of a node that was slow for a while,
and a higher one buys nothing. A relay listed by key may have 64 open, and
is closed after 64 (`MAX_EMPTY_STREAMS_IN_A_ROW_LISTED`, derived:
`QUIC_LISTED_MAX_BIDI_STREAMS`). A stream that names no protocol the node
knows counts as a request on the streams of entries (§4).

**If you raise it:** each stream a peer opens and the node does not read
can hold 268 KiB of reassembly beyond its data. **If you lower it below
four:** a device's pass, show, hand-over ask and a command's read could
not all be open to a relay at once, and one would wait.

### stream_receive_window = 31.5 KiB, receive_window = 288 KiB

**Rationale:** How much a peer may send before this node has read it: two
small messages on a whole connection (`QUIC_RECEIVE_WINDOW`), and on a
stream what leaves every stream a peer may open within seven eighths of
that (`QUIC_STREAM_RECEIVE_WINDOW`, 32,256 bytes), rule 8. The first is
what bounds the memory one connection can make a node hold unread.
Quinn's default has no limit for the connection. A relay listed by key
may send one message on a stream and two on the connection, as before
change F (§13, rule 12).

**Derivation:** The largest thing a device of this version sends is one
small message (`SMALL_MESSAGE_BYTES`, §13); two on the connection let a
second request arrive while the first is read. With 200 connections a
relay holds at most 56 MiB unread (it was 400 MiB at a message and two).
A stream's window is seven eighths of the connection's divided by the
streams a peer may open (`QUIC_MAX_BIDI_STREAMS`), checked at compile
time: (294,912 − 36,864) / 8 = 32,256.

**Why a stream's window is not a small message, nor an eighth of the
connection's.** A node reads the streams a peer opens one at a time
(`handle_peer_streams`). At a stream window of a small message, two
streams queued behind the one being read held all the connection's
credit, and the stream being read, and the relay's own fetch on the same
connection, waited out STREAM_TIMEOUT (§6): measured over QUIC with a
relay configured by address alone pushing on several streams while the
relay fetched from it, 3 pushes of 300 KB beside a fetch answer of 400 KB
ended 5 times in 10, 5 of 300 KB and 3 of 900 KB never, and 7 of 140 KB,
which need no permit, 3 times in 10. Quinn announces credit once an
eighth of the connection's window (`MAX_DATA`) or of a stream's
(`MAX_STREAM_DATA`) has been read back (quinn-proto 0.11's
`add_read_credits`, `max_stream_data`). A stream the node opened itself,
the relay's fetch, is not among the peer's eight, and at an eighth of the
window a stream, a peer that the relay dialled, which may open all eight
(the end that dials holds one for good, the handshake's), filled the
whole window: the fetch, which holds the large permit for the peer's
subnet, read back less than the eighth, and the pushes waited for its
permit (8 pushes of 900 KB beside a fetch answer of 900 KB, never in 10
runs). With the peer's streams within seven eighths, the eighth left is
always there to read back: every case ended in 10 of 10 runs in both
directions, each run in a process of its own
(the windows are tested by
`the_windows_and_streams_are_set_from_a_small_message`, `transport.rs`).

**What it costs an honest peer, at round trips of 200, 300 and 400 ms.**
Measured for the decision record (its section 2.3): one connection
through a path that delays each datagram half the round trip each way,
past slow start, no loss; from the first byte written to the last byte
read; the median of three
(`what_each_exchange_takes_at_a_round_trip_of_200_ms` in `transport.rs`,
run by hand). A device dials a relay configured by key with the settings
of §13 (rule 12), so what a relay sends a device is not held by the
stream window; what a device sends a relay is. The last column is the
round trip past which the exchange (for a pass, one of its pages) takes
longer than STREAM_TIMEOUT, derived from the times.

| What crosses | 200 ms | 300 ms | 400 ms | Fails past |
|---|---|---|---|---|
| A device's push of 128 KiB to its relay | 1.15 s | 1.70 s | 2.25 s | about 1.7 s |
| A device's pass of 10 pages of 128 KiB, dialling by key | 3.64 s | 5.37 s | 7.20 s | about 5.5 s |
| The same pass, on these windows | 11.2 s | 16.7 s | 22.2 s | about 1.8 s |
| A device of the version before pushes 896 KiB | 6.03 s | 8.99 s | 12.0 s | about 0.33 s |
| A full page of 896 KiB between relays listed by key | 0.41 s | 0.61 s | 0.80 s | about 4.9 s |

At 200 ms before change F: 0.21 s for the push, 3.23 s for a pass, 0.32 s
for an answer of 1 MiB; at a small message a stream, 0.23 s, 3.35 s and
1.65 s.

A device of this version is held by its pace, not by the window: it sends
at most `OUTBOX_BYTES_PER_MINUTE`, about 12 pushes of 128 KiB, 14 s of
each minute at 200 ms, and is handed at most
`PUSH_BYTES_PER_PEER_PER_MINUTE`. A message larger than a stream's window
takes about one round trip for each 31.5 KiB: a message of 1 MiB fails
STREAM_TIMEOUT past round trips of about 0.3 s (it was 1.2 s at a small
message a stream). That falls on a device of the version before, whose
pushes of up to 896 KiB fail on every try past about 0.33 s, and need a
large permit. Between relays listed by key a full page takes
under a second (rule 12, §13).

**If you raise them:** each connection can make a node hold more, and W
grows (below). **If you raise the stream's alone:** the streams queued
behind the one being read can hold the whole connection's window again,
and the connection waits out STREAM_TIMEOUT. **If you lower the
stream's:** every message takes more round trips.

### send_window = 288 KiB (`QUIC_SEND_WINDOW`)

**Rationale:** How much this node may have written on one connection,
over all its streams, that the peer has not acknowledged. Quinn keeps
every byte written until the peer acknowledges it, so this is what
bounds the memory that a peer which reads and never acknowledges can
make a node hold. Quinn's default is 8 x 1,250,000 = 10,000,000 bytes:
a peer that pulled pages from a relay and acknowledged none could make
it hold about ten megabytes for that connection, until it closed.

**Derivation:** 2 x SMALL_MESSAGE_BYTES = 294,912 bytes (rule 11). What a
node writes to a peer that is not a relay listed by key is a small
message (a page for such a peer is at most `SMALL_PAGE_BYTES` of entries,
§13), so the window takes the answer whole and the next before the first
is acknowledged, as two messages did. It is also what an honest peer
lets the node send: its receive window for the connection
(QUIC_RECEIVE_WINDOW) is two small messages. A large write (to a relay
listed by key, which keeps two messages, `QUIC_LISTED_SEND_WINDOW`, §13)
goes a window at a
time, waiting for acknowledgements, within the codec's 10 s.

The node answers the streams that a peer opens one at a time: the
inbound loop (`handle_peer_streams`) reads a request, answers it, and
only then takes the next stream. The node's own streams on the same
connection are separate tasks, and nothing keeps them from overlapping
with the answer or with each other: between relays, a relay's passes
(`pass_on`) and pulls (`pull_from_each`); and peer sharing. They all
share the one window. A write that finds it full waits for the
acknowledgements of what was written before it, on whichever stream.

Bytes leave the window as they are acknowledged, within a round trip, so
it limits the rate on a connection to the window per round trip: about
2.9 MB/s at 100 ms and 590 KB/s at 500 ms, where STREAM_TIMEOUT (§6)
needs only 100 KB/s to move a whole message. A write to a peer that
acknowledges waits for it a round trip at a time at most.

**A write that meets it** waits for acknowledgements. Every write on a
stream goes through the codec, which gives it STREAM_TIMEOUT_SECS (§6).
A write that is still waiting then fails, and the codec resets the
stream with ERR_STREAM_TIMEOUT, so QUIC lets go of what it held for the
stream and sends none of it again. A stream that was only dropped would
be finished instead, and QUIC would go on holding what it had not sent
until the connection closed. For a peer that does not acknowledge, this
is the right outcome: what it has not acknowledged it may never have
received, and while the write waits the node holds no more than the
window for the connection.

**If you increase it:** Nothing goes faster to an honest peer, whose
receive window is two small messages, and a peer that does not
acknowledge can make a node hold more.

**If you decrease it to one small message:** an answer could wait for the
acknowledgement of the one before it, a round trip, on every request of a
pass; 144 KiB more a connection is the price of not waiting. **Below one
small message:** a page or push cannot be written whole before its first
acknowledgement, and each one takes a round trip more.

### What one connection can make a node hold

An estimate, each part at its largest, of what one connection of a peer
that is not a relay listed by key, behaving as badly as it can, can make a
relay hold: W, as the scale record (decision 2026-10-22, a scale test for
R1, §2.5) defines it, with change E (what a stream holds across a wait)
and change F (decision 2026-10-22, memory across connections, §3). Each
row is what is held across a wait on the peer; what a stream builds and
lets go between two waits is held once for each runtime worker, not for
each connection (P, below).

| Part | Before F | With F |
|------|----------|--------|
| Receive windows: what the peer sent and the node has not read (`stream_receive_window` lies within `receive_window`) | 2,048 KiB | 288 KiB |
| Quinn's reassembly beyond them: the pieces of each stream that came with gaps before them, a record of each and its buffer, until quinn joins them (past 2,048 pieces, or once their buffers waste max(32 KiB, 1.5 x the data)). 268 KiB on each of ten streams: the 8 a peer may open, the node's own fetch, and the handshake's. Measured over quinn-proto 0.11.19's `assembler.rs` (the record's section 3.1). It holds because a node's socket takes no batches of datagrams (below) | 5,120 KiB (*) | 2,680 KiB |
| Send window: what the node wrote and the peer has not acknowledged (`QUIC_SEND_WINDOW`) | 2,048 KiB | 288 KiB |
| Datagrams: none, since `datagram_receive_buffer_size` is off and a peer is told it may send none (quinn's default kept 1.25 MB of them unread) | 0 | 0 |
| The stream being served, across a wait on the peer: the frame being read, or the answer's encoding being written. A frame over a small message is read only under a large permit (G, below) | 2,048 KiB | 144 KiB |
| The relay's own fetch from the peer: a frame of a small message, the IDs taken from a page (about 10 KiB) and the channels kept (about 120 KiB) | 1,144 KiB | 274 KiB |
| The connection's own state: an allowance; measured 41 to 75 KiB a connection at rest | 64 KiB | 64 KiB |
| The relay's tables for the peer (the scale record's §2.5) | 300 KiB | 300 KiB |
| **W, one connection** | **12,772 KiB (12.5 MiB)** | **4,038 KiB (about 3.9 MiB)** |

(*) Counted before the pieces were (the record's section 3.1).

At the bound of 200 inbound connections (MAX_INBOUND_CONNECTIONS, §5)
that is about 790 MiB with F. Measured for
the record (its section 7), with relay processes on loopback and hostile
connections that each opened every stream they could and sent on each a
frame but its last byte: 4,606 to 4,708 KiB a connection for those rows
before F, and 715 to 748 KiB with F's windows and streams. Those frames
came whole, with no gaps.

**What is held once, and not for each connection:**

- **P**, the synchronous part of a stream: a frame, its decode and an
  answer, built and let go between two waits on the peer, at most 6 MiB.
  A runtime worker runs one at a time, and a node runs one worker for
  each core it may use (`available_parallelism`), so 6 MiB for each core.
  The decode is measured below (the request, decoded: 3 x
  MAX_MESSAGE_BYTES at its peak, and at most 2 x MAX_MESSAGE_BYTES and
  64 KiB once decoded).
- **G**, the large permits (§13): 16.25 MiB at most.
- **L**, the connections to relays listed by key (§13, rule 12): today's
  windows and reassembly, a stream served at full size across a wait,
  and the relay's fetch from it at full size: about 32.5 MiB each, for
  one or two.
- **K**, the relay's fixed part, 64 MiB (the scale record's).

So in a container of 1 GiB a relay holds its bound of 200 connections,
every one behaving as badly as it can, at about 940 MiB on one core; on
sixteen cores it holds 198 (the record's section 3.1, and section 3 for
its conditions).

**A batch of datagrams, and why GRO is off.** The reassembly row counts
each stream frame at the packet it came in, and so it holds only while a
packet keeps nothing more than itself. With the kernel's receive batching
of UDP (`UDP_GRO`) on, which quinn-udp turns on when quinn wraps a
socket, the kernel hands the socket up to 64 of a peer's datagrams in
one buffer, and quinn splits it into packets that share that buffer
(quinn 0.11's `endpoint.rs`, `split_to(meta.stride)`). A frame of one
byte on a stream the node is not reading then keeps the whole batch,
about 64 KiB, where the reassembler counts about 1.4 KiB, and it
compacts only once what it counts passes 32 KiB on that stream: up to
about 2 MiB on each such stream. Measured on loopback, with the windows
before change F and 64 streams, and a peer whose quinn sends in batches
of 44 datagrams (GSO), one such connection took a node's live heap to
82,467 KiB with the option on, and 2,262 KiB with it off; with F's
windows and 8 streams, 5,067 KiB and 422 KiB. Measured again on F's
windows by the test of it by memory
(`crates/cordelia-network/tests/receive_batching.rs`: a client that
gathers quinn's datagrams into GSO sends of 44, bulk on a stream the node
reads and a byte at a time on its other streams, the node on a thread of
its own whose heap alone is counted), at five pacings three times each,
at 31.5 KiB a stream: 330 to 711 KiB with the option off, 1,828 to 3,022
KiB with it on (at a small message a stream, 416 to 517 and 4,601 to
6,627 KiB). The test holds a node under 1,200 KiB, and says loudly that
it checked nothing where its control with the option on stays under
that. A peer on a
stock quinn, which sends at most 10 datagrams a batch, showed no
consistent gap between the two. So a
node turns `UDP_GRO` off on its socket, after quinn wraps it, since the
wrap turns it on (`endpoint_on` in `transport.rs`; decision 2026-10-22,
memory across connections, rule 10). Each frame then keeps its own datagram, at most 1,472 bytes.
Sending in batches (GSO) is kept. **Its cost:** the kernel hands the
socket each datagram apart (still up to 32 at a call); measured on
loopback, about 2.3 times the CPU for each byte received in bulk (325 MiB
for each CPU-second, where it was 733), and nothing that can be seen at
a node's pace, at most PUSH_BYTES_PER_PEER_PER_MINUTE a connection. **Elsewhere:** on Linux a
kernel without the option (before 5.0) never batched; macOS and the BSDs
have no such option and hand a socket one datagram at a time; on Windows
quinn-udp leaves receive coalescing off.

The parts of a request and its answer are held together without a wait
on the peer: once the request is read, it is decoded and answered before
anything is awaited. What is held through each wait, up to
STREAM_TIMEOUT_SECS (§6), differs by stream. On the streams of entries
(`RelayEntries::serve`), the frame of the request, the request and the
answer as a message are all dropped before the write, and what is held
through it is the answer as it is written: through each wait, the frame
being read or the answer being written, and nothing else of the stream.
Measured with a counting
allocator, while the peer does not read the answer
(`a_request_is_not_held_while_its_answer_is_written`), before and after
the drops:

| Request | Answer | Held through the write: before | After |
|---------|--------|--------------------------------|-------|
| A pull padded to 1 MiB with a field that is not read | 51 bytes | 1,049,896 | 1,096 |
| A push of twelve entries of the largest size, 789,365 bytes | 91 bytes | 2,364,009 | 1,160 |
| A pull answered with twelve entries of the largest size | 789,387 bytes | 1,842,926 | 1,053,047: the answer, in room of 1,048,576 |

What it leaves out:

- The node's own streams on the connection. Each holds the request it
  writes, encoded (up to a message), for as long as its write waits, at
  most STREAM_TIMEOUT_SECS; a pull also holds the frame of its answer (a
  message) and its decoding (as for a request above: at most three
  messages at its peak) while it reads it. They are as many as the node
  starts, up to the streams the peer lets it open at once
  (QUIC_MAX_BIDI_STREAMS between nodes). What they write is still within
  the one send window above; what they hold in their own memory is not.
- Quinn's own state for the connection beyond the data of its streams:
  its packets, its crypto buffer (16 KiB) and its tables (the
  connection's own state above is an allowance for it).
- Quinn's queue from the endpoint to each connection (quinn 0.11's
  `endpoint.rs`, an unbounded channel for each connection): datagrams
  wait there before the connection's task reads them and flow control
  applies, and where that task is starved for CPU while the endpoint's
  runs, it grows with what the peer sends. Read, not measured.
- The large permits (G), the connections to relays listed by key (L) and
  the synchronous part for each core (P): held once, above, not for each
  connection.
- What the node stores of what the connection brought, in its database.

The bound on connections is §5's, and is not changed here; on a relay
host with less memory than this, it is that bound that has to come down.

**Decode, measured** (with a counting allocator, of the bytes asked for:
`crates/cordelia-network/tests/decode_cost.rs`). A message is read by the
stream it arrives on, straight into its own type. Up to 0.2.0-alpha.14
it was read as the enum of every message, tagged by name, which serde
reads by holding the whole frame as values of no type before it looks at
the name: some 32 bytes for each byte of the frame. Frames of about 1 MB
that a peer chose, before and after:

| Frame | Before: peak, held | After: peak, held |
|-------|--------------------|-------------------|
| A map of 512K pairs of zeros, with no name, or its name last | 48 MB, nothing (refused) | 215 bytes, nothing (refused) |
| One peer with about 1M empty addresses | 80 MB, 32 MB | 320 bytes, nothing (refused) |
| About 200K peers, each written as an array | 42 MB, 16 MB | 206 bytes, nothing (refused) |
| A list of about 1M empty channel IDs | 80 MB, 32 MB | 1.2 MB, 786 KB (the first 24,966 kept) |
| A page of fifteen entries of the largest size | 2.0 MB, 1.97 MB | 2.0 MB, 1.97 MB |

**The bounds of the lists.** Each but one is at least what a node of any
version sends, whatever others sent it, and a longer list is refused. The
channel IDs a relay lists are what others sent it, from 1 to 96 bytes
each: of those, the first are kept and the rest passed over.

| List | Bound | Why |
|------|-------|-----|
| A handshake, whole | `MAX_HANDSHAKE_BYTES` = 1,024 bytes | The frame, refused at its length (decision 2026-10-22 (memory), rule 15). A node says under 300 bytes, a refusal with its reason included, so a later version may say three times as much. It is read before anything is known of the peer but its key, so it has a bound of its own and not a small message's 144 KiB |
| A handshake's roles | `MAX_HANDSHAKE_ROLES` = 8 | A node says one, the role it is configured with; a relay of decision 2026-10-24 (removal) says two, with `RELAY_ROLE_HEADS` (§12.7) |
| Peers shared | `DEFAULT_MAX_PEERS_SHARE` = 20 | The most a node asks for |
| Addresses of one peer shared | `MAX_SHARED_PEER_ADDRS` = 8 | A node tells one, where the peer listens |
| Channel IDs listed, the first kept | `MAX_LISTED_CHANNEL_IDS` = 24,966 | Derived: as many IDs of the shortest length a node makes (`grp_` and a UUID, `SHORTEST_CHANNEL_ID_LEN` = 40) as fit in one message. A relay lists a relay it works with every channel it holds, and stores IDs others sent of 1 to 96 bytes, so an honest list can be longer: the rest are passed over, not refused. Whoever asks a peer it is held to takes at most `MAX_CHANNELS_ASKED_OF_A_PEER` of them |
| Headers of a page | `DEFAULT_SYNC_LIMIT` = 100 | The most a node asks for |
| Entries of a push, a page, or passed on; answers to a push | `ENTRY_PAGE_MAX_ENTRIES` = 100 | As before (§12.7) |
| Channels a relay tells of | `RELAY_CHANNELS_PAGE_MAX` = 1000 | As before (§12.7) |
| The texts and bytes of a header of a page | Each its own (below) | At least what a node writes, and what every node since 0.2.0-alpha.5 stores |

**The fields of a header.** No node of this version asks for a page of
the older kind, or fetches what one lists (decision 2026-11-10 (older
kind), rule 7); the bounds stay where a page is decoded. A page of the
older kind lists up to 100 headers, and a node held what it read of them
while it fetched their entries. Each text and each bytes of a header is
read within its size. A text is read from the decoder's own buffer and copied only once it fits,
so one that is over its size costs nothing. A header with a text over its
size is refused where it is read: the text is not kept, and the header
holds in its place a mark of one byte over the size, which the check of
an entry's fields before a fetch refuses, so the entry is never fetched.
Where the text is its ID, type, time or parent, the rest of its page is
gone through. Where it is its channel,
the mark is no channel's ID, so a fetch held to what it asked for (from a
peer that is not a relay it lists) finds a header of another channel: the
page is not the one asked for and the pass fails, as it did before the
bound, when the long ID was no more the channel asked for. Bytes of
another size than their own refuse the page, and so does a text or bytes
longer than the decoder's buffer (4,096 bytes), which is not read at all.
Every node since 0.2.0-alpha.5 refuses to store an entry with a field
over its size (§4, `entry_overhead_bytes`). A page lists what a
node stored, so no node of those versions lists a header past these
bounds. A relay of an earlier version may have stored what a peer sent it
whatever its fields; where it still holds such an entry, the page that
lists it is refused where the entry's bytes are not of their size or a
text is longer than 4,096 bytes, and otherwise gone through without it,
as the entry itself has been refused by every node since.

| Field | Bound | The largest a node writes, and where it comes from |
|-------|-------|----------------------------------------------------|
| `item_id` | at most `MAX_ITEM_ID_LEN` = 64 | 29: `ci_` and a ULID of 26 characters (`items::generate_item_id`) |
| `channel_id` | at most `MAX_CHANNEL_ID_LEN` = 96 | 70: an inbox, `inbox_` and 64 hex digits (`naming`) |
| `item_type` | at most `MAX_ITEM_TYPE_LEN` = 32 | 12 of the node's own (`psk_envelope`); a type given through the API is stored only within 32 |
| `published_at` | at most `MAX_TIMESTAMP_LEN` = 40 | 35: RFC 3339 with nanoseconds and an offset (`to_rfc3339`) |
| `parent_id` | absent, or at most `MAX_ITEM_ID_LEN` = 64 | 29, as an ID |
| `content_hash` | exactly `ITEM_HASH_BYTES` = 32 | 32: SHA-256 |
| `author_id` | exactly `ITEM_AUTHOR_BYTES` = 32 | 32: an Ed25519 public key |
| `signature` | exactly `ITEM_SIGNATURE_BYTES` = 64 | 64: an Ed25519 signature |
| `slot` | absent, or exactly `ITEM_SLOT_BYTES` = 32 | 32 (decision 2026-09-30 §4.3) |

Measured (`decode_cost.rs`): a page of 1,042,859 bytes, 100 headers each
with a signature of about 10 KB, asked for 1,716,376 bytes at its peak and
held 1,708,320 once read; it is now refused at its first signature, at 306
bytes. A page of 100 headers with every field at its bound is 60,959
bytes and holds 76,320 once read, and one whose headers each have a type
of 4,000 bytes, 457,859 bytes, holds 76,420 (`PAGE_OF_HEADERS_MOST`, the
bound the test holds both to, is 93,600).

---

## 2. Application Keepalive Parameters

### ping_interval = 30s

**Rationale:** Application-level Keep-Alive sends Ping every 30s on each
connection. This is SEPARATE from the QUIC transport keepalive (15s).
Purpose: detect application-level unresponsiveness (QUIC connection alive
but application frozen), and keep a peer from going stale. The governor
scores no peer (decision 2026-11-10 (older kind), rule 2).

**Reference:** Cardano uses 10-30s for TipSample on warm peers.

**Derivation:** At 15 connections, 30s interval = 0.5 pings/s total. Each
ping is ~50 bytes. Bandwidth: ~25 bytes/s per connection. Negligible.

**If you increase to 60s:** Dead detection takes 180s (3 × 60s) instead
of 90s.

### keepalive_timeout = 90s (3 × ping_interval)

**Rationale:** 3 missed pings = dead. This tolerates 2 lost packets (66%
packet loss) before declaring a peer dead. At 30s ping interval, dead
detection fires at 90s.

**Reference:** Cardano uses `closeConnectionTimeout = 120s` for TCP.

**Why 3 and not 2:** 2 missed pings (60s) could fire during a brief network
congestion event. 3 provides more tolerance.

**Why 3 and not 5:** 5 missed pings (150s) is too slow. Items pushed to a
dead peer would time out on every push for 2.5 minutes.

---

## 3. Governor Parameters

**As built:** every role takes these from its `[governor]` configuration,
whose defaults are the personal node's values. A relay's values are set in
its own configuration file (the ones under `deploy/relay/` set
`hot_min = 1` and `hot_max = 50`). The relay figures below are the
reasoning for such a file, not defaults in the code.

### hot_min = 2 (personal), 10 (relay)

**Rationale:** The urgency threshold. Below this, the governor bypasses the
min_warm_tenure anti-Sybil guard and promotes peers immediately. Must be
>= 1 (at least one peer needed for any connectivity).

**Personal (2):** A personal node needs at least 1 relay + 1 other peer
for redundancy. 2 gives immediate relay + peer connectivity.

**Relay (10):** A relay needs connections to multiple relays (mesh backbone)
and multiple personal nodes. 10 ensures a connected mesh at startup.

**If you set to 1 (personal):** Only 1 peer promoted immediately. If it's
a bootnode (no items), the node has no data path until the governor tick
promotes another peer (10s). Acceptable but slower bootstrap.

### hot_max = 2 (personal), 50 (relay)

**Rationale:** Maximum peers in the Hot set. Bounds per-node push and sync
cost at O(hot_max). Every published item is pushed to hot_max peers.

**Personal (2):** 1 relay (hot_min_relays=1) + 1 redundancy peer. Personal
nodes are consumers, not distributors. The relay does fan-out.

**Relay (50):** 5 relays + 45 personal nodes. Relay re-pushes every received
item to 50 peers. At 1KB × 50 = 50KB per item. At 100 items/min = 5MB/min.
Manageable on relay-grade infrastructure.

**If you increase personal to 5:** 5× push bandwidth per item. Unnecessary
for a laptop daemon. Also increases the attack surface (5 Hot peers means
more potential for eclipse if min_warm_tenure is bypassed).

### warm_min = 3 (personal), 20 (relay)

**Rationale:** Below this, the governor connects to Cold peers (opens new
QUIC connections). Warm peers are the ready reserve -- they have open
connections and can be promoted to Hot instantly.

**Personal (3):** 3 warm peers ready for failover. If 1 hot peer dies,
a warm peer is promoted immediately without connection latency.

**Relay (20):** 20 warm reserves for a relay with 50 hot peers. If churn
rotates hot peers, there are always warm candidates available.

### min_warm_tenure = 300s (5 minutes)

**Rationale:** Anti-Sybil defense. A peer must survive in the Warm state for
5 minutes before being eligible for Hot promotion (via random selection).
This prevents an attacker from rapidly cycling Sybil identities through
Hot -> demotion -> reconnect -> Hot.

**Reference:** Cardano does not enforce tenure on Warm peers (they promote
randomly without a minimum wait). Our 5-minute tenure is more conservative,
providing stronger eclipse resistance at the cost of slower steady-state
promotion.

**Derivation:** 5 minutes × 20% churn fraction = an attacker needs to sustain
at least 5 identities for 5 minutes each to fill a churn cycle. With per-IP
limits of 16, one address can hold them all; the /24's 20 bounds a subnet.
Economic cost scales linearly.

**If you decrease to 60s:** Sybil cycling becomes 5x faster. An attacker
can attempt Hot promotion every minute instead of every 5 minutes.

**If you increase to 900s (15 min):** Legitimate nodes take 15 minutes to
join the Hot set after connecting. Slow for legitimate peer discovery.

### churn_interval = 3600s (1 hour) + jitter 0-300s

**Rationale:** Anti-eclipse defense. Every hour, the governor swaps 20% of
warm peers with cold peers and rotates 1 hot peer. This forces topology
exploration and prevents an attacker from maintaining a stable eclipse.

**Not on a personal node's relays:** a personal node dials only the relays
the person set it up with, so it has no other peers to explore. Churn
closes none of its connections to them; it still rotates them between hot
and warm (decision 2026-10-17 §2).

**Not by warm churn on a relay:** a relay's peers are devices that dialled
it, and it holds no address for any of them. Warm churn could only close a
device's connection, and the device would make it again at once (issue
#68). So a relay's warm churn closes nothing and dials nothing. Churn still
runs and is counted, and hot churn still moves peers between hot and warm
on connections that stay open (decision 2026-10-22 §7.6, change A). A
bootnode churns as before: it dials the addresses it learns.

**Reference:** Cardano churns on two timescales: normal (with 0-600s jitter)
and bulk sync (with 0-60s jitter). We use a single interval with 300s jitter.

**Jitter (0-300s):** Prevents correlated churn across nodes that started at
similar times. Without jitter, all nodes churn simultaneously, causing a
coordinated topology disruption.

**If you decrease to 600s (10 min):** More aggressive exploration. Better
eclipse resistance but higher connection churn. May cause instability on
small networks where reconnecting takes longer than the churn interval.

### churn_fraction = 0.2 (20%)

**Rationale:** What fraction of warm peers are swapped per churn cycle.
20% with warm_max=10 = 2 peers swapped per hour.

**Reference:** Cardano uses `max 0 (v - max 1 (v / 5))` which is roughly
20% or at least 1 peer.

**If you increase to 0.5:** Half the warm set replaced hourly. Aggressive
but effective against eclipse. May lose good peers unnecessarily.

### stale_threshold = 1800s (30 minutes)

**Rationale:** Hot peers that have answered no keep-alive for 30 minutes
are demoted first when the hot set is over its size. There is no score
after that: excess demotion orders by staleness alone (decision 2026-11-10
(older kind), rule 2).

**If you decrease to 300s (5 min):** Peers on quiet channels would be
demoted during inactive periods. Too aggressive.

**If you increase to 7200s (2 hours):** Useless peers stay Hot for too
long, wasting push bandwidth.

### backoff_base = 30s (`BACKOFF_BASE_SECS`)

**Derivation:** one `PING_INTERVAL_SECS`.

**Rationale:** The most that a configured relay waits to be dialled again
while the node has no relay connected: the wait after each failure doubles
from one governor tick up to it. While another relay is connected the wait
grows to `BACKOFF_MAX_SECS` (900 s), since nothing waits on this one.

It is also the most that a relay that lacks the change the device keeps
waits to be dialled again, whether or not another relay is connected; a
longer wait already set is cut to it when the relay comes to lack the
change (decision 2026-10-19, rule 3). A relay that lacks a removal is where
a device that has not heard of it goes on writing for the removed device
to read, and a relay can be out of reach only where attempts are made.

---

## 4. Protocol Rate Limits

### 3x Headroom Principle (RATE_LIMIT_HEADROOM = 3)

**Principle:** All per-peer rate limits are set to **3x the expected legitimate rate**.
This provides burst tolerance (reconnect catch-up, rapid publish after partitioning)
while catching sustained abuse (4x+ over a sliding window = clearly malicious).

Every rate limit is derived from the expected rate of the protocol it protects,
multiplied by the headroom constant. No magic numbers.

| Protocol | Expected rate | Limit (3x) | Derivation |
|----------|--------------|------------|------------|
| Writes | 12/min (60/REPUSH_INTERVAL) | 36/min | `3 × (60 / 5)` |
| Syncs | 6/min (RATE_WINDOW/TICK) | 18/min | `3 × (60 / 10)` |
| Peer-shares | 2/min (RATE_WINDOW/PING) | 6/min | `3 × (60 / 30)` |

**If you increase to 5x:** More burst tolerance but a wider window for sustained abuse.
An attacker can send 5x normal traffic before triggering any response.

**If you decrease to 2x:** Tight. A legitimate relay processing a burst from multiple
sources may trigger false positives. 2x leaves no room for timing variance.

### clock_skew_tolerance = 300s (5 minutes)

**Rationale:** Maximum allowed clock difference between two nodes during
handshake. Rejects peers with clocks more than 5 minutes apart.

**Reference:** NTP-synchronized hosts typically have <1s drift.
5 minutes tolerates hosts without NTP, mobile devices with stale
clocks, and timezone configuration errors.

**If you decrease to 30s:** Would reject legitimate peers with poor
NTP. Too strict for Phase 1.

### writes_per_peer_per_minute = 10

**Rationale:** Maximum Item-Push messages a single peer can send per minute.
At 64KB max item size, this limits inbound bandwidth per peer to 640KB/min.

**Derivation:** A typical AI agent memory write rate is ~1-10 items/min.
10/min provides 10x headroom for burst traffic.

**If you increase to 100:** A single peer can push 100MB/min. Potential
bandwidth amplification attack.

### writes_per_channel_per_minute = 100

**Rationale:** Maximum items published to a single channel per minute across
all peers. Prevents a single busy channel from consuming all relay resources.

**Derivation:** 10 publishers × 10 items/min = 100 items/channel/min.
Supports up to 10 concurrent publishers at maximum rate.

### max_item_bytes = 64KB

**Rationale:** The size every entry must fit in as it travels, ciphertext
included: 65,536 bytes. It is checked by the device that writes the entry,
by each relay, and by the device that receives it. Cordelia does not care
what an entry carries, so it has to resist misuse by structure: one small
size for everything is what lets limits on rate and storage mean something.

**Derivation:** 64 KB holds every memory file we have, and 93% of the
files in our skills folder. A relay that accepts 36 pushes a minute from a
peer then takes at most a few megabytes a minute from it. Until
0.2.0-alpha.3 the limit was 256 KB, checked only by the sender. A file of
64 to 128 KB synced then, and does not now: it is reported, and left as it
is.

### entry_overhead_bytes = 1KB, and the size of each field

**Rationale:** One size for every entry has to mean every field of it, and
a limit on bytes has to count what an entry takes. Otherwise an entry
could carry in its type what its content may not, and a thousand entries
of three bytes would count as three kilobytes.

- Each field other than the ciphertext has a size it must fit in:
  max_item_id_len = 64 (an ID is 29 characters), max_channel_id_len = 96
  (the longest kind, an inbox, is 70), max_item_type_len = 32,
  max_timestamp_len = 40 (an RFC 3339 time with nanoseconds and an offset
  is 35). The rest are of fixed size. An entry over any of them is refused
  by whoever is sent it, and is not stored.
- entry_overhead_bytes is what an entry may take beyond its ciphertext.
  Every limit on bytes counts an entry as its ciphertext plus this: a
  connection's and an address's allowance, what one channel may hold at a
  relay, and what a device sends in one push and in one minute. A device
  and a relay count the same way, or a device would be refused.

**Derivation:** The fields at their largest, with their names and lengths
as they are encoded, come to about 660 bytes (checked at compile time, and
by a test that encodes the largest entry). A row and its place in three
indexes take about as much again where it is stored. 1KB covers both in
round figures, and is what a fetch already allowed for each entry's
header. An entry of memory is a kilobyte or more, so for those the limits
are as they were to within a factor of two. For entries of a few bytes
they are now limits: a connection can add about 2,000 entries a minute to
a relay, and a channel can hold about 16,000.

### max_message_bytes = 1MB

**Rationale:** Maximum CBOR wire message size. Must be >= max_item_bytes
plus CBOR overhead. 1MB allows batch fetch of up to 4 items at maximum
size, or 100+ typical items in a single FetchResponse.

### max_rev = 2^53 - 1

max_epoch went with the older kind's channel states (decision 2026-11-10 (older kind)).

**Rationale:** A keyed item's revision is a counter that the writer sets.
Unbounded, it is stored in a signed 64-bit column: a value near the top
overflows on the next increment, and one above it wraps. Either way the
name could never be written again. The bound is checked wherever an item
is verified, so a larger value is neither stored nor passed on.

**Derivation:** 2^53 - 1 is the largest integer that is exact both in a
signed 64-bit column and as a JSON number, so the API can carry it. At one
revision a second it lasts 285 million years.

In a channel from its secret a revision has the same bound, and is read as
a band and a count (§12.1).

### max_epoch_step = 2^20

Gone, with the older kind's channel states (decision 2026-11-10 (older kind)).

### outbox_flush_interval = 2s

**Rationale:** A personal node's own items stay in an outbox until a relay
acknowledges them, and go out as one batched push per flush (decision
2026-09-30-agent-memory-sync §4.4a). 60 / writes_per_peer_per_minute (36)
= 1.67s, rounded up to 2s: 30 pushes/min against the relay's 36, however
many items were written. Before the outbox, each write was its own push and
a burst of 150 writes tripped the limit 467 times, losing most items.
Checked at compile time in protocol.rs.

### state_offer_retry_base = 60s, state_offer_retry_max = 6h

Gone, with the older kind's channel states (decision 2026-11-10 (older kind)).

### max_state_keys = 1024

Gone, with the older kind's channel states (decision 2026-11-10 (older kind)).

### sync_page_steps = 100, 14, 3, 1

Gone, with the older kind's fetch (decision 2026-11-10 (older kind)).

**A pass by this timer first asks whether anything can wait.** Where the last
pass that ran its turns found nothing to send at any relay, and nothing in
its way, and since that pass began SQLite has changed no row on the node's
connection and the connections to relays are the same, the pass ends before
its turns (`device_entries.rs`, `Settled`). The question is one integer
(`total_changes`), read under one take of the lock. It can only hold back a
sending pass, and never cause one, and a miss costs one whole pass's wait
(`realtime_sync_interval`, 10 s): that pass asks nothing first. A pass that a
writer asks for asks nothing either. The count needs no word from a writer:
the sync cycle gives none for what it publishes.

What comes to be due by the clock alone, with nothing written:

- The wait after a refusal for room, the minute's bytes and requests, a relay
  that does not answer, and a channel that a whole pass could not prove. Each
  was in the way at that pass, so the next pass by the timer runs its turns.
- A list of the messages channel that a bound or a mark leaves by its age,
  and what is written again once the wait for a first fetch is over. The
  whole pass finds these, within its interval.

### push_bytes_per_peer_per_minute = 2MB, outbox_bytes_per_minute = 1.5MB

**Rationale:** The count of pushes a minute bounds little by itself, since
one push can be a whole message. So a connection may also push only so
many bytes of entries a minute, each entry counted as its ciphertext and
entry_overhead_bytes. A push that would go over is refused whole, with no
answer, so a sender on any version keeps what it sent. An address's
allowance is kept until nothing is counted against it any more, whether or
not its connections are still open.

A device paces itself to 1.5MB a minute to each relay, a quarter under
what a relay allows, so that it is never the one refused.

**Derivation:** Two days of our own use is 49KB across five channels. Our
whole skills folder is 4MB, which takes about three minutes to send the
first time. From one address, with its 16 connections, a relay takes at
most 32MB a minute.

### max_channel_bytes_at_relay = 16MB, new_channels_per_address_per_hour = 16

**Rationale:** A relay's total storage is its operator's setting
(max_storage_bytes, 1GB by default). Within it, one channel may hold only
so much.

**Derivation:** After two days of use one of our devices holds 49KB across
five channels, and our whole skills folder is 4MB: 16MB is several times
the largest channel we expect.

It stays, with its name and value, as the root of the cap of a channel
from its secret, `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` (§12.7; decision
2026-11-10 (older kind), rule 2). new_channels_per_address_per_hour went
with the older kind; a channel from its secret has an allowance of its
own, 256 an hour (§12.7).

### relay_ask_again_secs = 600

**Rationale:** A relay is a cache, and its devices are where the entries
are. It asks each peer connected to it which channels it holds and fetches
what it lacks: its hot peers every sync cycle (as a rule, the relays it
lists), and every other peer when it connects and then this often after it
has fetched all the peer holds. The same wait passes before a relay takes
again a channel it dropped to make room.

**Derivation:** A device sends what it writes as it writes it, so asking is
only for what the relay lost, dropped or had no room for. Ten minutes is
the longest a device waits before it offers again what a relay refused
(outbox_refused_retry_max_secs), so whichever of the two has the entry, the
other hears of it in about that time, and in up to twice that for a
channel that was dropped. When a device connects, the relay lists each of
its channels from the start. After that it costs a device one small
exchange every ten minutes: the list of its channels, and one request for
each. Without the wait before a dropped channel is taken again, a relay at
its cap would fetch the channel, drop it, and fetch it again every cycle.

What a relay fetches from a device counts as what the device may push
does (push_bytes_per_peer_per_minute, and 16 times that for the address),
in an allowance of its own, so that what a relay asks for is never held
against what the device sends. A connection can therefore make a relay take
4MB a minute in all, pushed and fetched, and an address 64MB. When the
allowance for fetching is used up the relay asks again one rate window
later, so a relay that was rebuilt fills from a device at up to 2MB a
minute. An entry's size is not known until it is fetched: the relay asks
for a whole page only while the allowance has room for the most a page can
cost, and otherwise for as many entries as would fit at the largest size,
so small entries come more slowly near the end of each minute.

### max_channels_asked_of_a_peer = 1024

**Rationale:** What a peer lists when a relay asks which channels it holds
is the peer's to write. Without a bound it could have a relay make a
request, and keep a place, for each of any number of names. Only IDs that
could be a channel's are taken (max_channel_id_len), and this many in one
pass.

**Derivation:** A person's device holds tens of channels. One that holds
more than this is asked about a different part of them each time.

It stays, with its name and value, as the root of
`MAX_CHANNELS_PROVED_ON_A_CONNECTION` (decision 2026-11-10 (older kind),
rule 2): the asking it bounded went with the older kind.

What a relay keeps for a peer is bounded too. It keeps a place in a
peer's list, and a page size, for at most this many channels of a peer
that is not a relay it lists: when it has that many, a caught-up channel's
place makes room before one that is still being fetched, so a long channel
keeps its place from one pass to the next unless more than this many of
the peer's channels are being fetched at once. Nothing is kept where a
peer lists nothing, and what is kept for a peer is forgotten at the first
cycle after it has gone. A place is a channel's ID and a few numbers, with
what the table around it takes, at most about 230 bytes: 200 connections
with 1,024 channels each would cost a relay about 46MB.

### limits for an address = 16 x the limits for a connection

**Rationale:** A connection's allowance is counted for the key that
connected. A key costs nothing, so a peer that reconnects under a new one
would start again from nothing. An address is what an outsider has to
spend. So all the connections from one address share
max_connections_per_ip times what one connection may send, counted for the
address whatever keys it uses.

**What an address is:** an IPv4 address, or the /64 of an IPv6 one
(`counted_under`; decision 2026-10-22 (memory), rule 16), for every limit.
A connection is counted under the address it was made from, and closed once
its peer is at another.

A peer that goes over three times in ten minutes is cut off, and its
address is refused for 15 minutes (ban_transient). Two relays that list
each other are not limited: they are one operator's, and each passes on
everything its devices send.

### outbox_refused_retry_max = 600s

**Rationale:** An item that a relay refused stays in the outbox and is
offered again, to the next relay in turn. The wait doubles from the flush
interval after each refusal in a row (4s, 8s, 16s, ...) and stops growing
here.

**Derivation:** A relay refuses for a passing reason (it is restarting, its
disk is full) or a lasting one (the item is not valid for it). The first
few retries, seconds apart, cover the passing kind. For the lasting kind,
one small push every ten minutes costs nothing, and delivers the item
within ten minutes of the reason going away.

It stays, with its name and value, as the root of `RELAY_ASK_AGAIN_SECS`
and `NO_ROOM_STANDS_SECS` (decision 2026-11-10 (older kind), rule 2): the
older outbox went.

### outbox_batch_max_bytes = 195KB, outbox_batch_max_items = 500

Gone, with the older outbox (decision 2026-11-10 (older kind)).

---

## 5. Connection Limits

### max_inbound_connections = 200

**Rationale:** Maximum simultaneous inbound QUIC connections. Prevents memory
exhaustion from connection flood attacks. What one connection can cost at
most, and what that gives at this bound, is counted in §1.

**Reference:** Cardano relay nodes accept ~3000 connections. We use 200
as a conservative Phase 1 default.

### max_connections_per_ip = 16

**Rationale:** Prevents a single IP from consuming all connection slots,
while the devices of a household, an office or a site behind one address
all connect (issue #40).

**Derivation:** A person has two or three devices (decision 2026-10-22
§2.1: two for a casual user, three for a developer or a heavy user). The
largest group the demand model puts behind one address is the Active
Developer Team (§1.2): up to five people, in an office. Five people with
three devices each are 15 connections. One more is for a connection made
again: a device that wakes or changes network dials at once, and the relay
holds its old connection until QUIC's idle time closes it. So 16. A
household of four with three devices each (12) fits, and so does the scale
test's office of nine devices (decision 2026-10-22 §2.2, rule 6).

**What it still bounds:** one address holds at most 16 of a relay's 200
connections (max_inbound_connections), less than a tenth. A /24 still holds
at most 20 (max_connections_per_subnet), so one address cannot fill its
subnet's share. To fill a relay's 200, an attacker needs ten /24s, as
before, and two addresses in each where it needed four (20 addresses where
it needed 40).

**What it costs:** the connections of one address share 16 times what one
connection may send, where they shared five times (limits for an address,
§4). One address can make a relay do 3.2 times what it could: 48,000
requests a minute on the streams of entries, and 32 MiB pushed and 32 MiB
fetched a minute. That is still less than a tenth of what the relay serves
at its bound of 200.

- **Time to fill a relay:** at 32 MiB a minute of pushes, one address fills
  the default store of 1 GiB (max_storage_bytes) in about 32 minutes. Where
  the relay also fetches as much from it, about 16. At 5 it was about 100
  and 50 minutes. Many addresses fill it sooner, at either bound (threat
  model T3).
- **One device can take its address off a relay.** Three breaches within
  10 minutes cut the asker off, and refuse its whole address new
  connections for 15 minutes (BAN_THRESHOLD, BAN_TRANSIENT_SECS). A breach
  of the address's shared allowance counts against whichever device asked.
  So at 16, one bad device, or a stranger behind the same NAT, can keep up
  to five people's devices off a relay for 15 minutes. At 5 it was one or
  two people's. Honest devices pace at three quarters of a connection's
  allowance, so they never trip it alone.
- **Memory:** an address's counters hold up to 48,000 request times a
  minute (16 bytes each), and a record of each push and fetch (24 bytes
  each): with room to grow, up to about 2.5 MiB for a hostile address. Its
  connections' own counters hold as much again. They are kept until the
  address is idle, or for 10 minutes after a breach (BAN_WINDOW_SECS). W
  (decision 2026-10-22 (memory)) counts no rate counter. Across a relay at
  its bound of 200 it is about what it was at 5, since an address's
  allowance is that of its connections together.

**Who is counted:** a connection whose address has answered (§1,
address_validation). A relay listed by key, at its address, is not held to
the bounds (decision 2026-10-22 (memory), rule 13).

**Not met:** an office of more than five people with three devices each,
an enterprise, or many homes behind a carrier's NAT. Devices beyond 16 are
turned away before the handshake, and try again. Such a site runs a relay
of its own. The setting `limits.max_connections_per_ip` is read by nothing
yet (decision 2026-10-22 §7.5, change B, after R1).

### max_connections_per_subnet = 20 (/24 for IPv4)

**Rationale:** Prevents a single subnet from dominating connections.
A /24 subnet has 254 usable IPs. Limiting to 20 connections per /24
allows diversity while preventing subnet-level attacks. It stays above
max_connections_per_ip (16), so an office at its limit leaves room in its
/24 for others, and it stays a tenth of max_inbound_connections. A home on
IPv6 is counted as one address, by its /64, and a /48 as a subnet.

---

## 6. Stream Timeout

### STREAM_TIMEOUT = 10s

**Rationale:** One timeout for all stream read/write operations at the codec layer.
Every `read_frame()` and `write_frame()` call in `protocol.rs` is wrapped in
`tokio::time::timeout(STREAM_TIMEOUT, ...)`. This is the single enforcement point
for all protocol operations: push, sync, fetch, peer-sharing, and the initial
protocol byte read.

**Why one timeout, not per-protocol:** Minimise diversity. Per-protocol timeouts
(e.g., 5s for peer-sharing, 30s for fetch) add configuration surface without
meaningful benefit. A peer that can't complete any operation in 10s is either
overloaded or malicious -- the correct response is the same regardless of protocol.
One timeout at one layer means one thing to reason about and one thing to test.

**Why 10s:** Generous for LAN operations (~1ms RTT) and sufficient for WAN at
broadband speeds. At 10s timeout with MAX_MESSAGE_BYTES=1MB, the minimum sustained
throughput required is ~800Kbps -- well within any broadband connection. The same
value is used for `incoming_handshake_timeout` (§1), providing consistency.

**If you increase to 30s:** Stalled streams (crashed peer, network black hole)
block the stream handler for 30s before cleanup. With multiple concurrent streams,
this delays detection and wastes resources.

**If you decrease to 3s:** May reject legitimate operations on high-latency WAN
links (e.g., 500ms RTT × multiple round trips for a large fetch response).

**Reference:** The implementation previously had no per-stream timeouts (BV-23
fixed the handshake case only). Session 92 added STREAM_TIMEOUT to all stream
operations after `test_chaos_disconnect_during_sync` exposed a 60s hang on
peer crash (QUIC idle timeout was the only backstop).

### NODE_STOP_TIMEOUT = 30s (3 x STREAM_TIMEOUT)

**Rationale:** A node that is told to stop exits within a bounded time,
whatever one of its parts is waiting for. Once it has been told, it waits
this long at most, for its HTTP server and its peer-to-peer loop together,
and then exits without what has not finished, with a failure. Blocking
work on the node's own runtime (a sync cycle) is then given one more
STREAM_TIMEOUT, and is left as a crash would leave it. So a node exits
within 40 seconds of being told: as a rule within a second, and within a
few while a client of its API has a connection open.

The HTTP server is stopped gracefully. A connection still open when it is
told (a request being answered, or a client idle between requests) is
given one STREAM_TIMEOUT, and is then closed; an idle one closes sooner of
itself. So, as a rule, the process does not end in the middle of a
request, some of which (removing a device, rotating a key) make several
writes. A request whose handler is held up longer than that, or begins in
its last moment, can still be cut, as a crash would cut it. Before 2.9.1,
actix-server could wait for ever in a graceful stop: a worker could leave
without answering the stop request (#99). The node asks for a later one,
and its own bound covers the rest.

A node whose HTTP server or peer-to-peer loop ends without its being told
to stop stops the other, and exits with a failure, so that whatever runs it
starts it again. It does not run on without a part, looking alive.

**Derivation:** The HTTP server gives a request it is answering one
STREAM_TIMEOUT, and the peer-to-peer loop gives its peers one to hear that
it is closing, side by side; the rest is margin. systemd kills a node that
has not exited after a minute and a half, so a node that waited for ever
would make every restart and upgrade take that long. launchd (20 seconds)
and Docker (10 seconds, unless a grace period is set) kill sooner. That is
what a crash is: what was committed stays, and something made of several
writes can be left half done.

---

## 7. P2P Select Loop Parameters

### MAX_IN_FLIGHT = 10

**Rationale:** Maximum concurrent outbound connect attempts (spawned tasks).
Caps resource usage and prevents accidental DoS against many peers
simultaneously. 10 concurrent QUIC handshakes is ~10 sockets + 10 TLS
sessions -- negligible on relay hardware, meaningful on personal devices.

**If you increase to 50:** Burst of 50 simultaneous handshakes on startup.
May trigger rate limits on destination peers. Acceptable for relays.

**If you decrease to 3:** Bootstrap slows proportionally. 21 peers at 3
concurrent = 7 waves, ~35s minimum mesh formation at R=20.

### CONNECTS_PER_CYCLE = 3

**Rationale:** Maximum outbound connect attempts per peer-share tick (5s)
during **post-bootstrap steady state**. Rate-limits gossip-discovered
connections to prevent an attacker from rapidly cycling peers through the
connect pipeline. 3 per 5s = 36/min, well below any resource concern but
slow enough that Sybil peers can't dominate the connection set.

**Bootstrap exception:** When `hot < hot_min`, all candidates come from
trusted bootnodes or their immediate peer-share responses. During this
phase, CONNECTS_PER_CYCLE is replaced by MAX_IN_FLIGHT -- connect as fast
as concurrency allows. This is safe because:

1. Bootstrap peers are from **configured, trusted bootnodes** (operator-defined).
2. The governor's urgent mode already bypasses `min_warm_tenure` for the
   same reason (trusted source, need fast mesh formation).
3. Post-bootstrap, churn and dead detection handle quality control for all peers
   regardless of how they were initially promoted.
4. Cardano follows the same model: topology-configured peers are immediately
   trusted; discovered peers go through the mini-protocol pipeline.

**Derivation:** At R=20, a relay needs 21 hot peers. With MAX_IN_FLIGHT=10
during bootstrap, two waves complete in ~10s. Post-bootstrap, 3 per 5s keeps
the gossip exploration rate bounded. The transition from bootstrap to steady
state is automatic: once `hot >= hot_min`, the rate drops to CONNECTS_PER_CYCLE.

**If you increase to 10:** Faster gossip exploration but more aggressive
outbound traffic. May be appropriate for relays in large meshes.

## 8. Bootstrap Parameters

Bootnodes are configured by name (the defaults are `relay1` and
`relay2.cordelia.seeddrill.ai`). A node resolves the names again while it
runs, and the P2P loop dials the latest addresses whenever it has no hot
relay (decision 2026-09-30-agent-memory-sync §4.6).

### bootnode_resolve_interval = 300s

**Rationale:** How often the names are looked up again once they resolve,
so a relay that moves, or a site whose address changes, is followed. DNS
changes for relays are rare and TTLs are minutes, so five minutes costs
nothing and catches a change well within an hour.

### bootnode_resolve_retry = 30s

**Rationale:** How often a node tries while none of the names resolves,
typically because it started before its network was up (a laptop at
login). It then finds its relays within half a minute of the network
coming up; one DNS query per name every 30 s is negligible. It must be
shorter than the interval (`protocol.rs` asserts this).

It is also how often names are looked up while a relay that lacks the
change has a name that does not resolve (decision 2026-10-19, rule 3).

## 9. Usage Count Parameters

A relay counts the distinct peers it has seen in the last day and week
(`cordelia stats`, `/metrics`), from a keyed hash of each peer's key. Of the
week's peers that are no relay, it counts how many were first seen before
the week (returning) and how many in it (new), from the first and last
times it keeps (issue #39).

### sighting_refresh = 300s

**Rationale:** How often a connected peer's "last seen" is refreshed. Counts
are per day and per week, so five minutes is ample precision, and it keeps
the writes to one row per peer every five minutes.

### sighting_retention = 8 days

**Rationale:** How long a peer's hash is kept after it was last seen: the
weekly window plus a day of slack. Nothing about a peer outlives the count
it is needed for.

**What it gives the count of returning peers:** a returning peer was seen
before the week, and was never away for more than 8 days since. So it was
seen in the 8 days before its first sighting of the week. Against "seen in
the week before", the error runs both ways. A peer that comes back after
more than 8 days away has been forgotten, and is counted as new. That holds
even where it was seen 8 to 14 days ago, in the week before. And a peer
counted as returning may have been seen only in the day before the week
before, 14 to 15 days ago, and then not for up to 8 days. To count "seen in
the week before" exactly, a relay would keep each hash for 14 days, with
the days it was seen. That is a choice for later, and not made here.

## 10. Local History Parameters

Local history keeps the text of a memory file as it was just before sync
replaced or removed it (decision 2026-09-30 §4.5b). Both bounds are settings
(`[history]`, configuration.md §2.11), read when the node starts.

### HISTORY_DAYS = 30

**Rationale:** How long a kept text stays. History is for a mistake that a
person notices: a month covers a holiday and a project picked up again after
one. Longer keeps more of what was replaced on purpose, in the clear, on
every device. 0 turns history off and removes what is kept.

### HISTORY_MAX_BYTES = 256 MB

**Rationale:** The most that is kept, the oldest going first. A memory file
that syncs is at most 64 KB (`MAX_ITEM_BYTES`), and a record is a file's
whole text, so 256 MB holds at least 4,000 replaced versions of the largest
such file, and far more of ordinary ones. (What a restore replaces is kept
whatever its size: a file too large to sync is still text.) It is a bound
on what an agent that rewrites a file in a loop, or a device that floods,
can make a disk hold, not a figure that ordinary use reaches. It is applied
at intervals, not at every moment: see `HISTORY_SWEEP_SHARE`.

### HISTORY_TURN_WAIT_SECS = 10

**Rationale:** How long a restore or a drop waits for a sync cycle that is
running before the node answers that it is busy. A cycle of an ordinary
folder ends well inside a second, so ten seconds is a cycle that is stuck or
very large. The node does nothing then, and nothing is queued, so nothing is
carried out after that answer.

A command that waits for the node with no limit of its own (a restore, a
drop) says that it is still waiting two seconds after this wait is up, and
not at the same moment: its wait begins before the request is sent, so at
ten seconds it would say so just ahead of nearly every "busy" answer. It
gives up nothing at twelve seconds: it only says that it is waiting.

### HISTORY_SWEEP_INTERVAL_SECS = 3600

**Rationale:** How often records that are too old, or over the size, are
dropped. Age is counted in days, so an hour is ample, and the sweep also
runs when the node starts. The hour is counted while the machine is awake:
a machine that sleeps sweeps no later than an hour of being awake after
the hourly sweep was last due.

### HISTORY_SWEEP_SHARE = 8

**Rationale:** An hour is too long for the size. A cycle keeps up to 64 KB
for each file it replaces, and a folder that an agent rewrites keeps that
every few seconds. So the store is also swept at the end of a sync cycle
once more than one part in eight of `max_bytes` (32 MB by default) has been
kept since the last sweep. The store then passes its size by that eighth,
by what one cycle keeps and by what restores keep meanwhile, and by no
more. A sweep lists the whole directory, so it is not run after every
cycle that keeps a text: an eighth makes it at most eight sweeps for each
time the store's worth of text is kept.

## 11. Index Line Parameters

The index line of a memory that comes back (decision 2026-09-30 §4.5). A
device writes down the line it takes out of the index and the delete of the
line's file, and puts the line back if the file comes back unlisted.

### INDEX_LINE_PAIR_SECS = 3600

**Rationale:** How far apart the two acts may be published and still be one
deleting of a memory. A person or an agent removes a file and its line in
one sitting, and the two go out in one cycle or in the next. An hour allows
for a cycle that fails between them, and is short enough that a line taken
out today and a file deleted next week are not taken for one act.

### INDEX_LINE_KEPT_DAYS = 90

**Rationale:** As long as a node keeps a delete it has received
(`KEYED_TOMBSTONE_RETENTION_DAYS`): while another device can still bring the
file back over that delete, the line can still be put back.

### INDEX_LINE_MAX_RECORDS = 1024

**Rationale:** A bound on a table that an agent's edits fill. A folder
with more than a thousand memories deleted with their lines in ninety days
is not a case to serve whole: past the bound a record goes for each new
one, and never the one just written. Of the others, one with one half goes
before any that is whole (an index written anew drops many lines at once,
and those halves go within the hour anyway), and then the oldest.

### INDEX_LINE_MAX_PUT_BACKS = 3

**Rationale:** A line that is put back can be taken out again by another
device's merge or by an index that overtakes it, and is then put back
again. Three times covers the reunions that follow one another closely,
and stops two devices that disagree from answering each other for ever.

### INDEX_LINE_LOOK_SECS = 60, INDEX_LINE_LOOK_GAP_SECS = 30

**Rationale:** A device that has just lost a tie on the index merges, and
its merge can publish nothing, so no entry shows that a tie has been merged.
A device that is in step has merged within about half a minute. So a line
goes back only once it has been due at every look for a minute, and a
version that has just come to stand beside the index's starts the minute
again. A cycle runs every five seconds, so a minute is about thirteen
looks. Looks more than 30 seconds apart are not one run of looks: the
machine slept, the clock was moved, or the cycles stopped, and what was
found before says nothing of now.

## 12. A Channel From Its Secret

The constants of the [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md),
which `protocol.rs` has under "A channel from its secret", grouped here by
what they are for. "Decision" below is that record. Where a
value is derived from another, `protocol.rs` computes it, and a compile-time
assertion there checks each bound that has to hold with another. Where
neither the code nor the record gives a reason for a number, this section
says so.

### 12.1 A Revision

#### REV_BAND_BITS = 9, REV_COUNT_BITS = 44

**Rationale:** A revision is one number, compared as one, and editing adds
one to it (decision §2.3). Its top nine bits are its band and the 44 below
them its count. A statement's band is its number, and band 0 is ordinary
editing, so the bands 0 to 256 are needed: nine bits. The count is what is
left of a revision, whose bound is 2^53 - 1 (`MAX_REV`, §4): a band and a
count are the whole of it, which `protocol.rs` asserts.

#### REV_BAND_SIZE = 2^44, REV_BAND_HALF = 2^43

**Derivation:** Every count that fits in `REV_COUNT_BITS`, and half of that.

**Rationale:** The top half of a band is where a revision is because a
device jumped, or because devices edited on above a jump: editing does not
reach it by itself, since it is 2^43 edits from the bottom. So a revision
there can be moved to the bottom half of the next band at each statement,
by a rule of the number alone, and a name that a device put out of reach
comes back into reach.

### 12.2 The Statement

#### MAX_STATEMENT_NUMBER = 256

**Rationale:** The highest number a statement may have, and so the highest
band a revision may be in. A phrase makes at most this many statements in
this format, and each command that makes one says how many are left once
fewer than 16 are. Under statement 256 there is no next one: the way on is a
new phrase (decision §4.1).

**Why 256:** chosen with the nine bits of a band and with the change
entry's one size (below): no measurement of how many changes a person makes
is behind it yet. A later format lifts the bound.

#### MAX_STATEMENT_DEVICES = 64

**Rationale:** The most devices a statement may list. Each costs its key, a
label of up to 64 bytes, and a secret sealed to it in the change entry: 190
bytes at most.

**Why 64:** chosen with the change entry's one size; no measurement behind
it yet.

#### MAX_STATEMENT_REMOVED = 256

**Rationale:** The most removed keys a statement may list. A statement lists
every key removed so far, so this is also the most keys one phrase removes.
A statement that would list more is refused.

**What it costs:** the bound can be used up. Every device that a person
declines at a prompt is a removed key, and a device that counts can sign 63
records of additions at a time. A phrase with no room left removes nobody
more, and the way on is a new phrase (decision §4.1, §12).

**Why 256:** chosen with the change entry's one size; no measurement behind
it yet.

#### MAX_STATEMENT_CHAIN = 256

**Rationale:** The most statements a statement's chain may name: every
statement it was made after, back to the first. A settlement's chain holds
two branches, so a chain can name more statements than its own number.

**Why 256:** chosen with `MAX_STATEMENT_NUMBER`; no measurement behind it
yet.

#### MAX_DEVICE_LABEL_BYTES = 64

**Rationale:** A label is what a person calls a device, kept as it was
typed: 1 to 64 bytes of printable ASCII.

**Why 64:** chosen with the statement's size at its bounds; no measurement
behind it yet.

#### STATEMENT_HASH_BYTES = 16

**Rationale:** How much of a statement's hash names it on a chain. Only the
phrase signs a statement, so nothing is gained by forging one of these: 16
bytes are enough to tell statements apart, and a chain of 256 is 6 KB and
not 10.

#### MAX_STATEMENT_BYTES = 20,784

**Derivation:** From the bounds above and the widths of the form
(data-formats.md §9.4): a number is eight bytes, a count or a length two, a
key 32, a signature 64.

### 12.3 The Change Entry

#### CHANGE_ENTRY_BYTES = 64 KB, OLD_CHANGE_ENTRY_BYTES = 32 KB

**Since decision 2026-12-16 (post-quantum seals), rule 15:** every change
this version makes is in the hybrid layout, 64 KB, an entry's most: each
device's secret is a hybrid seal of 1,180 bytes, and the part for the
devices grows to 61,440 (§12.16). The 32 KB below is the old layout, which
a device still opens by its size (rule 14), and makes no more. What
follows was written for it.

**Rationale:** The size of a change entry's content, always. One size, so
that the entry of one statement takes the room of the one before it at a
relay, and its size says nothing: not even how many devices there are. A
removal therefore needs no new room at a relay, and a relay at its cap
still stores it (decision §2.5, §4.6).

**Why 32 KB:** an entry's content is a power of two. At every bound
together the part for the devices says 26,704 bytes and the part for the
phrase 382, which 16 KB would not hold and 32 KB does. It is within the 64
KB that every entry must fit in.

**What it costs:** a device shows this entry to each relay on every pass.
Whole each time, that is some 280 MB a day from each idle device to each
relay, and a tenth of what a connection may push in a minute. That is why a
show is short after the first on a connection (decision §2.4, item 5).

#### OLD_CHANGE_ENTRY_DEVICES_PART_BYTES = 28,672, CHANGE_ENTRY_PHRASE_PART_BYTES = 1,024, CHANGE_ENTRY_LINEAGE_BYTES = 3,072

**Since decision 2026-12-16 (post-quantum seals):** this is the old
layout's part for the devices, `OLD_CHANGE_ENTRY_DEVICES_PART_BYTES`; the
hybrid layout's, `CHANGE_ENTRY_DEVICES_PART_BYTES`, is 61,440 (§12.16).
The part for the phrase and the lineage are the same in both, and the
lineage is the last 3,072 bytes of either.

**Rationale:** A change entry's content is the part for the devices (the
first 28,672 bytes), the part for the phrase (1,024 bytes after it), and
the lineage in the clear (the last 3,072), which a relay reads to tell
which change was made after which (decision 2026-10-24 rule 13). Each
sealed part is one size whatever it says.

**Why the part for the devices is fixed, and not derived:** a device of
the version before (`v0.2.0-alpha.17` or earlier) opens that part at this place and of
this size. It was derived there as what the part for the phrase leaves;
left so, it would grow to 31,744 bytes when the part for the phrase
shrinks, and every device of the version before would refuse every new
entry as no change entry, with no leave at that relay (decision
2026-10-24, the first review, item 10). `protocol.rs` checks at compile
time that it is 28,672, and unit test 14 pins it in
`docs/reference/change-entry-test-vectors.json`.

**Why 1,024 for the phrase:** at every bound it needs 382 bytes sealed (a
nonce, a tag, the secret, a count, and eight earlier secrets with their
numbers). 1,024 holds that with room, and leaves the lineage the 3,072
that a chain at its bound needs with room too. Chosen with the record
(decision 2026-10-24 §11); no measurement behind it. It was 4,096.

**The lineage** is what the two parts leave: 3,072 bytes, of which a
chain of 256 takes 2,074 (`MAX_LINEAGE_BYTES`).

#### CHANGE_ENTRY_PHRASE_PART_BEFORE_BYTES = 4,096

**Derivation:** `OLD_CHANGE_ENTRY_BYTES - OLD_CHANGE_ENTRY_DEVICES_PART_BYTES`:
the part for the phrase in the layout of the version before, which had no
lineage. A command of this version opens the part for the phrase of an
entry of either layout, so that a change is made over a change entry made
there; an entry whose lineage region does not open with the mark is of
that layout (decision 2026-10-24 rule 13).

#### LINEAGE_HASH_BYTES = 8

**Rationale:** How much of a statement's hash names it in a lineage: the
statement's own hash, and each hash on its chain. A relay uses them only
to tell apart the statements of one phrase, and only the phrase makes
one: two of 256 share 8 bytes with a chance of about 2^-49 (decision
2026-10-24 rule 13).

**Why the whole chain:** a relay can then tell that one entry is behind
another without having seen those between.

#### LINEAGE_MARK_BYTES = 8, LABEL_CHANGE_LINEAGE = `cordelia v2 lineage`

**Rationale:** A lineage opens with the first 8 bytes of SHA-256 of
`LABEL_CHANGE_LINEAGE`, its mark. An entry of the version before has the
ciphertext of its part for the phrase there, which is the mark with a
chance of 2^-64; an entry with the mark, and not then a lineage in its
form followed by zeros, is refused. The label begins no other label, and
none begins it.

#### MAX_LINEAGE_BYTES = 2,074

**Derivation:** the mark (8), the time the change was made by its maker's
clock (8, in seconds), the statement's hash (8), a count (2), and 256
hashes of 8: a chain at its bound (`MAX_STATEMENT_CHAIN`). It fits the
3,072 of `CHANGE_ENTRY_LINEAGE_BYTES`, which `protocol.rs` checks when it is
compiled.

**What the time is:** the maker's word. Nothing checks it against another
clock; the entry's two signatures cover it, so only the phrase writes it.
A maker's clock that is wrong is the limit of decision 2026-10-24 rule 7.

#### SEALED_SECRET_BYTES = 1,180, OLD_SEALED_SECRET_BYTES = 92

**Derivation:** A secret sealed to one device's keys, as the node seals to
a device (decision 2026-12-16 (post-quantum seals), rule 1): a hybrid seal,
`HYBRID_SEAL_OVERHEAD_BYTES` and the 32 bytes. The old layout's, with X25519
alone: an ephemeral key (32), a nonce (12), the 32 bytes and a tag (16); a
device opens one only in an entry of the old layout (rule 14), and makes
none.

#### MAX_EARLIER_SECRETS = 8

**Rationale:** The most secrets of earlier generations that a change entry
carries for the phrase. They are for what the relays hold in a generation
that was left and that nobody carried: a second change made soon after a
first does not put it out of the phrase's reach (decision §9). A recovery
reads back as far as these go.

**What it costs:** a machine that recovered holds the secrets of up to
eight earlier generations for 90 days, which no other device holds for a
generation it was never in (decision §12).

**Why 8:** chosen with the part's first 4 KB; at its bound the part says
354 bytes, which its 1,024 hold (decision 2026-10-24 rule 13). No
measurement behind it yet.

### 12.4 An Entry

#### MIN_ENTRY_CONTENT_BYTES = 256

**Rationale:** The smallest an entry's content may be. A content's length is
a power of two from this up to `MAX_ITEM_BYTES`: what it holds is filled up
inside the encryption, so that a relay sees a size class and no length.
There are nine classes.

**What the classes cost:** an entry is padded to a power of two, so a
channel can hold as little as half of its 16 MB in text (decision §12).

**Why 256:** chosen with the classes being powers of two; no measurement
behind it yet.

#### MAX_ENTRY_LINKS = 100

**Rationale:** The most links an entry's chain may have: one for each
version the entry descends from, the newest first. What is older than the
hundredth is not said. A chain is what lets a device ask whether a version
follows its own text, as git asks of a commit and its ancestors, with a
window, because nothing here keeps a history (decision §7.3).

**What it costs:** a device that is more than about a hundred versions of
one file behind keeps a copy beside the file, with no change of devices at
all. A merged index of two lines of versions written apart has about fifty
links for each. For the index of a busy agent a hundred versions can be a
few days' work.

**Why 100:** chosen with the room it takes in every entry (3,202 bytes,
below); no measurement of how far behind a device falls is behind it yet.

#### ENTRY_LINK_HASH_BYTES = 16

**Rationale:** How much of a hash a link holds: the first 16 bytes of the
SHA-256 of a version's value. A link names a version to whoever holds its
text, and a hash of this length is not met by another text by chance.

#### ENTRY_LINK_SIGNER_BYTES = 16

**Rationale:** How much of a key a link holds: the first 16 bytes of the key
that signed the entry the version was taken from. It is asked of a reader's
own devices, which are few, so the start of a key says which of them it is.

#### MAX_ENTRY_CHAIN_BYTES = 3,202

**Derivation:** A count of two bytes, and `MAX_ENTRY_LINKS` links of 32
bytes.

#### MAX_ENTRY_NAME_AND_VALUE_BYTES = 60 KB

**Rationale:** The most an entry's name and its value may be together. The
rest of the 64 KB is kept for the entry's chain, so that it always fits,
whatever the value: no link is ever left out for room, and no entry says
less in order to fit. At every bound together the content is 64,675 bytes
of the 65,536 it may be.

**What it costs:** a file of more than 60 KB does not sync, where the
older kind's limit is 64 KB (decision §10, §12).

#### ENTRY_CLEAR_BYTES = 233, ENTRY_WIRE_OVERHEAD_BYTES = 237, MAX_ENTRY_WIRE_BYTES = 65,773

**Derivation:** What an entry takes in clear beside its content: the
channel's ID, the slot and the author's key (32 each), the revision (8),
whether it is a delete (1) and the two signatures (64 each). On the wire the
content's length is four bytes more. The most an entry takes on the wire is
that and the largest content.

**Rationale:** The clear fields are within the 1 KB that every entry is
counted with (`ENTRY_OVERHEAD_BYTES`), twice over: once as they are stored,
and once for their place in each index. So an entry on the wire is within
what it is counted at, and a limit on bytes that counts entries bounds what
travels. `protocol.rs` asserts both.

### 12.5 The Phrase, and the Labels

#### PHRASE_WORDS = 12, PHRASE_BYTES = 16

**Rationale:** Twelve words of the BIP39 English list encode 128 bits and a
checksum, so a mistyped word is caught. Everything that comes from the
phrase is derived from the 16 bytes that the words encode.

**Why twelve:** chosen with BIP39's shortest form, which a person writes
down and types back when the phrase is made; no measurement behind it yet.

#### PHRASE_TYPED_BACK_MISSES = 3

**Rationale:** `cordelia phrase` shows the twelve words once and has them
typed back, one at a time. A word typed back that is a word of the list and
not the word shown at that number is a miss: the command says so, and asks
for the same number again. The third miss, counted over the whole typing
back and not for each word, stops the command, and nothing is made
(decision §5, §16). A word that is not in the list is no miss: it is no
guess at a word, and it is asked again without bound.

**Why three:** three answers are no way to find a word, which is one of
2048, and a person who miswrote one word has room to mistype twice. No
measurement behind it yet.

#### PHRASE_MISS_PAUSE_SECS = 2

**Rationale:** How long `cordelia phrase` waits before it says that a word
typed back is not the word shown: two seconds before the first miss is
said, twice as long before the second, and nothing before the third, which
ends the command. What is typed during the pause is dropped, and not taken
as the next word. The bound of three misses is what keeps a guess from
finding a word; the pause makes each answer cost time, and keeps a held key
or a pasted line from spending all three at once. A word that is the word
shown, and a word that is not in the list, are answered at once. Nothing
waits where a phrase is proved (`remove-device`, `renew`, `settle`,
`recover`, a carry): no word is judged there, and a pause after some words
and not after others would itself say something.

**Why two seconds:** long enough that a miss is seen before more is typed,
and six seconds in all for a person who misses twice; no measurement behind
it yet.

#### PHRASE_QUIET_AFTER_CROSS_SECS = 1

**Rationale:** Once a command has said of a word of the phrase that it is
not in the list, or at `cordelia phrase` that it is not the word shown,
what is typed is dropped until nothing has been typed for this long; then
the same number is asked again (decision §16). A person who types the words
from paper without looking goes on typing after a slip: without this, the
words they go on with are taken for the number that is asked again, each is
a miss, and one slip spends all three. It applies after every cross. Where a
phrase is proved the only cross is for a word that is not in the list, which
says nothing of right or wrong.

`cordelia secret set` waits for the same quiet behind the line of a value (decision
2026-12-22 (native lock), rule 5). A paste of several lines can come in pieces, over
SSH among others. What comes in that second is dropped, and the value is refused, so
that no shell runs a line of a private key.

**Why one second:** longer than the gap between two words of a person who
is typing, and short enough to wait for after reading the cross; no
measurement behind it yet.

#### The labels (`LABEL_*`)

**Rationale:** Everything that is derived, signed or sealed has a label of
its own, and no label begins another (a test sets each against each). So no
two things can ever be derived alike, an entry's signature is never taken
for a proof, the author's signature is never taken for the channel's, and
what was sealed to a device for one use opens for no other. The label of
the value that is exported from a TLS session begins `EXPORTER`, as the
labels of exporters do (RFC 5705 §4).

| Constant | Label | What is under it |
|---|---|---|
| `LABEL_ENTRY_KEY` | `cordelia v2 entry` | A channel's entry key, from its secret |
| `LABEL_SLOT_KEY` | `cordelia v2 slot` | A channel's slot key |
| `LABEL_CHANNEL_SIGN` | `cordelia v2 sign` | A channel's signing key, whose public half is its ID |
| `LABEL_PERSONAL` | `cordelia v2 personal` | The personal channel's secret, from the person secret |
| `LABEL_OWN` | `cordelia v2 own` | The secret of a channel of the person's own, by name |
| `LABEL_PAIR` | `cordelia v2 pair` | A pair channel's secret |
| `LABEL_RECOVERY` | `cordelia v2 recovery` | The secret of the phrase's channel, from the phrase |
| `LABEL_LOCKED` | `cordelia v2 locked` | A locked channel's secret (its derivation only, decision §11) |
| `LABEL_PHRASE_SIGN` | `cordelia v2 phrase sign` | The phrase's signing key |
| `LABEL_PHRASE_STATEMENT` | `cordelia v2 phrase statement` | The statement key |
| `LABEL_PHRASE_SEAL` | `cordelia v2 phrase seal` | The key that seals the part of a change entry for the phrase |
| `LABEL_COMMITMENT` | `cordelia v2 commitment` | A statement's commitment to its secret (a hash) |
| `LABEL_STATEMENT` | `cordelia v2 statement` | The phrase's signature on a statement |
| `LABEL_CHANGE_DEVICES` | `cordelia v2 change devices` | The seal of the part of a change entry for the devices |
| `LABEL_CHANGE_PHRASE` | `cordelia v2 change phrase` | The seal of the part for the phrase |
| `LABEL_CHANGE_SECRET` | `cordelia v2 change secret` | A secret sealed to one device in a change entry |
| `LABEL_ENTRY_AUTHOR` | `cordelia v2 author` | The author's signature on an entry |
| `LABEL_ENTRY_CHANNEL` | `cordelia v2 channel` | The channel's signature on an entry |
| `LABEL_ENTRY_CONTENT` | `cordelia v2 content` | The seal of an entry's content |
| `LABEL_ADDITION` | `cordelia v2 addition` | The adder's signature on a record of an addition |
| `LABEL_CHANNEL_PROOF` | `cordelia v2 proof` | The proof that a connection holds a channel's key |
| `LABEL_SESSION_VALUE` | `EXPORTER-cordelia v2 session` | The value both ends export from a TLS session |
| `LABEL_FINGERPRINT` | `cordelia v2 fingerprint` | A key's fingerprint (a hash) |
| `LABEL_CARRY_WORD` | `cordelia v2 carry word` | The phrase's signature on a person's word for a carry: which name, which keys that do not count, and which files above a version that is held (decision §7.3, §9). A signature under it is no statement and no entry |

`LABELS` is all 25, for the test that sets one against another.

#### FINGERPRINT_WORDS_SHOWN = 4

**Rationale:** A label is whatever the device that added a key called it,
and two keys can have one label. So wherever a device is shown for a
decision, the first words of its key's fingerprint are shown beside its
label: what a person can read aloud, or hold beside what another screen
shows. Four words are 44 bits.

**Why four:** chosen with the label it stands beside; no measurement behind
it yet.

### 12.6 Adding a Device

#### MAX_ADDITION_BYTES = 226

**Derivation:** From the widths of a record's form (data-formats.md §9.5),
with a label at its longest and the signature.

#### CHANGE_ENTRY_NAME = "change", HAND_OVER_NAME = "hand-over"

**Rationale:** The phrase's channel holds the change entry (one, or one for
each head a relay keeps, decision 2026-10-24 (removal), rule 14), and a
pair channel is read for one. Each has one name, so that nothing else there is read. The
change entry's slot is under the channel's ID and not under a key of the
channel: a device holds no key of the phrase's channel, and has to know the
change entry's slot from any other.

#### PAIR_KEY_TYPED_SECS = 3600

**Rationale:** How long a key that a person typed at `cordelia accept`
opens the pair channel with that key. A device reads a pair channel only
with a key that was typed on it within that time, so nothing that a removed
device goes on writing there is read. And it takes only a hand-over that
was made less than this long before or after the key was typed: a pair
channel outlives a phrase, and what was handed long ago is not taken for
what a person means now.

**What it costs:** two devices whose clocks are more than an hour apart
cannot be added to each other, and the command says so.

**Why an hour:** chosen with the two commands, which a person runs on two
machines one after the other; no measurement behind it yet.

#### MAX_TYPED_KEYS = 8

**Rationale:** The most keys typed at `accept --channel` that are within
their hour on a device at one time. A ninth is refused. Each is a share pair
channel that the device asks its relays for, for its hour. A key whose hour
has gone holds no place: it is kept only to say what became of it
(`TYPED_KEY_KEPT_SECS`). `accept` without a channel keeps one key at a time
(decision 2026-10-04 §16).

**Why 8:** chosen as room to spare over the one key that taking a channel
needs; no measurement behind it yet.

#### TYPED_KEY_KEPT_SECS = 86,400

**Derivation:** 24 times `PAIR_KEY_TYPED_SECS`.

**Rationale:** A typed key is kept after its hour to say what became of it.
It reads nothing after its hour.

**Why a day:** chosen with the hour it follows; no measurement behind it
yet.

#### HAND_OVER_KEPT_SECS = 7200

**Derivation:** Twice `PAIR_KEY_TYPED_SECS`.

**Rationale:** How long the device that adds keeps a hand-over in its
store, from the time the hand-over says it was made. A hand-over holds the
person secret. No device takes one that was made an hour or more before a
key was typed, and a typed key opens the pair channel for an hour: after
two hours nobody can take it. The device then writes a delete over it at
each relay that it had sent it to, so that no relay goes on holding that
generation's secret sealed to a key.

#### MAX_HAND_OVER_RECORDS = 2

**Rationale:** The record of the addition, and the record of the adder's
own addition. A chain of additions is two long at most: a device added by
one that was itself added since the last statement may not add until a
statement lists it (decision §6).

#### HAND_OVER_CHANGE_ENTRY_BYTES = 65,728, MAX_HAND_OVER_BYTES = 22,495

**Derivation:** The change entry as a hand-over brings it: the channel's
ID, the slot, the two signatures, and the content at its largest. Since
decision 2026-12-16 (post-quantum seals), rule 16, it goes beside the
hand-over in three parts (§12.16), and the hand-over names it by its hash:
the time, the statement behind its length, one hybrid seal of the secret
and the statement key (1,212), the hash (32), and the records. At every
bound together, with a statement of the old layout of 64 devices, which a
device that has not renewed still hands over, that is 22,495 bytes; with
one of 32, 19,359, as the record gives it. With its name it is within what
one entry may hold, and an entry of 32 KB, which `protocol.rs` asserts. It
was 54,275, with the secret and the statement key in the clear and the
change entry inside.

#### MAX_COUNTED_DEVICES = 32

**Derivation:** What a change made on this version may list
(`MAX_CHANGE_DEVICES`, decision 2026-12-16 (post-quantum seals), rule 15),
so that the next change can list every device that counts. It was 64,
with `MAX_STATEMENT_DEVICES`. A statement of the old layout may still list
64, all of which count; no record counts then, and `renew` refuses until
the person removes some.

**Rationale:** A reader counts the devices of the statement it has applied,
and those added since in the order it saw their records. A record beyond
the bound is kept as not counted, and a statement makes room.

#### MAX_NOT_COUNTED_RECORDS = 256

**Rationale:** A device that counts can sign any number of records, and
every reader loads what it keeps each time it asks who counts. Over this
bound records go from the end of the order of keeping, which goes by who
signed them and not by when they were seen (decision 2026-10-17 §2.2). A
record that counts is never dropped for room.

**Why 256:** chosen with the other bounds of 256 here; no measurement
behind it yet.

#### MAX_CHANGE_HEADS = 8

**Rationale:** The heads of a person's changes that a device keeps (the
change it follows and up to seven set aside), and that a relay keeps in a
slot (decision 2026-10-24 (removal), rules 1 and 14). Only the phrase makes
a head, and an honest person has two at most, now and then: eight is room
for a phrase used on several devices that had not met, and a ninth closes
the device, which fails closed.

**Why 8:** chosen as room to spare over two; no measurement behind it yet.

#### MAX_KNOWN_REMOVED = 2,048

**Derivation:** `MAX_STATEMENT_REMOVED` x `MAX_CHANGE_HEADS`: the removed
keys of every head a device keeps, each at its bound.

**Rationale:** A device keeps every key that any change it has seen and
checked lists as removed, on any branch, and never takes one out (decision
2026-10-24 (removal), rule 2). It seals only under a secret that none of
them holds, and takes nothing that one of them signs. Each statement
already lists every key removed on its own chain, so the keys of the heads
are all there are. Past the bound the device is closed: it seals and sends
nothing, which fails closed.

#### MAX_KNOWN_HOLDERS = 2,048

**Rationale:** The keys that a device keeps as holding the secret of one
change because a record of an addition under that change adds them
(decision 2026-10-24 (removal), rule 3). They are kept apart from the
records: the bound of `MAX_NOT_COUNTED_RECORDS` drops a record, and never
its key from here, since a key whose record went still holds the secret
it was handed. A change whose holders include a removed key is not clear,
and nothing is sealed under it. Past the bound the change is not clear,
which fails closed.

**What it costs:** only a key that counts under a change writes a record
that a device keeps, but any such key can sign records for 2,049 keys and
close every device that follows that change, a stolen device among them
before its removal is known. The way on is a change made with the phrase.

**Why 2,048:** as `MAX_KNOWN_REMOVED`, and eight times the records a
device keeps as not counted; no measurement behind it yet.

#### REMOVAL_TAKEN_MARGIN_SECS = 600

**Derivation:** 2 x `MAX_CLOCK_SKEW_SECS`.

**Rationale:** A removed key's cut time is the time, by its maker's clock,
of the change that first removes it, where the device has seen it and the
change before it, and otherwise of the newest earlier change it has seen,
less this margin (decision 2026-10-24 (removal), rule 2). What of that
key's a device took at or after its cut time, in a generation that the
removal was made after, is not carried at the next carry (rule 7), and a
record of an addition that it signed then counts for nothing (rule 6).
A handshake allows `MAX_CLOCK_SKEW_SECS` of skew at each end, so two nodes
that one relay accepts are within twice that of each other: a device whose
clock is behind the maker's by up to that still cuts what came after the
removal. The same margin says when a device shows both the time in the
record of an addition and when it first saw that record (decision 2026-10-04
§6): closer than this, the two clocks can account for it.

**What it costs:** honest writing of the removed device in the ten minutes
before its removal is set aside, to local history alone. Across two
relays their own difference adds to the skew, and a device whose clock is
behind the maker's by more than the margin carries what reached it in that
excess: the limit of rule 7, stated in the record. The margin applies to
what the removed device wrote, and to nothing a remaining device wrote
itself: what an agent there wrote after it read the late text, before its
device knew of the removal, is that device's own writing and is carried
(the record's section 8; its rule 27, which set such writing aside, was
taken out on 31 October).

#### MAX_FILE_ARRIVALS = 1,024

**Rationale:** The arrivals a device keeps for one file (decision
2026-10-24 (removal), rule 7): each version of the file that another key
signed, and each link that stands in a stored chain more times than in any
chain of the file stored before, with its key, the generation and the time
the device stored it, and the version current before it, to go back to.
Kept per file across carries. Past the bound the oldest go first, and the
newest time of what went is kept for each generation, with the version
before the first event of it that went: where what went is cut, the file
goes back to that version, which fails safe. Not to before the oldest
event kept: the bound counts arrivals, and a removed key chooses its own
chain, so one version with 100 links of its own is 101 arrivals, and a
dozen late versions push its first one out; the oldest kept would then go
back to its own late version.

**What it costs:** a busy file that other devices write fills it faster,
each version of theirs being one or two arrivals; the device's own versions
make none. Each event keeps the version before it, so a file at its bound
holds up to that many versions of itself in the store.

**Why 1,024:** chosen as room to spare over the arrivals of a file between
two changes of an honest person; no measurement behind it yet.

#### PERSONAL_MADE_PREFIX = "made/", PERSONAL_MADE_VALUE_BYTES = 24

**Derivation:** the value is the number of a change, eight bytes, and its
hash, `STATEMENT_HASH_BYTES`.

**Rationale:** The entry that a device which knows of a removal writes in
the personal channel of the change it follows beside a channel it makes
with `shared new` (decision 2026-10-24 (removal), rule 25, amended 13
November): `made/` and the channel's ID in hex, holding that change's
number and hash, so that another device on that change holds the channel
clean. It is not carried, so it ends at the next change. A prefix of its
own, which begins no other of the personal channel and which none begins:
a device of the version before stores it and reads nothing of it.
`protocol.rs` checks that it seals at `MIN_ENTRY_CONTENT_BYTES`, and so is
counted in the personal channel's room at 1,280 bytes, as a word is: one
for each channel made after a removal, until the next change.

#### KEPT_OUT_PER_ADDER = 7

**Derivation:** `kept_out_per_adder(MAX_COUNTED_DEVICES)`: the lesser of
`(MAX_NOT_COUNTED_RECORDS - (MAX_COUNTED_DEVICES - 1)) / MAX_COUNTED_DEVICES`
(225 / 32 = 7) and
`(RECOVERY_MAX_DEVICES_SHOWN - MAX_COUNTED_DEVICES) / MAX_COUNTED_DEVICES`
(224 / 32 = 7), checked at compile time to be at least 1, and so where 64
count (3).

**Rationale:** How many keys that the bound kept out each adder that may
add keeps among the records a reader keeps, and among the rows a recovery
shows, whatever another key signs, of the records the relays hold
(decision 2026-10-17 §2.2). It is what is left of each bound once the
records that let a key add, or the rows of the devices that count, have
their places, shared among the adders there can be. It is not chosen: it
follows from the three bounds it is made of. A person who adds more than
seven devices from one device while 32 count is told what could not be
shown. Since decision 2026-12-16 (post-quantum seals), rule 15, a change
lists at most 32 devices; a statement of the old layout that lists more,
up to 64, counts each of them until `renew`, and keeps fewer for each
adder meanwhile: `kept_out_per_adder(64)` = 3, as before. A recovery says
the floor that its statement gives.

#### LEFT_SECRET_KEPT_DAYS = 90

**Rationale:** How long a device keeps the secret of a generation it left:
the secret, and nothing else of that generation. It is for a carry that a
person asks for (`cordelia sync carry`, decision §7.3), which fetches from
the relays. The hourly work forgets it, by a time that another node agreed
to at a handshake (`MAX_CLOCK_SKEW_SECS`; decision 2026-12-23 (forgetting),
rules 1 and 2), as it does everything that goes by age.

**Why 90:** it is as long as a relay keeps a channel that nobody uses
(`ENTRY_CHANNEL_UNUSED_DAYS`). Chosen with that; no measurement behind it
yet.

#### COPY_BEFORE_A_STEP_SECS = 604,800 (7 days)

**Rationale:** How long a node keeps the copy of its database from just before
an upgrade changed it (decision 2026-12-24 (a copy before a step), rule 2). It
is a person's way back, and it holds what the device had. So it is long enough
to use a new version through one working week, and short beside the 30 and 90
days after which the device itself forgets. The days are counted by a time that
another node agreed to (`MAX_CLOCK_SKEW_SECS`), from the first such time after
the copy was made. The node looks at each tick of its governor
(`TICK_INTERVAL_SECS`), and at the room on the disk with it.

**Why 7:** the owner's ruling of 24 December 2026; no measurement behind it.

#### The names in the personal channel

`PERSONAL_NAME_PREFIX = "name/"`, `PERSONAL_ADDED_PREFIX = "added/"`,
`PERSONAL_APPLIED_PREFIX = "applied/"`, `PERSONAL_LEFT_PREFIX = "left/"`,
`PERSONAL_APPLIED_SENT = " sent"`.

**Rationale:** Each kind of word has a first part of its own, and a
device's word is under its own key or under the name it speaks of, so each
device has a slot of its own and only its own entry there is its word. A
word that a device has applied a statement is the number alone until it has
sent what it carried, and the number and ` sent` after (decision §8).

#### PERSONAL_REACHED_PREFIX = "reached/"

**Rationale:** The first part of the name of a device's word that it has
sent what it carried to the relays it reaches, where the others are out of
reach (decision 2026-10-19 §4, rule 4). The device's key follows it. It is
no prefix of another, and none is of it. A slot of its own, and not a new
meaning of ` sent`: a device of the version before reads any other word
under `applied/` as no word.

#### REACHED_WORD_MAX_RELAYS = 8

**Rationale:** The most relays that the carried word names by key, and the
most that a reader reads from one (decision 2026-10-19, rules 4 and 5). A
device is set up with two relays by default; eight is four times that, and
keeps the word one content of 512 bytes. A device set up with more names the
first eight in the order of its configuration, and says how many more.
Checked at compile time: the word at its bound, with its name and the seal,
is one content of 512 bytes.

#### REACHED_WORD_MAX_COUNT = 256

**Rationale:** The most that either count of the carried word may say
(decision 2026-10-19, rule 5): how many more relays hold what a device
carried, and at how many it may still wait. A word written by another
device is read only within it, so that no line says a number that no
configuration holds. A device whose counts would be over it writes no word.

### 12.7 The Streams, and a Relay

#### PROTOCOL_ENTRY_SHOW = 0x10, PROTOCOL_CHANNEL_PROVE = 0x11, PROTOCOL_ENTRY_PULL = 0x12, PROTOCOL_ENTRY_PUSH = 0x13, PROTOCOL_RELAY_ENTRIES = 0x14

**Rationale:** The streams of entries begin at 0x10, apart from the eight
of the older kind: a peer that does not know them refuses the stream, and
reads none of them as one of its own.

#### SESSION_VALUE_BYTES = 32

**Rationale:** How long the value is that both ends of a connection export
from its TLS session, for a proof to be made over. One length, so that
where the value ends and what follows it begins is never in doubt.

**Why 32:** chosen with the length of a key and of a hash, which is what
follows it in what is signed; no measurement behind it yet.

#### MAX_CHANNELS_PROVED_ON_A_CONNECTION = 1024

**Derivation:** The most channels a relay asks one peer about in a pass,
`MAX_CHANNELS_ASKED_OF_A_PEER` (§4).

**Rationale:** Whoever holds a secret can prove its channel, held or not,
and a secret costs nothing to make: without a bound one connection could
have a relay remember any number of them. A person's device holds tens of
channels.

**What it costs:** a device proves, once a day, the channel of every name
that its personal channel lists. A person with more names than this is
past what that keeps alive at a relay (decision §2.5).

**After a statement:** a relay remembers a connection's proofs for as long
as the connection lives, those of a generation the device has left among
them. Where a channel the device proves finds no place, and channels it
no longer proves hold places, the device has the connection made again: a
new one starts with none (decision 2026-10-17 §4).

#### MAX_SLOTS_SHOWN_ON_A_CONNECTION = 8

**Rationale:** The most slots for which a relay remembers, for one
connection, the entries it was shown whole or handed whole there. In each
slot it remembers up to 16: twice `MAX_CHANGE_HEADS`, for the 8 heads a
relay can keep there and the 8 a device can keep. That 16 has no constant
of its own. A device shows the entries of one slot, the change
entries of the phrase it follows, so 8 slots is room to spare. A ninth slot
is not remembered: a short show there is answered `whole`, so the device
shows whole each time.

#### CHANNEL_MARK_BYTES = 8

**Rationale:** A place in a channel is a count of what the relay stored in
one holding of it. A relay that drops a channel and takes it again counts
from 1 again, under another mark: so whoever kept a place from the earlier
holding is handed the channel from the start, and not from a place that
means something else now.

**Why 8 bytes:** chosen with a mark being random, and compared only with
the marks of one channel's holdings; no measurement behind it yet.

#### ENTRY_PAGE_MAX_ENTRIES = 100

**Derivation:** What one page of the older kind lists, `DEFAULT_SYNC_LIMIT`.

**Rationale:** Whoever receives a message checks two signatures for each
entry in it: one message makes it do so for no more entries than a page
holds. A push, and the answer to one, have the same bound.

#### ENTRY_PAGE_MAX_BYTES = 896 KB

**Derivation:** `MAX_MESSAGE_BYTES` less 128 KB.

**Rationale:** A page travels in one message, and 128 KB of the message is
left for what is around the entries, as it is around a push of the older
kind. A page always has room for one entry, whatever its size, so a channel
is never stuck behind an entry that fits no page. And a full page, counted
as entries are counted, is within what one connection may be handed in a
minute. `protocol.rs` asserts both. Since change F, a full page goes only
to a relay listed by key; any other peer is given a page of at most
`SMALL_PAGE_BYTES` (§13, decision 2026-10-22 rule 3).

#### RELAY_CHANNELS_PAGE_MAX = 1000

**Rationale:** The most channels in one answer of a relay that tells a
relay it works with which channels it holds. Each is its ID, its mark, two
times and a count: a thousand of them are well within one message.

#### MAX_ENTRY_CHANNEL_BYTES_AT_RELAY = 16 MB

**Derivation:** What a channel of the older kind may hold,
`MAX_CHANNEL_BYTES_AT_RELAY` (§4).

**What it costs:** an entry is padded to a power of two, so a name with
more than about half of a channel's cap in text may not fit (decision §10).

**What is derived from it:** the line past which a device warns that its
personal channel nears this cap, `PERSONAL_CHANNEL_WARN_BYTES` (§12.10,
decision 2026-10-19).

#### CHANGE_HEADS_ROOM = 2

**Rationale:** The heads that a relay keeps room for in an author's slot
whose entry carries a lineage (decision 2026-10-24 (removal), rule 15).
From when it takes the first such entry there it counts the slot at two
heads' size, where it has the room: so a second change made apart from
the first, a removal among them, always has room, and a removed device
that fills a relay with the old channels it holds cannot keep a removal
out of it. In a slot that is new the room for both is asked as for any
new entry; where the first such entry replaces one of the version before
(a person's first change made on this version), it is taken as a
replacement that is no larger, and the second share is counted only where
the relay has the room. The relay drops nothing to make room for a head:
it cannot tell a change entry from any entry that ends with the mark, and
a way to make room would be a stranger's way to push out its newest
channels.

**Why 2:** an honest person has two heads at most, now and then (see
`MAX_CHANGE_HEADS`). A third head, and those after it, take room as any
new entry does.

**What it costs:** 32 KB more for each person at each relay, from the
person's first change made on this version (the record's section 9).

#### RELAY_ROLE_HEADS = `heads`

**Rationale:** The role that a relay of this version names in its
handshake, beside "relay" (decision 2026-10-24 (removal), rule 18). It
says that the relay keeps every head in a slot by the lineages and hands
each before it says that it holds the entry shown (rules 14 and 16). A
device shows such a relay the change it follows first, then every head it
sets aside. A relay that does not name it is taken for one of the version
before, which takes an entry of a higher revision in place of the one it
holds: shown a head numbered above the change a device follows, it would
drop a removal for it. So a device shows such a relay no head numbered
above the change it follows, and takes leave there where it hands one
head that the device keeps twice in a round (it holds that head alone); at
a relay that names the role, the same hand twice ends the round with no
leave, since such a relay hands a head twice only where it lacks the
change.

**Why a role, and not the protocol's version:** a node of the version
before reads only "relay" and "bootnode" among the roles, and takes up to
`MAX_HANDSHAKE_ROLES` of them, so it passes this one over. Each end of a
handshake offers and accepts only its own protocol version: raising it
would need both ends changed first, or the two versions would refuse each
other (the record's section 10).

**What is derived from it:** nothing. Beside it, a device's round of shows
at one relay has room for `3 x MAX_CHANGE_HEADS - 1` = 23 shows
(`SHOWS_IN_A_PASS`, in `device_entries.rs`, as the record's section 11
keeps it): a short show and a whole show for each of the eight heads a
relay can hand, and a show of each of the seven heads the device sets
aside.

#### NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR = 256

**Rationale:** How many channels from their secrets one address may make a
relay hold for the first time in an hour. After a removal every channel of
a person's own is new: the personal channel, and one for each name. So is
a pair channel, each time a device is added. At 16 an hour, which is what
the older kind allowed, a person with thirty names would wait two hours for
the last of them, and a home with three devices shares one address. At 256
a home of several people, each with tens of names, moves within the hour.

**What it still bounds:** a channel costs nothing to make, so without an
allowance one address could make a relay hold any number of them. A relay's
cap is what bounds its storage, and it drops its newest channels first, so
the channels that an address makes in an hour can push out only one another
and what is newer still.

#### ENTRY_CHANNEL_UNUSED_DAYS = 90

**Rationale:** How long a relay keeps a channel from its secret that nobody
uses: one whose key no connection has proved, and of which nobody has shown
an entry that the relay holds, for that long is dropped. It is also the
term of a recovery: the phrase brings back what the relays hold for 90 days
after the last device of the person's was on, and no longer (decision §9).
The relay counts the days by a time that another node agreed to (decision
2026-12-23 (forgetting), rule 1): one whose clock is wrong drops nothing.

It is R1's retention period (decision 2026-12-22 (what a relay keeps),
rule 1): a relay drops nothing in a used channel for its age, except old
deletes, and drops a channel whole 90 days after its last use.

**Why 90:** a season: a laptop in a drawer, a long holiday. While another
device of a person's is on, the relays keep every channel of the person's,
whatever the term: each device proves every channel of its person's once
a day. (The record's section 2.1 says what a device that was off for long
still misses.) What the term decides is how long the relays keep a
person's channels while every one of their devices is off. A device that comes back after that sends what it
holds again, and only a recovery by the phrase alone finds nothing. It is
as long as a node keeps a delete (`KEYED_TOMBSTONE_RETENTION_DAYS`), and
90 proofs at one a day (`CHANNEL_PROOF_AGAIN_SECS`). Its cost is the old
channels a person leaves, at each renew, removal or shared reset: they
stay 90 days after their last use, within the relay's cap. 30 days, the
figure of issue #38, was set aside: a person away for a month would find
nothing at the relays by the phrase alone. No measurement behind 90 yet.

#### ENTRY_CHANNEL_USED_STEP_SECS = 3600

**Rationale:** How much later than the time a relay keeps for a channel a
use of the channel must be, for the relay to write it down. A proof, or an
entry shown that the relay holds, is use of a channel, and a device makes
both on every pass: if each were written, every one would be a write to
the relay's disk for whoever asks. Against the 90 days that an unused
channel is kept, an hour is nothing.

#### ENTRY_CHANNEL_SWEEP_INTERVAL_SECS = 3600

**Derivation:** As often as expired deletes are collected,
`TOMBSTONE_GC_INTERVAL_SECS`. Hourly is plenty against 90 days.

The sweep writes the uses that the relay keeps in memory first, in the
same hold of the lock (`RELAY_USES_WRITE_INTERVAL_SECS`), so that it reads
every use there was.

#### RELAY_NO_ROOM_WARN_INTERVAL_SECS = 3600

**Rationale:** How often, at most, a relay writes to its log that it
refused entries at its cap (decision 2026-12-22 (what a relay keeps), rule
6). The first refusal is logged at once. After it, one line in each
interval at most, at the next refusal after it, with how many entries were
refused since the line before. Without the line, a relay at its cap says
nothing in its log, and a check that reads the log sees nothing. With a
line for each refusal, a full relay, which may refuse every push of every
device, would fill its log.

**Derivation:** an hour, as the relay's sweeps,
`ENTRY_CHANNEL_SWEEP_INTERVAL_SECS`. One line an hour says that the relay
is full, and how fast it refuses. An operator's check that reads the log
each hour sees it at its next read.

#### RELAY_USES_WRITE_INTERVAL_SECS = 60

**Rationale:** How often a relay writes the uses of channels that it keeps
in memory (issue #214). A proof, and an entry shown that the relay holds,
are reads: neither writes with the relay's lock held. In stage 100 of the
scale test a proof held the lock 16.4 ms at p99, against 1 ms for a read,
because where the time kept was more than an hour old it was written, a
commit for each, and after churn or a restart every device proves all its
channels at once. The relay keeps each channel's latest use in memory and
writes them in one transaction: at this interval, at its hourly sweep
(before the sweep reads them, in the same hold of the lock), and at a clean
stop. The rule of `ENTRY_CHANNEL_USED_STEP_SECS` holds at the write itself:
a time more than an hour later than the one kept, never an earlier one.

**Why a minute, and not an existing constant:** the two at hand are an
hour. `ENTRY_CHANNEL_USED_STEP_SECS` says how much later a time must be to
be written, not when writes are made. `ENTRY_CHANNEL_SWEEP_INTERVAL_SECS`
would do for the sweep alone, but a relay tells a relay it works with when
each channel was last used from what it has written (§2.4 item 6), and an
hour more of lag there, and an hour of uses lost when a relay stops
uncleanly, buy nothing: a channel is written at most once in the step
whatever the interval, so a minute writes no more rows in an hour than an
hour does, in smaller transactions, each a short hold of the lock. Under a
minute would be more commits for no gain against 90 days.

**What it costs:** a time on disk, and what a listed relay is told, lags
the last use by at most the step and a minute. A relay that stops
uncleanly loses at most a minute of uses: a channel in use is proved again
on its devices' next passes, and one that is not had its time kept at most
an hour and a minute early, which brings its drop that much nearer after
90 days. Measured with 2,000 proofs on one relay with its database on
disk, each of a channel whose time kept was two hours old: a proof's hold
of the lock went from a mean of 517 µs (at most 31 ms) to 10 µs (at most
0.2 ms), and the one write of the 2,000 uses held it for about 6 ms.

**The count for the metrics listener** (#105) is made in the same hold,
also where there is no use to write. So a figure of what a relay holds is at
most this old, and needs no timer of its own. It reads a table with one row
for each channel. Measured on a release build with the database on disk, it
took 0.3 ms with 10,000 channels (at most 1.4 ms of 500 counts), and 5.6 ms
with 100,000.

#### RELAY_CHECKPOINT_INTERVAL_SECS = 1, RELAY_CHECKPOINT_LOG_PAGES = 1000, RELAY_LOG_KEPT_BYTES = 64 MiB

**Rationale:** A relay's store is in SQLite's write-ahead mode. SQLite's
automatic checkpoint runs inside whichever commit crosses about 1,000 pages
of log, so the push that crosses it paid for the checkpoint with the
relay's lock held: in the scale test (issue #224) a push held the lock for a
median of 2 ms, and for 38 to 42 ms where it checkpointed, with a sync of
10 ms. A relay's connection has the automatic checkpoint off, and the relay
checkpoints in a take of its lock of its own, of kind Checkpoint, so that
no push or show pays for it. A device does not: its store is written by its
own cycles and passes, and its hourly task truncates the log (decision
2026-10-09 §7.1).

**When it checkpoints.** A timer ticks every second, from when the relay
starts. A tick reads how many pages the relay has written to its log since
its last whole checkpoint (SQLite's own count of the pages a connection
writes, which in write-ahead mode are the log's frames), and checkpoints
only where that is `RELAY_CHECKPOINT_LOG_PAGES` or more; otherwise it lets
go at once, a take of the lock of some µs. The threshold is SQLite's own,
kept on purpose: SQLite's synchronous setting is FULL, so every commit syncs
the log; a checkpoint syncs the log and the database once each, and the
first commit after a whole checkpoint starts the log again and syncs its
header before its own commit. Those three syncs come once for each 1,000
pages, about 250 pushes, as they did with SQLite's checkpoint; only the
checkpoint's two are moved out of a push into a take of their own. A
checkpoint at each tick whatever was written would cost them at each tick
that follows a write, and at the scale test's rates (a relay sees about 11
writes a minute at stage 100, 21 at stage 190, 55 at stage 500) nearly
every push has a tick of its own: four syncs a push, not one. A tick that
finds the last one still running, as behind a long hold of the lock, does
nothing, so that ticks do not queue on the lock.

**The checkpoint is passive.** It writes back as much of the log as no
reader holds, and waits for none: a command that reads a relay's store from
another process (`cordelia stats`) cannot hold the lock for the busy
timeout. A checkpoint that a reader holds back writes back the rest; the
count of pages is not cleared, so the next tick, a second later, tries
again. The next commit after a whole checkpoint starts the log again from
the start of its file, over what the file holds, and cuts the file to
`RELAY_LOG_KEPT_BYTES` where it is longer (SQLite's `journal_size_limit`).
A relay that stops cleanly, once no stream asks, writes the log back whole
and truncates it, waiting for a reader up to the connection's busy timeout
(5 s, within `NODE_STOP_TIMEOUT_SECS`).

**What bounds the log.** At the scale test's rates, the threshold: 1,000
pages and the commit that crossed it, about 4 MiB, as with SQLite's
checkpoint. At the most a relay can be pushed, a second's commits: what a
relay can be pushed is bounded by `PUSH_BYTES_PER_PEER_PER_MINUTE` for each
of at most `MAX_INBOUND_CONNECTIONS`, 400 MiB a minute of entries as they
are counted, and the relay's one lock puts its commits one after another,
each holding it for some 0.8 ms on a fast disk. Measured at about 800 pushes
a second, the log's file reached 18 MiB between two checkpoints, and 27 MiB
at a thousand pushes a second in an earlier run. With a ten-second timer
the same load made a log of 180 MiB. While a reader holds a part of the
log, it also holds what was committed since that reader began, as it did
with SQLite's checkpoint.

**Why 64 MiB:** above the longest log a second makes, 27 MiB, with room,
rounded up to a power of two. A limit below a second's log cuts the file at
each checkpoint, and the next second's commits must grow it again, which
costs every push: with 4 MiB, at about 800 pushes a second, a push's mean
hold was 1.1 to 1.3 ms against 0.8 ms with 64 MiB or with no limit, and 77
to 137 pushes in 20,000 held the lock over 5 ms against 11 to 23. Above it,
as after a reader held the log for long, the file is cut back, so that one
long log does not keep its disk until a clean stop.

**Measured** on a relay's store on disk, with the node's own counters
(`bench_a_pushs_hold_with_and_without_the_automatic_checkpoint` in
`relay_entries.rs`, a debug build), in three ways: SQLite's automatic
checkpoint (before issue #224), a checkpoint at each tick whatever was
written, and this relay's, at the threshold. The syncs are counted by
`strace`, which also slows each by 10 ms.

- **At the scale test's rates,** one push and then 5, 3 or 1 ticks (a push
  every 5, 3 or 1 seconds: stages 100, 190 and 500), 2,000 pushes, a sync
  of 10 ms. With SQLite's checkpoint and with this relay's: 1.01 syncs a
  push, the lock held some 12.1 ms a push in all. With a checkpoint at each
  tick: 4.0 syncs a push, the lock held 45 ms a push in all, a push's mean
  hold 23 ms against 12 ms, and a checkpoint of some 22 ms after every
  push. With this relay's, 8 checkpoints held the lock for about 23 ms
  each, under bar 4(c)'s 50 ms, a push's p99 was in the bucket to 16 ms,
  and 0 to 3 pushes in each run held it over 32 ms, none of them a
  checkpoint's (a pause with no system call in it, seen as well with
  SQLite's checkpoint); with SQLite's, the 8 to 11 pushes that checkpointed
  held it for 32 to 64 ms, and a push's p99 was in the bucket to 32 ms in
  two runs of three. A tick that let go held it for a mean of 2 µs on a
  fast disk.
- **At the most,** 100 devices pushing from four threads, two runs each
  way. With a sync of 10 ms, 2,000 pushes at some 80 a second: 1.02 syncs
  a push with SQLite's checkpoint, 1.04 with one at each tick, 1.01 with
  this relay's; a push's mean hold about 12.2 ms each way, its p99 in the
  bucket to 16 ms with this relay's and to 32 ms with the other two; 12 to
  14 pushes over 32 ms with SQLite's, where they checkpointed, and with
  this relay's 9 checkpoints of some 24 ms each. On a fast disk, 20,000
  pushes at about 800 a second: a push's mean hold 820 to 850 µs with
  SQLite's checkpoint, and 800 to 840 µs with this relay's, which then
  checkpoints at each tick, each holding the lock for some 3 ms, at most
  23 ms. The mean that rose to 820 to 900 µs in the first measurement of
  this change was the cost of a file cut at each checkpoint to the 4 MiB
  limit it had then, and not of a longer log.

#### KEYED_TOMBSTONE_RETENTION_DAYS = 90, for a delete among entries

**Rationale:** The value is the one that the record of 2026-09-30 gives a
deleted key (§4.4 there): a device that was offline for longer can bring a
deleted file back with a stale edit, and 90 days covers a laptop left in a
drawer for a season. It is also how long a delete is held among the entries
of a channel from its secret, at a relay and in a device's own store
(decision §2.3, §7.3), counted from when the node stored the entry. A delete
that is carried at a statement is a new entry, and starts again. A device
keeps a delete of its own for longer where no relay was sent it: no other
device can have heard of it.

**The timer:** a relay and a device each look once in
`TOMBSTONE_GC_INTERVAL_SECS`, an hour, which is plenty against 90 days. It
is one timer, and one length of time, for a relay and a device.

#### ENTRY_OFFER_INTERVAL_SECS = 5, RELAY_ENTRY_PULL_INTERVAL_SECS = 10

**Derivation:** A relay passes the entries it took on to the relays it
works with as often as it passed on items of the older kind
(`REPUSH_INTERVAL_SECS`, which stays as the root: decision 2026-11-10
(older kind), rule 2). It asks each of them which channels it holds, and
pulls what it lacks, as often as a node fetched items of the older kind
from its hot peers (`REALTIME_SYNC_INTERVAL_SECS`).

#### RELAY_OFFER_MAX_BYTES = 2 MiB

**Derivation:** What one connection may push in a minute
(`PUSH_BYTES_PER_PEER_PER_MINUTE`).

**Rationale:** The most bytes of entries that wait at a relay for its next
offer to the relays it works with, and so the most that one offer holds
(decision 2026-10-22, memory across connections, rule 17). A relay takes
from many addresses at once, and an offer is made every 5 seconds, so what
waits has a bound of its own.

**What it costs:** what a relay takes beyond it is not passed on. The other
relays pull it, within some 10 seconds.

#### RELAY_ENTRY_PULL_PAGES = 10, RELAY_CHANNEL_PAGES_PER_PASS = 10

**Rationale:** The most pages of one channel that a relay pulls from a
relay it works with in one pass, and the most pages of that relay's list of
channels that it reads in one. A longer channel, and a longer list, is gone
on with in the next pass, from where this one stopped: one long channel
does not keep every other waiting, and a list which never ends keeps a
relay asking no longer than this. Ten pages of the list are ten thousand
channels.

**Why 10:** ten pages of a channel are a thousand entries in a pass. Chosen
with that; no measurement behind it yet.

### 12.8 The Limits on the Streams

#### ENTRY_REQUESTS_PER_PEER_PER_MINUTE = 3000

**Rationale:** How many requests one connection may make in a minute on the
streams of entries, all of them counted together. A request beyond it is
refused, and is a breach. All the connections from one address share
`MAX_CONNECTIONS_PER_IP` times this. Without it a connection could ask
without end: every proof is a signature for the relay to check, and every
pull a look at its store.

**Derivation:** It is sized for a device with 256 names (a sizing, not a
bound: a device may sync more; decision 2026-10-19), which is what an
address may make a relay take in an hour: a pull of each every ten seconds,
and of the personal channel and the messages channel (1,548 a minute; the
messages channel is decision 2026-10-09 §2.1); a show for each pass and
each time it sends; and what it pushes. A device asks at three quarters of
it (`OWN_ENTRY_REQUESTS_PER_MINUTE`, below), with its shows beside: so a
relay is asked within it.

**The minute of a day's proofs:** once a day on a connection, and when one
is made, the device also proves as many channels as a relay remembers for
a connection (1,024). With its pulls and pushes (1,608) that would be
2,632 in the minute, 382 over its own pace. It holds those back to the
next minute, which has room for them (642) beside its pulls and pushes
(decision 2026-10-17 §3).

#### OWN_ENTRY_REQUESTS_PER_MINUTE = 2250

**Derivation:** Three quarters of `ENTRY_REQUESTS_PER_PEER_PER_MINUTE`, as
what a device pushes in a minute (`OUTBOX_BYTES_PER_MINUTE`, §4) is three
quarters of what a relay allows.

**Rationale:** How many requests a device makes of one relay in a minute,
at most, on the streams that prove, pull and push. A device paces itself,
so that it is never the one refused for going over: a request over a
relay's count is a breach, and a few of those cut a device off. What it
does not ask in one minute, it asks in the next: its pass at a relay stops
where it is held, no place moves, and the next pass goes on from there.
Its shows are not held back by this, and are few: a device must still
hear of a removal.

**What it costs:** a device with 256 names asks 1,608 in a minute without
proofs, within this. In the minute of its day's proofs it would ask 2,632,
and holds the 382 over back to the next minute (decision 2026-10-17 §3).

#### SHOW_ANSWER_ROOM_BYTES = 66,560

**Derivation:** What one entry of the largest size is counted at:
`MAX_ITEM_BYTES` and `ENTRY_OVERHEAD_BYTES`.

**Rationale:** The room that a pull leaves for the answer to a show, in
the bytes that a key and its address may be handed in a minute. A relay
sizes a page of a channel so that this much is left in both allowances, and
only the entry that answers a show may use it: a device that pulls at its
full rate, or shares its address with one that does, is still told of a
removal. A device keeps the same room back when it paces what it takes from
a relay: it asks for no page that the relay would refuse for it, and a read
that would have ended there waits for the minute instead (decision
2026-10-17 §3.2). A whole page can still be handed beside it: `protocol.rs`
asserts that the room is less than half of a minute's allowance and that a
full page is within the allowance, and the two together are 1,086,464 bytes
of the 2,097,152.

**What is not defended:** whoever shows entries of its own from the same
address can still use that room up (decision §2.5).

#### SHOW_LEAVE_SECS = 10

**Derivation:** The time between two passes, `REALTIME_SYNC_INTERVAL_SECS`.

**Rationale:** How long the leave lasts that a relay's answer to a show
gives a device on that connection (decision §4.6). A device opens a stream
for a channel of its own, and takes what comes back on it, only with
leave. So what a device sends on its own timer, at each publish and from
what it sends again, comes after a show, and a pass that is long shows
again as it goes.

#### WAKE_WAIT_SECS = 30

**Rationale:** How long a device that wakes waits for the relays it is set
up with: when the node starts, or reaches a relay after having reached
none, it neither takes from a channel of its own nor sends to one until
each of them has answered a show, or this long has gone by. Connections
come up one at a time: without the wait a device would take what the first
relay held, and send it what waited, before a second, which had a change,
had answered.

**What it costs:** with one relay slow but still answering, refusing,
answering with another key, or whose name does not resolve, a device
waits this long before it syncs. A relay whose dial, begun since the wake
began, timed out is waited for no more once another has answered
(decision 2026-10-24 (removal), section 8): with one relay down, the wait
is that relay's dial, which the wake begins at once, some 10 to 13
seconds where it gives no answer (`STREAM_TIMEOUT_SECS` and a tick or
two), and up to some 23 where QUIC's handshake is done and Cordelia's
stalls (`HANDSHAKE_TIMEOUT_SECS` more). Only a timeout counts: a refusal
or another key is had in one round trip by anyone on the path.

A relay with an IPv4 and an IPv6 address is dialled at both, one after the
other, in one dial (decision 2026-12-31, rule 2). With such a relay down the
wait is 20 seconds and a tick, and at a start it is the whole 30: the first
dial began before the wake. The 30 seconds hold two addresses and not three.
A dial that began just before the wake tries its second address at 10
seconds, and the wake's own dial tries the first again at 21.

**Why 30:** chosen with that cost; no measurement behind it yet.

#### SHARES_ASK_MAX_SECS = 30

**Derivation:** The wait of a device that wakes, `WAKE_WAIT_SECS`, which is
how long a relay that answers at all has had to answer.

**Rationale:** How long a device reads one relay in one asking for the
shares that wait for it, over every key that it asks for: a person's keys
(`MAX_TYPED_KEYS`, 8), or those a list names (`MEMBERS_ASKED_PER_PASS`, 32).
The relays are read one after another. Without a bound, one that answers
slowly holds back a share that another has.

**An honest relay that is far away is well within it.** A key that finds
nothing, as most of a list's do, is one question and its answer. A relay
that holds the two devices' share pair channel is asked for its page too,
and for the empty one after it: three.

| Round trip | 32 keys that find nothing | 32 keys, each with a channel there |
|---|---|---|
| 100 ms | 3.2 s | 9.6 s |
| 300 ms | 9.6 s | 28.8 s |
| 600 ms (a satellite) | 19.2 s | 57.6 s: some 16 keys are asked for |

So one bound for the relay is enough, and none is set for each key: a bound
for each would let 32 slow answers add up again.

**What it costs:** a share that only a very slow relay holds is taken at a
later asking, once that relay answers sooner. While it is always that slow,
it is never taken. A key that a list names, and that another relay was read
for, is asked for again after the next read of the list.

#### LEAVING_SEND_WAIT_SECS = 30, FIRST_FETCH_WAIT_SECS = 30

**Derivation:** Both are the wait of a device that wakes, `WAKE_WAIT_SECS`,
which is how long a relay that answers at all has had to answer.

**Rationale:** The first is how long a device that is given a new key
waits for its relays to be sent the word that it has left, and the deletes
over what it handed, before it forgets the secret they are written with.
It says which relays were not sent them. The second is how long a folder's
first cycle in a channel waits, once one relay has handed the whole of the
name's channel, for each other relay to hand it too. A folder with no
record in a channel yet waits for a relay, and never for a device: so a
file that another device has already sent meets the folder's as on any
first sync, and is not published a second time (decision §6). A folder that
has a record there publishes nothing before that either, after each start of
the node (decision §2.3). A carry by
command gives each other relay as long, once one has handed the new channel
it is judged against (decision 2026-10-17 (recovery), rule 14.4).

#### CHANNEL_PROOF_AGAIN_SECS = 86,400

**Rationale:** How often a device proves again, on a connection that lasts,
the key of each channel of its own and of each name that its personal
channel lists. A relay drops a channel that nobody has used for
`ENTRY_CHANNEL_UNUSED_DAYS`, and a proof is use. So a name whose only
device is gone is not dropped while any device of the person's is on.

**Why a day:** once a day is 90 uses in the time a relay keeps an unused
channel. Chosen with that; no measurement behind it yet.

### 12.9 The Commands

#### CHANGE_FETCH_MAX_SECS = 120, CHANGE_FETCH_PASSES = 3

**Rationale:** How long the fetch may take that a command makes before it
prepares a change, and how many whole passes it asks for where a pass ends
before it has read every channel to its end (decision §7.1, step 1).
Nothing depends on its being whole: the command says what it could not
fetch, and a removal is never held up by what another device goes on
writing. A pass that found a relay at another turn, or a channel longer
than one pass takes, is read on by the next. A relay that keeps giving no
leave is so asked three times, and not for two minutes.

**Why two minutes:** chosen with the command that waits for it; no
measurement behind it yet.

#### STATEMENTS_LEFT_SAID_BELOW = 16

**Rationale:** A command that makes a statement says how many more the
phrase can make once fewer than this are left, so that a person hears of
the bound before it is reached.

**Why 16:** chosen with `MAX_STATEMENT_NUMBER`; no measurement behind it
yet.

#### RECEIVED_LAST_DAY_SECS = 86,400, RECEIVED_LAST_WEEK_SECS = 604,800

**Rationale:** The two spans over which a command that removes a device
says how much that device wrote that this one received: a person who knows
that a device was stolen on Tuesday wants to see what it wrote since
(decision §7.1). Both are read from local history, and a week is within
what local history keeps by default (`HISTORY_DAYS`, §10), which
`protocol.rs` asserts.

#### CARRY_READ_MAX_SECS = 120

**Derivation:** `CHANGE_FETCH_MAX_SECS`: as long as the fetch before a
change.

**Rationale:** How long a carry by command reads one name at the relays, at
most (decision §7.3): the fetch of the new channel, and then the name's
channel in each generation that the device left. What was not read to its
end by then is said, and the command can be run again.

It is each relay's own time: the relays are read beside one another, and
what one does takes nothing from another (decision 2026-10-17 (recovery),
rule 14.1). A relay that stalls costs a command this long, and no entry.

A recovery reads the channels of all the names of its look in the
generations before within one such time, before its change is shown to any
relay (decision 2026-10-24 (removal), the third read of slice 8, its third
finding), and `cordelia recover` waits for it and 60 seconds more, the wait
it had for the apply alone. The change is shown no later for it than that.

#### CARRY_TURN_BYTES = 64 KB

**Derivation:** `SMALL_PAGE_BYTES` / 2: half of what a page for a device
holds.

**Rationale:** How much a relay hands of one channel in one turn of a
carry's read (decision 2026-10-17 (recovery), rule 14.2). The turn ends
with the page that reaches it, and the next channel has its turn: so what a
device fills one channel with takes a page of each round, and not the time
of every other. A page that is not a channel's last holds about this or
more, since it had no room for the next entry, of 65,773 bytes at most
(`MAX_ENTRY_WIRE_BYTES`). A channel of one shorter page is read to its end
in one turn, with the page of nothing that ends it. What a page comes to is
counted as the minute's allowance counts it, each entry's content and 1 KB:
so a channel of many short entries takes no more of the minute in a turn
than its page does. A page holds 128 KB and 100 entries at most, which count
as 228 KB: at 2 MB a minute a relay hands at least 17 turns in the time of a
look, and some 60 of the shortest.

#### CARRY_FIRST_MAX_SECS = 180

**Derivation:** `CARRY_READ_MAX_SECS` + 60: a little longer than the carry
may read.

**Rationale:** A device that comes to sync a name carries it first (decision
§7.3). This is how long a channel that a carry is being made into holds back
the first cycle of a folder that has just been mapped to its name, at most.
A carry that never says it has ended holds nothing up for longer.

#### RECOVERY_READ_ON_MAX_SECS = 615

**Derivation:** 60 × `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` /
(`PUSH_BYTES_PER_PEER_PER_MINUTE` − `SHOW_ANSWER_ROOM_BYTES`) +
`CARRY_READ_MAX_SECS`: 60 × 16,777,216 / 2,030,592 = 495, and 495 + 120 =
615.

**Rationale:** How long a recovery reads the personal channel of the change
it recovers from, at most, counted from its first round, and how long the
check before a carried name is let go reads the name's channel (decision
2026-10-17 §3, §4.2). It is what a channel at its cap takes to read at what
a device takes from one relay in a minute, less the room a relay keeps for
the answer to a show, and one round more: so a relay that hands what it may
is read to its end. What a person's devices write in the personal channel is
small, so this is reached only where a channel is near its cap, or a relay
is slow. A recovery counts it in readings of `CARRY_READ_MAX_SECS`
(`RECOVERY_READ_ON_READS`): five fit, and reach a channel at its cap.

#### RECOVERY_READ_ON_READS = 5

**Derivation:** `RECOVERY_READ_ON_MAX_SECS` / `CARRY_READ_MAX_SECS`: 615 /
120 = 5.

**Rationale:** How many readings a recovery makes of the personal channel
of the change it recovers from at each relay, at most (decision 2026-10-17
§3.2). Each reading of a relay is one of its own, whether it hands part
of the channel or says its connection changed, so that what one relay does
never costs another a reading; so there are five rounds at most. The first
round is the read of today, which reads a relay whose connection changed
again within it, `CARRY_PROOFS_MADE_AGAIN` times at most, each one of that
relay's readings: so the whole read is up to seven readings long where a
connection changes in the first round, and five where none does. The bound
is counted in readings and not in seconds since the first round, so that what a reading takes beyond its `CARRY_READ_MAX_SECS`
(a page in flight at its end, the handing of what it read to the command)
never costs the fifth reading, which a channel at its cap needs: four
readings of a relay that hands what it may come to about 15.5 MiB.

#### RECOVERY_READ_ON_MIN_BYTES = 1 MB

**Derivation:** A quarter of `PUSH_BYTES_PER_PEER_PER_MINUTE` in each minute
of `CARRY_READ_MAX_SECS`: 2 MB × 2 / 4.

**Rationale:** How much of the personal channel a relay has to hand in one
reading for a recovery to read on there (decision 2026-10-17 (recovery), rule
14.6). A relay that hands what it may hands about 4 MB. One that hands less than
a quarter of that would not reach the end of a channel at its cap in its five
readings, by far: it stalls. An entry handed twice counts once, so the same few
entries do not make it up. What it costs: on a line slower than about 70 kbit/s
a channel larger than 1 MB is read in part, and the command says so before its
yes.

**Why a quarter:** no measurement behind it yet.

#### RECOVERY_PHRASE_READ_SECS = 30

**Derivation:** `WAKE_WAIT_SECS`: how long a relay that answers at all has
had to answer.

**Rationale:** How long a recovery reads the phrase's own channel at the
relays, at most (decision 2026-10-17 (recovery), rule 14.6). It holds the
change entries of `MAX_CHANGE_HEADS` heads at most, a page each, and mostly
one. A relay that did not hand it in that time is said, as one that may hold
a later change, before the yes. `protocol.rs` asserts that it is no longer
than a carry may read.

#### CARRY_FROM_WORDS = 6

**Rationale:** How many words of a key's fingerprint name a removed key at
`cordelia sync carry --from` (decision §7.3). A statement lists removed keys
bare, so a machine that never knew a device has no label for it. Six words
are 66 bits. `protocol.rs` asserts that they are more than a device is shown
by (`FINGERPRINT_WORDS_SHOWN`), and within the hash.

**Why six:** chosen with the four that a device is shown by; no measurement
behind it yet.

#### CARRY_WORD_SECS = 600

**Rationale:** How long a person's word for a carry stands (decision §7.3):
ten minutes from when the phrase signed it. The command hands it to the node
at once, and a word that is found later is no word.

**Why ten minutes:** neither the code nor the record gives a reason for the
number. It is longer than a carry may read a name (`CARRY_READ_MAX_SECS`);
no measurement behind it yet.

#### LET_GO_READ_STANDS_SECS = 600

**Derivation:** `CARRY_WORD_SECS`, as a `u64`; `protocol.rs` asserts that
`CARRY_WORD_SECS` is above 0.

**Rationale:** How long the read that `cordelia sync unmap` shows, or the
count that a device that has stopped took from its notes, stands for the
`discard` that follows it (decision 2026-10-17 §5). The person reads the
lines and types the word in that time. A word typed later lets go of
nothing, and the command is run again. It is measured from the end of the
read's last round, on the node's monotonic clock, so that a step of the wall
clock neither widens nor shortens it, and a read older than it is kept no
more. Derived: as long as a word of the phrase for a carry stands, the other
act at a prompt that follows what the node read.

#### CARRY_PART_MAX_BYTES = 512 KB

**Derivation:** Half of what one message of the wire holds,
`MAX_MESSAGE_BYTES` / 2.

**Rationale:** The most bytes of entries that the node hands a command in
one answer (decision §7.3, §9), where the command reads a channel whose
secret the node does not hold. A channel may hold more than one answer of
the local API carries, so it is handed a part at a time. An entry over the
bound is handed alone, and `protocol.rs` asserts that a part holds an entry
of any size that a channel carries.

#### RECOVERY_MAX_NAMES = 512

**Derivation:** half of `MAX_CHANNELS_PROVED_ON_A_CONNECTION`.

**Rationale:** The most names a recovery carries (decision §9; decision
2026-10-17 (recovery), rule 14.15). A device that is gone listed names too,
and can have listed any number of its own. The names that a recovery leaves
are named, and the devices take turns, so that none takes the places of
another. A name that only earlier changes
list is held only where the copy brought something into it (decision 2026-10-17
(recovery), rule 14.14), so what a removed device listed takes no place.

**Why half:** the new machine proves the channel of each name that it holds
on each connection, where a relay remembers 1,024. The other half is for its
personal and messages channels, for the pair channel of a device that it adds,
for shared channels, and for what it reads of the changes before.

#### RECOVERY_MAX_DEVICES_SHOWN = 256

**Rationale:** The most devices a recovery shows at its prompt, of the
statement's and of those added since (decision §9). Beyond it the command
says how many it could not show, and the look takes nothing from those.
`protocol.rs` asserts that it is no fewer than a reader may count
(`MAX_COUNTED_DEVICES`): a recovery shows every device that counts, and the
records that it may keep as not counted beside them.

#### RECOVERY_MAX_LEFT_SECRETS = 9

**Derivation:** `MAX_EARLIER_SECRETS` + 1.

**Rationale:** The most secrets of generations before its own that a machine
which recovers is handed, and keeps as a device keeps a secret it left
(decision §3, §9): the one of the generation it recovered from, and as many
before it as a change entry gives the phrase. Where the recovery settles a
change made apart, that one's secret is among them (decision 2026-10-17
(recovery), rule 14.10), and the oldest is left where they are more.

#### FILE_NAME_SHOWN_CHARS = 120

**Rationale:** The most characters of a file's name that a command prints,
and that the node puts in a line of its status. Another device may have
written the name, and a name may be as long as an entry's text. What is cut
is marked as cut.

**Why 120:** neither the code nor the record gives a reason for the number;
no measurement behind it yet.

#### DEVICE_DELETE_SWEEP_INTERVAL_SECS = 86,400

**Rationale:** A device sweeps the deletes that it has held for 90 days
(`KEYED_TOMBSTONE_RETENTION_DAYS`) once a day, and at its start (decision §16). The time of a sweep is noted once
it has succeeded: one that failed is tried at the next pass.
Each sweep that takes a delete has that channel read again from its start at
every relay, so a folder with steady deletes is read again once a day at most.
A day is fine-grained enough for a bound of 90 days.

#### CHANNEL_READ_AGAIN_SECS = 604,800

**Rationale:** A device reads each channel it holds again from its start, at
each relay, once a week: its own (decision 2026-10-04 §16) and the shared ones
(decision 2026-10-10 §6.3). It goes on from the place that a relay gives it, and
does not send again what a relay said it stored. A relay that was in other hands
for a while, or whose store was restored from a backup, can be wrong in both. At
the end of the read the device sends again what of its own the relay did not
hand, but for what another device wrote over.

**Why a week:** chosen by its load on `demand-model.md`'s own numbers. A
person's memory grows by 36 to 72 MB in a year (§2.3), and a device moves 1.5
to 2 KB a second (§2.4). Read again at two relays, a year's memory is 0.12 to
0.24 KB a second by the week: up to an eighth more. By the day it is 0.8 to 1.7
KB a second, as much again as everything else a device does. What the wait
costs: what a relay lost, or had a device pass over, is put right up to a week
after the relay is itself again. The gross case waits for nothing: a place past
the relay's last is no place at the next pull (§2.4 of the record). A second
relay hides both.

**Not all at once.** Schema step 39 gives each channel at each relay a moment
of its own in the week before the update, at random. Were every one due at the
update, 190 devices with a year's memory would take 7 to 14 GB from each relay
at once, and again in step each week after.

**One channel at a time at a relay,** for up to `RELAY_READS_SHORT_SECS`, and
none begun while the relay has handed more than half of
`PUSH_BYTES_PER_PEER_PER_MINUTE` in the minute. A channel of
up to 1.25 MB (`RELAY_ENTRY_PULL_PAGES` pages of `SMALL_PAGE_BYTES`) is read
within one pass. `protocol.rs` checks that it is seldomer than what else has a
channel read again: `DEVICE_DELETE_SWEEP_INTERVAL_SECS` and
`SHARED_READ_AGAIN_SECS`.

#### MAX_ENTRIES_OF_A_CHANNEL_AT_RELAY = 13,107

**Derivation:** `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` /
`entry_cost(MIN_ENTRY_CONTENT_BYTES)`: 16 MiB of entries of 1,280 bytes each,
as counted.

**Rationale:** The most entries that a relay holds of one channel. A device
that reads a channel from its start notes in memory which entries the relay
hands, some 100 bytes each, to say at the end what it lacks (decision
2026-10-04 §16). A relay that hands more than this hands without end: the
device notes no more, and says nothing of what it lacks.

#### LEFT_PROOFS_MARGIN_SHARE = 64

**Rationale:** A relay remembers the proofs of 1,024 channels for one
connection (`MAX_CHANNELS_PROVED_ON_A_CONNECTION`), and a read of a generation
that was left spends one for each channel it reads there. The read keeps back
as many places as the device has channels of its own that are not yet proved on
that connection, and a margin of one place in sixty-four (16 of 1,024), for a
name that the device comes to hold while the read goes on and for the pair
channel of a device that is being added (decision §16).

**Never more than half:** a device with more channels of its own than half a
connection's places shares the connection half and half, and the read has the
connection made again as often as it needs. Where no place is left, the
connection is made again and the read goes on from where it was.

**Why one in sixty-four:** chosen with the bound it divides; no measurement
behind it yet.

#### PLACES_LET_GO_SHARE = 8

**Rationale:** A relay remembers each proof for as long as a connection lives,
so a channel that a device read once holds a place there. Where a channel that
is none of the device's own finds no place, the connection is made again once
such channels hold one place in eight, 128 of 1,024 (decision 2026-10-17 §4).
A device reads two key channels a pass at a relay (`KEM_KEYS_READ_PER_PASS`),
so that is at most once in 64 whole passes, whatever a repository's list
names.

**If you raise it (one in 64):** a device with nearly as many channels as
places is served too, and has its connection made again every eighth pass while
a list names keys that nobody answers for. **If you lower it (one in two):** a
device with 512 channels of its own is not served.

#### CARRY_PROOFS_MADE_AGAIN = 2

**Rationale:** A proof holds on the connection whose session it was made over.
Where the node says that a connection has changed since a command made its
proofs, the command asks for the sessions again and makes the proofs anew, at
most twice for one channel. After the second time it says which relay it could
not read (decision §16). A relay that was not read is never said to hold
nothing.

**Why twice:** enough for a connection that was made again once while a person
answered prompts, and once more; no measurement behind it yet.

#### LABEL_CARRY_BATCH = `cordelia v2 carry batch`

**Rationale:** The label under which the key of one run of a command signs a
batch of versions that it hands the node on the phrase's word: the batch's
number, and the hash of its versions as they are handed (decision §16). The
word names that key, the command makes it for the one run, and the node takes
each number once. A signature under this label is no word, no statement and no
entry.

#### LOCAL_API_BODY_MAX_BYTES = 2 MB

**Rationale:** The most bytes of one request's body that the local API of a
device reads as JSON. A body over it is refused and is not read.

**Why 2 MB:** room for one version of the largest size that an entry holds,
with every byte of its name and its text written as six (the most that JSON
makes of one) and every byte of its chain as four, beside a batch at its bound
(`CARRY_HANDED_MAX_BYTES`), the word and the batch's signature. A test in
`protocol.rs` holds that sum under the bound.

#### CARRY_HANDED_MAX_BYTES = 512 KB

**Derivation:** A quarter of `LOCAL_API_BODY_MAX_BYTES`. The most bytes of
versions that a command hands the node in one request, each counted as it is
written in the request's body, with its chain and with its name and text as
they are escaped there (decision §7.3). A version over the bound is handed
alone.

### 12.10 The Status Line

#### STATUS_AMBER_WAIT_SECS = 300

**Rationale:** How long a thing that will pass by itself has lasted before
the status line shows it as amber (decision §10.1): no relay connected; a
relay that is not known to hold the latest change, connected or not, counted
from the later of the change of the kept entry, the node's start and a
sleep, and not from a wake after no connection (decision 2026-10-19, rule
11); and, after a change, names that are not yet in the new generation or not yet sent. It is
also for how long, after a device joined or another was added, `cordelia
devices` says of a device that it has not heard from only "not heard from
yet", and advises nothing (decision §8): after that it says that the device
has not applied the change, as far as it has heard, and what to do.

**Why five minutes:** a machine that wakes, a relay that restarts and a
device that has just applied a change are each through it in less, and what
lasts longer is worth a person's knowing. The first two are counted by the
node's own clock, which does not run while the machine sleeps. `protocol.rs`
asserts that a device that wakes has heard from its relays, or given them
up, well within it (twice `WAKE_WAIT_SECS`).

It is the time a relay takes to be out of reach (`OUT_OF_REACH_SECS`).

#### REMOVAL_NOT_APPLIED_SHOWN_DAYS = 7

**Rationale:** For how many days after a device applied a removal the status
line shows as amber that some device has not applied it (decision §8,
§10.1). After that it is said in `cordelia devices` only: a device that lies
in a drawer does not keep every status line amber for good. Names that no
device lists yet in the new generation are shown for as long. A relay not
known to hold the latest change is shown for as long (decision 2026-10-19,
rule 11), from the latest of when the device came to keep the change entry,
when this version first started on it, and that relay's latest answer about
the entry. A removed device that still holds a shared channel the person
has not made anew is amber for as long, from when this device applied that
removal (decision 2026-10-10 §9): the one fact of a shared channel that sets
a level, and after that it is in `cordelia devices` only, so that a channel
in a drawer does not keep every status line amber for good. `protocol.rs`
asserts that it is shorter than a left secret is kept
(`LEFT_SECRET_KEPT_DAYS`), so that the time the change was applied is still
known.

**Why seven:** neither the code nor the record gives a reason for the
number; no measurement behind it yet.

#### NO_ROOM_STANDS_SECS = 1,200

**Derivation:** 2 × `OUTBOX_REFUSED_RETRY_MAX_SECS`.

**Rationale:** For how long after a relay refused something for room, or for
the address's allowance, the status line takes it that the relay still
refuses (decision §10.1). A device keeps the time of a relay's last refusal,
and offers again what was refused after a wait that doubles up to
`OUTBOX_REFUSED_RETRY_MAX_SECS`. So a relay that still refuses has refused
again within twice that, and one that has not has taken what it was offered,
or was offered nothing more.

#### OUT_OF_REACH_SECS = 300

**Derivation:** `STATUS_AMBER_WAIT_SECS`.

**Rationale:** How long a relay that the device is set up with has not been
reached, with every attempt at it in that time failed, before it is out of
reach (decision 2026-10-19 §1). It is the time after which the status line
shows what passes by itself: a relay's restart, and a machine that wakes,
are each through it in less. A relay stays out of reach until it is
reached, or until its reference moves: a start, a sleep, or a change of the
change entry the device keeps. A wake for any other reason does not move
it. The command after a change ends without success only once each relay
that lacks the change has been out of reach for this long since the change,
or has refused the change for this long. A dial, or a connection that
waits for a show, that has been in flight for this long is taken to have
failed: a result that was lost holds no relay up for good, and a dial that
is answered at all is answered well within it (a connection's time-out and
its handshake's). `protocol.rs` asserts that it is
more than twice `WAKE_WAIT_SECS` (a device that wakes has heard from its
relays, or given them up, well within it), and more than
`BOOTNODE_RESOLVE_RETRY_SECS` and `BACKOFF_BASE_SECS` (a relay that lacks
the change has an attempt in its five minutes).

#### RELAY_READS_SHORT_SECS = 900

**Rationale:** How long no whole pass has read every channel of the device's
own to its end at a relay that is reached, nor brought anything new from it,
before the status says so (decision 2026-10-19 §4, rule 15). It is also how
long a read of a channel from its start keeps the weekly read of another from
being begun at that relay (decision 2026-10-04 §16).

**Why fifteen minutes:** above the time that a full channel takes to read from
its start. That is about eleven minutes: `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` at
`PUSH_BYTES_PER_PEER_PER_MINUTE`, less `SHOW_ANSWER_ROOM_BYTES` and less
`SHARED_BYTES_PER_MINUTE`, which the shared pass may take beside it. So the
weekly read again (`CHANNEL_READ_AGAIN_SECS`), one channel at a time, says
nothing of a relay that is well. `protocol.rs` asserts it. A device's first
read of a large memory takes longer, and brings something new as it goes.

#### PERSONAL_CHANNEL_WARN_BYTES = 12 MiB

**Derivation:** `MAX_ENTRY_CHANNEL_BYTES_AT_RELAY` −
`PERSONAL_CHANNEL_HEADROOM_BYTES` (4 MiB).

**Rationale:** The status turns amber where the personal channel, as this
device's store holds it, passes this (decision 2026-10-19). A relay holds
16 MiB of one channel, and refuses what would grow it past that. Nothing
but a removal frees room in under 90 days, so the 4 MiB below the cap
(`PERSONAL_CHANNEL_HEADROOM_BYTES`) is the budget left after the warning:
the entries that are written whatever the total (640 KiB), a recovery's
512 names and a device that joins with as many folders mapped (640 KiB
each), and 1,740 words for names added meanwhile. Nothing is refused at the
line. What it costs: a sum in the read of the personal channel that each
sync cycle makes, about 1 ms at the cap's size.

#### PERSONAL_CHANNEL_HEADROOM_BYTES = 4 MiB

**Rationale:** The room left below a relay's cap of one channel once the
warning shows (decision 2026-10-19 §2): the budget above. `protocol.rs`
asserts that it is no less than 2 × `MAX_COUNTED_DEVICES` words, and
`MAX_COUNTED_DEVICES` + `MAX_NOT_COUNTED_RECORDS` records of an addition,
and 2 × `RECOVERY_MAX_NAMES` words (1,966,080 bytes); and that the longest
word, a text or a delete, is an entry of `MIN_ENTRY_CONTENT_BYTES`, so that
every word is counted at 1,280 bytes.

### 12.11 The First Start, and the Lock

#### FIRST_START_RETRY_BASE_SECS = 5, FIRST_START_RETRY_MAX_SECS = 600

Gone, with the first start (decision 2026-11-10 (older kind), rule 9).

#### FIRST_START_RETRY_SLACK_SECS = 1

Gone, with the first start (decision 2026-11-10 (older kind), rule 9).

#### NODE_LOCK_WAIT_MS = 500

**Rationale:** How long a node that finds the lock on its data directory
held tries it again, every few milliseconds, before it says that another
node is running there and stops (decision §10.1). A command that opens the
database itself (`stats`, `channels`, `status`, `init`) asks
the lock by taking it, and lets go of it at once: it holds it for a few
microseconds. Without a wait, a node started by hand in that moment would
stop, and one under its service would be started again only after the
service's own pause. Half a second covers a command's hold many times over,
and is less than a person notices at a start; a node that does hold the
lock holds it for as long as it runs, so a second node still refuses, half a
second later.

### 12.12 Messages Between Your Own Agents

The constants of the [decision record of 2026-10-09](../decisions/2026-10-09-messages-between-your-own-agents.md),
which `protocol.rs` has under "Messages between your own agents". "Record"
below is that record. They are named `AGENT_MESSAGE_` because "message"
already names a message of the wire (`MAX_MESSAGE_BYTES`).

#### LABEL_AGENT_MESSAGES, LABEL_AGENT_MESSAGE_ID, LABEL_AGENT_MESSAGE_READ

**Rationale:** `cordelia v2 messages` is the label the messages channel's
secret is derived under, from the person secret (record §2.1); `cordelia v2
message id` the label of a message's ID, and `cordelia v2 message read` that
of a mark in a device's list of what its agents read (record §2.2). The
channel has a label of its own, and not a reserved name under `cordelia v2
own`, so that no place which lists names has to pass over one. No label
begins another (§12.5), which `protocol.rs` tests over `LABELS`, which then
has 28.

#### AGENT_MESSAGE_PREFIX = `msg/`, AGENT_MESSAGE_READ_PREFIX = `read/`

**Rationale:** The first parts of the names in the messages channel (record
§2.2): `msg/`, the sender's key and its place in the ring for a message or
the entry that clears one, and `read/` and the device's key for its list.
Neither begins the other. Each device writes only in slots named for its
own key, and a reader takes from them only what that key signed.

#### AGENT_MESSAGE_PERSON_PREFIX = `person/`, AGENT_MESSAGE_PAIR_BOUNDS_PREFIX = `hold/`

**Rationale:** The first parts of the names of a device's two lists of what
a person did at a terminal, or marked at a display that they turned on
([decision 2026-12-26](../decisions/2026-12-26-messages-in-a-display.md),
rule 3) ([decision 2026-10-25](../decisions/2026-10-25-a-persons-hold-on-messages.md),
rules 1 and 2): `person/` and the device's key for its list of what a
person read on it, and `hold/` and the key for its list of the bounds a
person set on it. With a key, `person/` is 77 bytes, the longest name that
the channel's value is sized by (`AGENT_MESSAGE_VALUE_BYTES`), so the size
does not change; a longer prefix would need a smaller value. `hold/` is 75.
No prefix of the channel begins another, which `protocol.rs` tests.

#### AGENT_MESSAGE_RING = 64

**Rationale:** A device's slots for its messages (record §2.3), the live
numbers of one signer at a reader (§2.5), and the places a reader gives one
signer in an hour (§6). With its four lists (of what its agents read, of
what a person read on it, of the bounds a person set on it, decision
2026-10-25, and of the shared messages it read, `sread/`, decision
2026-10-10), a device has 68 slots of 3,072 bytes as counted: 208,896
bytes, and at the cap of 64 devices that count 13,369,344 bytes (12.75 MiB),
under a channel's 16 MiB at a relay, so no honest device's first message is
refused for room. `protocol.rs` checks `AGENT_MESSAGE_RING + 4`. It is above
the device's hourly limit, so an honest device's hour of messages is never
overwritten within the hour, and a reader that was away is shown a whole
ring at once.

It is also the highest bound a person can set for a pair (decision
2026-10-25, rule 2): one lap of a device's ring. Above it a bound stops no
loop between two agents of one device, whose messages overwrite each other
before anyone reads them, and `any` says no hold plainly.

#### AGENT_MESSAGE_CONTENT_BYTES = 2,048, AGENT_MESSAGE_VALUE_BYTES = 1,936

**Derivation:** The value is the content, less the seal's 28 bytes
(`ITEM_SEAL_OVERHEAD_BYTES`), less the 7 bytes of an entry's form around its
name and value, less the longest name, 77 bytes (`msg/`, a key as it is
written in 70, `/` and two digits): 2,048 − 28 − 7 − 77.

**Rationale:** Every entry of the channel, a message, a clearing or a list,
is of one size class (record §2.2): a relay learns no length, and a slot
written again is never larger, so it is never refused for room. Each seals
at 2,048 through `Entry::seal` as it is: with the names of 75, 76 and 77
bytes an entry says 2,018 to 2,020 bytes, and with the seal that is 2,046 to
2,048, whose power of two is 2,048. A message at every bound is 1,641 bytes,
which leaves 295 of fill; the smallest is 68. `protocol.rs` checks each of
these when it is compiled. The class of 1,024 would leave a body of under
300 bytes at the bounds of the other fields.

#### AGENT_MESSAGE_BODY_MAX_BYTES = 1,024

**Rationale:** A message is coordination: a sentence or a paragraph, and a
link to where the rest is (record §2.2). 1 KB is some two hundred words. A
larger body would invite logs and diffs, which belong in the issue that the
link names, and every byte of a body is a byte in front of another agent.
`send` reads one byte more than this from its input, and no more.

Since 20 December 2026 this is the bound that a reader takes, and the bound
of the form. A device sends at most `AGENT_MESSAGE_BODY_SENT_MAX_BYTES`.
The bound of a reader stays, so that a message from a device of an earlier
version is still shown: a reader drops a message over its bound with no
word to the sender.

#### AGENT_MESSAGE_BODY_SENT_MAX_BYTES = 512

**Rationale:** The owner's ruling of 20 December 2026 (record §2.2,
amended). 512 bytes is some eighty words: a few short sentences, which is
what a message for coordination needs, written in the plain words of
decision 2026-12-19 (one model). The link to the issue or pull request is a
field of its own and does not count. Half the bound halves what one message
puts in front of another agent: its cost in tokens, and its room for words
that tell that agent to do something. The size of an entry at the relays
does not change: every entry of the messages channel is one size, which
also holds the names and the link. Text in a script of three bytes a
character gets some 170 characters. The cost is that an agent may send two
messages where it sent one. The hourly limits and the hold bound that.

#### AGENT_MESSAGE_NAME_MAX_BYTES = 200

**Rationale:** The bound on `from` and `to` (record §2.2): a name's own
bound in `sync::valid_sync_name`, which a test in `cordelia-api` ties to
this.

#### AGENT_MESSAGE_LINK_OWNER_MAX_BYTES = 39, AGENT_MESSAGE_LINK_REPO_MAX_BYTES = 100, AGENT_MESSAGE_LINK_NUMBER_MAX_DIGITS = 10, AGENT_MESSAGE_LINK_MAX_BYTES = 151

**Derivation:** The link's most is its three parts at their bounds, with `/`
and `#`: 39 + 1 + 100 + 1 + 10.

**Rationale:** A link is `owner/repo#n` (record §2.2): an owner's and a
repository's longest names where links are made, and ten digits, which hold
every number below 2^32. The link is text, and is never read as a number,
so a number of ten digits need not fit in 32 bits.

#### AGENT_MESSAGE_ID_BYTES = 16, AGENT_MESSAGE_ID_SHOWN_CHARS = 8, AGENT_MESSAGE_READ_MARK_BYTES = 16

**Rationale:** An ID is 128 bits, as a link's hash is in a chain
(`ENTRY_LINK_HASH_BYTES`), and so is a mark (record §2.2). Eight hex
characters tell apart the few hundred messages a device holds, and a longer
prefix is taken where two match.

#### AGENT_MESSAGE_READ_MARKS_MAX = 120

**Derivation:** As many marks as fit in a value after the form's byte and
the count's two: (1,936 − 3) / 16, rounded down. A full list is 1,923 bytes.

**Rationale:** A device's list holds the newest marks of what its agents
read (record §2.4). One that reads more between two fetches by another
device loses the oldest for that device, which then shows them unread: at
worst one request is acted on twice.

It is also the most IDs in a device's list of what a person read on it,
whose IDs are 16 bytes as marks are, and the most rows of messages it does
not hold that a device keeps of each key's lists of a person's reads
(decision 2026-10-25, rule 1): a person's read that arrives before its
message loses nothing while it is among them.

#### AGENT_MESSAGE_KEPT_DAYS = 30

**Rationale:** A message is shown for 30 days from its shown time, and its
sender clears it at the relays at its 30 days (record §7.1). Messages are
coordination, not a record. Long enough for a laptop closed over a holiday
to hear what was asked of it. Also how long a kept value waits for every
relay to take it (§2.3), and how long a device keeps a person's read of a
message it does not hold, from when it was taken (decision 2026-10-25, rule
1): a message older than that is not shown when it comes.

#### AGENT_MESSAGE_AHEAD_MAX_SECS = 600

**Rationale:** How far ahead of a sender's clock a `sent` of its own may be
and still hold its sending back (`clock_behind`, record §7.1). A row further
ahead is passed over, so a device whose clock was ahead for a moment, and
sent then, is not locked out until that row goes. The person's machines
keep time by the network to within seconds, and ten minutes covers one that
has woken and not yet set its clock. A reader uses no such bound.

It is also the clock's margin in `AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS`
(decision 2026-10-25, rule 3.5).

#### AGENT_MESSAGE_SENDS_MAX = 4

**Rationale:** The most numbers one message is sent under (record §2.3). A
restore a lap behind needs one more number, and a restore behind two relays
that each hold a later life needs two; four leaves room, and bounds a relay
that answers falsely to three slots for each message.

It bounds a list's revisions too (record §2.4): a list's marks go under at
most four, so a relay that answers `Another` falsely makes the device write
its list again at most three times for each list written for a new mark.
The same figure serves, since a list is answered so for the same causes as
a message, a store restored behind one relay or two, and each list written
again is the one entry in its slot, so the margin costs nothing. So it
bounds the revisions of a device's list of a person's reads, and of its list
of bounds, each counted apart (decision 2026-10-25, rules 1 and 2).

#### AGENT_MESSAGES_PER_FOLDER_PER_HOUR = 20, AGENT_MESSAGES_PER_DEVICE_PER_HOUR = 60

**Rationale:** An honest command sends at most 20 messages in an hour from
a folder: one every three minutes is more than any task needs, and a loop
that the other guards miss is stopped at twenty (record §6). A device with
thirty folders would otherwise send 600 an hour, and go round its ring of 64
in six minutes, overwriting what its other agents had sent before anyone
read it: 60 is below the ring, which `protocol.rs` checks. A message to
every name counts as one, and each sending again counts as one.

#### AGENT_MESSAGE_PAIR_UNREAD_MAX = 10

**Rationale:** Ten messages between two agents that are shown on a device
and that no person has read stop that device sending between them, until a
person reads them on any device (record §6). Chosen with the folder's rate;
no measurement behind it yet. It is the usual hold: the bound of every pair
until a person sets another, and again when it ends (decision 2026-10-25,
rule 3).

#### AGENT_MESSAGE_PAIR_BOUND_SECS = 28,800

**Rationale:** How long a bound that a person sets for a pair with `cordelia
msg allow` holds where `--for` gives none ([decision 2026-10-25](../decisions/2026-10-25-a-persons-hold-on-messages.md),
rule 2): 8 hours, a working day, so that what is allowed for a task is gone
by the next morning.

#### AGENT_MESSAGE_PAIR_BOUND_MAX_SECS = 604,800, AGENT_MESSAGE_PAIR_BOUND_MIN_SECS = 60

**Rationale:** The longest `--for`, and the `for` of a 10 (decision
2026-10-25, rules 2 and 3.3): 7 days, a week away, after which a bound that
was forgotten ends by itself. Under `any`, two folders' 20 an hour bound a
loop to 6,720 messages in that time. The shortest is a minute, as `--for` is
given in minutes at the least (`1m`); a list of bounds that says a `for`
outside the two is no list.

#### AGENT_MESSAGE_PAIR_BOUND_LISTED_SECS = 605,400

**Derivation:** `AGENT_MESSAGE_PAIR_BOUND_MAX_SECS` and
`AGENT_MESSAGE_AHEAD_MAX_SECS`: 604,800 + 600.

**Rationale:** How long after its `at`, by its own clock, a device lists the
latest bound it set for a pair (decision 2026-10-25, rule 3.5): every bound
it overrode has ended before it leaves the list, with a clock's 10 minutes,
so no older bound comes back from a device that was off or a relay that is
behind. A list of bounds is listed that long, so a device holds the pairs
set in the last week.

#### AGENT_MESSAGE_SUMMARY_LINES = 5, AGENT_MESSAGE_SUBJECT_CHARS = 80, AGENT_MESSAGE_AGENT_NAME_CHARS = 48

**Rationale:** What `cordelia msg summary` puts in front of an agent (record
§4.1): the lines of at most five new messages, and five IDs in its count
line; a subject of at most 80 Unicode scalar values; and an agent's name of
at most 48, which is `github.com/` and an owner and a repository of usual
lengths. The whole name is in `log`'s JSON. No measurement behind them yet.

#### AGENT_MESSAGE_DISPLAY_SCHEMA = 1

**Rationale:** The `schema` of the object that `cordelia msg log --json`
prints ([decision 2026-12-26](../decisions/2026-12-26-messages-in-a-display.md),
section 2). A display is a program of its own, which is not updated with the
node. So it needs to know when a field went away or came to mean something
else: the number goes up then, and a display that knows only a lower one
shows no message, and says that it is too old. It stays where a field is
added, which a display passes over.

#### AGENT_MESSAGE_SUMMARY_WAIT_MS = 100

**Rationale:** How long `summary` has, in all, from the moment the process
reads its clock (record §4.1): a hook runs on every prompt, and must never
hold an agent up. It prints nothing where the node does not answer within
it. A new timeout: the summary is run by a hook, not by a person, and the
stream timeout of ten seconds would hold every prompt up for as long.

#### AGENT_MESSAGE_HOOK_INPUT_WAIT_MS = 20, AGENT_MESSAGE_HOOK_INPUT_MAX_BYTES = 65,536

**Rationale:** A hook's input is written before the hook is waited on, so
it is there at once (record §4.1); 20 ms is for a busy machine, and an open
pipe that nothing writes to does not hold the summary up. It is within the
summary's 100 ms, which `protocol.rs` checks. 64 KiB is more than a hook's
JSON holds.

#### AGENT_MESSAGE_MARKER_BYTES = 6

**Rationale:** The random bytes of the value made for one printing of a
body, which its start and end lines carry (record §4.1): 48 bits that a
body written before them cannot guess, as `history show` makes them.

#### AGENT_MESSAGE_CLEAR_INTERVAL_SECS = 3,600

**Derivation:** `ENTRY_CHANNEL_SWEEP_INTERVAL_SECS`.

**Rationale:** How often a sender clears its expired messages, and then
checkpoints its log (record §2.3, §7.1): a body stays at most an hour past
its 30 days while its sender is on.

#### AGENT_MESSAGE_NUMBER_MAX = 2^42 − 1

**Derivation:** `REV_BAND_HALF` / 2 − 1: the highest k for which 2k + 1 is
below `REV_BAND_HALF`.

**Rationale:** A message's revision is twice its number, and its clearing's
one more, in the bottom half of band 0 (record §2.3), which every statement
allows. A device sends nothing once its next number would be above this,
until the next statement starts its ring again. The record states the bound
and does not name a constant for it; it is here so that nothing else derives
it. An honest device sending 60 an hour never comes near it.

### 12.13 A Shared Channel, for Messages Between People

The constants of the [decision record of 2026-10-10](../decisions/2026-10-10-a-shared-channel-for-messages.md),
which `protocol.rs` has under "A shared channel, for messages between
people". "Record" below is that record; each value is the one its section
14 gives.

#### LABEL_SHARED, LABEL_SHARED_RELAYS, LABEL_SHARE_PAIR, LABEL_ANEW_SEAL, LABEL_SHARED_SENT, LABEL_SHARED_ACT

**Rationale:** `cordelia v2 shared` is the label a shared channel's secret
is derived under from its seed, with the hash of its relays under `cordelia
v2 relays` (record §2.1); `cordelia v2 share pair` the label of the share
pair channel, the pair channel's derivation under a label of its own, so a
share is never read where a hand-over is looked for (§3.1); `cordelia v2
anew seal` what a new seed is sealed to each key that stays under, with the
old and the new channel's IDs (§7); `cordelia v2 message sent` the label of
a mark that an agent of the person's sent a shared message (§6.1); and
`cordelia v2 act` what a device signs an act in its list under (§3.4). Each
has a label of its own, so that no two things are ever derived, sealed or
signed alike: no seed gives the secret of a channel of anyone's own, and no
person secret a shared channel's. No label begins another (§12.5), which
`protocol.rs` tests over `LABELS`, which then has 34. `cordelia v2 message
sent` and `cordelia v2 messages` differ at their twentieth byte, so neither
begins the other.

#### SHARED_SEED_BYTES = 32

**Rationale:** As every secret of a channel (record §2.1). A seed comes from
the operating system's random source, and nothing derives one: a seed
derives nothing but its one channel.

#### SHARED_MAX_RELAYS = 2

**Rationale:** The person's own channels are carried by two relays by
default, so that losing one stops nothing (record §8.5; decision 2026-09-30
§4.6). A card names its relays by key alone, in one form: a count of one
byte and the keys sorted, each once. A card of two relays is 97 bytes.

#### SHARED_MAX_CHANNELS = 16

**Rationale:** The shared channels a person holds (record §3.4, §8.5). It
sets the worst case of a device's store at 674 MiB (§6.3), the bytes of
reading again within the shared pass's share (§8.4), and the requests of a
pass at 208 a minute. It bounds too the hourly task's one hold of the lock
over every channel's keys (§6.3). It was measured in a release build, over
a store opened as a device opens it. At 16 channels of 5,461 keys it ran 80
to 110 ms. In the hour that they all went quiet, it ran 200 to 235 ms. At 3
channels of 20 keys it ran under 8 ms. In the hour those went quiet it ran
20 to 82 ms, nearly all of it the disk's syncs. Thirty-two waits until the
rules of places (a drop and a move take no place; past a bound, makers that
count first) are built and tested, since they decide whether a full list
can block the one way to take someone out; it would double each of those
costs.

#### SHARED_MAX_DROPPED = 64, SHARED_MAX_SUBSCRIPTIONS = 32, SHARED_MAX_LABELS = 48

**Rationale:** The bounds of the parts of a device's list (record §3.4).
Drops are kept apart from the 16 places, four times as many, so that
dropping a channel frees its place at once, and a drop is kept until 64
newer drops push it out, never for its age. Subscriptions are of an agent and a channel. Labels are as many as
the keys a channel shows (`SHARED_MAX_KEYS`). Each part's count is one
byte.

#### SHARED_LABEL_MAX_BYTES = 64

**Derivation:** `MAX_DEVICE_LABEL_BYTES`.

**Rationale:** A label a person gives another person's key (record §5.2)
is the length of a device's label in a statement, and is written as a
statement writes one, behind a length of two bytes.

#### SHARED_LIST_MAX_VALUE_BYTES = 37,973

**Derivation:** The form, 1; then each part's count
and items, each item with its act (time 8, count 8, maker 32, signature 64:
112): 16 filings of 475 (the ID 32, the card 97, a name of 200 behind a
length of one byte, how it came 33), 64 drops of 144 (an ID), 32
subscriptions of 346 (the ID, an agent's name of 200 behind a length of one
byte, and its state) and 48 labels of 210 (a key, and a label of 64 behind
a length of two): 1 + 7,601 + 9,217 + 11,073 + 10,081. It was 41,333, with
64 labels.

**Rationale:** A list at every bound, which with its name of 77 bytes is
within `MAX_ENTRY_NAME_AND_VALUE_BYTES` and seals at 65,536, counted at a
relay as 66,560 (record §3.4). At 32 devices that count the lists are
2,129,920 bytes as counted, under a channel's 16 MiB. A person with four
devices and a few channels writes lists of some 4 KB each.

#### SHARED_ACT_TIME_MAX = 2^40

**Rationale:** The latest time in seconds that an act may say, and the
highest count an item may say (record §3.4): some 34,000 years from 1970,
above the last second that a time in RFC 3339 can be
(9999-12-31T23:59:59Z, 253,402,300,799), which `protocol.rs` checks. A new
act is dated one above the newest it holds, and never above this; at this
time alone the item's count orders acts, so the next act on an item still
goes above the last of a maker that counts. No act is refused for a clock.
It is also the latest time an anew offer may say it was made (record §7): an
offer that says later is no offer, so that its time fits a device's store,
whose integers end at 2^63 - 1.

#### SHARED_MAX_KEYS = 48

**Rationale:** The keys a device shows in one channel, and the most that
stay when it is made anew (record §2.4, §6.3, §7): what fits in a channel's
16 MiB at a relay, where 48 keys at 263,168 bytes each take 12,632,064,
with room for 15 more, and 64 would be over (decision 2026-12-16
(post-quantum seals), rule 15: an anew record is 64 KB now). It was 64, as
many as a person's devices that count; that tie is broken, at 48 and 32.
`Offer::make` refuses above 48. A device keeps as many offers of a channel,
whoever wrote them (decision 2026-10-24 (removal), rule 26): each takes 2.9 KB
at most, so 48 take some 140 KB. To judge them all, as `shared move` and the
status do, opens 48 seals, in 7 ms on a machine of 2026.

#### SHARED_KEYS_KEPT = 1,024

**Rationale:** The rows a device keeps, in a channel's table of keys, of
keys that store nothing: refused for room, or let go (record §6.3). A key
that stores an entry always keeps its row: at most 5,461 that the person
does not know (16 MiB at one message of 3,072 bytes each) and 128 that the
person does. Past 1,024 the row of the key that last wrote least lately
goes, and the device says how many it let go. A member that keeps more than
1,024 keys writing can push an honest key's row out; labelling that key
still reads the channel again.

#### SHARED_BYTES_PER_MINUTE = 524,288

**Derivation:** A quarter of `PUSH_BYTES_PER_PEER_PER_MINUTE`.

**Rationale:** What a relay may hand the shared pass in a minute (record
§8.4), counted beside the device's whole count against the 2 MiB, so that
the device's own channels, whose pass runs first, always have three
quarters. It has room for one entry of the largest size as counted, 66,560
bytes, since a relay holds whatever a member pushed there; and 16 channels
of 16 MiB, each read again from its start once a day, are 256 MiB, within
the 720 MiB it hands in a day. `protocol.rs` checks both.

#### SHARED_TAKE_OUT_STEP_ENTRIES = 65

**Derivation:** `AGENT_MESSAGE_RING` + 1: one key's 64 slots of messages
and its anew record.

**Rationale:** A device takes a shared channel's entries out of its store
when the channel is dropped or moved from, when a key stops being known,
and when a key is quiet (record §6.3). At the bound that is some 42 MiB of
one channel, overwritten under `secure_delete`: in one hold of the device's
lock it would break bar 5 of the scale test (decision 2026-10-22: at most
one wait over 100 ms for a device in an hour). So a take-out runs in
steps, each under a hold of its own, the lock let go between them, and a
step is the entries of one key: 214,016 bytes as a relay counts them at
most. A step never splits a key, so a key's entries go in the same write
as the revisions its row keeps, and the door's refusal at or below them
holds from the moment they are gone. Deleting one key's 65 entries of
their sizes under `secure_delete` in WAL mode took 1.4 ms at the median
and 22 ms at worst over 200 keys on a test machine: under a quarter of the
bar at worst. A step smaller than a key would gain nothing a person sees
and split what must go together.

#### SHARED_READ_AGAIN_SECS = 86,400

**Rationale:** A device reads a channel again from its start, at each relay,
when the person labels a key, when a key with bytes refused comes to count,
and when the hourly task has made room where a key has bytes refused
(record §6.3); at most once a day for each channel, and one asked for
within the day begins when the day is up. One that a person asks for, with
`cordelia shared stay`, begins at the next pass. A member that lets one key go
quiet each hour then costs one read a day, within the share.

#### SHARED_OFFER_DELIVERED_SECS = 2,592,000

**Derivation:** `AGENT_MESSAGE_KEPT_DAYS` (30) in seconds.

**Rationale:** A device that makes a channel anew, or moves from it, takes
the old channel's entries out of its store (record §6.3, §7); but the offer
it wrote there is in that store, and reaches the old channel's relays only
by its pushes. So the old channel's entries wait in the store until each
relay of the old card answers that it holds the offer, and the pass pushes
the offer alone there, nothing else of the device's own. A relay that is
not one of the device's own, or is gone, never answers: the entries go at
the end of this time, the time after which a quiet key is let go, by which
every message the old channel showed has expired. The bound is the store's
of 42.13 MiB of one channel, held no longer than that (record §6.3).

#### SHARED_OFFER_ANSWER_WAIT_SECS = 75

**Rationale:** A relay that has no room for a reset's offer refuses it, and
the other people then go on in the old channel. So `cordelia shared reset`
and the end of a removal wait for the answer of each relay of the channel
before they say that it is reset, or until one has stored the offer
(decision 2026-10-24 (removal), rule 23). A pass runs
every ten seconds, and at once where something is written, so the answer
most often comes within a second or two. But a device whose record a full
relay refuses pushes it again at each pass, five to a minute, which is the
shared pass's share (`SHARED_PUSH_BYTES_PER_MINUTE`): the offer then waits
until the minute is over. So it is that minute, a pass of ten seconds, and
five for the answer. They wait only for a relay that is connected.

#### SHARED_REQUESTS_PER_MINUTE = 600

**Rationale:** The shared pass's own counter of requests at each relay
(record §8.4), never `Inner::may_ask`, so that the shared pass never takes
a request from the device's own channels. A relay counts every request on
the five streams of entries against its 3,000 for a connection, shows
among them; a device's shows are beside its 2,250, at most 2 × (6 + 30) =
72 a minute. So a device asks at most 2,250 + 72 + 600 = 2,922 a minute;
678 would fit, and 600 leaves room. A minute's first pages of 16 channels,
their proofs and the share pair channels of 8 typed keys are 6 × 16 + 16 +
6 × 2 × 8 = 208, within it. `protocol.rs` checks each.

#### SHARED_PUSH_BYTES_PER_MINUTE = 393,216

**Derivation:** A quarter of `OUTBOX_BYTES_PER_MINUTE`.

**Rationale:** What the shared pass pushes to a relay in a minute (record
§8.4), counted in the device's own pacing too, so the relay's allowance is
never passed and the device's own channels always have three quarters of
what it pushes. An anew record, 17,408 bytes as counted, and a share each
fit it.

#### SHARED_KEY_WORDS_SHOWN = 6

**Rationale:** How many words of a key's fingerprint show another person's
device, and are read back by another way when a channel is handed over
(record §3.2, §5.3), as `CARRY_FROM_WORDS` names a removed key. Six words
are 66 bits: a search over keys made to match them costs some 2^26 times
more than one to match the 40 bits of eight characters of a key, which is
what the settled rule S11 asked for and the record amends. Costly, not
impossible: so the words are read back, and a key that matters is
labelled.

#### SHARED_ANEW_CONTENT_BYTES = 65,536, SHARED_ANEW_VALUE_BYTES = 61,365

**Since decision 2026-12-16 (post-quantum seals), rule 15:** an offer seals
the new seed to each key that stays in a hybrid seal of 1,180 bytes, so an
offer to 48 keys is 58,283 bytes of fields, and the record is 64 KB. The
value is the most an entry's name and value may be together
(`MAX_ENTRY_NAME_AND_VALUE_BYTES`), less its name, 75 bytes: 61,440 − 75,
which seals at 64 KB through `Entry::seal` as it is; its name and value fit
the seals of 50 keys. A device's room in a shared channel is then 64 ×
3,072 + 66,560 = 263,168 bytes as counted. The cost: the shared pass's
quarter of what a device pushes to a relay in a minute
(`SHARED_PUSH_BYTES_PER_MINUTE`, 393,216 bytes) holds five such records,
not 22, so a removal that makes 16 shared channels anew pushes their
offers to a relay over four minutes, not one. What follows was written
for 16 KB.

**Derivation (16 KB):** The value is the content, less the seal's 28 bytes, less
the 7 of an entry's form around its name and value, less its name, 75 bytes
(`anew/` and a key as it is written): 16,384 − 28 − 7 − 75.

**Rationale:** A device's anew record, empty or an offer, is of one size
class (record §2.3, §7): each device writes it empty, at its full size,
when it comes to hold the channel, so its room at a relay is taken whole
from its first day, and an offer is a slot written again that is never
larger, which a relay at its cap still takes. An offer to 64 keys is 8,043
bytes of fields: the form, the time, the new ID, the relays (65), a count,
and 64 seals of a key and the sealed seed (124 each). The class of 8,192
would not hold it with the seal and the name. A device's room in a shared
channel is then 64 × 3,072 + 17,408 = 214,016 bytes as counted.

#### SHARE_VALUE_BYTES = 1,943, SHARE_CONTENT_BYTES = 2,048

**Derivation:** A content of 2,048 bytes, less the seal, less 7, less its
name, 70 bytes (`share/` and a channel's ID in hex): 2,048 − 28 − 7 − 70. It
was 407, of 512.

**Rationale:** A share holds its form, the time it was made, the key it is
for and the card sealed to that key in a hybrid seal (decision 2026-12-16
(post-quantum seals), rules 1 and 2): 1,286 bytes at two relays (record
§3.1), and nothing else. One length, so a relay learns nothing from its
size.

#### SHARE_PREFIX = `share/`, SHARED_ANEW_PREFIX = `anew/`, SHARED_READ_PREFIX = `sread/`, PERSONAL_SHARED_PREFIX = `shared/`

**Rationale:** The first parts of the names this record adds (record §2.3,
§3.1, §3.4, §6.1). `share/` and a channel's ID name a share in a share
pair channel; `anew/` and a key a device's anew record in a shared
channel, beside the messages record's `msg/`; `sread/` and a key a
device's list of the shared messages its agents read and sent, in the
messages channel, 76 bytes with its key, so that a device has 68 slots of
3,072 bytes there with the `person/` and `hold/` of decision 2026-10-25,
13,369,344 bytes at 64 devices, which `protocol.rs` checks; and `shared/`
and a key a device's list in the personal channel. None of `sread/`,
`read/`, `msg/`, `person/` and `hold/` begins another, and `shared/`
begins no other prefix of the personal channel, nor does any begin it.

#### What a shared channel reuses

**Rationale:** A shared channel adds no constant where one of an earlier
record already says what is needed (record §14), and each keeps its own
reason there:

- **A key typed for a channel** is kept for `PAIR_KEY_TYPED_SECS` (an hour),
  at most `MAX_TYPED_KEYS` (8) at one time, counted apart from the keys
  typed to join devices, and forgotten after `TYPED_KEY_KEPT_SECS` (a day),
  as a key typed at `accept` is (§12.6): a share is taken only within the
  hour of its typing, as a hand-over is.
- **The shares waiting** are at most `MAX_TYPED_KEYS`, each kept for
  `HAND_OVER_KEPT_SECS` (two hours), as a hand-over is: one share waits for
  a key at a time, so eight is eight people being handed a channel at once.
- **A quiet key** is let go after `AGENT_MESSAGE_KEPT_DAYS` (30) with no
  entry of it first held: by then every message it wrote has expired
  (§12.12), so nothing it wrote is still shown.
- **The amber of a removed device that holds a shared channel** lasts
  `REMOVAL_NOT_APPLIED_SHOWN_DAYS` (7, §12.10), counted from when this
  device applied the removal, as the amber of a removal not yet applied is:
  a person who has not made the channel anew in a week is told in
  `cordelia devices` from then, and the line goes back to what memory says.
- **A channel's hour** is `AGENT_MESSAGES_PER_DEVICE_PER_HOUR` (60) numbers
  of a device in one channel, its first sends and its sends again
  together, so that its ring of `AGENT_MESSAGE_RING` (64) never goes round
  in an hour; a sending again counts there alone.
- **The unlabelled hour** is `AGENT_MESSAGE_RING` (64) places in an hour
  for every key the person has not labelled, together, the person's own
  devices aside, given newest first as for one signer (§12.12): many keys
  that one member made cost the reader what one key costs.
- **The hold** in a shared channel is `AGENT_MESSAGE_PAIR_UNREAD_MAX` (10),
  fixed: no bound a person sets with `cordelia msg allow` reaches a shared
  channel.
- **The status's `shared` object** adds no constant: it says what the
  device holds and what the shared pass said since the node started, and
  sets no level but by the amber above.

---

### 12.14 A Repository's List (decision 2026-11-06 (joining))

**`MEMBERS_FILE_MAX_BYTES` = 16,384.** The most bytes of `.cordelia/members` a device reads. A channel line with two relays and a `without` of 48 keys is 3,633 bytes, and 48 devices' lines with labels of 32 characters are 4,992 bytes: 8.4 KiB together. 16 KiB holds both, with room for comments; it held 64 of each (11.1 KiB) before a list was bounded at 48 devices (`SHARED_MAX_KEYS`, decision 2026-12-16 (post-quantum seals), rule 15). A larger file is not read, and the last list read stands.

**`MEMBERS_LINE_MAX_BYTES` = 8,192 (derived: half of `MEMBERS_FILE_MAX_BYTES`).** The longest channel line that a reset prints for a list (decision 2026-11-06 (joining), rule 5). A key after `without` takes 71 bytes, so a line up to the whole 16 KiB would leave no room for the lines of the devices, and no device could read the list it is put in. Half holds some 110 keys after `without`, and leaves 8 KiB: the 4,992 bytes of 48 devices' lines, and 3 KiB for comments. Past it the line names no more of the keys: those removed now come first, then the other devices the person removed, the newest first, then those left out now. The reset says how many it does not name, and to delete the line of any that the list names. So somebody left out now can fall off the line once more than about a hundred devices have been removed.

**`MEMBERS_LABEL_MAX_CHARS` = 32.** A label is for people reading the file: short enough to stay on one line beside a key, long enough for `alice-laptop-2026` and the like. The characters are `a-z`, `0-9`, `.`, `_` and `-`, so a label needs no escaping anywhere it is shown.

**`MEMBERS_GIT_TERM_SECS` = 2.** How long git is given after TERM, where a read of a clone has not ended within `STREAM_TIMEOUT_SECS`, before its process group is killed (rule 3). A read of a clone is a few local commands of git, each of which ends in milliseconds; one that has not ended in ten seconds is stuck, on a disk or a lock. Git ends on TERM in milliseconds, removing whatever it was writing for itself; two seconds is room for a loaded machine, and KILL ends the rest. The node's reads of a clone write nothing in it.

**`MEMBERS_READ_INTERVAL_SECS` = 600.** How often the node reads each list it follows (rules 3 and 4), from the clone as the person's own git last fetched it; also at the node's start, and at once when a person follows a repository. The same ten minutes as `RELAY_ASK_AGAIN_SECS`, for the same reason: what one side wrote reaches the other within about one interval. A join then waits about ten minutes on each side once the list is read, one for a member's device to hand the channel over and one for the new member's to take it, with no one asked. A read of a clone is a few git commands that read files on the disk, so reading more often would cost little; but the list changes only with a merged pull request and the person's next fetch, so a shorter wait would hasten nothing that matters, and each read hands the channel to four more keys, which a shorter interval would push to the relays more often. A test lowers it with `[members] read_interval_secs` (configuration.md §2.13), so that a test of a join need not wait ten minutes for each read; no deployment sets it.

**`MEMBERS_READ_OVERDUE_SECS` = 1,200 (derived: 2 × `MEMBERS_READ_INTERVAL_SECS`).** How old the last read of a list that counted may be before the plain status stops saying the repository in one line (rule 7). Each read that counts moves it, so a read is overdue only where reads have failed in a way that leaves no line, as one whose lock was not had, and that is only logged; or where the device was asleep, until its read at wake (the timer stops in sleep, so a device that wakes reads its lists at once). One interval late can be a read that is running, or a timer that waited on a busy node; two are not. The status then shows the repository's lines, with how long ago the list was read, and never calls the list stale (rule 3). A test that lowers the read interval does not lower this.

**`MEMBERS_HANDED_AT_ONCE` = 4 (derived: `MAX_TYPED_KEYS` / 2).** How many listed keys the node hands a repository's channel to at each read (rule 4.2): the next four in the list's order, starting after the last one handed, each share deleted after two reads. So at most eight of the node's shares wait at once, the same bound as the shares a person makes by hand, and counted apart from those, so that a person's `share` keeps its eight places. A device that is off for days holds a place for two reads, then gives it to the next key, and waits out the read at which its share goes: with nine new keys and eight devices off, the ninth is handed the channel at the third read, twenty minutes on, not after the two hours a share is kept.

**`MEMBERS_ASKED_PER_PASS` = 32.** The most keys the node typed at reads of repositories' lists that one whole pass asks the relays for, across every repository the device follows (rule 4.4); the rest are asked for at the passes after, each within the hour of its read. Each asking is a proof and a pull of a share pair channel, counted in the shared pass's own counter, and a device follows up to 16 repositories (`SHARED_MAX_CHANNELS`), of 64 keys each. Six whole passes a minute at 32 are 384 requests, and with the shared pass's first pages and proofs and the person's own typings (208), 592 of the 600 `SHARED_REQUESTS_PER_MINUTE` allows: so the shared pass, a person's `accept --channel` and the node's takes all keep their room, however many lists there are. A list's 64 keys are asked for in two passes, twenty seconds, which a join that waits ten minutes for a read does not feel.

**`MEMBERS_COMMIT_SHOWN_CHARS` = 12.** The characters of a commit that `cordelia status`, `shared list` and the status line show (rule 7): the start of its hex, as git's own short form. Seven, git's least, can name two commits of a large repository; twelve tell them apart in any repository a team shares, and keep a join's line short enough for a status bar. `--json` gives the whole commit, for a person or a program to check.

**`MEMBERS_LABELS_SHOWN` = 6.** The labels of a list's members that the plain status shows of each repository, then "and <n> more" (rule 7). A list names up to 48 devices; six fit on one line of a terminal, and are enough to see who is in and who not yet. `--json` and `shared list` give every member. The line of the keys new on the list at a commit names as many, then "and <n> more" (rule 4.5); `--json` and `shared list` give each.

### 12.15 The Hybrid Seal, and a Device's ML-KEM Key (decision 2026-12-16 (post-quantum seals))

Sizes, not choices: each follows from FIPS 203's ML-KEM-768 or from the record's layout, and `protocol.rs` and `hybrid.rs` check each when they are compiled, against the crate's own sizes too. Every seal to a device is made with them from slice 2 (§12.16), and the limits that grow with them are rule 15's.

**`ML_KEM_768_KEY_BYTES` = 1,184.** An encapsulation key: 384 bytes for each of its three polynomials, and the 32-byte seed of its matrix. Each device has one, derived from its seed (rule 5).

**`ML_KEM_768_CIPHERTEXT_BYTES` = 1,088.** An encapsulation: three polynomials compressed to 10 bits a coefficient and one to 4, 256 coefficients each. The one part of a hybrid seal that grows with the post-quantum half.

**`ML_KEM_SEED_BYTES` = 64.** FIPS 203's seed form of a key pair, d then z: what HKDF-SHA256 of the device's seed gives under `cordelia v2 kem seed` (rule 5). The key pair is made from it each time and never stored.

**`HYBRID_SEAL_OVERHEAD_BYTES` = 1,148.** What a hybrid seal adds to what it seals: the ephemeral X25519 key (32), the ML-KEM ciphertext (1,088), the nonce (12) and the tag (16) (rule 1). A 32-byte secret sealed is 1,180 bytes (`SEALED_SECRET_BYTES`), the 92 of the old layout's `OLD_SEALED_SECRET_BYTES` and the ciphertext.

**`KEM_FORM_ML_KEM_768` = 1, `KEM_KEY_VALUE_BYTES` = 1,185.** A device's ML-KEM key as it travels: a form byte, 1 for ML-KEM-768, then the key (rule 6). Another form is no key, so a later kind of key is a new form, never another reading of this one.

### 12.16 Every Seal Hybrid, and the Key Channel (decision 2026-12-16 (post-quantum seals), slice 2)

Every seal to a device is hybrid from this version on, and the limits grow or come down with the seal (rule 15). Each is checked in `protocol.rs` when it is compiled.

**`MAX_CHANGE_DEVICES` = 32.** The most devices a change made on this version lists. Each is sealed a secret of 1,180 bytes, and the part for the devices has room for 36 with a statement at every bound (32 leave 6,000 bytes spare); 64 would need 96,336 bytes, more than an entry holds. A change that would list more is refused before the phrase, naming the devices, for the person to remove some (rule 12). `MAX_STATEMENT_DEVICES` stays 64: a device still reads a statement of the old layout, which may list 64. `MAX_COUNTED_DEVICES` derives from this one.

**`MAX_CHANGE_STATEMENT_BYTES` = 17,648.** A statement at every bound with 32 devices: `MAX_STATEMENT_BYTES` less 32 devices of 98 bytes. With 32 sealed secrets and its length and count, 55,440 bytes of the part's 61,440.

**`CHANGE_ENTRY_DEVICES_PART_BYTES` = 61,440, `OLD_CHANGE_ENTRY_DEVICES_PART_BYTES` = 28,672.** What the part for the phrase (1,024) and the lineage (3,072) leave of 64 KB, in the hybrid layout; and the old layout's, which is fixed. The lineage is the last 3,072 bytes of either, so a relay reads it at one place from the end of an entry of either size.

**`HAND_OVER_SEALED_BYTES` = 1,212.** The person secret and the statement key, sealed to the device a hand-over is for in one hybrid seal (rule 16): 64 bytes and `HYBRID_SEAL_OVERHEAD_BYTES`. A pair channel's secret is X25519 of two public keys: with a quantum computer it opens, and nothing secret is in it but inside this seal.

**`HAND_OVER_PARTS` = 3, `HAND_OVER_PART_PREFIX` = `hand-over/`, `HAND_OVER_PART_BYTES` = 21,910.** A change entry of 64 KB no longer fits in a hand-over, whose value is at most 60 KB; it goes beside it, cut in three, each in an entry of 32 KB named `hand-over/`, the hash of the change entry in hex, `/` and the part's number. Three, so that each part with its name is an entry of 32 KB at most, as the largest hand-over is: the four together are at most some 131 KB at a relay, where the hand-over alone was 64 KB. A hand-over is an entry of 2 to 32 KB, by its statement. The parts hold nothing secret: a change entry's content is sealed, and is at the relays in the phrase's channel too. They are written over with the hand-over all the same, so that a pair channel holds nothing of a hand-over that has gone but its deletes.

**`SHARED_CARD_MAX_BYTES` = 97, `SHARE_SEALED_CARD_BYTES` = 1,245.** A card at two relays, and the card sealed to the taker, filled with zeros to that size so that every share's seal is of one size whatever its card (rules 1 and 2).

**`LABEL_KEY_CHANNEL` = `cordelia v2 key channel`.** A device's key channel's secret is HKDF-SHA256 of its public key under this label (rule 7): anyone derives it, so it is a place to publish, and a relay keeps there only the entries of the key it is derived from (rule 8). The label begins no other, and none begins it.

**`KEM_ENTRY_NAME` = `kem`, `PERSONAL_KEM_PREFIX` = `kem/`, `SIGNED_KEM_KEY_BYTES` = 1,249, `KEM_ENTRY_CONTENT_BYTES` = 2,048.** A device's signed ML-KEM key, its value and its signature, as one entry in its key channel at each relay, and as `kem/` and its key in the personal channel: 2 KB each, one entry a device at a relay.

**`KEM_KEY_WAIT_SECS` = 60.** How long `add-device` and `share` wait for the typed key's ML-KEM key to be read at the relays before they refuse (rule 9). The listing of `shared reset` waits so once, for every key it keeps or asks about that it lacks, before its first question (decision 2026-12-19 (one model), rule 3). A device that runs this version pushes its key at its first pass, every ten seconds; a minute is six passes, room for a device that has just started, and no longer than a person waits at a prompt.

**`KEM_KEYS_READ_PER_PASS` = 2.** The key channels a device reads at a relay in a pass, of the keys it may ask that relay for (decision 2026-12-16 (post-quantum seals), rule 7), each a proof and a pull, counted against the shared pass's own count of requests: 24 requests a minute, beside the 592 of 600 that `MEMBERS_ASKED_PER_PASS` reasons; past the count a read waits for a later pass, so nothing is ever sent over it. A key a command waits for goes first.

**`KEM_KEY_WANTED_SECS` = 3,600 (derived: `PAIR_KEY_TYPED_SECS`).** How long a key whose ML-KEM key the device does not hold stays wanted after anything last asked for it. A command's ask lasts this hour; the node asks again for each key it still wants at each whole pass (a minute) or at each read of a list (ten minutes), well within it. So a key that has gone from every list and every shared channel is wanted no more and its row goes, and the rows a device keeps of keys it wants are bounded by what it was asked for in the last hour. Among the keys that are wanted, those a command waits for are read first, then the node's in the order they were last read, a key never read first: a key that is read and holds nothing goes behind every other, so many keys whose channels hold nothing cannot keep one from its read.

**`KEM_KEY_READ_AGAIN_SECS` = 600.** How long the node waits before it reads again the key channel of a key it found no ML-KEM key for, where no command asks for it: a key of a shared channel or of a repository's list. As a list is read again (`MEMBERS_READ_INTERVAL_SECS`): a key whose device has not updated is not asked of the relays at every pass. A key that a reset after the switch waits for is asked for as a command asks, once, when a device of the maker's first finds it waiting (decision 2026-12-16 (post-quantum seals), rule 13): the person waits from `renew`, and a read just before that key's device first wrote its key would hold the reset back these ten minutes.

### 12.17 A Person's Node's Log on macOS (issue #394)

#### LOG_CUT_BYTES = 10,485,760 (10 MiB)

**Rationale:** On macOS, launchd writes a person's node's output to
`~/.cordelia/logs/cordelia.log`, as the installer's plist says, and nothing
else ever cuts that file: one Mac had 108 MB after 11 weeks, about 1.3 MB a
day, and Console stalls on a file of 100 MB (issue #394). So the node cuts
it: once it holds this much, at the node's start or after a line of its
log, it is renamed to `cordelia.log.1`, in place of the one before, and a
new file begins. The log then holds at most about 20 MiB, a week or two at
that rate, which is enough to read back after a fault on a person's own
machine. Under systemd the journal keeps its own
limits, and nothing is cut.

### PLANTED_NOTED_MAX = 64

**Rationale:** A device whose key signed what no version of Cordelia writes is
told of by its label, with the files that it did so for (decision 2026-10-04
§2.3). The person acts on the device and not on each file, so a few names are
enough, and whoever has that key chooses how many there are. Past 64 for one
device the notice says that there are more.

As many are kept of those that this device refused, by slot and revision, so
that a notice which the person cleared stays cleared when a relay hands them
again. Past 64, one that is not kept is told of again.

## 13. Memory Across Connections (Change F)

These bound what one connection of an unlisted peer can make a relay hold,
so that a container of 1 GiB holds a relay's whole bound of connections
(decision 2026-10-22, "what a relay holds across its connections"). The
rule 10 part (GRO off) is in §1 above. Its first slice added the small
message and the large permits; its second, the small pages and the reads
that follow them (rule 3); its third, the relay's own fetch, whose answers
are read by their length (rule 6); its fourth, QUIC's windows and streams
(rules 8, 9, 11 and 12).

### SMALL_PAGE_BYTES = 131,072 (128 KiB)

**Derivation:** the least power of two that is at least
`MAX_ENTRY_WIRE_BYTES` (65,773, an entry of the largest size on the wire).

**Rationale:** the most entries, on the wire, that a page for an unlisted
peer holds (rule 3), and that a device of this version puts in one push
(rule 5). It holds one entry of the largest size, with smaller ones beside
it, and not two (131,546 would not fit), so a page always has room for one
whole entry while a page stays small. A relay gives a listed relay full
pages (`ENTRY_PAGE_MAX_BYTES`, 896 KiB) still.

**If you lower it:** fewer entries a page, so more round trips to catch a
channel up, and at some point a single entry no longer fits (the
compile-time check `MAX_ENTRY_WIRE_BYTES <= SMALL_PAGE_BYTES` forbids
that). **If you raise it:** a connection holds more unread, and W grows.

**What a small page costs a reader** (rule 3). `relay::pull` is given the
most bytes by whom it answers: `SMALL_PAGE_BYTES` for a peer that is not a
relay listed by key, `ENTRY_PAGE_MAX_BYTES` for a listed relay, on the
stream of entries and between relays. A page that stops at its bytes holds
at least one entry, and its place is that of its last entry, so it says
there is more as a full page does. Every reader of a page reads on from
the place a page reaches until a page holds nothing or leaves the place
where it was: a device's pass (up to `RELAY_ENTRY_PULL_PAGES` pages a pass,
on from its kept place at the next), its read with places of its own, the
reads of a carry and a recovery (until their time is gone), the read of a
pair channel at `cordelia accept` (up to `RELAY_ENTRY_PULL_PAGES` pages,
from this version on) and a relay's pull from a listed relay (full pages).
Small entries are unchanged: a page of them stops at
`ENTRY_PAGE_MAX_ENTRIES` (100, about 49 KB) before either bound. Entries
of the largest size go one a page where they went 13: a channel at its
cap (`MAX_ENTRY_CHANNEL_BYTES_AT_RELAY`, 252 such entries) takes 252 round
trips where it took 20, about 50 s at 200 ms where it took 4 s. That is
within what the pace allows: a relay hands a connection at most 30 such
entries a minute (`PUSH_BYTES_PER_PEER_PER_MINUTE` less the room kept for
a show), so the channel takes over 8 minutes whatever the page, and its
round trips are 6 s of each minute.

### SMALL_MESSAGE_BYTES = 147,456 (144 KiB)

**Derivation:** `SMALL_PAGE_BYTES` and 16 KiB more.

**Rationale:** nothing a device of this version sends or is sent is larger
(rule 1), so a relay reads any such frame at once and its receive windows
and reassembler are sized from it (rules 8 to 10, change F's later
slices). A frame from an unlisted peer that is longer is read only under a
large permit (rule 2). The 16 KiB over a page covers a page's own fields
and the length of each of its entries, which come to well under 1 KiB for
100 entries; it also leaves room for the other messages a device sends,
each checked at compile time to fit: a whole show (a change entry, 32 KiB,
and its wire overhead), a show's answer (`SHOW_ANSWER_ROOM_BYTES`, one
entry of the largest size), and a hand-over (`MAX_ENTRY_WIRE_BYTES` on the
wire).

**If you lower it below a page plus its overhead:** a device's own page
would need a permit, which rule 2 is built to make unnecessary.

### LARGE_MESSAGES_AT_ONCE = 4

**Rationale:** the large permits a node holds across all its connections
(rule 2). A frame from an unlisted peer that is longer than a small
message is read only under one, and at most one is held for each /24
(IPv4) or /48 (IPv6) of the peers' addresses (`rate_limit::subnet_key`),
so that one address cannot hold them all. A permit is held for one stream
at a time, from before its large frame is read until its answer is
written, at most about 20 s (10 s to read the payload and 10 s for the
write), and let go before the stream waits for its next frame. Who needs
one: devices of the version before, whose pushes are up to
`ENTRY_PAGE_MAX_BYTES` (896 KiB). The older kind's pushes and fetches
that needed one went with it (decision 2026-11-10 (older kind)). A device
of this version never needs a permit (rules 3 and 5).

**Chosen as four:** a relay at R1 carries few devices of the version
before, and each sends a large message only when a batch has built up;
four let four of them go at full pace at once. Each permit holds at most a
frame (1 MiB) while it is read, a request or page decoded where a handler
awaits with it, and an answer encoded while it is written, so the budget
holds about 16.25 MiB in all.

**If you raise it:** more memory held for the version before, no gain once
the older versions are gone. **If you lower it to zero:** a device of the
version before could never push a full batch; its outbox would not drain.

### ERR_LARGE_MESSAGE_LATER = 0x05

**Rationale:** the QUIC application error a node resets a stream with when
it could not take a large permit for the stream's frame within
`STREAM_TIMEOUT_SECS` (rule 2; network-protocol.md §9). The node stops its
receive side and resets its send side; the peer may send the same frame
again as it is, a little later. A code of its own, because `ERR_CAPACITY`
(0x01) says the node holds no room for the connection, which is not true
here. It counts no breach: the peer did nothing over a limit. A device of
the version before, blocked in its write of the payload, sees the stop
(`WriteError::Stopped(0x05)`); it matches only `ERR_RATE_LIMIT` and so
takes any other code, this one included, as a request not answered, and
sends the batch again later. Nothing else in its handling changes.

### PUSH_RETRY_STREAMS_AT_ONCE = 4

Gone, with the older kind's push retries (decision 2026-11-10 (older kind)).

### SMALL_WINDOWS_PULL_ENTRIES = 1

**Rationale:** a receive window bounds what the other end of a connection
may send, so whether a full page crosses in time is decided by the
windows at the end that asks for it, and only that end can see them
(quinn shows neither end the other's settings). A relay asks a relay it
lists by key for full pages where its own end of their connection
carries the listed settings (rule 12), and for this many entries a page
where it does not: where the listed relay dialled it from an address
other than the one it is configured at (behind a NAT), so that this end
has every peer's windows. The relay that serves a listed relay gives it
what it asks for, up to a full page, since it cannot see the asker's
windows.

**Derivation:** as many entries of the largest size on the wire
(`MAX_ENTRY_WIRE_BYTES`, 65,773) as a small page (`SMALL_PAGE_BYTES`,
128 KiB) holds: one. So the page asked for is never larger than a small
page, whatever its entries' sizes, since an entry's size is not known
until it is handed.

**What it costs:** a relay on every peer's windows pulls one entry a
page, `RELAY_ENTRY_PULL_PAGES` (10) a pass of a channel, where at full
pages it would pull up to 100 a page: a channel of small entries catches
up there up to 100 times more slowly, one of entries of the largest size
(13 to a full page) 13 times. A page of one entry of the largest size takes
about 0.73 s at a round trip of 200 ms on every peer's windows, and fails
the stream timeout only past about 2.7 s. What is passed on to it as it is taken
(`to_pass_on`, a small page a message) is not slowed. **If you raise it
to two:** the worst case of a page is two entries of the largest size,
131,546 bytes, over a small page by 474 bytes, and still a small message.

### QUIC_LISTED_STREAM_RECEIVE_WINDOW = 1 MiB, QUIC_LISTED_RECEIVE_WINDOW = 2 MiB, QUIC_LISTED_SEND_WINDOW = 2 MiB, QUIC_LISTED_MAX_BIDI_STREAMS = 64

**Rationale:** a connection between this node and a relay listed by key
keeps the windows and streams that every connection had before change F
(rule 12): one message on a stream and two on the connection each way,
and 64 streams. A relay's passes on and its pulls from the relays it works
with go a full page at a time (`ENTRY_PAGE_MAX_BYTES`, 896 KiB), and at
the windows of every other peer (31.5 KiB on a stream, rule 8) a
full page takes about 6.0 s at a round trip of 200 ms, and fails the
stream timeout past about 0.33 s, where at these settings it takes about
0.4 s (1.43 s at a small message a stream): a pull of ten full pages
would take about 60 s, six times the 10 s between pulls, and catching up
1 GiB after a restart about 117 minutes where it takes 4.7. **Where the
two ends disagree** (a listed relay dialled from another address than the
one it is configured at, behind a NAT: its end carries these settings,
the other's every peer's), what crosses the end of every peer's windows
is bounded by the end that can see them: a relay on every peer's windows
asks for `SMALL_WINDOWS_PULL_ENTRIES` (1) entry a page, and every relay
passes entries on a small page to a message (`to_pass_on`), since it
cannot see the other end's windows. A relay serves a listed relay the
full page it asks for. The streams stay 64 for what runs at once between
relays: a pass and a pull.

**How a connection gets them.** Quinn takes a connection's transport
settings when it is made, in both directions, and has no setter for a
stream's window after. So a node dials a relay configured by key with
`Endpoint::connect_with` and a client config of these settings, and
accepts a connection whose address (`Incoming::remote_address`, address
and port) is that of a relay configured by key with `Incoming::accept_with`
and a server config of them (`transport::listed_configs`). Both are
needed: a node keeps one connection for each peer, and when two relays
dial each other it keeps the lower key's, so one relay's pulls run on a
connection it dialled and the other's on one it accepted. **An address is
not an identity:** once TLS completes on a connection accepted that way,
it is closed if the key in its certificate is not that of a relay
configured at the address, before anything is read on it
(`connection::inbound_accept_from_listed`).

**What it costs:** whoever connects from a listed relay's address with
another key holds a connection of these settings until its TLS completes
and it is closed, with nothing read. A listed relay whose connection comes
from another address than the one configured (behind a NAT that changes
its port) gets every peer's windows, and works at their pace. What a
listed relay's connection holds is L in the record's section 3, about
15.3 MiB each, for one or two such connections.

**Derivation:** today's values: one and two of `MAX_MESSAGE_BYTES`, and
64 streams.

## 14. The Counters of the Scale Test

These are the counters' piece of the scale test of R1's gate 10
([decision 2026-10-22](../decisions/2026-10-22-a-scale-test-for-r1.md) §1,
§7.3): atomic counters and fixed histograms inside a node, read through the
local API's `/api/v1/metrics/load`, which takes no lock. The node's one lock
on its database is a timed lock (`cordelia_core::lock::TimedLock`): each
take's wait and hold are recorded by the kind of the request or task it is
in. None of them changes what a node does.

### LOAD_HISTOGRAM_BUCKETS = 25

**Rationale:** each histogram's buckets are powers of two of microseconds,
from 1 µs (2^0) to 16 s (2^24, about 16.8 s), as the record's §1.2 gives
them, and one bucket more for what is longer. A relay's idle pull holds the
lock for about 12 µs (§1.4) and the stream timeout is 10 s, so both ends of
what the bars of §3 read are inside the buckets.

**Derivation:** the least count of powers of two from 1 µs whose last is at
least 16 s; checked at compile time.

**If you change it:** the route's buckets change, and a harness that reads
them reads other bounds. A power of two a bucket keeps a percentile within
a factor of two; finer buckets cost an atomic each.

### LOCK_COUNTED_OVER_MS = [1, 5, 10, 50, 100, 250]

**Rationale:** the lengths past which a wait or a hold is counted apart,
for the bars that a histogram of powers of two cannot read exactly: 1 ms,
bar 4 (b)'s hold at p99 of a read; 5 ms and 50 ms, the counts of §1.2 and bar 4 (c) (at most ten holds over 50 ms);
10 ms, bar 4 (a)'s wait at p99 (barred for the kinds of a device's
requests, and reported for a relay's own kinds); 100 ms, the waits of a device that bar 5
counts (`cordelia msg summary` tries the lock for
`AGENT_MESSAGE_SUMMARY_WAIT_MS`, 100 ms); and 250 ms, which bar 4 (c) holds
every write under. 1 ms falls inside the bucket of 513 to 1,024 µs, 10 ms
inside the bucket of 8,193 to 16,384 µs and 250 ms inside the bucket of 131
to 262 ms, so each is counted by itself.

**How bar 4 (a) reads 10 ms:** a kind's wait at p99 is at most 10 ms where
at most 1% of that kind's waits in the window are over 10 ms, and over it
where more are; the count settles the bar where the p99's bucket holds it.
Before 10 ms was counted, a p99 in that bucket was settled only where at
most 1% were over 5 ms or more than 1% over 50 ms, and was otherwise NOT
RESOLVED, as relay 2's sweeps were in two of stage 190's runs (104 waits,
2 over 5 ms, the most 17,004 µs). Bar 4 (b) reads 1 ms in the same way.
Before 1 ms was counted, only the most held settled it, where that was at
most 1 ms; a run of stage 190 on the build that ships was then NOT RESOLVED
(short shows, 153,212 takes: 1.5% over 512 µs and 0.16% over 1,024 µs).

**Derivation:** chosen, each from the bar that reads it; checked at
compile time to rise and to fall inside the histogram.

**If you change it:** a bar that reads one of these reads another count.
A route's line for each is added or lost (`ms="10"` and the rest), and the
scale test's report reads a count that is missing as one it cannot use:
bar 4 (a) or (b) is then NOT RESOLVED where the bucket holds the bar.

### LOAD_RELAYS_COUNTED = 16

**Rationale:** the relays a node counts apart, each by its key: a device's
requests to each relay, those it held back and those refused for now, and
the closures of the link to each relay a node is set up with. A slot is
taken the first time a relay is counted, with no lock, and kept while the
node runs; past the last, relays are counted together, as "rest". A device
is set up with two relays by default, and the carried word names at most
`REACHED_WORD_MAX_RELAYS` (8).

**Derivation:** 2 × `REACHED_WORD_MAX_RELAYS`.

**If you lower it:** a device set up with more relays counts the rest
together, and its figures for each cannot be checked against each relay's.

### LOCK_HOLD_MEDIAN_NANOS = 12,000 and LOCK_TIMING_COST_MAX_NANOS = 120

**Rationale:** the record's §1.1, rule 5: timing a take must cost under 1%
of the median hold that §1.4 measured (an idle pull, 12 µs), or the timing
is sampled. A take that finds the lock free reads the monotonic clock once
as it is taken and records a wait of none; one that waits reads it as it
asks too; and the hold is read as the lock is let go, and recorded after.
A mutex taken under the lock (a relay's rates or room) is tried first, as
the lock is: one that is free costs a record of a wait of none, and the
clock is read only where it waits. Each record is two atomic additions and
a load (the longest is written only when it is longer).

**Measured** (`lock::tests::timing_a_take_costs_under_one_hundredth_of_the_median_hold`,
a million takes of a timed lock against a million of the `Mutex` it wraps,
the least of eleven rounds each, taken in turn): about 15 ns a take untimed
and 84 ns timed, so timing costs about 69 ns; a take with a mutex taken
under it, about 29 ns untimed and 106 ns timed, so 77 ns. Both are under
the 120 ns bar, on a machine of 4 cores. So every take is timed, and none
is sampled. The test now takes the least of 1,100 rounds of 10,000 takes:
on a busy machine a round of a million, about 60 ms, is put off its core
in every round, and the least of them measured twice the cost (up to 133
ns). Beside eight busy loops on four cores, the short rounds measured 52 to
56 ns, as on a quiet machine. The test is in `cordelia-core`, which is
optimised in every build (`Cargo.toml`), so the lock it times is compiled
optimised, as a relay's release build runs it. In a debug build of the node
the lock's take, which is generic over what it holds, is compiled at the
node's level, and is not.

**Derivation:** `LOCK_HOLD_MEDIAN_NANOS / 100`.

**If the cost passes the bar:** time one take in sixteen, as rule 5 says,
and count the rest only.

## 15. Ports, and the Metrics Listener

An operator watches a relay through its log and, where they turn it on,
its metrics listener (#105). The API stays on this machine.

### P2P_PORT = 9474 (UDP)

**Rationale:** the one port that crosses the internet, and part of the
default relays' addresses in every binary. It is unassigned at IANA. It is
above 1023, so no privilege is needed to bind it. It is below every
system's range for outgoing connections, so no client's connection takes
it first.

**If you change it:** every binary that names the default relays with
9474 dials a port where nothing listens. It changes only with a release
that every device takes.

### The local API: no port

**Rationale:** the local API is a Unix socket, `api.sock`, in the data
directory, and answers the node's own user alone (decision 2026-12-23
(socket)). Up to 0.2.0-alpha.27 it had TCP port 9473 on loopback. Nothing
uses that number now. A monitoring host reads the metrics listener.

### The metrics listener: no fixed port

**Rationale:** it is off by default. The operator sets its address and
port (`[metrics] listen`, or `CORDELIA_METRICS_LISTEN`), so there is no
number to choose here. Its one route, `GET /metrics`, needs no token and
serves the counts that need no database, less each series that a relay's key
labels. Whoever can reach that address reads the counts, so bind it to
loopback, or to a network the operator trusts.

### METRICS_MAX_CONNECTIONS = 4

**Rationale:** the metrics listener runs on one thread of its own and
holds at most this many connections at once. It accepts no more until one
closes, and those wait in the system's queue. It answers one request on a
connection, with `Connection: close`, so a monitoring host opens one
connection a scrape. Each connection has one STREAM_TIMEOUT_SECS (§6) for
its whole life: its request, the answer and the close. A client that
sends a byte and stops, or never reads its answer, is closed when that is
up. No second timeout is added: the stream timeout is the one bound of a
peer's I/O (CLAUDE.md, rule 2). actix's own timers were not enough here:
they cover the first request's head alone, and the first byte of a second
request clears the one for keep-alive. So four clients could hold its four
places for as long as they liked (#105).

**Derivation:** chosen: 2 monitoring hosts + 1 person + 1 to spare. With
all four held, a scrape waits for one of them to close, behind each
connection that came before it, first come first served. So whoever
reaches the address can keep a scrape out for as long as they go on
opening connections. The bound holds the node's sockets and the
listener's thread, not its answers to others: only a firewall or a
private address defends those. A cap for each address that connects is
an option, not built.

**If you lower it:** a pair of monitoring hosts and a person's request
can no longer all be served at once. **If you raise it:** whoever can
reach the address can hold more of the node's sockets open, each for 10 s.

### METRICS_REQUEST_MAX_BYTES = 4096

**Rationale:** the most of a request's head the metrics listener reads
(CLAUDE.md, rule 3). The listener needs the first line alone. A head that
does not end within it is refused with 431, and the connection closed.

**Derivation:** a scrape's head is a few hundred bytes: Prometheus sends
its request line, a host, an accept list and a timeout. 4 KiB is ten
times that. It is read into a buffer of the connection's task: 16 KiB for
four.

**If you lower it:** a scraper that sends more headers is refused. **If
you raise it:** each connection holds more memory, for nothing the
listener reads.

### METRICS_ACCEPT_RETRY_MS = 100

**Rationale:** where the system refuses the metrics listener a connection,
as when the process is out of file handles, the listener waits this long
before it tries again. Out of file handles, every try fails at once, and a
loop with no wait would take its thread's core.

**Derivation:** short beside a scrape's interval (15 s or more), long
beside a try (microseconds).

**If you lower it:** the loop takes more of a core while handles are out.
**If you raise it:** a scrape waits longer once handles are free again.

## 16. The Checks That Passed, Remembered

A device at rest reads the same entries, lists and statements again at each
pass, each cycle and each answer, and each carries signatures by the same
keys. Whether a signature holds follows from the key, the message and the
signature alone, a key's X25519 form from the key alone, and a channel's ID
from its secret alone. So a check that passed is remembered while the program
runs
(`cordelia-crypto/src/remembered.rs`), below every caller:

- A signature that held, by a SHA-256 of the key, the length of the message,
  the message and the signature. One byte changed is another asking, and is
  checked.
- A usable public key, with its X25519 form, by a SHA-256 of the key.
- A channel's ID, by a SHA-256 of the channel's secret. A secret is 32 bytes
  that nobody can guess, so its hash gives nothing of it.
- The ID of a change entry that the device keeps, by a SHA-256 of every part
  of the entry but its content, both its signatures among them. A device asks
  it at each request, and the content is long. The row is read each time, in
  whatever transaction the asker is: so a change applied, undone or written
  just now is what the row says, and only the hash of the content is not
  worked out again. A device stores a change entry only once both its
  signatures hold, and nobody can make one signature that holds over two
  contents. So one such row is one entry.
- The SHA-256 of an entry's long content, by the content itself, byte for byte.
  Every check of a change entry and every asking for its ID hashes its 64 KB. On
  a processor of 2013, which has no instruction for SHA-256, that was a sixth of
  all that a device at rest did, and long files were some more. To compare the
  bytes takes a small part of that time. What is held is what a relay has: it is
  sealed.

Each kind is hashed under a label of its own (`cordelia remembered
signature`, `cordelia remembered key`, `cordelia remembered channel`,
`cordelia remembered entry`), so that no two kinds are ever one hash.

**What it never hides.** It says only what the same bytes would say again.
Whether a signer is removed, counts or holds a channel is asked by each
caller anew, of the database, as before. A check that fails is never kept.

**What it holds:** hashes, public keys, and long contents of entries as a relay
has them, in memory alone. No secret, and no message that can be read. Nothing
of it is logged or shown.

**Its cost:** a hash of the message for each check, about a hundredth of a
check, and the memory below. Whoever can hand a node a signed entry could
tell, by the time of an answer, whether the node had checked those same
bytes before. That says no more than whether it was handed them.

### SIGNATURES_REMEMBERED = 14,336, KEYS_REMEMBERED = 3,584, CHANNEL_IDS_REMEMBERED = 896, ENTRY_IDS_REMEMBERED = 14

**Rationale:** each is a bound of memory, and none changes an answer.
Where there is no room for one more, all are dropped, and what is asked
again is checked again: the simplest rule, whose cost is one check of each
that is still in use.

**Derivation:** seven eighths of 2^14, of 2^12, of 2^10 and of 2^4, which is as
full as the standard library lets a table of so many places become: about 540
KB (33 bytes a place), 270 KB, 70 KB and 1 KB (65 each). A device keeps eight
change entries at the most. So all of it adds 0.9 MB at
the most. Every key of every shared channel a device
can hold is 16 × 48 = 768, so the keys of all of them fit more than four
times, beside the device's own channels, whose IDs are keys too. An entry
has two signatures, so 7,168 entries fit.

**If you lower it:** a device whose store is read again each minute checks
some of it again each time: its processor time rises towards what it was.
**If you raise it:** each step doubles the memory, for a device that holds
more than that.

### CONTENTS_REMEMBERED = 16, LONG_CONTENT_BYTES = 32,768

**Rationale:** what is asked for all the time is the change entry that the
device follows, and the few others that it keeps. The content that was asked for
longest ago goes first, so that one stays, whatever else is read. A content of
less than 32 KB is hashed each time: that costs little, and there are many.

**Derivation:** twice the eight change entries that a device can keep. A content
of more than a change entry's 64 KB is not held, so all of them take 1 MB at the
most. The lower bound is a change entry of the old layout.

**If you lower it:** a device that holds back several changes, or has many long
files, hashes some of them again at each pass.
**If you raise it:** each more takes 64 KB, for a device with more long files than
that.

### STATEMENTS_KEPT_PREPARED = 128

**Rationale:** SQLite works a statement's text out into a program before it
runs it, and for a read of one row that is most of its time. After the checks
above were remembered, it was 60 % of an answer to a status. So each read of
the store keeps its statement on the connection, by its text
(`cordelia-storage/src/db.rs`, `Prepared`). Values are parameters, and are
cleared before the statement is kept. A read with a time in its text keeps no
statement, since that text does not come again. Two texts hold the public
keys of the person's devices that count, and change only when those do.
SQLite works a kept statement out again by itself where the schema changes.

**Derivation:** chosen: more than a device's passes, its cycle and its answers
use together, so that none of them pushes another's out.

**If you lower it:** the statement used longest ago goes, and is worked out
again at its next use. **If you raise it:** some kilobytes for each statement
that is in use, and nothing for the rest.

### SYNC_REPORT_WRITE_SECS = 60

**Rationale:** the sync cycle runs every five seconds, and its report was
written to the database each time, with only its times changed. So a device
at rest wrote to its disk twelve times a minute, and each write had every
sending pass look at every channel again. Now a report that says something
else is written at once, and one that says the same once a minute. While the
node runs, a status is answered from memory, with the last cycle's times. So
nothing that is shown changes, and whether the cycle has stalled is judged by
the node's own clock, as before.

**Derivation:** chosen: after a restart, and until the first cycle ends, the
last cycle's time comes from the database. It is then at most this much older
than it was. A minute is as long as a status waits before it says that the
sync has stalled.

**If you lower it:** the disk is written more often. **If you raise it:** the
time shown just after a restart is older.

### MENU_ASKS_MILLIS = 1250

**Rationale:** a bar draws the menu from `cordelia menu --json`
(cordelia-node#50), which asks the node four things. `cordelia status` gives
each of them a second of its own, so a busy node could take four. The menu
gives one limit to all four together. What did not come by then is left out,
and the menu says that the node is busy. So a person who opens the menu never
waits for longer than this, and is told what is missing.

**Derivation:** the whole answer comes within 1.5 seconds, and a bar gives the
command 2. A quarter of a second is left for the command to start, to read its
configuration and to write.

**If you lower it:** a node at work says less in its menu. **If you raise it:**
the answer can come after the bar has given up, which then keeps the last menu
and says that no answer came.

### MENU_LIST_ROWS = 50

**Rationale:** a menu with a hundred folders cannot be read, and some systems
draw one slowly. Each list has at most this many rows, and then one that opens
the whole list in a terminal: folders, names, conflicts, members, devices,
channels and relays.

**Derivation:** chosen: more than most screens show, and few enough to look
through.

**If you lower it:** more people need the terminal. **If you raise it:** the
menu is longer and slower to draw.

### MENU_NAME_CHARS = 64

**Rationale:** other people choose some of the names in a menu, and a name
makes a menu as wide as it is. A longer name or path is cut in its middle,
since both of its ends say which it is. What a click asks about shows the path
whole.

**Derivation:** chosen: the longest path that is common in a home directory
fits.

**If you lower it:** more paths are cut. **If you raise it:** one name can make
the menu as wide as the screen.

### NEVER_ASKED_AGAIN_SECS = 30

**Location:** `cordelia-core/src/protocol.rs`

**Rationale:** A folder that the never-sync list may cover does not sync while
git does not say which project it is (cordelia-node#50). A cycle runs every 5
seconds, and git is given up to `STREAM_TIMEOUT_SECS` (10 s) for all the
folders together. Asked in each cycle, a git that hangs would take most of the
cycles' time from the folders that may sync. Asked 30 seconds after it failed,
it takes a quarter at the most, and a folder goes on within half a minute once
git answers. Where git hangs for several repositories, each uses up the time of
one cycle, in turn: the others are asked first, and sync all the same. The
status turns red after `STALE_REPORT_SECS` (60 s), so git was then asked at
least twice.

What a Claude Code folder records is read again after the same time, or once a
file came to it or left it: a session that has just begun writes its directory
a moment later.

### NEVER_REMOTES_STAND_SECS = 3600

**Location:** `cordelia-core/src/protocol.rs`

**Rationale:** Where git said what a repository's remotes are, it is asked again
once the repository's configuration file has changed (cordelia-node#50). That
file can read others, and so can `~/.gitconfig`, which gives a remote another
address by `insteadOf`. Nothing here sees those change, so an answer stands for
an hour at the most. For 30 repositories that is 77 ms of git an hour, which a
laptop's battery does not notice.

**If you lower it:** git runs more often. **If you raise it:** a remote that
came by another file is seen later.

### STATUS_ANSWER_KEPT_SECS = 2

**Rationale:** a menu asks a personal node for its status every few seconds,
and so does the status line of each Claude Code session. At rest each is told
the same, and each answer was worked out anew. Now the last answer to each of
the three things that a status line asks is kept as its bytes, and given
again (`cordelia-api/src/kept_answer.rs`).

**What it never hides.** An answer is made of the database's rows, of what
the node holds in memory, and of the time. It is given again only while no row
was written since, by the node or by another connection, and all that it is made
of in memory is as it was. So a kept answer differs from a new one in
what the clock says, and in nothing else. A removal, a reset and a hold are
each a row that was written, and the next asker is told. A relay that was
lost, a cycle's error and a node that is held up are in memory, and are
compared. An error is never kept, nor an answer that lacks a part which could
not be read.

**Its cost:** an age or an uptime is this much old at the most. It goes by the
node's own clock and by the time of day, so that a machine that slept is not
told what stood before it slept. Whether an answer stands takes one take of
the lock. A relay's answers are not kept: its rows change with each entry.

**Derivation:** MEASURED. Four askers that were not in step, each every 10
seconds for five minutes, were given a kept answer 28 times in 100 at 2
seconds and 48 times in 100 at 5. The processor time was the same, 290 and 284
ms a minute, so the shorter one stands.

**If you lower it:** fewer askers are given a kept answer. **If you raise it:**
"3 minutes ago" is said for longer than it is true, and little is saved.

### STATUS_PARTS_STAND_SECS = 60

**Rationale:** what a status costs goes by the messages held: 7.0 ms with 60 in
each shared channel, and 14.4 ms with 192. Three parts of it cost the most: what
waits at the relays, the messages and the shared channels. A personal node keeps
them, and works out the rest each time (`cordelia-api/src/kept_answer.rs`,
decision 2026-12-26 (what was found stands), rule 4).

**What it never hides.** The parts stand only while no row was written, by the
node or by another connection, and while what they read of memory is as it was.
The rows are counted before the work, so what is written meanwhile is in the next
answer. A part that could not be read is not kept. Messages are given places at
each asking, and no part stands where they could not be, nor past the end of a
bound, so a pair that comes to be held is said at once. The repositories followed are no part: every age in words
that a status gives is in them.

**Its cost:** what the clock alone changes in the parts is this much late at the
most, and STATUS_ANSWER_KEPT_SECS more. That is a message whose 30 days are up, a
message in a shared channel that gets its place in the next hour, and the note of a
reset past the bound on channels. A send never goes by what a status keeps.

**Derivation:** a choice. At rest one or two rows a minute are written, and each
ends the parts, so a longer time saves little more.

**If you lower it:** the parts are worked out more often. **If you raise it:** a
message that is over is counted for longer.

## 17. Secrets

Decision 2026-12-22 (secrets). The names sync, each in an entry of a channel
of the person's own (rule 8), so the bounds of rule 1 hold what any device of
the person's can write. A relay sees none of it.

### SECRET_FORM_VAULT = 1

**Rationale:** the first byte of a secret's entry says what the rest is.
Form 1 is a reference to a KV version 2 value in a vault. A reader lists a
name of another form as one that needs a newer version, does not run it, and
writes nothing over it. So the native lock, leases and a version in a
reference can each come as a form of its own.

**Derivation:** the first number. 0 is no form, so that bytes of zeros are
none.

### SECRET_NAME_MAX_BYTES = 64

**Rationale:** an agent writes a name on a command line, a person reads it,
and the names stand in each session's context.

**Derivation:** chosen: twice the longest name in common use
(`aws-production-deploy-credentials` is 33).

**If you lower it:** a name that was set is refused by its reader. **If you
raise it:** 20 names take more of each session's context (rule 6).

### SECRETS_MAX = 128

**Rationale:** the most names a device keeps and reads. A device of the
person's that counts can write names (rule 8), and each costs a line of
`secret list` and room in the session's line.

**Derivation:** chosen: several times what one person's agents use.

**If you lower it:** `secret add` refuses sooner. **If you raise it:** a
reader reads more entries for each list.

### SECRETS_CHANNEL_NAME = `:secrets`

**Rationale:** the name that the channel of the names is derived from, under
`LABEL_OWN` as the channel of any name is (rule 8).

**Derivation:** a `:` is in no folder name's set, on any version, so no folder
maps the name, and no other channel has its secret.

**If you change it:** each device that knows the new name alone holds another
channel, and the names in the old one are not seen there.

### SECRETS_ASK_AGAIN_SECS = 600

**Rationale:** every device holds the channel of the names, and most people
never have a name in it. A device where secrets are off, and that holds none
of it, does not pull it in each pass from a relay that said that it holds
none. It pulls it once in this time, to hear of the first secret that another
device sets (rule 8). A command that wants all that a relay has (a removal, a
renewal, a carry) has it pulled in the next pass.

**Derivation:** chosen: 60 passes (`REALTIME_SYNC_INTERVAL_SECS`), so 144
pulls a day in the place of 8,640, and a wait that a person who sets up a first
secret can sit out.

**If you lower it:** each device of a person with no secrets asks each relay
more often for nothing. **If you raise it:** such a device hears of the first
secret later.

### SECRETS_HELD_MAX = 1408

**Rationale:** the most names of any kind that a device holds in the channel of
the names (rule 8). A device that was taken over can sign as many as it likes,
and each costs every reader an entry to open, under the store's lock.

**Derivation:** chosen: room for every name there can be (128), as many
deletes, a word of each of 32 devices, what a later version of Cordelia writes
beside the names, and as much again: 1,024. And `SECRETS_LOCKED_MAX` for the
values and openers of the native lock, which are among those that it counts, so
that they push out no name. It counts names and not entries, since
every device signs each name again at a change. A list of that many takes about
0.15 s.

**If you lower it:** what a later version writes, or a person with many
deletes, can fill it. **If you raise it:** each list takes longer.

### SECRETS_OTHERS_CARRIED_MAX = 512

**Rationale:** the most entries under names that are no secret's that go along
at a change (rule 8). This version cannot read them and cannot delete them, so
without a bound a flood would stay for good.

**Derivation:** half of the 1,024 that `SECRETS_HELD_MAX` has beside the native
lock's. With 128 names and 128 deletes there is room for 256 more after a change.

**If you lower it:** what a later version wrote can stay behind at a change.
**If you raise it:** a flood leaves less room for new names.

### SECRET_VAULT_NAME_MAX_BYTES = 32

**Rationale:** a vault's name is in each reference, and names two files of
the data directory, `secrets/<vault>.token` and `secrets/<vault>.login`.

**Derivation:** chosen: a short name, such as `work`.

### SECRET_SEGMENT_MAX_BYTES = 64

**Rationale:** the most bytes of one segment of a mount or a path, and of a
field. With the set of rule 1, no segment can be an option, a second path or
a shell word.

**Derivation:** as a secret's name.

**If you lower it:** a path that a vault has cannot be named. **If you raise
it:** nothing but the whole reference's bound.

### SECRET_REFERENCE_MAX_BYTES = 512

**Rationale:** the most bytes of a whole reference: its vault, mount, path
and field, each with the newline that ends it.

**Derivation:** a vault's name of 32, a mount and a field of 64, and a path of
five segments of 64, with their marks between them, are 488. With the
secret's name beside it, it stays in the smallest sizes of an entry, so a
relay cannot tell one name from another by its size (rule 8).

### SECRET_FORM_DEVICE = 1

**Rationale:** the first byte of a device's word of what it used at a vault
(rule 9).

**Derivation:** the first form. A reader passes over any other.

**If you change it:** a device of another version keeps nothing of what this
one used, so its removal asks for nothing there.

### SECRET_DEVICE_ACCESSORS_MAX = 16

**Rationale:** the most logins to one vault in a device's word (rule 9): its
latest.

**Derivation:** chosen: a login a day for two weeks, each of which lasts so
long. One that has ended makes room.

**If you lower it:** a device that logs in often is not named by each login.
**If you raise it:** the word grows, and the list that a person works through.

### SECRET_DEVICE_VAULTS_MAX = 8

**Rationale:** the most vaults in a device's word, and the most that another
device keeps of it (rule 9): those that it saw first.

**Derivation:** chosen: a person has one or two. With it, a word has at most
20,793 bytes, and always fits in an entry.

**If you lower it:** a device's word leaves out the vault that it used longest
ago. **If you raise it:** see `MAX_ENTRY_NAME_AND_VALUE_BYTES`.

### SECRET_LOGINS_SEEN_MAX = 64

**Rationale:** the most logins of one device to one vault that another one keeps,
those that it saw first (rule 9). No later one pushes one out, so a thief who
writes many hides none. One that has ended makes room.

**Derivation:** chosen: a login a day with a token that lasts a month is 30 at a
time, and leaves as many again.

**If you lower it:** the login that works can be one that was not noted, for a
person who logs in often. **If you raise it:** a thief can make the list longer.

### SECRET_PLACES_SEEN_MAX = 1408

**Rationale:** the most places of the names of secrets that a device keeps of each
key that signed them, those that it saw first (rule 9). A removal asks to change the
value at each, also where the name is deleted or stands for another place now.

**Derivation:** as `SECRETS_HELD_MAX`: as many names as a device can write in the
channel. A person with 128 names moves each eight times before it is full.

**If you lower it:** a removal can leave out where a value was. **If you raise
it:** `cordelia secret removed` reads more rows after a flood. No status reads them.

### SECRET_VAULTS_SHOWN_MAX = 16

**Rationale:** the most vaults that the list of one removed device shows (rule 9):
those that it used first, and then those that were seen first.

**Derivation:** as many as two words have. A person has one or two.

**If you lower it:** a person with many vaults sees fewer, and how many more there
are. **If you raise it:** a thief can make the list longer.

### SECRET_ACCESSOR_MAX_BYTES = 64

**Rationale:** the most bytes of a login's accessor. A removal names a login
by it (rule 9), so a login whose accessor is longer, or has other bytes than
letters, digits, `.` and `-`, is not kept.

**Derivation:** OpenBao 2.7.4 makes accessors of 24 letters and digits, and
its documents show an older form of 36.

### SECRET_ANSWER_MAX_BYTES = 262144

**Rationale:** the most that is read of an answer of the program `bao`, in
memory that is taken once, never moved, and overwritten after (CLAUDE.md,
rule 3). An answer holds every field at its path, not the one asked for
alone.

**Derivation:** four of the longest values. A value whose bytes JSON writes
as two (each line end of a certificate) takes at most half of it.

**If you lower it:** a path with several long fields is refused. **If you
raise it:** each read takes more memory.

### SECRET_VALUE_MAX_BYTES = 65536

**Rationale:** the most bytes of a value, and the most that is read of each
of a login's two files. The value goes into one variable of the program's
environment, and Linux takes at most 128 KiB in one.

**Derivation:** half of that, and more than any token, certificate or
configuration in common use.

**If you lower it:** a long configuration file cannot be a secret. **If you
raise it:** over 128 KiB no program starts, and the cleaning's memory grows
with it. Its forms and their tables take up to 250 times a value of plain
characters, and up to 750 times one that is not ASCII or is all marks.

### SECRET_BAO_TIMEOUT_SECS = 10

**Rationale:** a timeout of its own, and not the one of a peer's stream
(CLAUDE.md, rule 2): it bounds a program, and not a stream. An address with no
answer kept `bao` waiting for longer than 5 seconds, with no limit of its own
in sight, and an agent waits for the run. `bao login` has none: it waits for
a person.

**Derivation:** as STREAM_TIMEOUT_SECS (§6): two round trips of a vault on
the other side of the world, and the start of the program, take under 2.

**If you lower it:** a slow vault is said to be out of reach. **If you raise
it:** an agent waits longer to learn that it is.

### SECRET_CLEAN_MIN_BYTES = 8

**Rationale:** a value of fewer bytes is not looked for in a program's
output: it would hide ordinary words and numbers. `secret list` marks such a
name.

**Derivation:** a text of 8 random letters and digits comes by chance once in
10^14 places of a program's output.

**If you lower it:** ordinary output is hidden. **If you raise it:** more
values are printed as they are.

### SECRET_CLEAN_LINE_MIN_BYTES = 16

**Rationale:** a value of several lines, such as a private key, is also
looked for line by line, as it is. That one rule finds a key that a program
indents, one with other line ends, and a single line of it. A shorter line is
not looked for: it can be ordinary text, such as `metadata:` in a
configuration that is a secret.

**Derivation:** twice SECRET_CLEAN_MIN_BYTES, since a person who chose a
one-line value of 8 bytes meant all of it, and nobody chose each line of a
file. The lines of a key are 64 bytes. The number of lines has no bound of
its own: together they are no longer than the value.

**If you lower it:** more ordinary lines of the output are hidden. **If you
raise it:** the last line of a key, which is often short, is printed more
often.

### SECRET_CLEAN_WRAP_HELD_MIN_BYTES = 4

**Rationale:** the base64 and the hex of a value are found over the line ends
of a tool that wraps them. So a line's last characters could go on in the
next line, and would be held back until it came. But many an ordinary line
ends in a character that such a form begins with: a program that says
"Listening on port 8080", and then waits, would show "port 808" for as long
as it is quiet. So fewer characters than this are written at a line's end,
and the search goes on from them.

**Derivation:** a value has up to ten such forms, each with a first character
of its own, so with a few secrets many a letter or digit begins one. Four
characters of base64 agree by chance once in 2^24 for each form. What it costs
is at most 3 characters of a wrapped form, left at a line's end, and only
where the program writes line by line: they say at most 18 bits of the value.

**If you lower it:** the ends of ordinary lines are shown late. **If you raise
it:** more of a wrapped value is left in the output.

### SECRET_SESSION_NAMES_MAX = 20

**Rationale:** the most names in the line that a session starts with. It
stands in the context of every session, in every folder.

**Derivation:** chosen: at 64 bytes a name, 1,280 bytes at most. The line says
how many more `secret list` shows.

### SECRET_ROW_ROUNDS = 2000

**Rationale:** the rounds of PBKDF2-HMAC-SHA256 in the row that the leak check
keeps of a value. Whoever has a copy of the disk has the rows and the check's
key, and can test a guess of a value with them. The rounds make each such test
slow where the last 8 bytes of the value are known, such as those of
`postgres://user:<password>@db.example/main`. Where they are not, only one
wrong guess in 65,536 goes on to the slow hash, and the rounds add little.

**Derivation:** about 1 ms on an older desktop processor, so that a text's
most (SECRET_CHECK_SLOW_MAX) is about a second there. Measured: 0.86 ms on one
of 2013 with no instructions for SHA-256, and 0.3 ms on a server of 2021 that
has them.

**If you lower it:** a guess costs less. **If you raise it:** a text that
takes many slow hashes takes longer. Rows made before are of the old number,
and find nothing: a change needs a form for them.

### SECRET_CHECK_SLOW_MAX = 1000

**Rationale:** the most slow hashes that one text gets. A text that needs more
is refused, as one that holds a value is: nobody knows that it holds none.

**Derivation:** about a second on an older desktop processor. By chance a text
takes one for each 65,536 of its bytes and each row, where what its base64 and
hex say counts as bytes too: 19 for 60 KB of prose and 20 rows, and 94 for
60 KB of hex. So some 200 rows meet it for 60 KB of hex, 100 where that is in a
JSON string, and 1,000 for prose. A
text also takes one for each place that says the last 8 bytes of a value: a
value that ends in `@git.example.com` costs one for each link to that host.

**If you lower it:** an ordinary text is refused with fewer rows. **If you
raise it:** a text takes longer to check.

### SECRET_ROW_DISK_MIN_BYTES = 24

**Rationale:** the fewest bytes of a value whose row in the leak check is kept
on disk. Whoever gets the disk can guess a value from its row, in two parts:
its last 8 bytes by a fast hash, and then the rest. A shorter value has its row
in the node's memory alone, and a restart forgets it until the next run.

**Derivation:** estimated for one graphics card, with the row and the key: 16
random digits take some 10 hours, and 16 random hex digits some 2 years. 24
random digits take some 100,000 years. It is one number for all values, and no
rule by the characters that they have. **It is right for a random token, and
does not protect words:** four words from a list of 7,776 are some 30 bytes, so
their row is on disk. They are 3.7 x 10^15 phrases, and the 16 bits leave
5.6 x 10^10 of them for the slow hash, which is hours to days on one card.

**If you lower it:** a stolen disk gives a way to guess more values. **If you
raise it:** more values are forgotten at a restart.

### SECRET_ROW_DAYS = 30

**Rationale:** how long the leak check knows a value after it last ran here.
The time is one that another node agreed to (decision 2026-12-23 (forgetting),
rule 1). It is the same for a value that stops a memory file: the file then
waits for a person.

**Derivation:** as messages and local history, which a device keeps for 30
days.

**If you lower it:** a value that is used once a month is not looked for. **If
you raise it:** more old rows are on the disk, and each text takes longer to
check.

### SECRET_ROWS_PER_NAME = 8

**Rationale:** the most values of one secret that the leak check knows. A new
one pushes out the one of the same secret that ran longest ago, and never
another's: so a secret that changes often costs only itself. What the one that
is pushed out stopped waits for a person.

**Derivation:** chosen: a value that changes each week has 5 in 30 days.

**If you lower it:** an older value that is still in a file is not found.
**If you raise it:** each text takes longer to check.

### 17.1 The native lock's records

Decision 2026-12-22 (native lock). The values that Cordelia keeps itself, for a
person with no vault. The bytes are in data-formats.md §9.14.

#### The six labels

**Rationale:** as every label (§12.5): what is signed, sealed or derived for one
use is good for no other, and no label begins another
(`test_no_label_begins_another_decision_2026_10_04_2_2`).

| Constant | Label | What is under it |
|---|---|---|
| `LABEL_SECRET_VALUE` | `cordelia v2 secret value` | What the seal of a value is bound to |
| `LABEL_SECRET_KEY` | `cordelia v2 secret key` | The purpose of the seal of a value's key to one opener |
| `LABEL_SECRET_HASH` | `cordelia v2 secret hash` | The hash of a value's key and the value |
| `LABEL_SECRET_SIGNED` | `cordelia v2 secret signed` | An opener's signature on a value's record |
| `LABEL_OPENER` | `cordelia v2 opener` | The recovery phrase's word for an opener |
| `LABEL_PHRASE_OPENER` | `cordelia v2 phrase opener` | The seed of the phrase as an opener |

#### SECRET_VALUE_PREFIX = `value/`, SECRET_OPENER_PREFIX = `opener/`, SECRET_PHRASE_OPENER_NAME = `opener/phrase`

**Rationale:** the names in `:secrets` that the lock judges (rule 4). A name with
a `/` in it is no secret's name, and no older version writes one. The phrase has
a slot with a word in the place of a key, so that a writer finds it with no
search, and so that no device's record can stand there. A device's opener has what it
asks after the device's key, as a number: a device is to have one of each kind.

**If you change it:** a device of another version holds what it does not judge.

#### SECRET_FORM_NATIVE = 1, SECRET_FORM_OPENER = 1

**Rationale:** the first byte of each record. A reader refuses any other: under
these names a later version writes no other form (rule 7).

**Derivation:** the first number. 0 is no form.

**If you change it:** each device that knows the old form alone refuses the new,
and keeps the value that it has.

#### SECRET_NATIVE_VALUE_MAX_BYTES = 4096

**Rationale:** the most bytes of a value. Its record is one entry.

**Derivation:** more than any token or private key in common use: an RSA key of
4,096 bits is some 3,300 bytes as text. With 8 openers a record is 14,097 bytes
(`SECRET_NATIVE_RECORD_MAX_BYTES`), so its entry has 16 KB. An entry is of one of
nine sizes, each twice the one before it.

**If you lower it:** a long key does not fit. **If you raise it:** over some
6,000 bytes the entry of a value for 8 openers has 32 KB, and after a change each
device sends one of each value. It is a new form too, since a reader of today
refuses a longer one.

#### SECRET_TYPED_VALUE_MAX_BYTES = 4000

**Rationale:** the most bytes of a value that is typed or pasted at the prompt of
`cordelia secret set` (rule 5). A longer one, and one of several lines, comes from a file.

**Derivation:** a system hands on at most 4,095 bytes of a line, and drops the rest with no
word of it. That was seen on Linux: of 5,000 pasted bytes a program read 4,095. The command
reads each key itself, so its line is not cut. The bound is below that number all the same, so
that what one reader takes, no other one cuts.

**If you lower it:** a long token has to come from a file. **If you raise it:** over
4,096 no record takes it (`SECRET_NATIVE_VALUE_MAX_BYTES`).

#### SECRET_OPENERS_MAX = 8

**Rationale:** the most openers of a value, the phrase among them. Each adds
1,212 bytes (`SECRET_COPY_BYTES`).

**Derivation:** chosen: seven machines with a chip are more than one person has.

**If you lower it:** `setup` refuses sooner. **If you raise it:** each value is
longer. A reader of today takes up to `SECRET_COPIES_READ_MAX`.

#### SECRET_COPIES_READ_MAX = 40

**Rationale:** the most copies in a value's record that is read (rule 1). It is more
than is written, since a reader comes first (decision 2026-12-24 (no clean break)): a
version that refused a ninth copy would keep the value from before, and say nothing.

**Derivation:** `MAX_CHANGE_DEVICES` and `SECRET_OPENERS_MAX`: one for each device that a
person can have (32), and 8 for the phrase and keys of the person's own. The record is
52,882 bytes then, and fits in an entry (`MAX_ENTRY_NAME_AND_VALUE_BYTES`).

**If you lower it:** a later version cannot write more. **If you raise it:** over 47
copies the longest value does not fit in an entry. **A version that writes
many more than 8** has to look at a relay's room first: with more than about 25 copies
an entry takes 64 KB, there can be 128 values, each device sends its own copy of each,
and a channel has 16 MB at a relay.

#### SECRET_OPENERS_CARRIED_MAX = 120

**Rationale:** the most openers that go along at a change of devices (rule 4). Each is
the phrase's own word, so no thief can add one.

**Derivation:** `SECRET_COPIES_READ_MAX` for each of three kinds: one that opens unasked,
one for a touch that lasts for a day, and one for a touch each time (section 5). They
are counted in all, and not by kind.

**If you lower it:** a person whose devices have openers of three kinds loses some at a
change. **If you raise it:** `SECRETS_LOCKED_MAX` has to follow.

#### SECRETS_LOCKED_MAX = 384

**Rationale:** the places that the names of the lock have for themselves in
`:secrets`: above `SECRETS_HELD_MAX` at the door of a device, and beside every
other bound at a change of devices. A value that Cordelia keeps itself stands
nowhere else, so no flood under another name may keep one out.

**Derivation:** `SECRETS_MAX` values, as many removed names,
`SECRET_OPENERS_CARRIED_MAX` openers, and `SECRET_OPENERS_MAX` that are gone. Removed
names are counted apart, as deletes are among the names of secrets, so that a person
who has set and removed 128 names can set another.

**An opener's record asks for none of them,** and nor does that of one that is gone: only
the phrase makes either. Else who has a stolen opener could fill a device with values, and it
would learn of no new opener.

**If you lower it:** a device that is full of other names takes no new value.
**If you raise it:** it reads more entries for each list. With all 1,792 places taken, a
release build on a machine with 16 cores took 0.24 seconds to read what `cordelia secret set`
or a run asks for, 0.26 for `cordelia secret list`, and 0.25 for the line of a session. The
node's lock is held for it. A machine that is ten times as slow holds it for some two and a
half seconds at each. (`how_long_the_node_takes_where_a_thief_filled_the_device`,
in cordelia-api, measures it.) What a change of devices takes of them goes by every time that
a name was set: 0.26 seconds where each of 1,784 names was set once, and 2.1 where each was
set eight times. A removal pays that twice, before its yes and as it is made.

#### SECRET_DATE_AHEAD_MAX_SECS = 86400

**Rationale:** how far ahead of the agreed time a date may be (rule 4). The value
with the later date counts, so one dated years ahead would count for years.

**Derivation:** a day, and not the 300 seconds of `MAX_CLOCK_SKEW_SECS`: through
two relays, two honest clocks can be fifteen minutes apart, and a value set by the
one must count on the other at once.

**If you lower it:** near those fifteen minutes, two honest devices do not agree on
what counts. **If you raise it:** who has an opener's seed can hold a value in its
place for longer.

#### SECRET_OPENER_GONE = 0, SECRET_OPENER_OF_A_DEVICE = 1, SECRET_OPENER_OF_THE_PERSON = 2

**Rationale:** whose an opener is, in the phrase's word (rule 3). A device's
counts for as long as the device does. The person's own counts for all their
devices, and no removal of a device takes it out. By 0 the phrase says that one is
gone, and nothing is sealed to it.

**Derivation:** the first numbers. **A reader does not refuse another:** the
phrase signed it. It takes it for one that goes with no device.

#### SECRET_KEEPER_TPM = 1, SECRET_KEEPER_ENCLAVE = 2, SECRET_KEEPER_PHRASE = 3

**Rationale:** what keeps an opener's seed, in the phrase's word (rule 3). It is to be
shown, and nothing goes by it.

**Derivation:** the first numbers. A reader does not refuse another.

#### SECRET_ASKS_NOTHING = 1, SECRET_ASKS_THE_PHRASE = 255

**Rationale:** what a secret asks before it opens, and what an opener asks (rules 1, 3
and 5): nothing, or that the phrase is typed. The byte is in both records from the
start. So a secret that asks for a touch needs no name of its own, and no opener says of
a value that it asks for more than the opener does. A higher number asks for more, and
of two records of one name the higher number counts.

**Derivation:** the first number and the last. 0 is no value's and no opener's. Between
them there is room for each kind in its order: the plan is 100 for a touch that lasts for
a day and 200 for a touch each time, and only the order binds. A reader judges, keeps and
carries a value with any number, and one of today opens 1 alone.

#### SECRET_CHIP_SOCKET = `/run/systemd/io.systemd.Credentials`, SECRET_CHIP_NAME = `cordelia-secrets`

**Rationale:** where systemd's own service listens, which keeps a seed with the TPM for
an ordinary user (rule 2), and the name that it keeps ours under. It opens a block under
the name that it was made with, and no other.

**Derivation:** the path is systemd's, from version 256 on. The name is ours.

**If you change the name:** no block that was kept before opens, and each device needs
`setup` again.

#### SECRET_CHIP_KINDS = four of systemd's

**Rationale:** the first 16 bytes of what the service gives back say which key it used.
Where it finds no TPM it uses a key on the disk, and says nothing. So the kind is held
against this list, and every other is refused (rule 2).

**Derivation:** those of `creds-util.h` (systemd 262) that need the TPM and are bound to
one user: `CRED_AES256_GCM_BY_HOST_AND_TPM2_HMAC_SCOPED`, the same `WITH_PK`, and each of
the two with `PINNED_SRK`. Two of them were seen: the first of systemd 257, and the third
of 262.

**If you take one out:** a machine whose systemd uses it has no opener. **If you put one
in:** see first that it needs the chip. A later systemd can have a new kind, and until it is
here `setup` refuses on that machine.

#### SECRET_CHIP_KIND_ON_THE_DISK = one of systemd's

**Rationale:** the key that the service uses where it finds no TPM. It is refused as every
kind that is not in `SECRET_CHIP_KINDS` is. This one alone says that the machine has no
chip, or that systemd cannot use it, so the refusal can say what to do.

**Derivation:** `CRED_AES256_GCM_BY_HOST_SCOPED` of the same file. Seen of systemd 257 and
262.

**If you change it:** a person with no chip reads only that the chip did not keep the seed.

#### SECRET_CHIP_TIMEOUT_SECS = 20

**Rationale:** a timeout of its own, and not the one of a peer's stream (CLAUDE.md, rule
2): it bounds the short process that has the seed, and what a chip takes. A service that
takes no more connections, or a chip that another program holds, else keeps a person
waiting. It is one alarm for the whole process, and whoever started it has none. It begins
with the turn (`SECRET_CHIP_TURN_MAX_SECS`), so no other command of Cordelia's is in it.

**Derivation:** some four times the longest that was seen. A real TPM, AMD's in the
processor, took 4.1 seconds for the two questions of `setup`, and 5.3 the slowest time after a
start (1 January 2027). One of another maker can be slower. It was 10 seconds until then.

**If you lower it:** a slow chip is said to be busy, for ever. **If you raise it:** a person
waits longer to learn that it is, and the sum with the turn goes over an agent's two minutes.

#### SECRET_CHIP_TURN_MAX_SECS = 90

**Rationale:** how long a command waits for its turn at the chip (rule 2). A chip does one
thing at a time. Three commands that asked a real one together were all ended by their alarms:
each waited for the others, and none had its answer. So one asks at a time.

**Derivation:** agents start many at once. Twenty that need some four seconds each are
done in 82. On a real TPM eight at once were done in 27.8 seconds, 3.5 for each. With `SECRET_CHIP_TIMEOUT_SECS` it stays under 120, after which an agent's tool
most often gives a command up, and nobody reads why.

**If you lower it:** the last of many is told that the chip is busy. **If you raise it:** the
sum goes over those two minutes, which a check at compile time refuses.

#### SECRET_CHIP_AGAIN_MS = 250

**Rationale:** how long the short process waits before it asks the chip again, where the
service cut the connection (rule 2). systemd's takes 16 connections of one user at once, and
closes the next. It asks until its one alarm. Only other programs can have those 16, since one
command of Cordelia's asks at a time. And how long a command waits before it asks for its
turn again (`SECRET_CHIP_TURN_MAX_SECS`).

**Derivation:** with systemd 262 and no chip, 40 processes at once were all answered with this
wait, the last after 0.57 seconds. Without a second try 24 of them were cut.

**If you lower it:** many that wait ask a busy service more often. **If you raise it:** a
run that came second waits longer for nothing.

#### SECRET_CHIP_BLOCK_MAX_BYTES = 8192

**Rationale:** the most bytes of what the service gives back for a seed. The node keeps
the block, so it has a bound where it comes in.

**Derivation:** chosen. The blocks that were seen have 440 and 584 bytes. One with a
signed policy holds that policy's public key too: for RSA with 4,096 bits, 800 bytes.

**If you lower it:** near 2,000 bytes, a machine with a signed policy has no opener. **If
you raise it:** nothing else changes.

#### SECRET_SETUP_BODY_MAX_BYTES = 2437796

**Rationale:** the most bytes of the one request with which `cordelia secret setup` hands its
node all that it made (rule 3). It is over `LOCAL_API_BODY_MAX_BYTES` (2,097,152), and a bound
of this route alone: all of it is kept at once or nothing is, so it cannot come in parts.

**Derivation:** what the chip gave (`SECRET_CHIP_BLOCK_MAX_BYTES`), two openers' records
(`SECRET_OPENER_RECORD_BYTES`) and `SECRETS_MAX` records of values, each of the most that this
version writes (`SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES`, 14,098). Each is in base64, which
makes 4 characters of 3 bytes. For each, and for what is around them, 128 bytes: a name has
79 at the most, and the JSON of one record 24. The largest that there can be was measured at
2,433,224 bytes (`the_most_that_a_setup_can_be_fits_and_is_kept_in_time`). In hex it would be
3.6 MB.

**If you lower it:** a person with many long secrets cannot be set up. **If you raise
`SECRETS_MAX`, `SECRET_OPENERS_MAX` or the longest value:** it follows by itself.

#### SECRET_SETUP_WAIT_SECS = 30

**Rationale:** how long `cordelia secret setup` waits for its node to give what it holds, and
again for it to keep what the command made (rule 3). The 10 seconds of the other commands of
secrets are for one name. Where no answer comes, the command says that it does not know what
the node did, and to run it again.

**Derivation:** the most of everything was measured: 1,792 names held, of which 128 values of
the most bytes are sealed again with 8 copies. On a machine with 16 cores the program as it ships
took 0.27 seconds to give 2.6 MB, and 0.35 to keep 2.4 MB. A build for tests took 1.0 and 1.4. A
machine ten times as slow takes 4 seconds, and a disk that is slow to write 2 MB some more. The
node's lock can be held by other work first. 30 is also what a command waits for its node where
nothing else is said (`api_post`).

**If you lower it:** on a small and busy machine, a person is told to type the phrase again for
what was done. **If you raise it:** they wait longer to learn that the node hangs.

#### SECRET_WORD_BYTES = 139, SECRET_OPENER_RECORD_BYTES = 1389, SECRET_GONE_RECORD_BYTES = 140, SECRET_COPY_BYTES = 1212, SECRET_NATIVE_RECORD_MAX_BYTES = 52882, SECRET_NATIVE_RECORD_WRITTEN_MAX_BYTES = 14098

**Derivation:** the sums of their fields. A word is a date (8), whose it is (32),
three bytes, a key (32) and a signature (64). An opener's record is a form (1), the
word, and a signed ML-KEM key (`SIGNED_KEM_KEY_BYTES`, 1,249). That of one that is gone
is the form and the word. A copy is an opener's
key (32) and the value's key under a hybrid seal (32 and 1,148). A value's record is a
form (1), a word, who set it (32), what it asks (1), a date (8), a count (1), a hash
(32), the value under its key (4,096 and 28), 40 copies, and a signature (64). With the
8 copies that this version writes it is 14,098.

---

*Spec version: 1.8*
*Created: 2026-03-16*
*Updated: 2026-12-31*
*Cross-refs: network-protocol.md §4.9, §9, §12; network-behaviour.md §2.2, §5; data-formats.md §9, §12; decisions/2026-10-04-a-persons-devices.md; decisions/2026-10-09-messages-between-your-own-agents.md; decisions/2026-10-10-a-shared-channel-for-messages.md; decisions/2026-12-22-secrets.md; decisions/2026-12-22-secrets-native-lock.md*
