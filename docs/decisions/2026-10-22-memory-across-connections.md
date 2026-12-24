# Decision: what a relay holds across its connections

**Date**: 2026-10-22
**Status**: Accepted and built: change F (small messages and large permits; QUIC's windows and streams set from a small message; GRO off), in alpha.16, before R1 with change E (the scale record's section 7.7), with R1's relays in containers of 1 GiB. It amends the scale record (section 4.3) and the rationale (section 4.1). **Corrected on 23 December 2026** (section 3.1): the reassembly row of W, and what follows from it. **Amended on 23 December 2026:** rules 13 to 16, the way in (section 2.4): who a relay keeps a place for, for how long, what a handshake may hold, and what an address counts. Built. Rule 17 (what a relay holds for a relay it works with) is added on 23 December 2026, and built.
**Cited as**: "decision 2026-10-22 (memory) §2, rule 3". The numbers do not change. A number that is not used stays unused.

Words used throughout:

- **The scale record** is [`2026-10-22-a-scale-test-for-r1.md`](2026-10-22-a-scale-test-for-r1.md), on main (#193). **The rationale** is [`docs/specs/parameter-rationale.md`](../specs/parameter-rationale.md). **Main** is commit 8605199: the code of alpha.15 (52ca2ae, released; changes C, #187, the send window, and D, #189, decoding by protocol) and change E (#194). The measurements of section 7 ran on 5c633f9, alpha.15's code, before E.
- **Change E** is the scale record's section 7.7, merged as cordelia-node #194. It is counted here as built: `fetch_from` drops the decoded page once its fields are taken; `RelayEntries::serve` drops the frame and the request, then encodes the answer, drops it, and writes the encoding (`write_raw_frame`); and `ItemHeader`'s byte fields are bounded as they are decoded.
- **A connection's peer** is whoever is at the other end of one QUIC connection. **A listed relay** is, in every rule of this record, a relay listed by key: the key in the peer's certificate is the configured key of a relay the node is set up with (`RelayEntries::lists`; a relay configured by one of the default names takes that name's compiled key, `bootstrap::relays_dialled`). **An unlisted peer** is any other peer: every device, a relay configured by address alone, and anyone at all.
- **A wait on the peer** is an `.await` whose end the peer decides: a read of its bytes, or a write that waits for its acknowledgements or its credit. The codec gives each one `STREAM_TIMEOUT_SECS` (10 s).
- **The synchronous part** of a stream is what a node does between two waits on the peer without awaiting anything: decoding a frame, building an answer under the store's lock, encoding it. A runtime worker runs one at a time, and a node starts one worker for each core it may use (`available_parallelism`, which reads the affinity mask and the cgroup's quota).
- **W** is what one connection of an unlisted peer, behaving as badly as it can, can make a relay hold, as the scale record's section 2.5 defines it. **K** (64 MiB, the relay's fixed part), **S** (what the host's system keeps) and **N = (memory − S − fixed) / W** are that section's. **P** is the peak of the synchronous part, 6 MiB for each runtime worker, so 6 MiB for each core. **G** is what the large permits hold (rule 2), and **L** what the connections to listed relays hold.
- **A small message** is a frame of at most `SMALL_MESSAGE_BYTES`, 147,456 bytes (144 KiB). **A large message** is a longer one, up to `MAX_MESSAGE_BYTES` (1 MiB). **A large permit** is one of the `LARGE_MESSAGES_AT_ONCE` (4) that a node holds across all its connections (rule 2).
- **This version** is alpha.16, the first that carries change F. **The version before** is alpha.15; alpha.14 is the one before it. What is said of the version before holds for both.
- **GRO** is the kernel's receive offload for UDP: it hands a socket that asks for it several datagrams in one buffer, which quinn then splits. **GSO** is its sending half: quinn hands the kernel a batch of datagrams at once, up to 10 by default.

Figures are marked **measured** where this record measured them, **measured by the review** where its review did, **read** where they are read from the code or from quinn's source, and **derived** where they are worked out from those. Section 7 lists the measurements.

---

## 0. What this is

The scale record found that a relay of R1 admits 200 connections, and that a connection behaving as badly as it can makes a relay hold about 18.5 MiB. So about 55 such connections take a container of 1 GiB to its limit, and the container's restart does not help: the same connections take it down again. Its review found worse: with the kernel's receive offload on, as every released version has it, one connection can make a relay hold about 80 MiB (measured by the review).

This record proposes change F. It does two things.

1. **Nothing an unlisted peer sends or is sent is larger than a small message, but through a budget of four permits across all connections.** A device of this version never needs a permit: every page, push and show it exchanges fits a small message. So no number of slow peers holds up an honest device of this version by holding permits.
2. **QUIC's windows and streams are set from a small message,** and the kernel's receive offload is turned off, so that quinn's buffers for a connection are bounded by what the connection's peer may send, and not by what it can make quinn pin.

With E and F, W is about 2.0 MiB (derived; the rows that could be loaded on loopback were measured within it). A container of 1 GiB holds 454 such connections at worst on one core and 409 on sixteen, and the bound of 200 at worst takes 516 MiB of it on one core and 606 MiB on sixteen. **The aim is met** (section 3), on three conditions said there. *Section 3.1 corrects these figures: W is about 3.9 MiB, and it was more until alpha.27.*

## 1. The problem, checked against main and E

### 1.1 W, row by row

The scale record's W, with C and D, and what E does to each row (read from main and from the record's section 7.7). The reassembly row is the scale record's; section 1.3 gives what it is with GRO on.

| Row | C and D (KiB) | With E (KiB) | Where it is held, on main |
|---|---|---|---|
| Receive windows: what the peer sent and the relay has not read | 2,048 | 2,048 | `QUIC_RECEIVE_WINDOW`, 2 MiB a connection; `QUIC_STREAM_RECEIVE_WINDOW`, 1 MiB a stream (`transport_config`) |
| Quinn's reassembly beyond them, with GRO off | 5,120 | 5,120 | quinn-proto 0.11.14, `assembler.rs` (read). With GRO on, about 80 MiB (section 1.3) |
| Send window: what the relay wrote and the peer has not acknowledged | 2,048 | 2,048 | `QUIC_SEND_WINDOW` (change C) |
| The stream being served, across a wait on the peer | 6,144 | 2,048 | Before E, `serve` kept the frame, the request, the answer and its encoding through its write. With E, `serve` holds the encoding alone (1 MiB). The 2,048 holds through the older kind's handlers, which still call `write_frame` and so hold the answer and its encoding through the write (`p2p.rs`: the push's answer, the sync stream's answers, the fetch's) |
| The relay's own fetch from this peer | 3,256 | 1,144 | `fetch_from` holds the decoded page through its fetch. With E, it holds the answer frame being read (1 MiB) and the channels listed (about 120 KiB as strings) |
| The connection's own state | 64 | 64 | An allowance in the scale record. Measured here: 41 to 75 KiB a connection at rest (section 7) |
| The relay's tables for the peer | 300 | 300 | The scale record's section 2.5 |
| **W** | **18,980** | **12,772, about 12.5 MiB** | |

With E, the synchronous part's peak (a frame, its decode and an answer, at most the rationale's 6 MiB) is counted once for each worker, as P, and not for each connection: no connection holds it across a wait.

So with E alone, and GRO off, a container of 1 GiB holds (1,024 − 64 − 6) / 12.5 = **76 connections at worst** on one core, and about 80 take it to its limit (derived). That is far from 200. Of the 12.5 MiB, 9 MiB are QUIC's windows and reassembly, which exist on every connection whether or not the relay is working on it.

### 1.2 What a peer controls

Read from main:

- **How long a stream holds what it holds.** The codec gives each read and each write `STREAM_TIMEOUT_SECS`, each on its own: the protocol byte, the length, the payload; the answer's length, its payload. A peer that sends a frame but its last byte holds the relay's frame buffer for 10 s. A peer that grants no credit holds a write for 10 s, whatever the send window: quinn's `SendStream::write` waits on the peer's credit (`Send::write`, `budget == 0` gives `Blocked`) as well as on the send window (`write_limit`). A write whose length waits out its 10 s fails there, so a stream is held for at most about 20 s: 10 s to read its payload, and 10 s for one write of its answer.
- **What a timed-out frame costs it.** Nothing: a frame whose read times out is not counted against any allowance (`serve` returns `None` where `read_raw_frame` fails; so does `read_push`). So the trickle above can be kept up with no breach.
- **How many streams it has open.** `QUIC_MAX_BIDI_STREAMS`, 64. The inbound loop (`handle_peer_streams`) serves one at a time; the other 63 sit in quinn, each with up to a stream's window of data.

### 1.3 Quinn's reassembly, and the kernel's receive offload

*What this section says of the bound on a stream was not the whole of it: section 3.1.*

Read from quinn-proto 0.11.14 (`connection/assembler.rs`), quinn 0.11.9 (`endpoint.rs`) and quinn-udp 0.5.14 (`unix.rs`); **measured by the review on loopback**, with no root.

- Quinn keeps each received stream frame as a slice of the packet it came in, so a small frame keeps its whole packet's buffer alive. The assembler counts each slice at its packet's payload length, and copies what it holds into one buffer (`defragment`) once what it counts beyond the data exceeds max(32 KiB, 1.5 × the data). That is the bound the rationale reads: on each stream, the data, and up to max(32 KiB, 1.5 × the data) more.
- **quinn-udp turns GRO on for every socket on Linux** (`UDP_GRO`, 64 segments), and quinn copies each batch of datagrams it is handed into **one** buffer, which it then splits into packets that share it (`buf[0..meta.len].into()`, then `split_to(meta.stride)`). The assembler still counts each slice at one packet's length. So a stream frame of one byte, in a batch whose other packets carry data the relay reads (or only padding), keeps the whole batch alive while it is counted at one packet.
- **Loopback does this.** A sender's GSO batch reaches a socket with `UDP_GRO` on as one buffer (the review: one receive of 48,000 bytes, stride 1,200; a veth pair the same, 61,600 bytes); with the option off, the kernel splits it into separate datagrams. Quinn sends with GSO by default, so any quinn peer makes such batches; a peer may also send larger ones (the review's client sent 44 datagrams a batch).
- **What one connection held** (measured by the review: a quinn server, and a client sending bulk on a stream the server reads and one-byte writes on the streams it does not; peak live heap):

  | Windows and streams | GRO on | GRO off |
  |---|---|---|
  | Main's: 1 MiB and 2 MiB, 64 streams | 82,467 KiB | 2,262 KiB |
  | F's: 144 KiB and 288 KiB, 8 streams | 5,067 KiB | 422 KiB |

- **It grows with the batch a peer sends.** Each slice of one byte pins a whole batch, so on a stream not being read the assembler holds up to about 32 KiB × the datagrams of a batch before it copies (derived), up to quinn-udp's 64. The one figure this record uses for it is the review's: about 4.6 MiB a connection more on F's windows at 44 datagrams a batch (5,067 KiB against 422), and more at 64. **At stock quinn's 10 a batch, it is not seen:** the narrow check measured a stock client against F's windows at five pacings, and found no consistent gap between GRO on and off (469 to 1,135 KiB either way). So a test of it needs a client that sends large batches (test 8).
- **What is not confirmed:** whether a real network card coalesces a remote sender's datagrams that arrived as separate packets (on veth with GRO on, 2,000 separate sends were never coalesced). That bears on how a remote peer does it, not on whether rule 10 is needed: on loopback, and wherever batches arrive whole, the pinning is measured.

This is why rule 10 exists, and why it is built first and on its own.

## 2. The change

Two parts: (a) a budget across all connections for the application's buffers; (b) QUIC's windows and streams, and the reassembler. Each rule says its reason.

### 2.1 Part (a): what the application holds

1. **A small message is 144 KiB.** `SMALL_PAGE_BYTES` is 128 KiB (131,072 bytes) of entries, chosen: the least power of two that holds an entry of the largest size on the wire (65,773 bytes, `MAX_ENTRY_WIRE_BYTES`) and others beside it. It holds one entry of the largest size, not two (131,546). `SMALL_MESSAGE_BYTES` is that and 16 KiB more for what is around the entries, derived: a page's own fields and the length of each entry come to under 1 KiB for 100 entries. Every message a device of this version sends or is sent fits one (checked by the review): a page or a push (rule 3, rule 5), a whole show (a change entry, 32 KiB), a show's answer (`SHOW_ANSWER_ROOM_BYTES`, 66,560), a hand-over (54,275 bytes before it is padded, `MAX_HAND_OVER_BYTES`; 65,773 on the wire, an entry of the largest size), a proof, a pull. So do the older kind's pages of headers (with E's bounds), and its channel lists of up to about 1,500 IDs (1,024 IDs encode to about 67 to 100 KB, by their length; 2,300 to 151,849 bytes, measured by the review).

2. **A frame from an unlisted peer that is longer than a small message is read only under a large permit.** The node reads the protocol byte and the four bytes of length as now. Where the length is over `SMALL_MESSAGE_BYTES`, it takes a large permit before it allocates the payload.
   - **How many:** at most `LARGE_MESSAGES_AT_ONCE` (4) at once across all the node's connections, and **at most one for each /24 (IPv4) or /48 (IPv6)** of the peers' addresses, as `rate_limit::subnet_key` groups them. A waiter whose subnet holds a permit waits for that one; among the others, the first to ask is the first served.
   - **One permit for each stream at a time.** A stream holds at most one. It covers whatever large frame the stream is reading and the answer it then writes, and is let go before the stream waits for its next frame. The older kind's sync stream reads many frames in turn (rule 3, rule 6); each large one takes a permit of its own, after the last was let go.
   - **How long it is held:** until the stream is done, its answer written or the stream failed: at most about 20 s, 10 s to read the payload and 10 s for the answer's write (section 1.2).
   - **What waits:** the stream, unread. Its payload stays in QUIC, within the connection's receive window (rule 8), and the peer can send no more of it. The connection's inbound loop waits with it: that connection's other streams wait too, and no other connection's.
   - **For how long:** at most `STREAM_TIMEOUT_SECS`. A stream that has no permit by then is refused with a code of its own, `ERR_LARGE_MESSAGE_LATER` (0x05): the node stops its receive side and resets its send side, as `refuse` does on main, and the loop goes on to the connection's next stream. It counts no breach: the peer did nothing over a limit. **Why a code of its own:** `ERR_CAPACITY` says that the node holds no room for the connection (network-protocol.md §9.1); this says the stream may be sent again as it is. **What a version before sees:** it is blocked in its write of the payload, so it sees the stop, `WriteError::Stopped(0x05)`, not the reset. It matches only `ERR_RATE_LIMIT` (`leave.rs`, `refused_for_now`); any other code is a failure of the request, and the batch is sent again later. Nothing else in its handling changes. A later version may wait before it sends again.
   - **Who needs one:** devices of the version before, whose pushes are up to `ENTRY_PAGE_MAX_BYTES` (896 KiB), the older kind's pushes (up to `OUTBOX_BATCH_MAX_BYTES`, 195 KiB, or more from an older version), and the answers to the relay's own fetch (rule 6). A device of this version never does (rules 3 and 5).
   - **How it is sized:** four, chosen. A relay at R1 carries few devices of the version before, and each sends a large message only when a batch has built up; four let four of them at once go at full pace. Each permit holds at most a frame (1 MiB) while it is read, the request or page decoded (2 MiB and 64 KiB, D's bound) where an older-kind handler awaits with it, and an answer encoded (1 MiB) while it is written: 4,160 KiB, so **G = 16.25 MiB** (derived).
   - **One for each subnet, chosen over none:** without it, one address (five connections) holds every permit. With it, a peer needs four /24s to hold them all, and five or six to keep a waiter of the version before from ever being served: each holder keeps its permit about 20 s, and the waiter's real wait is shorter than 10 s, since a device of the version before gives its whole payload one write of 10 s (`write_all_guarded`), so a permit granted later than 10 s less the transfer (about 8.6 s for 896 KiB at 200 ms) is wasted, and held until the device's reset arrives. The bound of 200 connections admits ten /24s, so it raises what an attack takes and does not remove it. **Its costs:** devices of the version before behind one /24 (a carrier's NAT, a campus, a cloud range) share one permit, so two of them do not send large messages at once; and **inside one /24 the attack is cheaper:** one hostile connection in that /24, with a second keeping a waiter queued, holds the /24's permit for as long as it likes, at no cost to it, since timed-out frames and the reset count no breach (section 1.2). A relay configured by address alone is not exempt from it (rule 7).
   - **What a device of the version before does when refused:** it takes the reset as a request not answered, and sends the same batch again at its next send; so while an attack holds the permits, its outbox does not drain at that relay. Its other exchanges (pulls, shows, small pushes) go on. That is the cost, and it falls on devices of the version before alone. A device of this version is not held up by it.

3. **An answer to an unlisted peer is built within a small message, and a device reads on where a page says there is more.**
   - **Pages:** a page of entries for a connection that is not a listed relay's holds at most `SMALL_PAGE_BYTES` of entries (where `relay::pull` in `cordelia-storage` stops at `ENTRY_PAGE_MAX_BYTES` today), and at least one entry whatever its size; it says there is more, as a page that is full does today. So a page holds one entry of the largest size, with smaller ones beside it. A listed relay is given full pages, as today.
   - **The read of a pair channel at accept follows "more".** It pulls one page from the start today (`device_entries/leave.rs`, the read behind `cordelia accept`) and does not read on. A pair channel can hold more than one entry of the largest size (a hand-over is padded to it), and a small page holds one, so the hand-over of the typed key could be on a later page. It reads on from the page's place until a page says there is no more, at most `RELAY_ENTRY_PULL_PAGES` (10) pages. Every other read of a device already reads on from a place it keeps (`own_read`, the reads of a generation left, the pass).
   - **Every other answer** of the streams of entries is within a small message already (rule 1).
   - **The older kind's fetch answer** (`handle_inbound_sync`), whose size the relay sums before it loads the items (`total_cost_by_ids`), takes a large permit before it loads them where that sum is over `SMALL_PAGE_BYTES`, as rule 2 says.

4. **What a stream holds across a wait on the peer is one small message.** E already does this on the streams of entries: `serve` drops the frame and the request, encodes the answer, drops it and writes the encoding (`write_raw_frame`). F does the same in the older kind's handlers, which still call `write_frame` and so hold the answer and its encoding through the write (`p2p.rs`: the push's answer, the sync stream's answers and its fetch answer, the peer sharing's answer). Before the read, nothing is allocated past the length (rule 2).

5. **A device of this version pushes at most `SMALL_PAGE_BYTES` in one push** (`room_to_push` in `device_entries.rs`, where it stops at `ENTRY_PAGE_MAX_BYTES` today). So a device never needs a large permit, at a relay of this version or of the version before.

6. **A relay's own fetch from an unlisted peer reads each answer as rule 2 reads a request.** A frame within a small message is read at once; a longer one is read only under a large permit (one for the stream at a time, rule 2), the stream waiting unread meanwhile. A fetch that has no permit within `STREAM_TIMEOUT_SECS` fails, and the peer is asked again as after any failed fetch (`next_ask`). The fetch asks as it does today: up to 100 headers a page, and the items of a page in one fetch.
   - **Why by length, and not one item a request:** an item's size is not on the wire before the item (`ItemHeader` carries none), so a request cannot be fitted to the sizes of what it asks. Asking for one item at a time, which a request fitted to the largest size would be, drains a backlog of small items about a hundred times slower (two round trips an item). Read by its length, a fetch of small items stays one message for up to 100 of them, and only a large answer waits for a permit.
   - **The channel list, read under a permit, chosen over a bound at the sender.** An honest sender lists every channel it holds (`channels_it_lists`): the bound `MAX_CHANNELS_ASKED_OF_A_PEER` is applied where the list is read, by an asker that does not list the sender by key. The sender cannot tell which kind of asker it answers, and telling it would change the wire. A relay that lists this one by key while this one does not list it back, and holds more than about 1,500 channels, sends a list over a small message; read under a permit, its first `MAX_CHANNELS_ASKED_OF_A_PEER` are kept as today, where read within a small message only it would fail every time.
   - **What it holds across its waits, with E:** a frame of a small message, or nothing beyond QUIC's window while it waits for a permit; the IDs it took from the page; and the channels kept (up to 1,024).
   - **No budget across connections is set for the relay's own fetches** (reason below).

7. **A listed relay is outside rules 2, 3 and 6.** Its frames are read at once whatever their size; it is given full pages; the relay's fetch from it reads whole messages. It is one or two connections, which the operator chose by key, and the passes between relays need full pages to keep pace. What it holds is counted as L (section 3). **A relay configured by address alone is an unlisted peer for F**, although the older kind treats it as the node's own (`own_relay` and `limited` in `p2p.rs`, matched by address): an address is not an identity, and whoever connects from it would otherwise be read without a bound. R1's relays list each other by key (the deployment files name the default relays, whose keys are compiled in), so this costs them nothing. The windows of a connection between relays listed by key are rule 12's.

**Considered, and not taken: one budget over every stream,** a semaphore taken before a frame is read and held until the answer is written, at most one for each connection (which the inbound loop already gives). A peer decides how long a stream lasts: up to about 20 s (section 1.2). So with p permits, h slow connections hold min(p, h) of them for up to 20 s each, and take them again as soon as they are let go. A device of this version waits for its answer for 10 s (`read_frame`), and then gives the request up; behind a queue of h such connections it waits about 20 × h / p seconds. With p = 16 and h = 16 that is 20 s: every honest request fails. A cap for each address or each /24 raises the number of addresses needed, and does not change the outcome: a peer with as many /24s as there are permits holds them all, and the bound of 200 connections admits ten /24s. Rules 1 to 5 reach the same bound on memory without a shared permit for any exchange of a device of this version.

**Considered, and not taken: a budget over the relay's own fetches.** A hostile peer can keep the relay's fetch from it going for as long as it likes (it answers every page with `has_more`, as the scale record's section 7.5 says), so a few peers would hold every permit of such a budget, and the relay would fetch from nobody else. Rule 6 bounds what each fetch holds across a wait to a small message, and puts its large answers under the permits of rule 2. There is one fetch for each peer at a time (`Fetching`), so their sum is bounded by the connections, and is in W.

**What is left shared:** the store's lock and the CPU. F does not bound them (section 6).

### 2.2 Part (b): QUIC's windows and streams, and the reassembler

8. **The receive windows: two small messages on a connection, and on a stream what leaves every stream within seven eighths of that.** `QUIC_RECEIVE_WINDOW` = 2 × `SMALL_MESSAGE_BYTES` (288 KiB), and `QUIC_STREAM_RECEIVE_WINDOW` = (`QUIC_RECEIVE_WINDOW` − `QUIC_RECEIVE_WINDOW` / 8) / `QUIC_MAX_BIDI_STREAMS` (32,256 bytes, 31.5 KiB), checked at compile time: the stream window times the streams is within seven eighths of the connection's. Reason: the largest thing a device of this version sends is one small message, and two on the connection let a second request arrive while the first is read, as two messages did. **Why a stream's window is not a small message** (section 8.3): a node reads the streams a peer opens one at a time, and at a stream window of a small message two streams queued behind the one being read could hold all the connection's credit, so that the stream being read, and the relay's own fetch on the same connection, waited out `STREAM_TIMEOUT_SECS`. With every stream a peer may open within seven eighths of the connection's window together, the streams queued can never take all of it, and a stream the node opened itself (the relay's own fetch, which is not among the peer's eight) always has the eighth left: quinn announces more credit once an eighth of the connection's window has been read back (`MAX_DATA`; `MAX_STREAM_DATA` at an eighth of a stream's), and the eighth left is exactly that. At an eighth of the window a stream (36 KiB), a peer that the relay dialled, which may open all eight of its streams (the dialler holds one for the handshake), could fill the whole window while the fetch, holding the large permit for the peer's subnet, waited for credit it could not be given (section 8.3). The connection's window, and so W, is unchanged. A message larger than a stream's window arrives a window at a time: a small message in five round trips. Its cost is in section 2.3.

9. **A peer may have 8 streams open on a connection, not 64.** `QUIC_MAX_BIDI_STREAMS` = 8, and `MAX_CONCURRENT_STREAMS` in `protocol.rs` follows it.
   - **Reason:** the inbound loop serves one stream at a time, so a stream beyond the first only waits; and each open stream may hold 32 KiB of quinn's reassembly beyond its data (section 1.3), so 64 streams floor that row at 2 MiB a connection and 8 at 256 KiB.
   - **What opens streams on one connection at once.** A device: one for its pass at each relay, one for a waking show, one for a hand-over ask, one for each read a command asks of it (a carry or a recovery; `p2p.rs` spawns those as they are asked), about four. A relay to a device: its own fetch, one at a time (`Fetching`). Between relays: a pass on (`pass_on`, one task for each listed relay, its messages in turn), a pull (`pull_from`, one at a time), a fetch of the older kind, the older kind's repush, and **the older kind's push retries, one stream for each item** (`p2p.rs`, the retry loop), which after a failed repush of up to `MAX_PUSHED_ITEMS` items would open them all at once.
   - **So the push retries are bounded.** A node runs at most `PUSH_RETRY_STREAMS_AT_ONCE` (4, half the streams) push retries to one peer at once; the others stay in the retry queue for its next round, and are not counted as an attempt (`PUSH_RETRY_MAX`) until they are tried. Without it, at 8 streams most of them would wait for a stream, time out after 10 s and use up their attempts.
   - **What waits that is not a millisecond:** the older kind's sync stream holds the connection's inbound loop for the whole of a fetch, many frames, as it does at 64; the streams behind it wait for it. An opening that waits for a stream waits at most `STREAM_TIMEOUT_SECS` (`open_bi`), and fails as it would on a connection lost. **Streams come back two at a time:** quinn tells a peer it may open more streams only once more than an eighth of the limit has closed (quinn-proto 0.11's `queue_max_stream_id`), so at 8 a stream that ends gives the peer nothing until a second does; and the end that dials holds one of its streams for the handshake for as long as the connection lasts (the accepting end never frees the half it wrote). So a device has 6 or 7 streams to its relay at times, where what it opens at once is about four; an opening that finds every stream in use waits for two to end.
   - **Between relays listed by key,** rule 12 keeps today's 64.
   - **Added on 23 December 2026: a connection whose streams hold nothing is closed.** A stream is counted before its first byte is read, and the count starts again at each byte that comes. At `MAX_EMPTY_STREAMS_IN_A_ROW` (8) in a row with none, the node closes the connection with `ERR_UNKNOWN_PROTOCOL`, on a relay and on a device alike. A relay listed by key may have 64 streams open (rule 12), so its count is 64 (`MAX_EMPTY_STREAMS_IN_A_ROW_LISTED`). **A stream that names no protocol that the node knows,** empty or begun with another byte, is counted as a request on the streams of entries, for the connection and for its address: it holds no request, and it costs a turn of the inbound loop as one does. So is a stream of a protocol that the node serves nothing on and that has no count of its own: a second handshake, a keep-alive, an announcement, and the two that carry no messages now. **Why 8:** a peer that gives up every stream it has open, while the node is slow to reach them, leaves 7 at most, because the handshake holds one. **Why a byte that the node does not know starts the count again:** a later version may open streams that this one lacks (network-protocol.md §3.3). **What it costs:** a peer over a line so bad that eight streams in a row lose their first byte for 10 s each connects again. So does one that resets eight in a row before the node reads them, their byte sent or not. Tested by `a_peer_whose_streams_hold_nothing_is_closed_and_costs_nothing_after` and `a_device_closes_a_relay_whose_streams_hold_nothing`, `a_listed_relay_may_leave_as_many_streams_empty_as_it_may_open` and `a_stream_that_names_no_protocol_counts_as_a_request` (`relay_entries_e2e.rs`).

10. **No node takes UDP datagrams in batches**.
    - **The rule:** the node's endpoint socket has `UDP_GRO` turned off **after** quinn has wrapped it. quinn-udp turns the option on when it wraps a socket (`UdpSocketState::new`), so turning it off before is undone. The endpoint keeps a clone of the socket (`try_clone`), made before it is handed to quinn, and turns the option off on it once the endpoint is made; `create_endpoint` moves from `Endpoint::server` to `Endpoint::new` with a socket of its own to do so. No fork of quinn is needed: `AsyncUdpSocket`, `max_receive_segments` and `Endpoint::new_with_abstract_socket` are public.
    - **A wrapper that tells quinn one segment** (`max_receive_segments` = 1) is optional: it shrinks quinn's receive buffer from 64 datagrams a slot to one, which saves about 2.9 MiB held once for the endpoint (measured by the review: 3,033 KiB, and 135 KiB with it). It is not what makes the node safe, and alone, with GRO still on, it would truncate the kernel's batches.
    - **Reason:** section 1.3. With GRO off, each stream frame pins its own datagram only (at most `max_udp_payload_size`, 1,472 bytes), which is what the assembler counts, and its bound holds as the rationale reads it: measured by the review, 2,262 KiB a connection on main's windows and 422 KiB on F's, against 82,467 and 5,067 with GRO on.
    - **Cost:** the kernel hands the socket one datagram for each entry of a `recvmmsg` (up to 32 a call) in place of a batch. Measured by the review in bulk on loopback: 733 MiB received for each second of CPU with GRO, 325 without, about 2.3 times the CPU for each byte received. At an honest relay's pace (2 MiB a minute for each connection) that is not measurable; under a flood it doubles a receive cost that section 6 already leaves unbounded.
    - **Not taken: lower stream counts alone.** With GRO on, F's 8 streams still measured 5,067 KiB a connection at 44 datagrams a batch.
    - **Its test by memory** is test 8.

11. **The send window: two small messages.** `QUIC_SEND_WINDOW` = 2 × `SMALL_MESSAGE_BYTES` (288 KiB). Reason: what a node writes to an unlisted peer is a small message (rule 3), so a window of two takes the answer whole and the next before the first is acknowledged, as two messages did. A large write (to a listed relay, or the older kind's fetch answer under a permit) goes a window at a time, waiting for acknowledgements, within the codec's 10 s. **Smaller than two messages is safe:** no honest write of a small message waits, and a large one waits only a round trip at a time (measured, section 2.3). One small message alone was considered: an answer could then wait for the acknowledgement of the one before it, a round trip, on every request of a pass; 144 KiB more a connection is the price of not waiting.

12. **A connection between relays listed by key keeps today's windows and streams.** Quinn has no setter for one connection's stream window once it is made, but each connection takes its transport settings when it is made, in both directions:
    - **Dialling** a relay configured by key: `Endpoint::connect_with`, with a client config of today's settings (`client_config_with` already takes a transport config): `QUIC_LISTED_STREAM_RECEIVE_WINDOW` (1 MiB), `QUIC_LISTED_RECEIVE_WINDOW` and `QUIC_LISTED_SEND_WINDOW` (2 MiB), `QUIC_LISTED_MAX_BIDI_STREAMS` (64). **The key that answers a dial is judged after the handshake is read** (`dial_answered`, as for any configured relay): a peer at the relay's configured address with another key holds a connection of these settings through the handshake, and is then closed ("not the relay"). That is bounded: the node chose the address, dials it once at a time, reads nothing on the connection but the handshake (at most 1 KiB, rule 15, within `HANDSHAKE_TIMEOUT_SECS`, 10 s), and serves no stream of it, so what such a peer can make it hold is at most `QUIC_LISTED_RECEIVE_WINDOW` unread for those 10 s.
    - **Accepting:** where the incoming address (`Incoming::remote_address`, which the node reads already) is an address of a relay configured by key, `Incoming::accept_with`, with a server config of the same settings. Once TLS completes, the connection is closed if the key in the peer's certificate is not that relay's key, before anything else is read on it.
    - **Why both:** `ConnectionManager::register` keeps one connection for each peer, and when two relays dial each other it keeps the lower key's; so one relay's pulls run on a connection it dialled and the other's on one it accepted.
    - **Amended on 23 December 2026: a dial is judged earlier.** Where each relay at the address was given a key, a node refuses any other key inside the TLS handshake (decision 2026-10-17 §1). A peer with another key then holds no connection of these settings at all.
    - **What it costs:** a peer that connects from that address with another key holds a connection of today's windows until its TLS completes and is closed, with nothing read; a listed relay whose connection comes from another address than the one configured gets F's windows at this end, and works at F's pace (section 2.3). **What crosses F's windows is bounded by the end that has them,** since a receive window bounds what the other end may send, and only the end that has the windows can see them (quinn shows neither end the other's settings). Take relay B behind a NAT, dialling relay A by key from an address A has not configured: B's end carries the listed settings, A's every peer's. When B pulls from A, A's full page crosses B's windows, as between any listed relays. When A pulls from B, A asks for `SMALL_WINDOWS_PULL_ENTRIES` (1) entry a page where its own end does not carry the listed settings (`ConnectionManager::carries_listed_settings`; `RelayLink::small_windows`), so the page is a small page at worst. A full page crossing A's windows would take about 6.0 s at 200 ms and fail the stream timeout past about 0.33 s. A relay serves every listed relay the full page it asks for. What a relay passes on goes a small page to a message (`to_pass_on`), since the pusher cannot see the other end's windows. The older kind's fetcher asks for fewer items after an answer it could not read (`SYNC_PAGE_STEPS`). That is chosen over a bound by the asker's settings, since a header carries no size to fit a request to, and the step it reaches is kept for the channel. **Its cost** falls on the relay behind the mismatch: it pulls one entry a page, ten a pass of a channel, where a full page holds up to 100 small entries or 13 of the largest size; the times are in section 2.3. What a listed relay's connection holds is L (section 3).

The windows and the stream count are transport settings, the same in every direction for every connection of every node (`transport_config`), but those of rule 12. Nothing on the wire changes: a peer of the version before is told the new limits by QUIC itself, and a page of 128 KiB is a page as any other. The one new code a peer can see is rule 2's. **What the version before meets besides,** a cost that falls on it alone:
- **`cordelia accept` on a device of the version before** reads one page from the start (`leave.rs`, `pair`: `after: 0`, one `EntryPull`). From a relay of this version that page is small; where an entry of the largest size is ahead of the typed key's hand-over in the pair channel, the older device does not find the hand-over, and accept fails as it does where none is there. The device being added runs this version, and then finds it (rule 3).
- **A relay of the version before** opens one stream for each item it retries (rule 9), with no bound. Against a relay of this version that it does not list by key, at 8 streams, most of those wait for a stream, time out after 10 s and use up their attempts; what is lost to the retries is fetched later by the older kind's fetch. Between R1's relays, which list each other by key, rule 12 keeps 64. Relays that are upgraded together do not meet it.

### 2.3 What each costs an honest peer, at a round trip of 200 ms

**Measured** (section 7): one connection, through a throwaway path that delays each datagram 100 ms each way in order, after 16 MiB had crossed it each way (so past slow start); loopback, no loss; the time from the first byte written to the last byte read.

| What crosses | Today | With F's windows at a small message a stream (rule 8 as first written; 31.5 KiB a stream is below) |
|---|---|---|
| 16 KiB, a push or a page | 0.20 s | 0.20 s |
| 128 KiB, a small page or push | 0.21 s | 0.22 s |
| 896 KiB, a full page (`ENTRY_PAGE_MAX_BYTES`) | 0.24 s | 1.43 s |
| 1 MiB, the largest message | 0.25 s | 1.63 s |
| 32 MiB in all, 8 MiB at a time, each way in turn | 10 s (about 3.3 MB/s) | 50 s (about 0.67 MB/s, 38 MiB a minute) |

What that means for each exchange:

- **A page, to a device of this version.** At most 128 KiB, one round trip, as a page of that size is today. A page holds one entry of the largest size, or several smaller ones: a channel with 1 MiB new takes 8 pages of small entries (1.6 s in round trips) or 16 of entries of the largest size (3.2 s), where today it takes 2. A device reads up to `RELAY_ENTRY_PULL_PAGES` (10) pages of a channel in a pass, between 0.6 and 1.25 MiB every 10 s, and a relay hands a connection at most 2 MiB a minute (`PUSH_BYTES_PER_PEER_PER_MINUTE`): what a device is handed is not slowed.
- **A push, from a device of this version.** At most 128 KiB, one round trip. A device sends a relay at most 1.5 MiB a minute (`OUTBOX_BYTES_PER_MINUTE`), so at least 12 pushes a minute (24 of entries of the largest size), up to 4.8 s of a minute in round trips. A carry of 4 MB is about 31 pushes of small entries, or about 61 of the largest, where it was 5; it takes the same time, which the pace sets.
- **A pull or a pass between relays listed by key.** As today: rule 12 keeps today's windows, so a full page takes 0.24 s, and a relay's pull of a channel (up to 10 full pages a pass) about 2.4 s. **Catching up after a restart,** by full pages: 1 GiB is about 1,170 pages of 896 KiB, about 4.7 minutes at 0.24 s a page (slice 4's harness, warmed with less, measured 0.41 s). With F's windows it would be about 117 minutes (about 6.0 s a page at 31.5 KiB a stream), and a pull of 10 full pages would take about 60 s, six times the 10 s between pulls, and fail the stream timeout past round trips of about 0.33 s: that is what rule 12 keeps away. The scale record's stage 190 asks under 1 MiB a minute between relays.
- **A device of the version before.** Its pushes of up to 896 KiB take about 6.0 s at 200 ms, 9.0 s at 300 ms and 12.0 s at 400 ms at 31.5 KiB a stream (rule 8; 1.43 s at 200 ms at a small message a stream), and a large permit (rule 2): they fail the stream timeout on every try past round trips of about 0.33 s, where before change F they took about one round trip; its pages from a relay of this version are small (it reads a page that says there is more, as any page, but at accept, end of section 2.2). Its own pace bounds it, as above.
- **The longest round trip that still works.** A small message arrives in one round trip, and works at any round trip under the 10 s timeout. A message of 1 MiB took 8 round trips; it arrives within 10 s at round trips under about 1.2 s (derived). Today it took about one round trip. (At a small message a stream; at 31.5 KiB, below.)

**With a stream's window of 31.5 KiB** (rule 8, section 8.3). Measured by slice 4 the same way (in-process endpoints of this build through a line that delays each datagram half the round trip each way, past slow start; the median of three; `what_each_exchange_takes_at_a_round_trip_of_200_ms` in `transport.rs`, ignored and run by hand), at three round trips. A device dials a relay configured by key with the settings of rule 12 (`dial_relay`, for every role; the default relays have their keys), so what a relay sends a device is not held by the stream window; what a device sends a relay is. The last column is the round trip past which the exchange (for a pass, one of its pages) takes longer than the 10 s of `STREAM_TIMEOUT_SECS`, derived from the times, which grow with the round trip.

| What crosses | 200 ms | 300 ms | 400 ms | Fails past |
|---|---|---|---|---|
| A device's push of 128 KiB to its relay | 1.15 s | 1.70 s | 2.25 s | about 1.7 s |
| A device's pass of 10 pages of 128 KiB, dialling by key | 3.64 s | 5.37 s | 7.20 s | about 5.5 s |
| The same pass, on every peer's windows (a relay configured by address alone) | 11.2 s | 16.7 s | 22.2 s | about 1.8 s |
| A device of the version before pushes 896 KiB | 6.03 s | 8.99 s | 12.0 s | about 0.33 s |
| An older kind's fetch answer of 1 MiB, between relays not listed by key | 6.85 s | 10.2 s | 13.6 s | about 0.29 s |
| A full page of 896 KiB between relays listed by key | 0.41 s | 0.61 s | 0.80 s | about 4.9 s |

At 200 ms, before change F: 0.21 s for the push, 3.23 s for a pass, 0.32 s for an answer of 1 MiB; at a small message a stream: 0.23 s, 3.35 s, 1.65 s.

- **A device of this version** is still held by its pace, not by the window: at most 1.5 MiB a minute pushed, about 12 pushes of 128 KiB, 14 s of each minute at 200 ms; and at most 2 MiB a minute handed, which a device dialling by key takes at the listed windows. A push of 128 KiB works at round trips under about 1.7 s.
- **What it costs:** a message larger than a stream's window takes about one round trip for each 31.5 KiB. A message of 1 MiB fails the stream timeout past round trips of about 0.3 s, where it was 1.2 s at a small message a stream: that falls on the pushes of a device of the version before (896 KiB, past about 0.33 s, on every try, so its outbox does not drain at that relay over such a link) and on the older kind's fetch answers between relays that are not listed by key (past about 0.29 s; the fetcher then asks for fewer items, `SYNC_PAGE_STEPS`). Between relays listed by key, rule 12 keeps today's windows.
- **Who meets each failure, and what to do.** A person whose device runs the version before, over a link of more than about 0.33 s, should upgrade the device: a device of this version pushes at most a small page, which works past round trips of about 1.7 s. An operator whose relays carry the older kind between them without listing each other by key should list them by key (each relay's key in the other's configuration), so that rule 12 gives them the listed windows.

**Where the two ends of a listed relay's connection disagree** (rule 12; the narrow check of slice 4's fix round, section 8.4). Relay B, behind a NAT, dials relay A by key from an address A has not configured: B's end has the listed windows, A's every peer's. Measured by the check in the same harness, the accepting end on every peer's windows and the dialler on the listed ones:

| What crosses | 200 ms | 300 ms | 400 ms | Fails the 10 s timeout past about |
|---|---|---|---|---|
| A full page, A to B (B pulls from A, across B's windows) | 0.92 s | 1.38 s | 1.84 s | 2.2 s |
| A small page of 128 KiB, the same way | 0.36 s | 0.52 s | 0.71 s | 5.7 s |
| A full page, B to A (A pulls from B, across A's windows) | 6.03 s | 8.97 s | 11.95 s | 0.33 s |

So B pulls full pages from A, and A asks B for one entry a page, at most 65,773 bytes on the wire; slice 4's run of these cases is in section 8.4. **Who meets it, and what to do:** the operator of a relay whose connection arrives from another address than the one its peers have configured (a NAT, an egress address that differs from the inbound one, or IPv4 against IPv6). That relay's peers pull from it one entry a page. A relay dials from the port it listens on, so where its NAT keeps the port (a static or one-to-one NAT), the operator should configure it at the relays it works with at the public address it dials from. Where the NAT changes the port, its peers pull from it one entry a page, which is slower and works.

### 2.4 The way in: before a connection is made

*Added on 23 December 2026.* The rules above bound what a connection holds. These bound what it takes to become one. A relay has 200 places, and a place taken by nobody is one that a device is turned away from.

13. **A node keeps nothing for a connection until its address has answered, and never turns a listed relay away for a count.** Anyone can send a first packet that says it comes from any address.
    - **What a node does with a first packet:** it answers with a QUIC Retry (RFC 9000 §8.1), one packet, and forgets it. The Retry holds a token. Whoever is at the address sends its first packet again with the token. Only then is the connection counted, for its address, its /24 and the node (`whose_address_answered`). So a first packet with nobody behind it takes no place and no line of the log, and nothing is kept for it once it is answered.
    - **Always, and not past a threshold.** A threshold saves the round trip in quiet times. It also makes the way in that an attack uses the one that nothing else tries, and it needs a count for each address.
    - **No token for a later connection.** QUIC can also hand a connected client a token for its next connection, and quinn hands two, good for two weeks. A node hands none (`ValidationTokenConfig::sent(0)`). Such a token says that an address answered once. It would let whoever was there for a minute take that address's places for two weeks, from anywhere.
    - **A relay listed by key is not held to the counts.** The link between relays carries removals. A connection from the address and port of a relay configured by key is let in when the node, the /24 or the address has its share. Rule 12 then asks its key, and closes a connection of any other. It is known by its address alone until then, so this is for one connection at a time from there. What a listed relay holds is L (section 3), apart from the 200, so the sum of section 3 stands.
    - **What it costs:** one round trip on each new connection: about 20 ms to a near relay, 200 ms to a far one. A device makes a connection when it or the relay starts, when it wakes and when its network changes. No command and no hook makes one: they ask the node, which has it already. The dial's own 10 s cover the round trip.
    - **The versions before:** nothing on the wire of Cordelia changes. A Retry is QUIC's own, and quinn's client has always answered one, that of alpha.23 to alpha.26 among them.
    - **What is left:** whoever holds real addresses in ten /24s can still take every place, and a listed relay that comes from another address than the one configured (a NAT, rule 12) is counted as anyone. The other relay dials it, and a dial is not held to these counts. An address that is refused for a time is refused for a listed relay too: a stranger at the relay's own address who goes over the limits again and again closes that way in for 15 minutes, and the other relay's dial is the way round it. Quinn keeps first packets until the node's loop takes them, up to 65,536 of them and 100 MiB of what follows them.
    - **The tests:** `a_first_packet_whose_address_never_answers_takes_no_place_at_a_relay` and `a_relay_listed_by_key_connects_where_its_address_has_its_share` (`relay_entries_e2e.rs`), `the_address_of_every_connection_is_asked_to_answer` (`connection.rs`), `a_listed_relay_is_let_in_past_the_counts_one_at_a_time` (`p2p.rs`).

14. **A place is held for at most 20 s before the peer has said its handshake.** QUIC's handshake has `STREAM_TIMEOUT_SECS` (10 s). Cordelia's has `HANDSHAKE_TIMEOUT_SECS` (10 s) after it, and the wait for its first stream is within that. A peer that finishes the first and does not begin the second is closed, and its place is free. A dial has the same bound (`outbound_on`).
    - **What it costs:** nothing to an honest peer. It opens the stream and writes its handshake at once.
    - **The test:** `an_accept_of_a_peer_that_opens_no_stream_times_out` (`connection.rs`).

15. **A handshake is one frame of at most 1 KiB, and nothing a peer wrote is logged or shown.** It is read before anything is known of the peer but its key, and what it holds is kept for as long as the connection lasts.
    - **The bound:** `MAX_HANDSHAKE_BYTES` (1,024). A longer frame is refused at its length, before it is read, at the end that accepts and at the end that dials (`read_handshake_frame`). A node says under 300 bytes. Alpha.24 to alpha.26 say the same bytes.
    - **The roles:** a node keeps those it knows (`personal`, `relay`, `bootnode` and `heads`) and lets any other go (`roles_known`). Nothing reads another.
    - **A peer's own words:** a role, the reason of a refusal, the reason of a close, a name in a certificate, a text where a number should be. The log and the status say a reason only where a node of some version gives it (`reason_known`, `what_ended`), and an error of a frame says where it is wrong and not what is there (`where_it_is_wrong`). How a handshake of QUIC's ended is logged at debug, since whoever answers from an address may end as many as it likes.
    - **What it costs:** a later version that says more than 1 KiB is refused as too large, and not by its version. The log of an operator who looks for a fault in another implementation says less: the code of a close, and not its reason.
    - **What is left:** nothing bounds how often one address may connect and go. Each time writes a few lines of the log, of a size that the peer does not choose, and the relay's containers rotate their logs.
    - **The tests:** `a_handshake_over_its_bound_is_refused_at_its_length`, `what_a_node_says_in_a_handshake_is_within_its_bound` and `a_peers_own_words_in_a_handshake_are_not_kept` (`handshake.rs`), `a_relays_log_holds_nothing_that_a_peer_wrote` (`relay_entries_e2e.rs`), `a_peers_own_words_as_it_closes_are_not_repeated` and `a_peers_own_words_before_its_handshake_are_not_repeated` (`connection.rs`), `an_error_of_a_frame_does_not_quote_it` (`codec.rs`), `a_certificate_that_names_no_key_is_refused_and_not_quoted` (`transport.rs`).

16. **A limit for an address counts where a peer is, and a network that gives a host many addresses counts as one.** QUIC lets a connection move to another address while it lasts.
    - **A connection that moves is closed.** It is counted under the address it was made from, read once. At each tick of its governor (10 s) a node closes every accepted connection whose peer it then sees at another address (`close_moved`). The device dials again, and is counted where it is. Until then what it asks is counted where it was.
    - **Another port is no move.** A NAT may give a connection another port at any time, and the connection goes on.
    - **An IPv6 address is counted by its /64** (`counted_under`), for every limit: connections, requests, bytes, new channels and the time an address is refused for. A network gives a host a /64 as a rule, and the host may take any address in it. The /48 has the bound of a subnet, as a /24 has. An IPv4 address is counted whole, also where a dual-stack socket shows it mapped into IPv6.
    - **What it costs:** a laptop or a phone that changes its network makes its connection again, within about 21 s, where it kept it before: up to 10 s to the relay's tick, up to 10 s to the device's own, and the dial. The relay is out of its reach for about 11 s of that. It then proves each of its channels again, and wakes as after any connection made again. One behind a NAT that changes a connection's public address while it lasts does so at each change, and its dials slow down where a connection lasts under 10 s. A home on IPv6 has 16 connections at a relay, as a home on IPv4 has. Where a provider puts several hosts in one /64, they share its limits, and a refusal.
    - **What is left:** in the seconds before the tick, a connection holds a place where its peer was. What a peer used up of an address's share stays used up for its minute, or its hour, after the peer has gone. A node sees where a peer's newest packet came from, and does not ask that address to answer again. So a peer that has left an address, and can send with that address forged, still looks to be there and keeps its place. And somebody who can watch a connection, and send copies of its packets from elsewhere, can have it closed: the device dials again.
    - **The tests:** `a_connection_whose_peer_moves_to_another_address_is_closed` (`connection.rs`), `a_connection_that_moves_is_closed_and_keeps_no_allowance_of_either_address` (`relay_entries_e2e.rs`), `an_ipv6_address_is_counted_by_its_64` (`rate_limit.rs`).

### 2.5 What a relay holds for a relay it works with

*Added on 23 December 2026.* The rules above bound what a connection holds of what the peer sends. This one bounds what a relay keeps of its own, to send it.

17. **One offer at a time goes to a relay, and what waits for the next is bounded. What is not offered is pulled.** A relay passes on what it takes to each relay that it works with, every 5 s. The other end sets how fast an offer goes, since each message waits for its answer.
    - **One offer of entries at a time** is on its way to each relay (`Offer`). What this relay takes meanwhile is not kept for that relay. Every other relay is offered it as before.
    - **What waits for the next offer** is at most `RELAY_OFFER_MAX_BYTES` (2 MiB), however much is taken in the 5 s. So an offer holds no more either. What is taken beyond it is not passed on.
    - **What is not passed on is pulled.** The other relay asks every 10 s which channels this one holds, and how far each goes, and pulls what comes after its place there (`pull_from`). An entry that was written again meanwhile has a new place, at the end, and is handed once, as it is then. No offer is needed for that, and none moves a place.
    - **Heads have an offer of their own,** one at a time too, and at most a page (decision 2026-10-24 (removal), rule 17). So a head goes at the next offer, whatever else is on its way to that relay, and no head waits behind other entries.
    - **A device asks alone too.** Beside its turn at each relay, a whole pass asks for hand-overs, for shares and for ML-KEM keys. One asking of each kind runs at a time (`asks_alone`), as one turn does. So a relay that answers slowly has a device hold one page of each, however many passes begin meanwhile. A key that a person types meanwhile is asked for once the asking that runs has ended. An asking for shares reads each relay for 30 s at most (decision 2026-10-10 §3.3).
    - **What it costs:** an entry that is not passed on reaches the other relay at its next pull, some 10 s later and not some 5, and 10 pages of a channel in each pull. That is so for a relay that answers slowly, and where this one takes more than 2 MiB in 5 s.
    - **What a relay then holds for the relays it works with:** the 2 MiB that wait, and for each relay an offer of entries (2 MiB), an offer of heads (0.9 MiB), a message of each on its way, and one page that it pulls (1 MiB, and its entries). That is about 6 MiB for each relay, so about 14 MiB for two.
    - **The tests** (`relay_entries.rs`): `a_relay_is_offered_nothing_more_while_an_offer_is_on_its_way_and_pulls_the_rest`, `what_waits_for_an_offer_is_bounded`, and `a_relay_that_does_not_answer_is_sent_one_message` (over QUIC). For a device: `a_relay_that_answers_nothing_is_asked_one_thing_of_each_kind_at_a_time` (`device_entries_e2e.rs`).

## 3. W again, with E and F

| Row | With E (KiB) | With E and F (KiB) | Why |
|---|---|---|---|
| Receive windows | 2,048 | 288 | Rule 8 |
| Quinn's reassembly beyond them | 5,120 with GRO off; about 80 MiB with it on (section 1.3) | 688 | Rules 9 and 10: on each of 8 streams, max(32 KiB, 1.5 × its data); at most 8 × 32 + 1.5 × 288 (read). The review measured 422 KiB for its pattern. Since rule 8 gives each stream 31.5 KiB (32,256 bytes), a stream holds at most that of data, so the bound is 8 × max(32, 1.5 × 31.5) = 378 KiB (derived). The record keeps 688 as its count, a margin of 310 KiB a connection. Test 8 measured 330 to 711 KiB at 31.5 KiB a stream, with the receive windows in the figure |
| Send window | 2,048 | 288 | Rule 11 |
| Datagrams | 0 | 0 | Off (change C) |
| The stream being served, across a wait on the peer | 2,048 | 144 | Rules 2 and 4: the frame being read, or the answer's encoding being written, one small message; E does it on the streams of entries, F in the older kind's handlers |
| The relay's own fetch | 1,144 | 274 | Rule 6: a frame of a small message (144), the IDs taken (about 10), the channels kept (about 120) |
| The connection's own state | 64 | 64 | Allowance; measured 41 to 75 KiB at rest, the relay's tables at rest included |
| The relay's tables for the peer | 300 | 300 | Unchanged |
| **W** | **12,772 (12.5 MiB)** | **2,046 (about 2.0 MiB)** | |

**What is held once, and not for each connection** (derived):

- **K** = 64 MiB, the scale record's.
- **P** = 6 MiB for each core the relay may use: the rationale's frame, decode, answer and encoding of one stream at once, which a worker's synchronous part holds while it runs, and a relay runs a worker for each core. `compose.yml` sets no `cpus` and uses the host's network, so in its container the relay has a worker for each core of the host.
- **G** = 16.25 MiB: four large permits (rule 2).
- **L** = 30.5 MiB: up to two connections to relays listed by key (two relays that list each other may hold one or two), each about 15.3 MiB (15,622 KiB): today's windows and reassembly by rule 12 (2,048 + 5,120 + 2,048), a stream served at full size across a wait (2 MiB), the relay's fetch from it at full size (a frame of 1 MiB, and its channel list of up to `MAX_LISTED_CHANNEL_IDS` IDs, about 2.9 MiB as strings), and its state and tables. The relay's own streams to a listed relay (its passes, pulls and the older kind's pushes) are left out, as the scale record leaves them out. (With E alone there is no L apart: a listed relay's connection is one of the connections, at W.)

So K + G + L = 110.75 MiB, and with P, **110.75 + 6 × cores** MiB: 116.75 on one core, 134.75 on four, 206.75 on sixteen.

**N, and whether the aim is met** (derived; the scale record's S and its rounding down):

| Host | Memory for the relay | Cores | N at worst with E alone | N at worst with E and F | 200 connections at worst take |
|---|---|---|---|---|---|
| A container of 1 GiB (as decided for R1) | 1,024 MiB | 1 | 76 | **454** | 516 MiB |
| The same | 1,024 MiB | 4 | 75 | **445** | 534 MiB |
| The same | 1,024 MiB | 16 | 69 | **409** | 606 MiB |
| A container of 512 MiB (`compose.yml` on main) | 512 MiB | 1, 2, 3, 4 | 35, 34, 34, 33 | **197, 194, 191, 188** | over its memory |
| The README's host, with no container (1 GB) | 768 MiB | 1 | 55 | **325** | 516 MiB |
| The machine of `fly.relay1.toml` (256 MB) | 224 MiB | 1 (shared) | 12 | **53** | over its memory |

**The aim is met:** with E and F, a relay in a container of 1 GiB holds its whole bound of 200 connections, every one behaving as badly as it can, at 516 MiB on one core and 606 MiB on a host of sixteen, on three conditions:

1. **Rule 10 is in.** Without it, W grows with the batch a peer sends (section 1.3): at the review's 44 datagrams a batch it is about 6.5 MiB (4.6 MiB more), and a container of 1 GiB holds about 140 on one core; at 64 a batch, fewer.
2. **The allowances hold.** K, P, the connection's state and L are allowances. Section 5's measurement checks the sum on a whole relay process; what is left of the container (508 MiB on one core, 418 on sixteen) is the margin for them being wrong.
3. **Honest devices are served.** Every exchange of a device of this version is within a small message and needs no shared permit, so no slow peer holds it up through memory (rules 1 to 5). What a flood within the rate limits does to the store's lock and the CPU is not bounded by F (section 6).

The container of 512 MiB does not hold the bound of 200 at worst on any host, once L is counted at today's windows (197 on one core). The decision gives R1's relays 1 GiB. The repository's `compose.yml` keeps 512 MiB, as its operator decided (section 4.2), and its guide says how to give a container 1 GiB. Giving the container `cpus: 1` (the scale record's change B, after R1) would hold P to 6 MiB on any host.

### 3.1 Corrected: what the pieces of a stream take

*Added on 23 December 2026.* Section 1.3 read quinn's bound on what a stream's buffers waste. It left out what quinn keeps for each piece of a stream that has gaps: a record of 56 bytes, in a list that may have room for twice as many, and the piece's own buffer until pieces are joined. Quinn-proto 0.11.14 put no bound on the number of pieces (RUSTSEC-2026-0185). Quinn-proto 0.11.19 (alpha.27) joins them past 2,048 on a stream, and closes the connection where more than 1,024 are left.

**Measured** with a counting allocator, over quinn-proto 0.11.19's own `assembler.rs`, throwaway, not committed. The most that one stream held, its data included: 299 KiB for a stream's window of 31.5 KiB, and 281 KiB for the handshake's own stream (`CRYPTO`), 16 KiB.

**The row, from alpha.27:** 268 KiB beyond the data, on each of ten streams: the 8 that a peer may open, the relay's own fetch, and the handshake's. That is 2,680 KiB where the table above says 688.

- **W is 4,038 KiB, about 3.9 MiB.**
- **L is 65.1 MiB** for two connections to relays listed by key: 32.5 MiB each, with 66 streams at 268 KiB. So what is held once is 145.35 + 6 × cores MiB.
- **N at worst,** and what the bound of 200 takes:

  | Host | Cores | N at worst | 200 connections at worst take |
  |---|---|---|---|
  | A container of 1 GiB | 1 | 221 | 940 MiB |
  | The same | 4 | 216 | 958 MiB |
  | The same | 16 | 198 | 1,030 MiB |
  | A container of 512 MiB | 1 and 4 | 91 and 86 | over its memory |
  | The README's host, with no container | 1 | 156 | over its memory |
  | The machine of `fly.relay1.toml` | 1 (shared) | 18 | over its memory |

**The aim is met from alpha.27** in a container of 1 GiB on a host of up to 14 cores, with less to spare than the table above says. The tests of section 5 load whole windows and small writes, and not a stream with gaps, so they did not show it. Quinn's own tests hold the bound on the pieces.

## 4. What changes

### 4.1 In `protocol.rs`, for the rationale

| Constant | Value | Reason |
|---|---|---|
| `SMALL_PAGE_BYTES` (new) | 131,072 | Chosen: the least power of two that holds an entry of the largest size (`MAX_ENTRY_WIRE_BYTES`, 65,773) and others. The most of entries in a page for an unlisted peer and in a device's push. A compile-time check that it holds `MAX_ENTRY_WIRE_BYTES` |
| `SMALL_MESSAGE_BYTES` (new) | 147,456 | Derived: `SMALL_PAGE_BYTES` and 16 KiB for what is around the entries. Checks at compile time that `MAX_ENTRY_WIRE_BYTES` (what a hand-over is on the wire), `SHOW_ANSWER_ROOM_BYTES`, `CHANGE_ENTRY_BYTES` and its wire overhead are within it |
| `LARGE_MESSAGES_AT_ONCE` (new) | 4 | Chosen: rule 2. At most one for each subnet |
| `ERR_LARGE_MESSAGE_LATER` (new) | 0x05 | Rule 2: a large message the node could not take within `STREAM_TIMEOUT_SECS`, to be sent again |
| `PUSH_RETRY_STREAMS_AT_ONCE` (new) | 4 | Derived: half of `QUIC_MAX_BIDI_STREAMS` (rule 9) |
| `QUIC_STREAM_RECEIVE_WINDOW` | 32,256 (was 1,048,576) | Derived: (`QUIC_RECEIVE_WINDOW` − `QUIC_RECEIVE_WINDOW` / 8) / `QUIC_MAX_BIDI_STREAMS`, so that every stream a peer may open fits seven eighths of the connection's window and a stream the node opened has the eighth that quinn waits for (rule 8, section 8.3); checked at compile time |
| `QUIC_RECEIVE_WINDOW` | 294,912 (was 2,097,152) | Derived: two small messages (rule 8) |
| `QUIC_SEND_WINDOW` | 294,912 (was 2,097,152) | Derived: two small messages (rule 11) |
| `QUIC_MAX_BIDI_STREAMS`, `MAX_CONCURRENT_STREAMS` | 8 (was 64) | Chosen: rule 9 |
| `QUIC_LISTED_STREAM_RECEIVE_WINDOW`, `QUIC_LISTED_RECEIVE_WINDOW`, `QUIC_LISTED_SEND_WINDOW` (new) | 1,048,576; 2,097,152; 2,097,152 | Derived: today's values, one and two of `MAX_MESSAGE_BYTES`, for a connection between relays listed by key (rule 12) |
| `QUIC_LISTED_MAX_BIDI_STREAMS` (new) | 64 | Today's value, for the same (rule 12) |

No new timeout: rule 2's wait and rule 6's are `STREAM_TIMEOUT_SECS`.

The rationale changes with them: §1's sections on the receive windows, the send window and the streams; its table "What one connection can make a node hold", which becomes section 3's W with its rows, the reassembly with GRO measured, and the list of what it leaves out (the large permits, the listed relays, the synchronous part for each core, quinn's queue to each connection); and a new section for the small message and the large permits, with section 2.3's costs. Its sentence "with 200 connections a relay holds at most 400MB unread" becomes 56 MiB. `CLAUDE.md`'s table of parameters follows the constants.

### 4.2 In the code, in plain terms

- **`cordelia-network`, `transport.rs`:** the new values; a client and a server config of today's settings for relays listed by key (rule 12); and GRO off on the endpoint's socket (rule 10), in `create_endpoint` and `create_client_endpoint`.
- **`cordelia-network`, `connection.rs`, and `p2p.rs`'s dial and accept:** `connect_with` for a relay configured by key; `accept_with` where the incoming address is one, and the close after TLS where the key is not its key (rule 12).
- **`cordelia-network`, `codec.rs`:** a read of a frame's length apart from its payload, so that a caller can decide between them.
- **`cordelia-node`, `p2p.rs`:** the large permits, one semaphore and its subnets made at start and handed to the inbound loop (`handle_peer_streams`) and to `fetch_from`; the reads of `read_push`, `handle_inbound_sync` (each frame of its loop, and its fetch answer) and the other handlers by rule 2; their writes by rule 4 (encode, drop, `write_raw_frame`); `fetch_from` by rule 6; the push retries by rule 9.
- **`cordelia-node`, `relay_entries.rs`:** `serve` by rule 2 (rule 4 is E's there); pages for an unlisted peer within `SMALL_PAGE_BYTES` (rule 3): `cordelia-storage`'s `relay::pull` takes the most bytes as an argument, which `serve` gives by its peer. What a relay passes on to a listed relay (`to_pass_on`) goes a small page to a message (rule 12), and a relay asks a listed relay for `SMALL_WINDOWS_PULL_ENTRIES` entries a page where its own end of their connection does not carry the listed settings (`pull_channel`, by `RelayLink::small_windows`).
- **`cordelia-node`, `device_entries.rs` and `device_entries/leave.rs`:** `room_to_push` stops at `SMALL_PAGE_BYTES` (rule 5); the pair read at accept reads on (rule 3).
- **`deploy/relay/compose.yml`:** keeps `mem_limit: 512m`. The relays' operator decided this: the host the guide names has 1 GB, and a container of 1 GiB would leave it nothing. The guide (`deploy/relay/README.md`) says that a container of 512 MiB holds 197 connections at worst on one core and 188 on four, below the bound of 200. It says that one of 1 GiB holds the bound of 200, and how to give it 1 GiB with an override file, on a host with memory beside it. R1's relays run in containers of 1 GiB, as decided.

### 4.3 In other records

In the scale record, by sentence:

- **§0, item 1:** "Even with them, a connection can make a relay hold about 18.5 MiB at worst (section 2.5)." gains: "With the kernel's receive offload on, as every released version has it, more, growing with the batch a peer sends: about 80 MiB at 44 datagrams a batch (the record of memory across connections §1.3); with changes E and F, in alpha.16, about 2.0 MiB."
- **§0, item 2, and the known limit's paragraph:** "Against a hostile peer, the bound is far above what the deployed files hold." and the figures after it are said for the build before E and F, and followed by: "With E and F, the container of 1 GiB that R1's relays are given holds 454 at worst on one core and 409 on sixteen, so the bound of 200 is within it; the container of 512 MiB holds 197 on one core and 188 on four, the README's host without a container 325, and Fly's machine of 256 MB 53."
- **§0, "So a peer that opens about 27 connections …":** said for the build before E and F, and with GRO off; with GRO on, about 6 such connections. With E and F, no number of connections within the bound takes the container of 1 GiB to its limit by memory. The account of `restart: always` stays, for Fly's machine and for what F does not bound (the lock and the CPU).
- **§0, "That is a known limit of R1, accepted …":** "Change B, after R1, sets the bound from the host; change E (section 7.7) lowers W" becomes: "The fix for GRO ships first; changes E and F, in alpha.16, lower W to about 2.0 MiB; change B, after R1, sets the bound from the host."
- **§2.5, the table:** a column for E and F, or a line under it that points to section 3 here; and the reassembly row says it holds with GRO off. **The peak of a decode, and the workers:** P is 6 MiB a worker with E (not 3), one worker for each core. **"A change that lowers W, not counted here"** becomes "Changes E and F, in alpha.16, counted in the record of memory across connections". **"Not taken: a smaller receive window"** becomes "Taken by change F (two small messages), with its cost". **Change B's figures** (the default of 24, the cap of 384, the sweep that settles at 16, the 10.5 GiB for 500 devices) are derived again from W = 2.0 MiB when B is built.
- **§7.7:** "Proposed, before or after R1 as the person decides … The figures of section 2.5 do not count on it." becomes "Merged (cordelia-node #194), in alpha.16, before R1, with change F." Its "What it lowers" says what #194 does, the encoding written and the answer dropped before the write in `serve` among it; F does the same in the older kind's handlers.
- **§13:** the row of change E reads "Merged (#194); in alpha.16, with change F, before R1".

`docs/specs/network-protocol.md` §2.1 lists the new windows and stream count, and those between relays listed by key, and §9 the new code. `docs/specs/configuration.md` is not changed: none of these is a setting.

### 4.4 What a personal node and a bootnode get

The same transport settings (rules 8 to 11) on every connection but those between relays listed by key (rule 12), since `transport_config` is every node's, and GRO off on their sockets. A device's pages from a relay of the version before (up to 896 KiB) arrive a window at a time; a device dials its relays configured by key with the listed settings (rule 12), at which a full page takes about 0.41 s at 200 ms; a device on every peer's windows (a relay configured by address alone) takes about 6 s at 200 ms for one, which fails the codec's 10 s past round trips of about 0.33 s. Rule 5 and the pair read of rule 3 are a device's own. Rules 2 and 4 apply wherever a node serves streams a peer opens: a personal node with `listen = true`, `trusted_peers` or swarm children, and a bootnode (whose `PeerSharing` answers are small). A personal node's listed relays are those it is set up with by key. A personal node's own pass is not changed: it sends small messages already.

## 5. The tests

Each rule has a test that fails on an assertion when the rule is taken out.

1. **Rule 1:** compile-time checks of section 4.1; a test that each message a device of this version builds (a full push, a whole show, a hand-over as it is padded, a show's answer with an entry of the largest size) encodes within `SMALL_MESSAGE_BYTES`.
2. **Rule 2:** in `p2p.rs`'s tests of the inbound loop, over in-process QUIC:
   - With the four permits held (from four subnets), an unlisted peer's frame of 1 MiB is not read: the peer's `write_all` has taken no more than the stream's window after 2 s, and the relay's counting allocator shows no allocation of the frame; after `STREAM_TIMEOUT_SECS` the stream is reset with `ERR_LARGE_MESSAGE_LATER` and the peer's rates show no breach. With a permit let go, the same frame is read and answered.
   - A second peer of a subnet that holds a permit waits behind it while a peer of another subnet is served.
   - A stream holds at most one permit: the older kind's sync stream that reads a large frame and then writes a large fetch answer holds one throughout.
   - A listed relay's frame of 1 MiB is read with all four held (rule 7); a relay configured by address alone is not (it waits).
   - A stream that fails while it holds a permit gives it back (five such streams fail in turn, and then four permits can be taken).
3. **Rule 3:** a channel holding 13 entries of the largest size: a page to an unlisted connection holds at most `SMALL_PAGE_BYTES` of entries and at least one, and says there is more; to a listed relay, up to `ENTRY_PAGE_MAX_BYTES`. The older kind's fetch answer over `SMALL_PAGE_BYTES` waits for a permit, as in test 2. **The pair read:** a pair channel at a stand-in relay holding an entry of the largest size from another author ahead of the typed key's hand-over: `cordelia accept` finds the hand-over (it fails on the assertion where the read takes one page).
4. **Rule 4:** with E's counting allocator, an answer of the older kind's sync stream to a peer that grants no credit: while the write waits, the stream holds no more than the encoded answer (no frame, no request, no answer). E's own test covers `serve`.
5. **Rule 5:** a device with 2 MiB waiting pushes no message over `SMALL_MESSAGE_BYTES` (a stand-in relay records the frame lengths).
6. **Rule 6:** a stand-in peer answers a relay's channel list with a frame of `SMALL_MESSAGE_BYTES` + 1: with the permits held, the fetch waits and then fails after `STREAM_TIMEOUT_SECS` with nothing of that size allocated; with a permit free, the list is read and its first `MAX_CHANNELS_ASKED_OF_A_PEER` are kept. A page of 100 small headers is fetched in one request of 100 IDs.
7. **Rules 8, 9 and 11:** the values, read from the configs as `the_send_window_is_two_messages_at_both_ends` reads them; and behaviour over in-process QUIC: a peer that writes on 9 streams finds the 9th open waiting; a peer that does not have its data read can write no more than `QUIC_RECEIVE_WINDOW` over its streams. The send window's test of #187 runs at the new value. **The push retries:** a failed repush of 100 items to a peer opens no more than `PUSH_RETRY_STREAMS_AT_ONCE` streams at once, and every item is tried `PUSH_RETRY_MAX` times at most and at least once.
8. **Rule 10, by memory, on loopback**:
   - **The client** is a quinn client whose socket is wrapped in an `AsyncUdpSocket` that gathers quinn's transmits to one destination into GSO sends of at least 40 datagrams of one size (it holds them until 40 are gathered, or a few milliseconds have passed), as the review's client did. Stock quinn sends at most 10 a batch (`MAX_TRANSMIT_SEGMENTS`), which the narrow check found too few to tell GRO on from off. It sends bulk on one stream the node reads, and one-byte writes on every other stream it may open, which the node does not read.
   - **The node** runs its endpoint on a current-thread runtime of its own, on a thread of its own; the client runs on another. E's counting allocator (`counting.rs`) counts each thread apart, and only the node's thread is read: the peak of its live heap over its level once the connection is open.
   - **The threshold comes from a measured gap.** The slice measures the pattern with rule 10 and without it, at five pacings each, on the windows in force, and sets the threshold between the most with it and the least without it, where the least without is at least twice the most with (the review measured 422 against 5,067 KiB on F's windows, and 2,262 against 82,467 on main's). Where there is no such gap, the test is not merged. The test asserts the node's heap stays under the threshold; taken out, rule 10's loss puts it over.
   - Beside it, `getsockopt(SOL_UDP, UDP_GRO)` on the endpoint's socket returns 0, as #195's own test reads it.
9. **The tests that rest on the old values:** `test_quic_max_bidi_streams_network_protocol_2_1` in `protocol.rs` (asserts 64), `a_connection_holds_at_most_64_streams_open` in `transport.rs` (its name and comment), and the send window's assertions in `protocol.rs` (2,097,152) follow the constants, or move to the listed constants of rule 12. `a_request_is_not_written_once_the_entry_it_was_built_under_is_kept_no_more` (`device_entries_e2e.rs`) holds every stream a connection may have through the constant, and needs no change.
10. **Rule 12:** over in-process QUIC, with a relay configured by key at a loopback address: a connection dialled to it, and one accepted from its address with its key, each take 1 MiB unread on a stream and 64 streams; one accepted from another address takes `QUIC_STREAM_RECEIVE_WINDOW` (31.5 KiB) and 8; one accepted from its address with another key is closed after TLS, with no stream accepted on it. Each fails on its assertion where `connect_with`, `accept_with` or the close is taken out.

**The measurement: a relay's memory under hostile connections.** **This change does not build it.** Each bound it rests on is held by the slices' own tests, each of which fails on its assertion where its rule is taken out:

- **The windows and the stream count:** `a_connection_buffers_at_most_two_unread_messages`, `a_connection_holds_at_most_8_streams_open` and `the_windows_and_streams_are_set_from_a_small_message` (`transport.rs`); `a_relay_listed_by_key_keeps_todays_windows_and_streams` and `a_fetch_and_large_pushes_on_one_connection_do_not_wait_on_each_other` (`p2p.rs`).
- **The send window:** `the_send_window_is_two_messages_at_both_ends`, `a_peer_that_stops_acknowledging_is_held_to_the_send_window` and `a_message_that_meets_the_send_window_fails_after_the_stream_timeout` (`transport.rs`).
- **The large permits:** `large_permits_are_bounded_and_given_back`, `a_large_permit_is_one_for_each_subnet`, `a_large_frame_from_an_unlisted_peer_is_not_read_without_a_permit`, `a_large_frame_with_no_permit_is_refused_later_and_counts_no_breach`, `a_permit_a_failed_stream_held_is_given_back` and `the_inbound_loop_takes_permits_and_exempts_only_listed_relays` (`p2p.rs`); `a_large_frame_on_an_entry_stream_is_read_only_under_a_permit` (`relay_entries.rs`).
- **What a stream holds across a wait,** by E's counting allocator: `an_older_kind_sync_answer_is_not_held_through_its_write` and `a_peer_share_answer_is_not_held_through_its_write` (`p2p.rs`); `a_request_is_not_held_while_its_answer_is_written` (`relay_entries.rs`).
- **Receive batching, by memory (test 8):** `a_peer_cannot_make_a_node_hold_its_batches_of_datagrams` (`receive_batching.rs`), which holds one connection under 1,200 KiB, where at 31.5 KiB a stream GRO off measured 330 to 711 KiB and GRO on 1,828 to 3,022 KiB; and `a_nodes_socket_takes_no_batches_of_datagrams` (`transport.rs`), which reads the socket option.
- **The relay's own fetch:** `a_fetch_reads_an_answer_within_a_small_message_with_every_permit_held`, `a_long_answer_waits_unread_for_a_permit_and_the_fetch_fails_without_one`, `a_long_page_waits_unread_for_a_permit_and_the_fetch_fails_without_one`, `a_long_fetch_answer_waits_unread_for_a_permit_and_the_fetch_fails_without_one` and `a_relay_listed_by_key_has_its_long_list_read_with_every_permit_held` (`p2p.rs`).

So W's rows are held one by one; their sum on a whole relay process, K and the connection's state among them, is what the measurement checks. It is defined here for when it is built: `crates/cordelia-node/tests/hostile_memory_e2e.rs`, ignored by default. It runs a **release build** of the relay, on a **Linux host**, and not CI's debug build: a debug build's heap and pace are not what a relay deploys, and the clients' GSO sends and the kernel's receive batching are Linux's. No root: everything is on loopback, from addresses of 127.0.0.0/8.

- **A relay process** of this build, **pinned to one core** (started under `taskset -c 0`, so that it runs one worker and P is 6 MiB), with two devices of one person of this version connected first, each mapping one name.
- **198 hostile connections**, so that the relay holds its bound of 200, from in-process quinn clients **on 40 addresses in ten /24s, five connections to an address and twenty to a /24**, their sockets wrapped as test 8's client's (GSO sends of at least 40 datagrams), each doing all of these, on every stream it may open, for ten minutes:
  - frames of a small message, sent but their last byte, again as each stream times out;
  - from four of the /24s, frames of 1 MiB the same way, so that they hold every large permit;
  - bulk on a stream the relay reads and one-byte writes on its other streams, a write at a time, so that the reassembler holds many small slices in the client's GSO batches;
  - pulls of pages of a channel of its own that it filled (within `NEW_ENTRY_CHANNELS_PER_ADDRESS_PER_HOUR` and the push allowance), with its own stream credit set to one byte (its `stream_receive_window`), so that the relay's writes wait on its credit;
  - answers to the relay's own fetch, with frames of a small message, trickled, and every page saying there is more;
  - every count kept under half of its limit, so that nothing is cut off for a breach.
- **Read:** the relay's `VmHWM` and `VmRSS` from `/proc`, once a second; its connections open at the end (198 hostile and the two devices).
- **The bar:** `VmHWM` at most 512 MiB, half the container of R1. The test's relay lists no relay, so L is not in it: K + P + G + 200 × W is 486 MiB on one core, and the bar leaves 26 MiB beyond the arithmetic; the other half of the container is the margin of section 3, condition 2; all 200 connections open at the end; and, through the flood, every edit written in one device's folder is in the other's within 25 s, the scale record's bar 2 at p95, and within 120 s at most.
- **Run once with rule 10 taken out, and reported:** it is expected to go over the bar. The clients' one-byte writes ride in batches of at least 40 datagrams, which a socket with GRO on takes whole (section 1.3): at the review's figure for 44 a batch, about 4.6 MiB more a connection, some 900 MiB over the 198. It is the measurement's own check that it loads the reassembler.

## 6. What it does not do, and what is left as a known limit of R1

- **The store's lock and the CPU under a flood within the rate limits.** 199 connections, each at its count (`ENTRY_REQUESTS_PER_PEER_PER_MINUTE`, 3,000), ask a relay about 10,000 requests a second, and rule 10 makes each byte received cost about 2.3 times the CPU. F bounds what they make it hold, not the time they take. Whether honest devices keep bar 2 under that is not known; section 5's measurement keeps its hostile peers under half of every count, and reports the devices' latency. A known limit of R1.
- **Quinn's queue from the endpoint to each connection** (quinn 0.11.9 `endpoint.rs`, `ConnectionSet`: an unbounded channel for each connection) is not in W. Datagrams wait there before the connection's task reads them and flow control applies; where a connection's task is starved for CPU while the endpoint's runs, it grows with what the peer sends. The kernel's socket buffer drops what the endpoint does not read, and the endpoint's reads are limited in time for each turn (`recv_limiter`), but nothing bounds the queue for one connection. Read, not measured; left out, and a known limit of R1, with the CPU above.
- **Devices of the version before, under attack.** Five or six /24s keep every large permit held, and inside one /24 two hostile connections keep its one permit from the devices of the version before behind it, at no cost (rule 2). Those devices' large pushes then wait, are refused and are sent again, and their outbox does not drain at that relay while it lasts. When the older kind and the versions before are gone, a node can refuse a frame over a small message from an unlisted peer outright, and the large permits go.
- **What else the version before meets** (end of section 2.2): `cordelia accept` on an older device can miss a hand-over that is not on the first small page; a relay of the version before retries one stream for each item against 8 streams where the relays do not list each other by key. Both go once the device or the relay runs this version.
- **What the relay's own streams to a listed relay hold** is bounded (rule 17): about 14 MiB for two relays. Section 3's sum leaves it out. With it, L in section 3.1 is 14 MiB more, and N at worst is about 4 lower in each row there.
- **GRO from a remote peer.** Measured on loopback and on veth by the review; whether a real network card coalesces a remote sender's datagrams is not confirmed (section 1.3). Rule 10 is needed either way.
- **The allocator.** The measurements here ran this build's glibc binary; the deployed relay is the release's static musl binary, whose allocator may hold more. The margin of section 3 covers it, and the bar is not run on musl.
- **Fly's machine of 256 MB** holds 53 at worst (section 3: (224 − 116.75) / 2.0, with L for two connections to the relay it lists; 61 counted L for one). The scale record's change B (after R1) gives `fly.relay1.toml` 1 GB; until then it is a known limit, as is every host smaller than the container.
- **Nothing sheds a connection that stays alive,** and the bound of 200 is not read from the configuration: both are the scale record's, unchanged.

## 7. What was measured, and what was read

All throwaway, not committed, on a machine of 4 vCPU and 15 GiB, from the release build of main's code (5c633f9), glibc.

**One: a relay process, and hostile connections.** A relay started by the real-process harness (`tests/common`), and connections from in-process clients made with `outbound_connect`, each bound to an address of 127.40.0.0/16 (five to an address, twenty to a /24). Each hostile connection opened every stream it could and wrote on each the protocol byte of a pull, a length, and the frame but its last byte, and then waited; so the relay read one frame at a time and timed it out after 10 s, while the others sat unread in QUIC. `VmRSS` from `/proc`, once a second for 45 to 60 s. The rows marked pinned ran the relay under `taskset -c 0` (one worker, four threads in all); the others let it use the 4 vCPU. Loopback, with GRO on, but these clients write their frames in large writes, so their datagrams were full and no batch was pinned by a small slice.

| Build | Pinned | Connections | At rest, a connection | Hostile: frame | Most RSS | A hostile connection, over the relay at rest |
|---|---|---|---|---|---|---|
| Main | no | 50 | 75 KiB | 1 MiB, 64 streams | 245 MiB | 4,708 KiB |
| Main | no | 100 | 56 KiB | 1 MiB, 1 stream | 125 MiB | 1,118 KiB |
| Main | no | 100 | 58 KiB | 1 MiB, 64 streams | 474 MiB | 4,695 KiB |
| Main | yes | 190 | 45 KiB | 1 MiB, 64 streams | 871 MiB | 4,606 KiB |
| F's windows, 8 streams, and frames over a small message left unread for 10 s | no | 100 | 56 KiB | 144 KiB, 8 streams | 89 MiB | 748 KiB |
| The same | no | 100 | 49 KiB | 1 MiB, 8 streams (left unread) | 69 MiB | 535 KiB |
| The same | no | 190 | 45 KiB | 144 KiB, 8 streams | 155 MiB | 741 KiB |
| The same | yes | 190 | 41 KiB | 144 KiB, 8 streams | 149 MiB | 715 KiB |
| The same | yes | 190 | 41 KiB | 1 MiB, 8 streams (left unread) | 110 MiB | 505 KiB |

What it says: the cost is linear in the connections, and pinning to one core changed it by under 4%; main's rows for this pattern (the receive windows, the reassembly and the frame: 8,256 KiB by the arithmetic) measured 4,606 to 4,708; F's same rows (288 + 688 + 144 + 64 = 1,184 by the arithmetic) measured 715 to 748, about a sixth of main's. 190 such connections took a relay pinned to one core to 871 MiB on main and 149 MiB with F's settings. It does not load the send window, the relay's own fetch, its tables, the large permits or GRO's pinning: section 5's measurement does.

**Two: what the windows cost at 200 ms.** Section 2.3's table: in-process endpoints of this build, through a throwaway delay line (in order, 100 ms each way), each size once after 16 MiB each way.

**Measured by the review** (standalone quinn 0.11.9 and quinn-udp 0.5.14 programs, on loopback and a veth pair, no root): that a socket with `UDP_GRO` on is handed a GSO batch as one buffer; the heap one connection holds with GRO on and off, on main's windows and on F's, at 44 datagrams a batch (section 1.3); the CPU of a byte received with and without GRO (rule 10); what the wrapper of one segment saves (rule 10); the encoded size of a channel list of 2,300 IDs (rule 1).

**Measured by the narrow check:** a stock quinn client (10 datagrams a batch) against F's windows and 8 streams, the server's thread alone counted, at five pacings: no consistent gap between GRO on and off (section 1.3, test 8).

**Read, not measured:** the reassembler's bound and how quinn shares a batch's buffer (section 1.3); that a write waits on the peer's credit (quinn-proto `Send::write`); quinn's per-connection setters (`set_send_window`, `set_receive_window`), not used, and `connect_with` and `accept_with` (rule 12); which connection `ConnectionManager::register` keeps (rule 12); quinn's queue to each connection (section 6); the codec's timeouts and that a timed-out frame is counted against nothing (section 1.2); that `ItemHeader` carries no size (rule 6); that an honest sender lists every channel it holds (rule 6); the pair read at accept (rule 3); the push retries' one stream for each item (rule 9); where E's drops fall (the scale record's section 7.7).

**Derived:** every W, N, G, L and P above.

## 8. The review and the narrow check, and how each finding is settled

### 8.1 The review

The review's findings are settled in the rules and sections above; the review is in the pull requests that built this record.

### 8.2 The narrow check

The narrow check's findings are settled in the rules and sections above; it is in the pull requests that built this record.

### 8.3 Slice 4's check

Slice 4 measured, over in-process QUIC, a relay's own fetch from a relay configured by address alone (of the version before) while that relay pushes large frames on several streams of the same connection, as its review asked.

| # | Severity | Finding | How it is settled |
|---|---|---|---|
| 1 | Medium | At a stream window of a small message, the streams queued behind the one a node reads took the whole connection's window: the stream being read, the fetch and the queued pushes all waited out `STREAM_TIMEOUT_SECS`. Ten runs each: 3 pushes of 300 KB beside a fetch answer of 400 KB ended 5 times in 10; 5 of 300 KB, 0; 3 of 900 KB, 0; 7 of 140 KB (no permit at all), 3. Widening the connection's window while a large permit is held did not settle it (the review's case still stalled 3 runs in 10, before any permit was asked) | Rule 8: a stream's window is an eighth of the connection's, so every stream a peer may open fits it together. Every case ended in 10 of 10 runs, and so did 7, 8 and 9 pushes of 300 KB beside the fetch, and 8 of 900 KB beside a fetch of 900 KB (the slowest fetch 91 ms). The connection's window and W are unchanged; the cost is in section 2.3. Test: `a_fetch_and_large_pushes_on_one_connection_do_not_wait_on_each_other` (`p2p.rs`) |
| 2 | High (the review of slice 4) | At an eighth of the window a stream (36,864), a relay that dialled a relay of the version before configured by address alone stalled: the peer may open all eight of its streams on a connection it was dialled on, and eight full windows are the whole connection's; the fetch, which holds the large permit for the peer's subnet and reads on a stream of its own, could read back less than the eighth quinn waits for before it announces credit, and the pushes waited for its permit. Each run in a process of its own, ten runs each: 8 pushes of 300 KB beside a fetch answer of 400 KB ended 2 times in 10 with the relay dialling, and 8 of 900 KB beside 900 KB never; every other case, and every case with the peer dialling, ended in 10 of 10. | Rule 8: every stream within seven eighths of the window, 32,256 bytes a stream, so a stream the node opened has the eighth left. Every case of the table ended in 10 of 10 runs in both directions. The test runs each case both ways round |

### 8.4 The narrow check of slice 4's fix round

| # | Severity | Finding | How it is settled |
|---|---|---|---|
| 3 | Low | Test 8 passed on a host that hands a socket no batches, having checked nothing | Where `CI` is set, it fails on its notice, as `msg_e2e.rs` fails there without the binary of the version before; off CI it passes with the notice. **Changed on 12 November (#251):** a CI runner that could not fill its batches failed a run that changed nothing of it, so on CI too it passes with the notice, as a warning on the run and a line of the step's summary; on Linux with `UDP_GRO`, as on CI, the socket's option is still read (`a_nodes_socket_takes_no_batches_of_datagrams`) |

Slice 4's run of the NAT case, in the measurement of section 2.3 (the dialled end, A, on every peer's windows; B on the listed ones), each the median of three:

| What crosses | 200 ms | 300 ms | 400 ms | Fails past about |
|---|---|---|---|---|
| B pulls a full page of 896 KiB from A | 0.92 s | 1.38 s | 1.84 s | 2.2 s |
| A pulls a full page of 896 KiB from B, as it asked before this round | 6.03 s | 8.97 s | 12.0 s | 0.33 s |
| A pulls 10 pages of one entry of 65,773 bytes from B, as it now asks | 7.30 s | 10.8 s | 14.3 s | 2.7 s (each page) |

A page of one entry of the largest size takes about 0.73 s at 200 ms where A's end has every peer's windows, so a pass of ten such pages of a channel takes about 7.3 s, within the 10 s between pulls.

## 9. The slices, in the order they go in

The slices that built this record are in its pull requests.
