# Running a relay

A relay stores and forwards encrypted entries for personal nodes. It holds
ciphertext only and never a key; its one secret is its own identity key,
created on first start and kept on its data volume. Personal nodes dial
relays by name, so two devices always have somewhere to meet, even when
they are never online at the same time (decision
[2026-09-30-agent-memory-sync](../../docs/decisions/2026-09-30-agent-memory-sync.md) §4.6).

**This version carries one kind of channel,** and section 6 says what that
means for an upgrade:

- **A channel from its secret**
  ([decision 2026-10-04](../../docs/decisions/2026-10-04-a-persons-devices.md)
  §2.4, §2.5). Every channel of a person's devices is of this kind. A relay
  stores an entry of one only if both of its signatures hold, hands a
  channel only to a connection that has proved it holds the channel's key,
  and tells nobody which channels it holds, the relays it works with aside.
- **The older kind is carried by no node**
  ([decision 2026-11-10](../../docs/decisions/2026-11-10-removing-the-older-kind.md),
  rule 7). A relay answers what a peer asks of it with nothing, and refuses
  what it is sent of it. What a relay of 0.2.0-alpha.19 held of that kind
  goes when it starts on this version (section 6).

Seed Drill operates two relays, `relay1.cordelia.seeddrill.ai` and
`relay2.cordelia.seeddrill.ai`. They list each other, so they form a mesh,
and every node dials both by default. This guide is how they are set up;
anyone can run a relay the same way (see the end).

| File | What |
|---|---|
| `compose.yml` | Docker Compose for one relay, hardened (section 3) |
| `relay.env.example` | Settings to copy to `.env`: which relay, and exactly what to deploy |
| `Dockerfile` | The image: a pinned release binary checked against its sha256, or a build of this checkout. Base images pinned by digest. |
| `entrypoint.sh` | First start creates the identity (`cordelia init`); every start runs the node |
| `relay1.toml`, `relay2.toml` | Relay config; each lists the other relay |
| `fly.relay1.toml` | Optional: the same relay on Fly.io |

## 1. What the host needs

- **An always-on Linux host,** such as an Ubuntu 22.04+ VM: 1 vCPU and
  1 GB RAM. Building from source (section 2) wants about 4 GB RAM and 10
  minutes once; deploying a release does not.
- **Docker Engine with the Compose plugin and BuildKit** (the default):
  ```bash
  sudo apt-get update && sudo apt-get install -y docker.io docker-compose-v2 git
  sudo usermod -aG docker "$USER"      # then log out and in again
  docker compose version               # must print a version
  ```
- **UDP 9474 reachable from the internet,** at the same port number, for
  example by a port-forward from the site's public IPv4. The host also needs
  outbound UDP, to reach the other relay.
- **Each device's own address must reach the relay.** The relay's limits go
  by the address a connection comes from. Behind a UDP proxy, a load
  balancer or a container network that shows the relay one address for all,
  those limits hold for everybody together, and one stranger who goes over
  them has every new connection refused for 15 minutes. `compose.yml` uses
  the host's network, which has no such problem. Step 4 checks it.
- **The host firewall open for it.** The relay uses the host's network
  directly, so the host firewall applies: `sudo ufw allow 9474/udp`. Nothing
  else needs opening: the relay's API is a socket on its data volume, and
  has no port.
- **Its answers let out by port.** A router or firewall that lets the relay
  open no connection of its own often lets an answer pass because it remembers
  the connection. Some forget one that is still in use. Then the answers are
  refused, and the device loses its connection every now and then. So allow
  what the relay sends from UDP port 9474.

- **A clock kept right,** from a time source that you trust (most hosts run
  `systemd-timesyncd` or `chrony`). A relay whose clock is more than 5 minutes
  wrong connects to no node whose clock is right. It deletes nothing by age
  until any node connects with the same wrong time, such as another node on
  the same machine. Then what it holds goes too early.

## 2. Choose exactly what to deploy

```bash
git clone https://github.com/seed-drill/cordelia-node.git
cd cordelia-node
cp deploy/relay/relay.env.example deploy/relay/.env
```

Then edit `deploy/relay/.env`:

- `RELAY=relay1` or `RELAY=relay2`.
- **A release (preferred):** `CORDELIA_VERSION` (e.g. `v0.2.0-beta.3`) and
  `CORDELIA_SHA256`, the sha256 of `cordelia-linux-amd64` from that release's
  page (its `.sha256` file). The image build downloads the binary and refuses
  it if the hash differs.
- **Before the first release:** `CORDELIA_SOURCE=build`, and check out the
  agreed commit first (`git checkout <sha>`). Record it: that commit is what
  the relay runs.

`.env` stays on the host; git ignores it.

## 3. Start it

```bash
docker compose -f deploy/relay/compose.yml up -d --build
```

The container is `cordelia-relay1` (or `cordelia-relay2`) and its data volume
is `cordelia-relay1-data`. It restarts always, including when the host boots.
It runs hardened:

- as an unprivileged user (uid 10001), on a read-only filesystem, with a
  small writable `/tmp`;
- with every Linux capability dropped and `no-new-privileges`;
- with memory (`mem_limit: 512m`, below) and process (512) limits;
- with a healthcheck, `cordelia peers`, which fails when the node stops
  answering: `docker ps` shows `(healthy)`.

### What a container of 512 MiB holds, and how to give it 1 GiB

A relay takes at most 200 connections, one for each device and one for
the other relay, and turns the rest away before the handshake. The
question for its memory is what those connections can make it hold when
every one of them behaves as badly as it can. From 0.2.0-alpha.27, a
connection can make a relay hold about 3.9 MiB at most. Beside that, the
relay holds a fixed part of its own: about 145 MiB, and 6 MiB more for
each core it may use. This is worked out from the code, not measured as a
whole (decision 2026-10-22, memory across connections, §3.1).

- **512 MiB, as `compose.yml` sets it:** holds 91 connections at worst
  on a host of one core, and 86 on four. That is under half of the bound
  of 200. With ordinary devices a relay uses far less: the scale test's
  bar for 199 devices is under about 140 MiB. On a host of 1 GB, as section 1
  names, this is the size to keep, because the host needs the rest.
- **1 GiB:** holds the whole bound of 200 at worst, at about 940 MiB on
  one core, and 198 on a host of sixteen. It needs a host with memory to spare
  beside the container's 1 GiB, for example 2 GB.

Releases before 0.2.0-alpha.27 hold far fewer at worst. A relay should run
0.2.0-alpha.28 or later.

To give the container 1 GiB, leave `compose.yml` as it is and add an
override file beside it on the host, `deploy/relay/compose.memory.yml`:

```yaml
services:
  relay:
    mem_limit: 1g
```

Git ignores it, as it does `.env`, so an upgrade leaves it alone. Then name
both files whenever you run Compose, the override last:

```bash
docker compose -f deploy/relay/compose.yml -f deploy/relay/compose.memory.yml up -d
```

`docker inspect -f '{{.HostConfig.Memory}}' cordelia-relay1` then prints
1073741824. On a host of many cores, `cpus: 1` in the same file holds the
relay to one core, and so to 6 MiB for its cores.

## 4. Check it

1. **Logs.** `docker logs cordelia-relay1` shows, on first start:
   ```
   cordelia-relay: first start, creating identity in /data/cordelia
   cordelia-relay: node key cordelia_pk1...        <- the relay's public key; record it
   ... P2P endpoint listening ... 9474
   ```
2. **Status.** `docker exec cordelia-relay1 cordelia status` shows:
   ```
     Running:   yes, up 2m 10s
     Peers:     1 hot, 0 warm
   ```
   `cordelia status -v` adds the relay's key, storage and settings.
   Peers stay at 0 until the other relay is running and both DNS names
   resolve (step 4). Then each relay shows the other within a minute.
   `docker exec cordelia-relay1 cordelia peers` lists each connected peer:
   its key, role, address, how long it has been connected, and when it was
   last heard from. That last, IDLE, is the time since a packet last came
   in on the connection, as of the last tick (10 s). A peer that is still
   there sends one at least every 15 s. One that has gone silent shows
   longer, until the connection closes after 60 s. **Check the addresses:**
   two devices on different networks must show two different addresses,
   each the public address of its own network.
3. **Restart keeps the identity.** `docker restart cordelia-relay1`, then
   `docker logs --tail 5 cordelia-relay1`: the same node key, and no "first
   start" line.
4. **DNS.** In Cloudflare, zone `seeddrill.ai`: an **A** record
   `relay1.cordelia` (or `relay2.cordelia`) pointing at the public IPv4 that
   forwards to the host, with the proxy **off** ("DNS only", grey cloud),
   because Cloudflare's proxy does not carry QUIC. No AAAA record.
   `dig +short relay1.cordelia.seeddrill.ai` should print that address.
5. **From outside.** On a machine on another network (not the relay's own,
   whose router may not loop back to its public address), a node with the
   default config dials both relays: `cordelia init`, `cordelia start`, then
   `cordelia status -v` shows `Peers: 1 hot` or more.

## 5. Watch it

`docker exec cordelia-relay1 cordelia stats` (add `--json` for tools) shows
what the relay holds and how much it is used, as counts only:

- the database size;
- **the room it holds against its cap** (`Storage:`):
  ```
  Storage:          3.0 MB used of 16.0 MB allowed (2 channels, 1 entry)
  ```
  The line also says how many channels from their secrets the relay holds,
  and how many entries. With `--json` they are under `entries`:
  `storage_used_bytes`, `storage_max_bytes`, `channels_held`,
  `entries_stored` and `content_bytes_stored`;
- the entries stored, and their encrypted size (`Stored:`), and the
  channels held (`Channels:`), counted as a device counts them
  ([decision 2026-11-10](../../docs/decisions/2026-11-10-removing-the-older-kind.md),
  rule 3);
- distinct peers seen in the last day and week, relays counted apart;
- of the week's peers, how many were seen before the week and how many are
  new (`Returning:`). A peer away for more than 8 days is forgotten, and is
  new when it comes back;
- channels in which it stored an entry in the last day and week.

**Storage.** `max_storage_bytes` (under `[node]` in the relay's config; 1
GiB if not set) is the most a relay holds of channels from their secrets.
Give the data volume room for the database's own overhead as well.

**What is counted.** Each entry counts as its encrypted content and 1 KB,
and not as the pages of the database. So an entry that replaces one of its
size changes nothing, and the figure falls when a channel is dropped, where
the file does not shrink. `Storage:` in `cordelia stats` is that figure.

`Stored:` (`items_stored` and `content_bytes_stored`) counts every entry
the relay holds, of every kind: each text, each delete until it is swept,
each message and each entry that clears one, and each head of a change
entry. So the count goes down only when a channel is dropped or old
deletes are swept. It does not go down when messages expire: a message is
cleared by an entry in its own slot, at its own size. The bytes dip when
an entry is replaced by a smaller one.

**What a relay keeps, and for how long,** is one rule
([decision 2026-12-22](../../docs/decisions/2026-12-22-what-a-relay-keeps.md)):
a channel is kept while anyone uses it, and dropped whole 90 days after
its last use. In a channel that is used, nothing is dropped for its age,
except old deletes: the newest entry of each author in each slot stays,
and a slot that holds only deletes goes 90 days after they were stored. So what a relay holds
grows with people, files and devices, and not with time or with edits.
After a person renews, or a shared channel is reset, the old channels
stay for 90 days after their last use.

**At a cap, for a channel from its secret,** a relay favours the channels
it has held longest:

- where the first entry of a channel it does not hold would take it past
  its cap, it takes none of it;
- a write that would take it past its cap is refused, and drops nothing;
- a newer revision of an entry it holds, that is no larger, is never
  refused for room;
- a relay whose cap has come down drops the channels it has held for the
  shortest time, when it starts: the cap is read then and at no other time;
- one channel may hold 16 MB, and one address may make it take 256 new
  channels an hour;
- a channel whose key nobody has proved, and of which nobody has shown an
  entry that the relay holds, for 90 days is dropped;
- the first time it refuses an entry for room, it writes a warning to its
  log, and after that at most one an hour, with how many it refused since
  the last one (below).

**Old deletes are swept.** An entry says in clear whether it is a delete,
and a relay reads nothing else of it. Once an hour a relay drops each slot
in which every entry that it holds, of every author, is a delete that it has
held for 90 days (decision 2026-10-04 §2.3):

- a slot in which one device's delete stands beside another device's text
  stays whole, since a relay has no list of who counts: no key's delete
  sweeps away what another key wrote;
- the channel's room follows, so `Storage:` falls, and a
  channel of which nothing is left is held no more;
- a delete that a device carries at a change of its person's devices is a
  new entry, in a new channel: its 90 days start again there;
- the log says how many entries went ("swept the deletes that this relay
  has held for 90 days").

**The lines to watch.** These are the lines in which a relay drops or
refuses what it is sent. In JSON, the words in quotes are the `message`,
and the names after them are fields:

- "refused entries for room: this relay is at its cap", at `WARN`, with
  `refused` (the entries refused for room since the line before) and
  `max_storage_bytes`. It comes at the first refusal, and then at most
  once an hour, at the next refusal after the hour. It counts only the
  entries that would have taken the relay past its cap: pushed or shown
  by a device, or passed on or pulled from a relay it works with;
- "dropped channels of entries", at `INFO`, with `channels` and `why`:
  `unused` (no use for 90 days), `to be within the cap` (at a start,
  after the cap came down), or `nothing left once its old deletes went`;
- "over the cap: dropped the channel this relay has held for the shortest
  time", at `WARN`, with `channel` (its first four bytes) and `entries`,
  once for each channel dropped at a start where the cap came down;
- "swept the deletes that this relay has held for 90 days", at `INFO`,
  with `entries`.

Nothing is lost for good by a drop while your devices hold the channel. Each
device sends a relay again what that device wrote itself. A relay that stays
full needs a larger cap.

The same counts are on the node's `/api/v1/metrics` (Prometheus format) as
`cordelia_peers_seen`, `cordelia_peers_returning`, `cordelia_peers_new`,
`cordelia_channels_active`, `cordelia_items_stored` and
`cordelia_content_bytes_stored`.

**If you scraped `127.0.0.1:9473/api/v1/metrics`,** nothing listens there
any more. The API is a Unix socket, `api.sock`, in the relay's data
directory, and it answers only the user that runs the relay
([decision 2026-12-23](../../docs/decisions/2026-12-23-the-local-api-on-a-socket.md)).
There is no token. Scrape the metrics listener below instead: it has the
connections, the requests, the refusals and the bytes, what the relay holds
against its cap, and whether each relay it works with is connected. For the
counts above, run `cordelia stats --json` in the container. A
program that runs as the relay's user (uid 10001) can also ask the socket:

```bash
curl --unix-socket <data directory>/api.sock http://localhost/api/v1/metrics
```

### The log, for a log store

The relay writes its log to stdout, and Docker keeps it (`docker logs`).
It is text by default, with no colour, since it is not written to a
terminal. For a log store, set the log to JSON lines in
`deploy/relay/.env`, then make the container again:

```bash
CORDELIA_LOG_FORMAT=json
```

```bash
docker compose -f deploy/relay/compose.yml up -d
```

Each line is then one JSON object: `timestamp`, `level`, `message`,
`target` (the part of the node that wrote it), and the event's own
fields beside them. No event has a field of its own with one of those
names. `[logging] format = "json"` in the relay's config does the same.
An empty `CORDELIA_LOG_FORMAT` counts as not set, so the config's format
stays. JSON lines are for a store and not for a terminal: a character past
ASCII is in them as it is, a control character among them.

A few lines stay text. The two lines of `entrypoint.sh` before the node
starts are text. Where the config cannot be read, or its format is
refused, the reason is text too, since the log is not set up yet. Every
other reason the relay does not start is one JSON line, at `ERROR`, with
the reason in `error`.

At `info`, a relay writes events only: a start, a connection, a refusal,
a sweep. The lines that came at each tick of the governor and every 30
s are at `debug`. Use the metrics below to see a relay's state over time:
`cordelia_governor_ticks_total` goes up while the relay's P2P loop turns,
and `cordelia_governor_peers` counts its peers by state, banned among
them.
`RUST_LOG` still sets a level for each part of the node, as
`cordelia=info,cordelia_network=debug`.

**What the log says of a device.** At `info`, a line names a device by the
first eight characters of its key after `cordelia_pk1`, as `cordelia peers`
shows it, with the times at which it connected and went. That name is a hint
and no proof: anyone can make a key that begins as another does. Its
address is there only where it was refused for going over a limit. At
`debug` its whole key and its address are in the log.
Docker keeps about 250 MB of the log, which on a small relay may be months.
Whoever reads the log can tell from it when a device whose key they know
was connected.

### Metrics, apart from the API

The relay's API answers only its own user, on its own machine. A
monitoring host scrapes a listener of its own instead. It is off by
default. To turn it on, give its address and port in `deploy/relay/.env`,
then make the container again:

```bash
CORDELIA_METRICS_LISTEN=127.0.0.1:9475
```

Then `curl -s http://127.0.0.1:9475/metrics` on the host prints the
counts in Prometheus's text format. `[metrics] listen = "127.0.0.1:9475"`
in the relay's config does the same. Where both are set, the variable is
used. An empty `CORDELIA_METRICS_LISTEN` counts as not set. The port is yours to choose: the listener has no port
of its own.

- **No token, and nothing else.** Its one route is `GET /metrics`. It
  needs no token, and answers 404 to any other path.
- **Anyone who can reach the address reads the counts.** That is the cost
  of no token. The relay uses the host's network (`network_mode: host`),
  so the address is the host's. An address that is not loopback, as
  `0.0.0.0:9475` or the host's public address, is open to the internet
  unless a firewall closes it. The relay warns of such an address when
  it starts. Keep it on 127.0.0.1 for a Prometheus on the same host. For
  a monitoring host elsewhere, give an address on a private network, and
  open the port to that host alone, for example
  `sudo ufw allow from <monitoring host> to any port 9475 proto tcp`.
- **What it serves:** the version that runs (`cordelia_build_info`), when
  the relay started (`cordelia_start_time_seconds`), the governor's ticks
  and its peers by state, the connections (open, closed, turned away by reason), the requests and
  their answers by kind, the entries refused for room or for new
  channels, the bytes in and out by kind, the waits and holds of the
  node's lock, the processor time of the relay's process, and the answers to
  a status. It is what
  `/api/v1/metrics/load` serves, less each series that a relay's key
  labels. Beside that, it serves the four series below. No series names a
  channel, a key, a host or an address.
- **What it holds, and its partners:**

  | Series | What it is |
  |---|---|
  | `cordelia_storage_used_bytes` | What the relay holds, counted as its cap counts it |
  | `cordelia_storage_max_bytes` | Its cap, `max_storage_bytes` |
  | `cordelia_channels_held` | The channels it holds |
  | `cordelia_relay_connected{relay="1"}` | 1 where that relay of its configuration is connected, and 0 where it is not |

  - The first three are `storage_used_bytes`, `storage_max_bytes` and
    `channels_held` in `cordelia stats --json`. The relay counts once a
    minute, so a figure can be a minute old. If a count fails, the first
    and the third are absent until one succeeds.
  - `relay` is the place in the configuration, from 1, in the order of the
    `[[network.bootnodes]]`. **If you change that order, you change what
    `relay="1"` means.** A relay that is there twice is connected at its
    first place, and its second place stays 0, as in `cordelia peers`.
  - To see whether two relays are in step, compare
    `cordelia_storage_used_bytes` and `cordelia_channels_held` of the two.
    They come close to equal, and not always equal: each relay sweeps old
    deletes by its own clock.
  - The alerts to set are in
    [operations.md §8.3](../../docs/specs/operations.md#83-alerting-thresholds).
- **Most series are about the lock.** About nine in ten are the waits and
  holds of the node's lock, `cordelia_lock_...`. They are for a scale test.
  Your Prometheus can drop them, in the job's part of its configuration:

  ```yaml
  metric_relabel_configs:
    - source_labels: [__name__]
      regex: cordelia_lock_.*
      action: drop
  ```
- **An OpenTelemetry Collector can read it,** as Prometheus text, with its
  `prometheus` receiver. The relay itself speaks no OpenTelemetry:

  ```yaml
  receivers:
    prometheus:
      config:
        scrape_configs:
          - job_name: cordelia-relay
            scrape_interval: 60s
            static_configs:
              - targets: ["127.0.0.1:9475"]
  ```
- **It reads no database.** A scrape reads counts in memory, and the
  processor time of the relay's process from the system, so
  it never waits for the relay's work or holds it up. The entries stored
  and their bytes of content are not here, but in `cordelia stats`: to
  count them, the relay reads its whole store. `cordelia_entries_refused_total` with
  `answer="refused_for_room"` counts the entries a relay turns away for
  room, in its answers to devices and to the relays it works with: at its
  cap, and also where a channel holds 16 MB, or an entry is not of the key
  channel it is sent to. The warning in the log counts only the entries
  refused at its cap, and counts those it pulls from a relay it works
  with as well.
- **A few connections at once, each for 10 s at most.** It runs on one
  thread of its own, and holds at most four connections. It takes no
  more until one closes. It answers one request on each and closes it.
  A connection that sends nothing, or does not read its answer, is closed
  10 s after it opened. Connections past four wait in the system's
  queue, first come first served. So whoever reaches the address can
  keep a scrape out for as long as they go on opening connections. Only
  a firewall or a private address defends against that.
- **A small request gets a large answer.** A request of about 35 bytes is
  answered with all the counts, about 67 KB. That is one more reason to
  keep the address from the internet.

A relay whose listener cannot listen at the address it was given does not
start, and says why in its log. The reason names where the address was
set: `[metrics] listen`, or `CORDELIA_METRICS_LISTEN`.

To count distinct peers, a relay keeps a keyed hash of each peer's public
key, made with a secret that never leaves the relay, and drops it 8 days
after the peer was last seen. It keeps no list of keys. Beside each hash
it keeps when the peer was first seen and when it was last seen. The
count of returning peers uses the first-seen time, so a published count
now rests on it (issue #39).

## 6. Upgrade

Change the pin in `deploy/relay/.env` (a new `CORDELIA_VERSION` and its
`CORDELIA_SHA256`, or check out a new agreed commit), then:

```bash
docker compose -f deploy/relay/compose.yml up -d --build
```

If you gave the container 1 GiB (section 3), name the override file here
too, after `compose.yml`, or the container comes back at 512 MiB.

Read the release's upgrade notes first.

**From 0.2.0-alpha.24 or later, upgrade a relay first, then the devices.**
They work together meanwhile. **From 0.2.0-alpha.23 or before, upgrade every
relay and every device the same day, relays first.** This version names protocol version 2 at the handshake and
takes no other; a node of 0.2.0-alpha.23 or before names 1. The two refuse
each other, both ways: a device of alpha.23 reaches no relay of this
version, and a relay of alpha.23 carries nothing for a device of this
version
([decision 2026-12-16](../../docs/decisions/2026-12-16-post-quantum-seals.md),
rules 10 and 11).

Before you upgrade a relay, **list by key each relay that this one works
with** (section 7). A default relay named without a key has the key that is
compiled in.

**Only a relay of 0.2.0-alpha.19 or later is taken over**
([decision 2026-11-10](../../docs/decisions/2026-11-10-removing-the-older-kind.md),
rules 4 to 6). When one of alpha.19 first starts on this version, one step
of the schema (step 34) drops what it held of the older kind, in one
transaction, and the log says how long it took. The steps after it follow,
for any relay that has not made them: step 35 counts again the room each
channel takes. The database file keeps its size:
SQLite uses the room again. A relay of an earlier release does not start
on this version: it says so, and changes nothing. Upgrade it to
0.2.0-alpha.19 first (`CORDELIA_VERSION=v0.2.0-alpha.19` and its
`CORDELIA_SHA256`, which the Dockerfile needs both of), start it once, then
upgrade it to this version. The step needs free room on the data volume of
about the size of the database: without it, the relay changes nothing,
says so, and stops.

- **A data directory is one node's.** A relay takes a lock on its data
  directory when it starts (a file in it, `node.lock`). A second node that
  is started on the same volume says that another is running there, changes
  nothing, and stops.
- **A database from a later version is refused.** A relay that finds its
  database at a later schema version than its own names both versions,
  changes nothing, and stops: install the later version again. One from
  before 0.2.0-alpha.19 is refused the same way, as above.
- **Before a step changes the database, the relay copies it,** to
  `cordelia.db.before-<version>` beside it, with the new version in the name.
  `cordelia status` has a line for the copy. The relay deletes it after 7 days
  ([decision 2026-12-24](../../docs/decisions/2026-12-24-a-copy-before-a-step.md)).
  It makes one only where the volume has room for twice the database. Without
  that room it starts with no copy, and its log says so. Where less than the
  database's size is left later, the copy goes. The relay starts later by
  the time that the copy takes. A database of 1 GiB took 3 seconds on a fast
  disk. On a slow one it is the time to read that much and write it.
- **To go back to an earlier version,** set its pin, with the relay stopped,
  and do one of two things to the data volume. Delete `cordelia.db-wal` and
  `cordelia.db-shm`, and rename the copy to `cordelia.db`: only where the version
  in its name is later than the one you go back to. The copy gives each channel a
  new mark, so each device sends the relay again what it wrote itself. Or delete `cordelia.db`,
  `cordelia.db-wal` and `cordelia.db-shm` from it, and leave the rest: the
  relay then starts empty with its own key, and is filled again, as below.

The identity stays on the `cordelia-relay1-data` volume. Do not delete that
volume, and keep a copy of the key somewhere safe. Devices know a relay by
its name and by its key, and refuse any other key at its address. A relay
that comes back with a new identity is refused by every device until they
are told the new key: a new release, for the default relays; the `key` in
each device's config, for a relay of your own.

The database on that volume can be lost, and nothing is lost for good while
your devices hold it. A relay is a cache: it pulls what it lacks from the
relays it works with, and **each device sends it again what that device wrote
itself.** So a file whose writer is off comes back later: when that device is
on again, when another device changes the file, or when you remove that
device. Until then only a device that you add misses it. The relay takes at
most 256 new channels an hour from one address, and 2 MB a minute from one
device, so a large refill takes a while. A channel that comes back is new from
then: the relay has held it since it took it again, unless a relay it works
with has held it longer.

### If you restore the database, or the relay was in other hands

**Keep a copy of the key, and not of the database.** A relay that starts
with its key and an empty database is filled again by its devices, as
above.

A database restored from a backup is behind, and does not know it. A
device keeps its place in each channel at each relay, and does not send
again what the relay said it stored. So **give each channel a new mark
before you start the relay again**. With the relay stopped, on the host
(`sudo apt-get install -y sqlite3` first):

```bash
docker compose -f deploy/relay/compose.yml stop
sudo sqlite3 "$(docker volume inspect -f '{{.Mountpoint}}' cordelia-relay1-data)/cordelia/cordelia.db" \
  "UPDATE relay_channels SET mark = randomblob(8);"
docker compose -f deploy/relay/compose.yml start
```

Each device then reads each of its channels there from the start, and sends
the relay again what that device wrote itself, as above. So a device that was
off for more than 90 days can bring back a file that was deleted since.

If you leave this out, the relay is put right more slowly. A device whose
place is past the relay's last is handed the channel from its start. Any
other reads each channel again once a week, and sends what the relay lacks
of its own (decision 2026-10-04 §16).

Do the same, or start with an empty database, if somebody else had control
of the relay for a while and you keep its key. While they had it, it could
tell a device to pass entries over, and say that it stored what it threw
away. It could read nothing. **If they may have read its key, do not keep
it.** Whoever has the key can answer as your relay from anywhere. Start with
an empty data volume, which makes a new key, and give that key to each
device's config and to each relay that this one works with.

Up to 0.2.0-alpha.4 a relay asked only its hot peers. Two relays that list
each other are each other's hot peer, so their devices were not asked. With
relays on such a version, do not rebuild them all at once.

## 7. Your own relay

Copy `relay1.toml`, change `entity_id`, and list whichever relays yours
should mesh with under `[[network.bootnodes]]`. With none listed, it stands
alone: a relay never dials relays it was not told about.

**Relays that work together are listed by key.** Give each such relay's
`key` (what `cordelia id` prints on it) beside its `addr`, on each of them.
Two relays that list each other by key pass the entries of channels from
their secrets between them without the proof of a channel's key, tell each
other which channels they hold, how long each has held a channel and when it
was last used, and are not counted against each other's limits. A relay
that is listed by address alone is not one for that, whatever address a
peer comes from and whatever it says of itself: whoever came from that
address would be handed every channel. So list by key only relays that you
run, or that you would hand every channel to. Run the same image with your
file mounted and `CORDELIA_CONFIG` pointing at it. Then add your relay's
`host:9474` and its key (what `cordelia id` prints on the relay) under
`[[network.bootnodes]]` in the config of each node that should use it:

```toml
[[network.bootnodes]]
addr = "relay.example.org:9474"
key = "cordelia_pk1..."
```

Without a `key`, a node accepts whichever node answers at that address, and
warns of it when it starts.

A relay can only ever see ciphertext, whoever runs it.

## 8. What a relay learns, and what is not defended

**What a relay still learns** of channels from their secrets (decision
2026-10-04 §2.4): channel IDs, and all of a person's change at once when a
device is removed; authors' keys; slots, revisions, and which entries are
deletes; sizes by class (an entry's content is padded to a power of two);
timing; which connection proved which channel, and so which device keys
belong to one person; each pair of devices that meet in a pair channel; each
time a recovery phrase is used; and, in the ID of the phrase's channel, one
thing that stays the same for a person for as long as the phrase does and
that each of their devices presents. It learns no content, no name of a file
or a project, and no secret key.

**What is not defended** (decision 2026-10-04 §2.5), which an operator
should know:

- **A relay that is full takes no new channel.** A removal is still heard
  through it, since the entry that carries one replaces the one before it at
  the same size, in a channel the relay already holds. But the channels
  that follow a removal are new, and memory does not sync through that
  relay until it has room.
- **Whoever holds the keys of channels can fill them to their caps, and can
  keep them.** A removed device holds every channel of the generation it was
  in. It can go on proving them, so they are never "what nobody uses", and
  their room is not given back by the 90 days. A relay that is then full
  takes none of the channels that follow. And a relay that is over its cap
  drops its newest channels, whoever wrote in the old ones.
- **The allowance of new channels, the limit on connections and the limit
  on bytes are all by address.** A removed device that is still at the same
  address as the others, or a stranger behind it, can use each up, and a
  change and the channels that follow it then wait at that relay. Three
  breaches of a limit refuse the whole address for fifteen minutes.
- **A relay that drops the phrase's channel and takes it again counts it as
  new from then.** It is otherwise the channel of a person's that a relay
  has held longest, and the last of theirs to go.

A second relay is the way round a relay that is full or whose limits are
used up, and it helps against a removed device only if it is one that
device did not know.

## Fly.io (optional)

`fly.relay1.toml` runs relay1 on Fly.io instead: UDP there needs a dedicated
IPv4 and a bind to `fly-global-services` (set through `CORDELIA_LISTEN_ADDR`),
with the same port inside and out. Pin the release in its `[build.args]`,
then deploy from the repository root with
`fly deploy . --config deploy/relay/fly.relay1.toml --remote-only`.
Its machine of 256 MB holds about 53 connections at worst (section 3's
reckoning, with 32 MB kept for the system), well under the bound of 200.
