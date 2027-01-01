# Configuration Reference

**Status**: Draft
**Author**: Russell Wing, Claude (Opus 4.6)
**Date**: 2026-03-12
**Scope**: Phase 1 (Encrypted Pub/Sub MVP)
**Canonical for**: All `config.toml` parameters across all specs

> **v1 status.** The default bootnodes (`FALLBACK_PEERS`) are
> the two relays, `relay1` and `relay2.cordelia.seeddrill.ai:9474`. QUIC binds
> to the host part of `listen_addr` (a host name is resolved) on `p2p_port`.
> A personal node does not listen, and `p2p_port` is unused unless `listen`
> is set (§2.3). It dials out from a port that the system picks. Where
> `listen_addr` names no address (`0.0.0.0`, as `init` writes it, or `[::]`),
> it dials IPv4 and IPv6 from one socket. Where the system has no such
> socket, it dials IPv4 alone. An address that `listen_addr` names is kept
> (decision 2026-12-31, rule 5).
> The sync adapter's settings are not in this file: `cordelia sync claude`
> and `cordelia sync map` store them in the node's database. The `[memory]`
> and `[search]` sections (§2.7, §2.8) belong to archived specs
> ([`docs/archive/`](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/README.md)). The `keeper` role was dropped
> ([decision record of 2026-09-30](../decisions/2026-09-30-agent-memory-sync.md)),
> and a configuration that names it is refused
> ([decision record of 2026-10-17](../decisions/2026-10-17-a-devices-relays-and-connections.md) §5).
>
> Per the [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md):
>
> - **Nothing of a person's devices is in this file.** The recovery phrase is
>   never stored anywhere. What a device follows, the person secret and the
>   statement it has applied are in the node's database (data-formats.md
>   §10.3), and the device's own key is in `identity.key`.
> - **Keys that nothing reads are gone:** `network.push_policy`,
>   `governor.ema_alpha`, `governor.dial_policy`, and every key of
>   `[replication]` but `relay_ask_again_secs` (decision 2026-11-10 (older
>   kind), rule 2). A configuration that still sets them loads, and they
>   change nothing; a configuration saved again leaves them out. A device
>   fetches its channels every 10 seconds and sends every 2, which are
>   constants of `protocol.rs` and not settings. A personal node dials
>   relays only, and every other role any peer: the role sets it.
> - **`[swarm]` and `network.trusted_peers` are no longer read** (rule 2):
>   a configuration that still sets them loads, and they change nothing.
> - **A relay's `max_storage_bytes` bounds what it holds of the channels
>   from their secrets** (§2.2), and **a relay that lists another by `key`
>   works together with it** (§2.3).
> - **A data directory that an earlier version used** may hold a folder
>   `channel-keys/` and folders `before-<version>`, which an earlier
>   version's first start made. Nothing reads them, and a person may remove them (decision
>   2026-11-10 (older kind), rule 9).
>
> Per the [decision record of 2026-11-06 (joining)](../decisions/2026-11-06-joining-by-pull-request.md):
>
> - **Joining a repository's shared channel adds no setting for a
>   deployment.** The repositories a device follows are in the node's
>   database (schema step 33), kept by `cordelia subscribe` in a clone.
>   How often the node reads each list is `MEMBERS_READ_INTERVAL_SECS`
>   (600 seconds), a constant of `protocol.rs`. Only a test lowers it,
>   with `[members] read_interval_secs` (§2.13).
> - **The node runs the `git` that its `PATH` finds,** in an environment of
>   its own (rule 3): of its own environment it keeps only `PATH` and the
>   variables of a proxy and of a certificate authority, and `HOME` is
>   `git-home`, an empty folder in its data directory, so no setting of the
>   person's reaches git.

---

## 1. File Location and Format

- **Path**: `~/.cordelia/config.toml`
- **Format**: [TOML v1.0](https://toml.io/en/v1.0.0)
- **Created by**: `cordelia init` (operations.md SS2)
- **Editable**: Yes, manually. Changes take effect on node restart.
- **No hot reload.** The node reads `config.toml` once at startup. Changes to the file while the node is running have no effect until restart. Phase 2 evaluates SIGHUP-triggered reload for select parameters.
- **All parameters have defaults** -- a minimal (empty) config file is valid. `cordelia init` writes a complete config with defaults for reference.
- **Tilde expansion**: `~` is expanded to the user's home directory at startup. Environment variables (`$HOME`) are NOT expanded in config.toml values. Use absolute paths in non-interactive deployments (containers, CI).

Override path with the `--config` CLI flag:

```bash
cordelia start --config /etc/cordelia/config.toml
```

---

## 2. Sections

### 2.1 `[identity]`

Identity parameters. Written by `cordelia init`, generally not edited manually.

| Parameter | Type | Default | Description | Source |
|-----------|------|---------|-------------|--------|
| `entity_id` | string | Derived from public key | Human-readable entity name (e.g., `russwing_a1b2`). Informational only -- the Ed25519 public key is the canonical identity. | operations.md SS2.5, network-protocol.md SS12.1 |
| `public_key` | string | Generated at init | Ed25519 public key, Bech32-encoded (`cordelia_pk1...`). Read-only -- changing this has no effect (derived from `identity.key`). | operations.md SS2.3, network-protocol.md SS12.1 |

### 2.2 `[node]`

Core node settings: ports, storage location, storage quota.

| Parameter | Type | Default | Valid Range | Description | Source |
|-----------|------|---------|-------------|-------------|--------|
| `http_port` | -- | not set | -- | Read by nothing since decision 2026-12-23 (socket), rule 6: the API is the socket `api.sock` in the data directory. Set, it stops nothing, and can be removed. | operations.md SS5.1 |
| `p2p_port` | integer | `9474` | 1-65535 | P2P transport port (UDP, QUIC). | operations.md SS5.1 |
| `data_dir` | string | `"~/.cordelia"` | Valid directory path | Base data directory. Tilde expanded at startup. Created automatically if it does not exist (with mode 0700); one that is there is set to 0700 only where others than its owner and its group can read, write or enter it (§5.4). | operations.md SS5.1 |
| `max_storage_bytes` | integer | `1073741824` (1 GB) | > 0 | The most a relay may hold of the channels from their secrets. It is counted by what their entries are counted at (an entry's content and 1 KB), and not by the database's pages. At its cap a relay takes no channel which it does not already hold; over it, it drops the channels that it has held for the shortest time (decision 2026-09-30 §4.6; decision 2026-10-04 §2.5). It is read when the node starts. Not applied on a personal node. | operations.md SS5.1 |

### 2.3 `[network]`

P2P networking: listen address, node role, bootnode addresses, DNS discovery.

| Parameter | Type | Default | Valid Values | Description | Source |
|-----------|------|---------|--------------|-------------|--------|
| `listen_addr` | string | `"0.0.0.0:9474"` | `<ip>:<port>` | P2P listen address (UDP, QUIC). A personal node that does not listen dials from it: from `0.0.0.0` or `[::]` it dials IPv4 and IPv6. | operations.md SS5.1, network-protocol.md SS12.2; decision 2026-12-31 |
| `listen` | boolean | unset | `true`, `false` | Whether to accept inbound connections. Unset: every role listens except `personal`, which only dials out and opens no listening socket. A personal node told to listen still turns away every inbound connection: the trusted peers and swarm that it listened for are gone (decision 2026-11-10 (older kind), rule 2). | decision 2026-09-30 §4.6 |
| `role` | string | `"personal"` | `"personal"`, `"bootnode"`, `"relay"` | Node role. Affects governor targets, push behaviour, and relay/bootstrap duties. A personal node never becomes a relay by default -- operators must set this explicitly. **Any other value is refused when the configuration is loaded**, with a line that names the roles this version takes. | network-protocol.md SS8, SS12.2; decision 2026-10-17 §5 |
| `dns_discovery` | string | `""` | any | **No longer used (2026-10-02).** A node learns of no relay from DNS: its relays are the ones it is configured with. The setting is still read, so that older configurations load. | decision 2026-09-30 §4.6 |

**Port precedence:** If both `node.p2p_port` and `network.listen_addr` are set, the port in `listen_addr` MUST match `p2p_port`. If they disagree, the node logs an error and refuses to start. If only `node.p2p_port` is set, `listen_addr` defaults to `0.0.0.0:<p2p_port>`. If only `listen_addr` is set, `p2p_port` is derived from it. This ensures a single source of truth for the P2P port.

**Bootnodes** are specified using TOML array-of-tables syntax (per network-protocol.md SS12.2):

```toml
[[network.bootnodes]]
addr = "relay1.cordelia.seeddrill.ai:9474"

[[network.bootnodes]]
addr = "relay.example.org:9474"
key = "cordelia_pk1..."
```

| Parameter | Type | Default | Description | Source |
|-----------|------|---------|-------------|--------|
| `addr` | string | (required) | The relay's address as `<hostname>:<port>`. With none configured, a personal node uses the two default relays. | decision 2026-09-30 §4.6 |
| `key` | string | unset | The relay's public key (`cordelia_pk1...`, as `cordelia id` prints on the relay). When set, any other key answering at `addr` is refused. The default relays' keys are compiled in and need not be given. Without a key, whichever node answers is accepted, and the node warns at start. A key that does not parse stops the node from starting. **On a relay, a relay listed with its key is one it works together with:** the two pass the entries of channels from their secrets between them without the proof, tell each other which channels they hold, and are not counted against each other's limits. A relay listed by address alone is not one for that: whoever came from that address would be handed every channel. | decision 2026-09-30 §4.6; decision 2026-10-04 §2.4, item 6 |

**Two relays at one address.** Every relay listed is kept, also where two names resolve to one address. Only one key answers at an address: a relay there that was given another key fails its own handshake, and `cordelia peers` and `cordelia status` list it with the wrong key. Once one relay is connected at the address, the node does not dial it again for the other. The node says in its log which relays share an address. Two names are one relay only where both are given the same key: the second is listed as "same relay", and the device counts, paces and passes the relay once. A relay given no key is always a relay of its own: where its name resolves to the address of a relay listed with a key, or that relay's key answers at its address, it is listed as unreachable, is not dialled while a connection is open there, and is never known to hold the change; give it that relay's key to make the two names one, or remove it. Two names given no key at one address are two relays on the one connection. On a personal node a relay can have an IPv4 and an IPv6 address, and two relays share an address where they have any in common. A relay given another key is still dialled at the address that it does not share. One given no key is not (decision 2026-12-31, rule 3). A relay that another key answers for at its address stays counted, as one out of reach (decision 2026-10-17 §1).

**Contradiction resolved:** operations.md SS5.1 uses a flat string array (`bootnodes = ["host:port", ...]`) and places governor parameters under `[network]`. network-protocol.md SS12.2 uses `[[network.bootnodes]]` array-of-tables and places governor parameters under `[governor]`. This document follows network-protocol.md SS12.2 as canonical: bootnodes use array-of-tables (extensible for future fields like `role`, `priority`), and governor parameters live under `[governor]` (SS2.4 below).

### 2.4 `[governor]`

Peer governor targets and timing. Controls how the node manages its peer set across Hot, Warm, and Cold states.

Defaults match the Personal Node profile (network-protocol.md SS8.6). Override for Relay or Bootnode roles.

| Parameter | Type | Default | Valid Range | Description | Source |
|-----------|------|---------|-------------|-------------|--------|
| `hot_min` | integer | `2` | >= 1 | Minimum hot peers. Below this, promote aggressively (bypass tenure guard). | SS5.3, SS5.4, SS8.6 |
| `hot_max` | integer | `2` | >= `hot_min` | Maximum hot peers. Above this, demote worst-scoring. | SS5.3, SS8.6 |
| `hot_min_relays` | integer | `1` | <= `hot_max` | Minimum relay peers in hot set. Ensures relay backbone connectivity. Independent target from `hot_min`. | SS5.3, SS5.4 step 4a, SS8.6 |
| `warm_min` | integer | `3` | >= `hot_min` | Minimum warm peers. Below this, connect cold peers. | SS5.3, SS8.6 |
| `warm_max` | integer | `10` | >= `warm_min` | Maximum warm+hot peers. | SS5.3, SS8.6 |
| `cold_max` | integer | `50` | >= `warm_max` | Maximum cold (known, not connected) peers. On a bootnode, also the most peers that it keeps of those it is told of. | SS5.3, SS8.6 |
| `tick_interval_secs` | integer | `10` | >= 1 | Governor tick interval. Each tick evaluates promotions, demotions, and churn. | SS5.4, SS12.2 |
| `churn_interval_secs` | integer | `3600` | > 0 | Base churn interval. Warm peers swapped with cold to prevent topology ossification. A personal node never closes, by churn, its connection to a relay it is set up with. A relay's warm churn closes no connection. | SS5.4, SS12.2; decision 2026-10-17 §2; decision 2026-10-22 §7.6 |
| `churn_jitter_secs` | integer | `300` | >= 0 | Random jitter added to churn interval (0 to this value). Prevents correlated churn across nodes. | SS5.4, SS12.2 |
| `churn_fraction` | float | `0.2` | (0.0, 1.0] | Fraction of warm peers swapped per churn cycle. | SS5.4, SS12.2 |
| `min_warm_tenure_secs` | integer | `300` | >= 60 | Minimum warm time before Hot promotion. Anti-Sybil guard. Bypassed when `hot < hot_min`. | SS5.4, SS12.2 |
| `hysteresis_secs` | integer | `90` | >= `tick_interval_secs` | Cooldown after demotion before re-promotion. | SS5.4, SS12.2 |
| `keepalive_timeout_secs` | integer | `90` | >= 60 | Dead detection threshold. No keepalive for this duration triggers demotion. | SS5.4, SS12.2 |
| `stale_threshold_secs` | integer | `1800` | > 0 | No items for this duration = priority demotion during Hot overflow. | SS5.4, SS12.2 |
| `max_connection_retries` | integer | `5` | >= 1 | Stop connecting after this many consecutive failures. | SS5.4, SS12.2 |
| `clear_failure_delay_secs` | integer | `120` | > 0 | Clear failure count after being Hot for this long. | SS5.4, SS12.2 |

**Contradiction resolved:** operations.md SS5.1 placed `hot_max`, `hot_min`, `warm_max`, `warm_min`, `cold_max` under `[network]` with a comment noting they belong under `[governor]`. This document uses `[governor]` as canonical (per network-protocol.md SS12.2). The `[network]` section no longer contains governor parameters.

### 2.5 `[replication]`

A relay's wait before it asks a device again. The keys that set the Item-Sync protocol, which no node runs, are gone (decision 2026-11-10 (older kind), rule 2): a configuration that still sets them loads.

| Parameter | Type | Default | Valid Range | Description | Source |
|-----------|------|---------|-------------|-------------|--------|
| `relay_ask_again_secs` | integer | `600` | 1-86400 (a value outside is taken as the nearest) | Relays only. How long a relay waits before it asks a device again which channels it holds, and before it takes again a channel it dropped to make room. | parameter-rationale.md SS4 |

> **v1 status.** The defaults are those of `ReplicationConfig` in
> `crates/cordelia-core/src/config.rs`. A device's pull runs every
> `REALTIME_SYNC_INTERVAL_SECS` (10 seconds), a constant of `protocol.rs`.

### 2.6 `[limits]`

Rate limiting and resource caps. Protects against DoS, Sybil attacks, and storage exhaustion.

| Parameter | Type | Default | Valid Range | Description | Source |
|-----------|------|---------|-------------|-------------|--------|
| `max_inbound_connections` | integer | `200` | > 0 | Maximum total inbound QUIC connections. | network-protocol.md SS12.4 |
| `max_connections_per_ip` | integer | `16` | > 0 | Maximum connections from a single IP address. | network-protocol.md SS12.4 |
| `max_connections_per_subnet` | integer | `20` | > 0 | Maximum connections from a single /24 subnet. | network-protocol.md SS12.4 |
| `max_streams_per_connection` | integer | `64` | > 0 | Maximum concurrent QUIC streams per connection. | network-protocol.md SS12.4 |
| `max_item_bytes` | integer | `65536` (64 KB) | > 0 | Maximum size of a single item in bytes, as it travels. The limit is compiled in (`MAX_ITEM_BYTES`) and checked by the sender, each relay and the receiving device; this setting is not read. | network-protocol.md SS9.2, SS12.4 |
| `max_message_bytes` | integer | `1048576` (1 MB) | > 0 | Maximum wire message size. Messages exceeding this are rejected and the stream is reset. | network-protocol.md SS3.1, SS12.4 |
| `writes_per_peer_per_minute` | integer | `10` | > 0 | Maximum writes accepted from a single peer per minute. | network-protocol.md SS12.4 |
| `writes_per_channel_per_minute` | integer | `100` | > 0 | Maximum writes per channel per minute (aggregate across all peers). | network-protocol.md SS12.4 |
| `channels_proved_on_a_connection` | integer | `1024` | 2-1024 (a value outside is taken as the nearest) | The most channels whose keys one connection proves: what a relay remembers for a connection, and what a device sends on one. It can only be set lower than the protocol's own bound, which both ends go by. No deployment sets it: a test lowers it, on a relay and on its devices alike. | decision 2026-10-04 §2.4, §16 |
| `max_bytes_per_peer_per_second` | integer | `10485760` (10 MB/s) | > 0 | Maximum bandwidth per peer per second. | network-protocol.md SS16.4, SS12.4 |
| `max_push_items_per_channel_per_minute` | integer | `1000` | > 0 | Maximum push items per channel per minute. | network-protocol.md SS16.4, SS12.4 |
| `max_relay_fanout_per_second` | integer | `100` | > 0 | Relay re-push rate cap (items per second). Only relevant for relay nodes. | network-protocol.md SS16.4, SS12.4 |
| `max_relay_storage_bytes` | integer | `10737418240` (10 GB) | > 0 | Relay cache size limit. Only relevant for relay nodes. | network-protocol.md SS16.3, SS12.4 |
| `bootstrap_connections_per_ip_per_hour` | integer | `5` | > 0 | Bootnode rate limit: max bootstrap connections per source IP per hour. Only relevant for bootnode nodes. | network-protocol.md SS16.2.1, SS12.4 |
| `probe_interval_secs` | integer | `300` | > 0 | Relay health probe interval in seconds. | network-protocol.md SS16.1.2, SS12.4 |
| `probe_timeout_secs` | integer | `60` | > 0 | Probe delivery timeout in seconds. | network-protocol.md SS16.1.2, SS12.4 |

### 2.7 `[memory]`

Memory model parameters: L2 storage quota, prefetch budget, expiry sweep, and novelty filtering.

| Parameter | Type | Default | Valid Range | Phase | Description | Source |
|-----------|------|---------|-------------|-------|-------------|--------|
| `l2_quota_mb` | integer | `5` | > 0 | 1 | L2 soft quota per channel in megabytes. At 90%, a warning is logged. At 100%, oldest interrupt-domain items are tombstoned to reclaim space. | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS4.1 |
| `prefetch_budget_bytes` | integer | `51200` (50 KB) | > 0 | 1 | Maximum total UTF-8 byte length of decrypted L2 content fetched during session prefetch. Value-domain items are capped at 20 most recently updated. If total exceeds budget, items ranked by `updated_at` descending and truncated. | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS7.3 |
| `sweep_interval_hours` | integer | `24` | 1-168 | 1 | Hours between expiry sweep runs. Sweep is also triggered on session start. Idempotent and safe to run concurrently. | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS8.5 |
| `novelty_threshold` | float | `0.3` | 0.0-1.0 | 2 | Minimum novelty score for automatic memory writes. Candidates below this are not persisted. Phase 1 explicit writes are always persisted regardless of this threshold. | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS8.4 |

### 2.8 `[search]`

Search tuning parameters for hybrid FTS5 + vector similarity scoring.

| Parameter | Type | Default | Valid Range | Description | Source |
|-----------|------|---------|-------------|-------------|--------|
| `dominant_weight` | float | `0.7` | 0.5-0.9 | Weight for the dominant signal in hybrid search scoring. Formula: `score = dominant_weight * max(semantic, keyword) + (1 - dominant_weight) * min(semantic, keyword)`. The stronger signal leads per-result. | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7, [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS7.2 |
| `embedding_model` | string | `"nomic-embed-text-v1.5"` | Any Ollama model name | Embedding model identifier. Must be available via Ollama when `embedding_enabled = true`. | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7 |
| `ollama_url` | string | `"http://localhost:11434"` | URL | Ollama API base URL for embedding generation. | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7 |
| `embedding_enabled` | boolean | `true` | `true` / `false` | Enable semantic search and embedding generation. Set to `false` on machines without Ollama or GPU. When `false`, search uses FTS5 only. | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7 |
| `embedding_queue_size` | integer | `1000` | 100-10000 | Maximum pending embedding requests in the in-process queue. Items beyond this limit are deferred to backfill. | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7 |

### 2.9 `[api]`

Nothing reads this section any more. The local API is a Unix socket in the data directory, for the node's own user alone, with no address, no port and no token ([decision 2026-12-23](../decisions/2026-12-23-the-local-api-on-a-socket.md)). A configuration that has it still loads, whatever it holds.

### 2.10 `[logging]`

Log output configuration: level, format, rotation.

> **v1 status (#105).** `level` and `format` are read when the node
> starts. The node writes its log to stdout: `output`, `file_max_bytes`
> and `file_max_count` are not read, and whatever runs the node keeps the
> log. `text` is in colour only at a terminal where `NO_COLOR` is not set.
> `json` is one object a line, never in colour: `timestamp`, `level`,
> `message`, `target` (the part of the node), and the event's fields
> beside them. Any other `format` is refused when the node starts. The
> governor's tick and the P2P heartbeat are written at `debug`.

| Parameter | Type | Default | Valid Values | Description | Source |
|-----------|------|---------|--------------|-------------|--------|
| `level` | string | `"info"` | `"trace"`, `"debug"`, `"info"`, `"warn"`, `"error"` | Log verbosity. See operations.md SS6.1 for level semantics. | operations.md SS5.1 |
| `format` | string | `"text"` | `"text"`, `"json"` | Log output format. `text` is human-readable; `json` is structured for log aggregation. | operations.md SS5.1 |
| `output` | string | `"stderr"` | `"stderr"`, `"stdout"`, or file path | Log destination. When set to a file path, rotation is enabled. When set to stderr (default), rely on the system service manager for log management. | operations.md SS5.1 |
| `file_max_bytes` | integer | `10485760` (10 MB) | > 0 | Maximum log file size before rotation. Only applicable when `output` is a file path. | operations.md SS5.1 |
| `file_max_count` | integer | `5` | > 0 | Number of rotated log files to retain. Naming: `cordelia.log`, `cordelia.log.1`, ..., `cordelia.log.N`. Oldest file deleted when count exceeded. | operations.md SS5.1 |

---

### 2.11 `[history]`

Local history: the text of a memory file as it was before sync replaced or removed it (decision 2026-09-30 §4.5b). Read when the node starts.

| Parameter | Type | Default | Valid Range | Phase | Description | Source |
|-----------|------|---------|-------------|-------|-------------|--------|
| `days` | integer | `30` | >= 0 | 1 | How long a kept text stays. `0` turns history off and removes what is kept. | parameter-rationale.md §10 |
| `max_bytes` | integer | `268435456` (256 MB) | >= 0 | 1 | The most that is kept. Over it, the oldest records go first. | parameter-rationale.md §10 |

Both bounds are applied when the node starts, every hour that the machine is awake, and at the end of a sync cycle once more than an eighth of `max_bytes` has been kept since they were last applied. Between two of those the store can hold more than `max_bytes`. A record larger than `max_bytes` goes the next time, and with `max_bytes = 0` nothing stays past it: texts are still kept before each change, and are there to restore only until then.

### 2.12 `[messages]`

Messages between the person's own agents (decision 2026-10-09 §6). Read when the node starts.

| Parameter | Type | Default | Valid Range | Phase | Description | Source |
|-----------|------|---------|-------------|-------|-------------|--------|
| `per_folder_per_hour` | integer | `20` | 0 to 20 | 1 | The most messages that the agent of one folder sends in an hour. It may lower a folder's limit and may not raise it: the device's limit of 60 and its ring of 64 are sized on 20. `0` turns sending off for every folder of the device, and `cordelia msg send` is then refused with `sending_off`. | parameter-rationale.md §12.12 |
| `git_wait_ms` | integer | not set: 10000 | 1 to 10000 (`STREAM_TIMEOUT_SECS` in milliseconds) | 1 | The command's, not the node's: how long `cordelia msg read` and `msg send` wait for git to say which folder they run in, in milliseconds, before they refuse with `folder_not_known`. It exists so that a test need not wait; no deployment sets it. | parameter-rationale.md §6 |
| `answer_wait_ms` | integer | not set: 30000 | 1 to 30000 (the default wait, in milliseconds) | 1 | The command's, not the node's: how long `cordelia msg read` and `msg send` wait for the node to answer what they ask, in milliseconds, before they say that it did not answer. Not set, they wait as long as a command waits for the node to say its version. It exists so that a test need not wait; no deployment sets it. | parameter-rationale.md §6 |

A value over 20, or a wait outside its range, is refused when the configuration is loaded: the node does not start, and every command that reads the configuration says why. Whatever is set, a device sends at most 60 messages an hour, its sends again included, and a message to every name counts as one.

### 2.13 `[members]`

The lists of the repositories a device follows (decision 2026-11-06 (joining), rule 3). Read when the node starts. **Only a test sets it:** no deployment has this table, and a configuration that does not set it is not written with it.

| Parameter | Type | Default | Valid Range | Phase | Description | Source |
|-----------|------|---------|-------------|-------|-------------|--------|
| `read_interval_secs` | integer | not set: 600 | 1 to 600 (`MEMBERS_READ_INTERVAL_SECS`) | 1 | Test only. How often the node reads each list it follows, in seconds, besides at its start and when a person follows a repository. It exists so that a test of a join need not wait ten minutes for each read; it may only lower the interval. | parameter-rationale.md §12.14 |

A value outside its range is refused when the configuration is loaded, as `[messages]`'s waits are.

### 2.14 `[metrics]`

A listener of the node's counts, apart from the API (#105). **Off where `listen` is not set,** and a configuration that does not set it is not written with it.

| Parameter | Type | Default | Valid Values | Phase | Description | Source |
|-----------|------|---------|--------------|-------|-------------|--------|
| `listen` | string | not set: no listener | An IP address and a port, as `127.0.0.1:9475` or `[::1]:9475` | 1 | Where the listener binds. A name is not taken. Its one route, `GET /metrics`, needs no token and serves the counts in Prometheus's text format: what `/api/v1/metrics/load` serves, less each series that a relay's key labels, with `cordelia_build_info` and `cordelia_start_time_seconds`, what a relay holds against its cap, and whether each configured relay is connected (operations.md §8.2). Whoever can reach the address reads the counts: where it is not a loopback address, the node warns when it starts. The listener runs on one thread of its own. It holds at most `METRICS_MAX_CONNECTIONS` (4) connections at once, answers one request on each with `Connection: close`, and gives each one `STREAM_TIMEOUT_SECS` (10 s) for its whole life. | parameter-rationale.md §15 |

An address that is not an IP address and a port is refused when the node starts, and so is one that cannot be bound: the node changes nothing, and says why. It names where the address was set: `[metrics] listen`, or `CORDELIA_METRICS_LISTEN`.

### 2.15 `[secrets]`

Secrets that an agent uses by name (decision 2026-12-22 (secrets)): a trial. **Off where `enabled` is not `true`,** and a configuration that sets nothing of it is not written with it.

| Parameter | Type | Default | Valid Values | Phase | Description | Source |
|-----------|------|---------|--------------|-------|-------------|--------|
| `enabled` | boolean | `false` | `true` or `false` | 1 | Turns secrets on for this device. The node reads it when it starts, and each command reads it each time. Off, `cordelia secret list`, `rm`, `clear` and `logout` work, and every other `secret` command refuses. The check of memory files and messages goes on by what it knows. | rule 10 |

Each vault is a table of its own, `[secrets.vaults.<vault>]`. Its name has 1 to 32 characters: small letters, digits and `-`, with a letter first. The commands read it, and the node does not. A setting that cannot be used is refused by the command that needs it, and stops no node.

| Parameter | Type | Default | Valid Values | Phase | Description | Source |
|-----------|------|---------|--------------|-------|-------------|--------|
| `address` | string | none: required | `https://` and a host, or `http://` and a loopback address, each with a port or without | 1 | Where the vault answers. Nothing may follow the port. `localhost` is a name, and not a loopback address: write `127.0.0.1`. | rule 2 |
| `namespace` | string | not set | Parts of letters, digits, `_`, `.` and `-`, with `/` between them | 1 | The vault's namespace. | rule 2 |
| `ca_cert` | string | not set: the system's roots alone | The full path of a file, of 64 KiB at most | 1 | The certificate, in PEM, of the authority that signed the vault's own, for a vault whose authority the system does not know. OpenBao's program trusts it beside the system's roots, and not in their place. | rules 2 and 3 |
| `bao` | string | not set: found on the PATH at `cordelia secret login` | The full path of a program | 1 | OpenBao's program, which reads the vault. | rules 2 and 3 |

A login is bound to all four. Where any of them changes, a run refuses until the person logs out and in again.

## 3. Example Configuration

A complete annotated `config.toml` with all sections and default values:

```toml
# ~/.cordelia/config.toml
# Generated by: cordelia init
# All parameters shown with their default values.

# --- Identity ---
# Written by cordelia init. Generally not edited manually.
[identity]
entity_id = "russwing_a1b2"               # Informational, derived from public key
public_key = "cordelia_pk1..."             # Ed25519 public key (Bech32, read-only)

# --- Node ---
[node]
p2p_port = 9474                            # P2P transport port (UDP, QUIC)
data_dir = "~/.cordelia"                   # Base data directory (~ expanded at startup)
max_storage_bytes = 1073741824             # 1 GB local storage limit

# --- Network ---
[network]
listen_addr = "0.0.0.0:9474"              # P2P listen address (UDP, QUIC)
role = "personal"                          # "personal" | "bootnode" | "relay"

# Relays: where to dial, and the key that must answer there. The default
# relays' keys are compiled in.
[[network.bootnodes]]
addr = "relay1.cordelia.seeddrill.ai:9474"

[[network.bootnodes]]
addr = "relay2.cordelia.seeddrill.ai:9474"

# --- Governor ---
# Peer management targets and timing. Controls Hot/Warm/Cold peer lifecycle.
# Defaults match Personal Node profile (network-protocol.md SS8.6).
# See SS8.6 for Relay and Bootnode profiles.
[governor]
hot_min = 2                                # Below this, promote aggressively
hot_max = 2                                # Above this, demote worst-scoring
hot_min_relays = 1                         # Minimum relay peers in hot set
warm_min = 3                               # Below this, connect cold peers
warm_max = 10                              # Maximum warm+hot peers
cold_max = 50                              # Maximum known peer addresses
tick_interval_secs = 10                    # Governor tick interval
churn_interval_secs = 3600                 # Base churn interval (1 hour)
churn_jitter_secs = 300                    # Random jitter on churn interval
churn_fraction = 0.2                       # Fraction of warm peers swapped per cycle
min_warm_tenure_secs = 300                 # Minimum warm time before Hot promotion (5 min)
hysteresis_secs = 90                       # Cooldown after demotion
keepalive_timeout_secs = 90                # Dead detection threshold
stale_threshold_secs = 1800                # No items for 30 min = priority demotion
max_connection_retries = 5                 # Stop connecting after this many failures
clear_failure_delay_secs = 120             # Clear failure count after being Hot for this long

# --- Replication ---
[replication]
relay_ask_again_secs = 600                 # A relay asks its devices what they hold this often

# --- Rate Limits ---
[limits]
max_inbound_connections = 200              # Total inbound QUIC connections
max_connections_per_ip = 16                # Connections per IP
max_connections_per_subnet = 20            # Connections per /24 subnet
max_streams_per_connection = 64            # QUIC streams per connection
max_item_bytes = 65536                     # 64 KB per item
max_message_bytes = 1048576                # 1 MB per wire message
writes_per_peer_per_minute = 10            # Per-peer write rate
writes_per_channel_per_minute = 100        # Per-channel write rate (aggregate)
max_bytes_per_peer_per_second = 10485760   # 10 MB/s per peer bandwidth cap
max_push_items_per_channel_per_minute = 1000  # Push rate per channel
max_relay_fanout_per_second = 100          # Relay re-push rate cap
max_relay_storage_bytes = 10737418240      # 10 GB relay cache
bootstrap_connections_per_ip_per_hour = 5  # Bootnode connection rate limit
probe_interval_secs = 300                  # Relay health probe interval
probe_timeout_secs = 60                    # Probe delivery timeout

# --- Memory ---
[memory]
l2_quota_mb = 5                            # L2 soft quota per channel (MB)
prefetch_budget_bytes = 51200              # Session prefetch budget (50 KB)
sweep_interval_hours = 24                  # Expiry sweep interval (hours, range 1-168)
novelty_threshold = 0.3                    # Phase 2: minimum novelty for auto-writes (0.0-1.0)

# --- Search ---
[search]
dominant_weight = 0.7                      # Hybrid search dominant signal weight (0.5-0.9)
embedding_model = "nomic-embed-text-v1.5"   # Ollama model for embeddings
ollama_url = "http://localhost:11434"        # Ollama API endpoint
embedding_enabled = true                     # false = FTS5-only search
embedding_queue_size = 1000                  # Pending embedding request cap

# --- Logging ---
[logging]
level = "info"                             # trace | debug | info | warn | error
format = "text"                            # text | json
output = "stderr"                          # stderr | stdout | file path
file_max_bytes = 10485760                  # 10 MB per log file (when output = file)
file_max_count = 5                         # Rotated log files to retain

# --- Local history ---
[history]
days = 30                                  # How long a replaced text is kept (0 = off, and removes what is kept)
max_bytes = 268435456                      # 256 MB; over it the oldest records go first

# --- Messages between your own agents ---
[messages]
per_folder_per_hour = 20                   # 0 to 20; 0 turns sending off for every folder
```

---

## 4. Environment Variable Overrides

Environment variables override `config.toml` values. All use the `CORDELIA_` prefix but one: `RUST_LOG`, where it is set to one that can be read, is the node's log filter in place of `logging.level`.

### 4.1 Supported Overrides

| Variable | Overrides | Example | Source |
|----------|-----------|---------|--------|
| `CORDELIA_P2P_PORT` | `node.p2p_port` | `9474` | operations.md SS5.2 |
| `CORDELIA_DATA_DIR` | `node.data_dir` | `/data/cordelia` | operations.md SS5.2 |
| `CORDELIA_LOG_LEVEL` | `logging.level` | `debug` | operations.md SS5.2 |
| `CORDELIA_LOG_FORMAT` | `logging.format` | `json` | operations.md SS5.2 |
| `CORDELIA_LISTEN_ADDR` | `network.listen_addr` | `0.0.0.0:9474` | operations.md SS5.2 |
| `CORDELIA_METRICS_LISTEN` | `metrics.listen` | `127.0.0.1:9475` | #105 |

An empty `CORDELIA_LOG_FORMAT` or `CORDELIA_METRICS_LISTEN` is not set: the file's value stands. A Compose file passes each on from `.env` whether or not it is set there (`deploy/relay/compose.yml`).

`CORDELIA_HTTP_PORT` and `CORDELIA_BIND_ADDRESS` are no longer read (decision 2026-12-23 (socket), rule 6).

No variable sets the relays (`network.bootnodes`) or the role: those are read from the file alone. Which file that is can be set: the binary takes `CORDELIA_CONFIG` for the path of the configuration, where `--config` is not given. `CORDELIA_SWARM_INDEX`, `CORDELIA_LEAD_IDENTITY_PATH` and `CORDELIA_LEAD_ENTITY_ID`, for the swarm settings from before v1, are no longer read (decision 2026-11-10 (older kind), rule 2).

See SS4.2 for SDK-specific variables (`CORDELIA_TOKEN`).

### 4.2 SDK Environment Variables

> **v1 status.** No SDK is built, and no node has a token (decision 2026-12-23 (socket), rule 3).

The SDK (`@seeddrill/cordelia`) uses a separate variable for API token discovery (sdk-api-reference.md SS8):

| Variable | Purpose | Priority |
|----------|---------|----------|
| `CORDELIA_TOKEN` | Bearer token for SDK to authenticate with the node API | After explicit constructor arg, before file-based discovery (`~/.cordelia/node-token`) |

### 4.3 Precedence Order

```
CLI flags  >  Environment variables  >  config.toml  >  Compiled defaults
```

For the SDK token specifically:

```
Constructor arg  >  CORDELIA_TOKEN env var  >  ~/.cordelia/node-token file
```

---

## 5. Validation

### 5.1 Startup Validation

The node validates configuration at startup. Invalid configuration prevents the node from starting (exit code 3, per operations.md SS4.7).

**Hard errors (node refuses to start):**

| Condition | Error |
|-----------|-------|
| Something that is no socket is at `api.sock` in the data directory | `The node needs the path ... for its socket, and something else is there.` It is left as it is |
| The data directory is on a volume that holds no sockets | `The node cannot make its socket at ...`, with why |
| `api.sock` is another user's, as a node that root started leaves it, and the data directory's lock could not be taken | `The socket ... belongs to another user of this machine`, with what to remove |
| `config.toml` contains invalid TOML syntax | `config parse error` |
| Key files (`identity.key`) are world-readable (mode & 0044 != 0) | `permission denied on key file` |
| `node.p2p_port` already in use, where the node listens | `address already in use` |
| `messages.per_folder_per_hour` is over 20 (SS2.12) | `[messages] per_folder_per_hour is ...: it may be from 0 to 20` |
| `messages.git_wait_ms` is outside 1 to 10000, or `messages.answer_wait_ms` outside 1 to 30000 (SS2.12) | `[messages] git_wait_ms is ...: it may be from 1 to 10000` (or `answer_wait_ms`, to 30000) |
| `members.read_interval_secs` is outside 1 to 600 (SS2.13) | `[members] read_interval_secs is ...: it may be from 1 to 600` |

**Warnings (node starts, logs warning):**

| Condition | Warning |
|-----------|---------|
| Key file permissions are not exactly 0600 (group-readable but not world-readable, e.g., mode 0640) | `file permissions too open` |
| `l2_quota_mb` quota at 90% | `L2 quota warning` |

### 5.2 Invalid Value Behaviour

- **Out-of-range values for bounded parameters** (e.g., `dominant_weight = 1.5`): Node logs an error and refuses to start. It does NOT silently fall back to defaults -- this prevents operators from running with unexpected configuration.

  **Note:** This strict behaviour applies to ALL bounded parameters across all sections. If other specs describe lenient behaviour (e.g., clamping to valid range), this document takes precedence. Lenient validation may apply only when documented as a specific exception in the parameter's table entry.

- **Unknown sections or keys**: Ignored with a DEBUG-level log message. This supports forward-compatibility (newer config files read by older binaries).
- **Missing sections**: All sections are optional. Missing sections use compiled defaults for all parameters in that section.
- **Missing parameters within a section**: Missing parameters use their compiled defaults. Partial sections are valid.

### 5.3 Required vs Optional Parameters

All parameters are optional. The only hard requirement is that the config file, if present, must be valid TOML. An empty file is valid and produces a fully functional node with default settings.

The `identity.entity_id` and `identity.public_key` fields are written by `cordelia init` and are effectively required for a functioning node, but they are generated, not user-supplied.

### 5.4 Security Constraints

These are hard invariants enforced at startup (operations.md SS5.4, network-protocol.md SS12.2):

1. **The local API is the user's own**: it is a Unix socket in the data directory, mode 0600, and answers no other user of the machine, root included (decision 2026-12-23 (socket), rule 2). Nothing sets it to listen elsewhere.

2. **Key file permissions**: The file at `~/.cordelia/identity.key` MUST have mode 0600. The node warns on startup if permissions are too open and MUST refuse to start if key files are world-readable.

3. **Data directory permissions**: `~/.cordelia` SHOULD have mode 0700.

> **v1 status.** A node has no key file for each channel. What a device's
> channels are derived from, the person secret, is in the database
> (`cordelia.db`, mode 0600), so that it changes in one transaction with a
> statement (decision 2026-10-04 §3). Whoever can read that file can read
> every name of the person's. A folder `channel-keys/` or `before-<version>`
> that an earlier version left is read by nothing, and a person may remove
> it (decision 2026-11-10 (older kind), rule 9).
>
> **The data directory is its owner's alone.** `cordelia init` and the
> install script make it with mode 0700, and the
> configuration file that `init` writes is 0600; the install script sets the
> one in a directory that it makes 0600 as well. **A directory that is there
> already is set to 0700 only where others than its owner and its group can
> read, write or enter it,** by `init`, the install script and a node that
> starts, and each says so (`init` and the script on their output, the node
> once in its log): a directory shared with its group on purpose, and open to
> nobody else, is left as it is, with the configuration file in it. Where
> `init` cannot set the directory's mode (the directory is another's, or its
> volume refuses the change) it says so in one line, with why, and goes on:
> only a directory that cannot be made is an error. A node that starts on a
> data directory that is open to others sets it to 0700, and the
> configuration file to 0600 where that file is in the directory. It does so
> once its lock is held, and before it makes its socket there. Nothing
> else's mode changes, and a configuration file that is kept elsewhere is
> left as whoever put it there set it. That holds for a `config.toml` in the
> directory that is a symbolic link: `init`, the install script and the node
> set no mode through a link. (The data directory itself may be a link:
> what it leads to is the data directory, and is set.)

---

## 6. Contradictions Resolved

This section documents contradictions between source specs that this document resolves.

### 6.1 Governor Section Placement

- **operations.md SS5.1**: Places `hot_max`, `hot_min`, `warm_max`, `warm_min`, `cold_max` under `[network]`.
- **network-protocol.md SS12.2**: Places all governor parameters under `[governor]`.
- **Resolution**: `[governor]` is canonical. operations.md SS5.1 included a comment acknowledging this (`Implementations should use [governor] as the canonical TOML section`).

### 6.2 Bootnode Syntax

- **operations.md SS5.1**: Uses a flat string array: `bootnodes = ["host:port", ...]`.
- **network-protocol.md SS12.2**: Uses TOML array-of-tables: `[[network.bootnodes]]` with `addr` field.
- **Resolution**: Array-of-tables syntax is canonical. It is extensible for future fields (e.g., `role`, `priority`, `pubkey`).

### 6.3 DNS Discovery Protocol

- **operations.md SS5.1**: `dns_discovery = "_cordelia._tcp.seeddrill.ai"` (uses `_tcp`).
- **network-protocol.md SS10.2**: SRV records use `_cordelia._udp.seeddrill.ai` (uses `_udp`).
- **Resolution**: `_udp` is canonical. QUIC runs over UDP (network-protocol.md SS2.1), so the SRV record MUST use `_udp`. The `_tcp` reference in operations.md is an error.

### 6.4 API Address Configuration

- **network-protocol.md SS12.2**: Single `api_addr = "127.0.0.1:9473"` under `[network]`.
- **operations.md SS5.1**: Split into `api.bind_address` and `node.http_port`.
- **Resolution**: Neither. The API has no address and no port (decision 2026-12-23 (socket)).

---

## 7. Cross-Reference Index

Which spec defines each section:

| Section | Primary Source | Secondary Sources |
|---------|---------------|-------------------|
| `[identity]` | network-protocol.md SS12.1 | operations.md SS2.5 |
| `[node]` | operations.md SS5.1 | -- |
| `[network]` | network-protocol.md SS12.2 | operations.md SS5.1 |
| `[governor]` | network-protocol.md SS5.3-5.5, SS12.2 | operations.md SS5.1 (note) |
| `[replication]` | network-protocol.md SS12.3 | -- |
| `[limits]` | network-protocol.md SS9, SS12.4, SS16 | -- |
| `[memory]` | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS4.1, SS7.3, SS8.4, SS8.5 | -- |
| `[search]` | [search-indexing.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/search-indexing.md) SS7 | [memory-model.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/specs/memory-model.md) SS7.2 |
| `[api]` | operations.md SS5.1, SS5.4 | network-protocol.md SS12.2 |
| `[logging]` | operations.md SS5.1, SS6 | -- |
| `[metrics]` | operations.md SS8.2 | parameter-rationale.md §15 |

---

*Draft: 2026-03-12. Canonical config.toml reference -- all specs defer to this document for configuration parameters.*
