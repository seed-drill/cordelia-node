# Operations Specification

**Status**: Draft
**Author**: Russell Wing, Claude (Opus 4.6)
**Date**: 2026-03-11
**Scope**: Phase 1 (Encrypted Pub/Sub MVP)
**Implements**: WP5 (Local Enrollment CLI), WP7 (Install Script + Packaging), WP13 (CLI Stats + Metrics)
**Depends on**: specs/ecies-envelope-encryption.md, specs/channels-api.md, specs/network-protocol.md

> **v1 status.** Device pairing (§3) is replaced by a recovery phrase and two
> commands: `cordelia phrase` on one device, then `cordelia add-device` there
> and `cordelia accept` on each other (see the README, and the
> [decision record of 2026-10-04](../decisions/2026-10-04-a-persons-devices.md)).
> The commands of this version are in §4.1. The install script pins a release
> with `CORDELIA_VERSION`, and run again with a later one it upgrades and
> restarts the node (`CORDELIA_NO_RESTART=1` leaves the node as it is). Relays
> are run from [`deploy/relay/`](../../deploy/relay/)
> ([decision record of 2026-09-30](../decisions/2026-09-30-agent-memory-sync.md) §4.6).
> The upgrade to this version, which takes over only a data directory that
> 0.2.0-alpha.19 left, is in §10.5.

---

## 1. Installation

### 1.1 One-Line Install

```bash
curl -fsSL https://seeddrill.ai/install.sh | sh
```

The install script:

1. Detects platform and architecture
2. Downloads the correct binary from GitHub Releases
3. Verifies SHA-256 checksum (published alongside each release)
4. If a binary already exists at `~/.cordelia/bin/cordelia`, renames it to `cordelia.prev` (for rollback, §10.4)
5. Installs binary to `~/.cordelia/bin/cordelia`
6. Prompts before modifying shell RC files (skipped in `--non-interactive` mode). Adds `~/.cordelia/bin` to `PATH` (appends to `~/.bashrc`, `~/.zshrc`, or `~/.profile`)
7. Runs `cordelia init` if `~/.cordelia/config.toml` does not exist
8. Installs system service (launchctl on macOS, systemd on Linux)

> **v1 status.** The script runs `cordelia init --non-interactive` on a
> machine that has no key yet (`~/.cordelia/identity.key`): so run, `init`
> does not end by saying to run `cordelia start`. Such a first install then
> starts the node as the service: `systemctl --user daemon-reload` and
> `systemctl --user enable --now cordelia` on Linux, and on macOS `launchctl
> bootstrap gui/<uid>` of the plist, once. Over ssh, where the job is
> loaded already in the GUI domain of the Mac's login, it is not
> bootstrapped again. The script waits for the node to answer, as for a
> restart (`CORDELIA_ANSWER_WAIT_SECS`). What the line for a program says of
> a first install:
>
> - Started, and the node answers: `running=<version> restart=not-needed`,
>   exit 0.
> - Not started, as asked (`CORDELIA_NO_START=1`), or with no service
>   manager to start it: `running=none restart=not-needed`, exit 0.
> - Refused by the service manager: what it said is printed, then
>   `running=none restart=failed`, exit 3.
> - Started, and the node does not answer in the wait:
>   `running=unknown restart=needed`, exit 3, as for an upgrade.
>
> The install stands in each case. `CORDELIA_NO_RESTART=1` does not stop a
> first start, nor its exit 3. Nothing is started where the script finds a
> node already: the service's own job, or the node of this data directory,
> which answers `cordelia status`.
>
> Another node on the machine does not stop this one: another user's, one
> with a data directory of its own, or a relay in a container. The API has
> no port, and a personal node listens on none (decision 2026-12-23
> (socket), rule 1).
>
> On Linux, where the user does not linger, the script says after the
> start that the node runs only while they are logged in. It names the one
> command that starts it with the machine and keeps it running: `sudo loginctl enable-linger <user>`. On macOS, where Login
> Items has the node switched off, the script says so after the start
> (§7.1). The script refuses to run under `sudo` (`SUDO_USER` set): it sets
> the node up for the user who runs it.
>
> A first install ends with, in this order: the one command that starts
> the node, where it was not started; the three ways on for a machine that
> follows no recovery phrase (§2.1), each with its command (`cordelia
> phrase`, `cordelia id` for `cordelia add-device` on a machine that has
> the phrase, `cordelia recover`); and `cordelia sync claude` and `cordelia
> sync map <folder>`. A later run starts nothing, since a person may have
> stopped the node on purpose. So does a run after a first install that
> did not finish, since `init` made the key. It ends as it did: with what
> became of the node that is running, or the command that starts one, and
> the line for a program. On Linux with no systemd user session that
> answers (a container, WSL2 without systemd, or a login that has none),
> the service's file is written and cannot be started: the command that
> starts the node is then `cordelia start`, run by hand, and the script
> says that it runs until that terminal is closed.

### 1.2 Platform Matrix

| Platform | Architecture | Binary | Service Manager |
|----------|-------------|--------|-----------------|
| macOS | x86_64 | `cordelia-darwin-amd64` | launchctl (LaunchAgent) |
| macOS | ARM64 (Apple Silicon) | `cordelia-darwin-arm64` | launchctl (LaunchAgent) |
| Linux | x86_64 | `cordelia-linux-amd64` | systemd |
| Linux | ARM64 | `cordelia-linux-arm64` | systemd |

Windows is not supported in Phase 1. WSL2 uses the Linux binary.

### 1.3 Binary Verification

Each GitHub Release includes:

| File | Purpose |
|------|---------|
| `cordelia-<platform>-<arch>` | Binary |
| `cordelia-<platform>-<arch>.sha256` | SHA-256 checksum |
| `checksums.txt` | All checksums in one file |

The install script verifies the checksum before installing:

```bash
echo "<expected_hash>  cordelia" | sha256sum -c -
```

If verification fails, the script aborts with exit code 1 and prints the mismatch. It aborts too where the published checksum is not a SHA-256, and where the machine has none of `sha256sum`, `shasum` and `openssl` to work one out: nothing is installed unchecked.

GPG signature verification is Phase 2 (requires Seed Drill signing key infrastructure).

**Integrity note:** The install script is served over HTTPS (TLS), at `https://seeddrill.ai/install.sh`. For maximum security, download the script first, inspect it, then run it. Or use the manual install procedure (§1.4) which performs checksum verification externally. This pattern is standard practice (Rust's rustup, Homebrew, nvm).

**Enterprise note:** Enterprise deployments should use the manual install procedure (§1.4) until GPG signature verification is available (Phase 2). SHA-256 checksums from the same server as the binary provide integrity verification against transport corruption but not against server compromise.

### 1.4 Manual Install

```bash
# Download binary
curl -LO https://github.com/seed-drill/cordelia-node/releases/latest/download/cordelia-darwin-arm64

# Verify checksum
curl -LO https://github.com/seed-drill/cordelia-node/releases/latest/download/cordelia-darwin-arm64.sha256
sha256sum -c cordelia-darwin-arm64.sha256

# Install
chmod +x cordelia-darwin-arm64
mv cordelia-darwin-arm64 ~/.cordelia/bin/cordelia

# Initialise
cordelia init
```

### 1.5 Uninstall

```bash
# Stop the node and remove its service:
#   macOS: launchctl unload ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist
#          rm ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist
#   Linux: systemctl --user disable --now cordelia
#          rm ~/.config/systemd/user/cordelia.service && systemctl --user daemon-reload
rm -rf ~/.cordelia/bin/                # remove the binary
```

`cordelia stop` is not implemented: the node is stopped through its service.

Data directory (`~/.cordelia/`) is preserved by default. The user must explicitly delete it to remove keys and data.

---

## 2. First-Run: `cordelia init`

### 2.1 What Happens

```
$ cordelia init
Made this device's key and database in ~/.cordelia. Run `cordelia start` to begin.
```

> **v1 status.** `cordelia init` creates this device's key, its
> configuration and its database, and no channel: there is no personal
> channel until there is a recovery phrase. `cordelia start` runs the node.
> A device that follows no phrase publishes nothing, and its status says "no
> recovery phrase yet. Memory stays on this machine.", and then three ways
> on, each on a line of its own, in this order:
>
> - "If this is your first machine, make a recovery phrase here. Run
>   `cordelia phrase`."
> - "If another machine is under the recovery phrase, add this machine from
>   it. Run `cordelia add-device` there. Then run `cordelia accept` here."
> - "If you lost every device under the recovery phrase, recover here with
>   it. Run `cordelia recover`. Do not make a new recovery phrase first."
>
> `cordelia init --new-key` gives a device a new key: it leaves the devices
> it is with, keeps its memory folders and their mappings, and then follows
> no phrase. It asks at a terminal.

### 2.2 Steps

1. **Generate Ed25519 keypair** (CSPRNG, 32-byte seed)
2. **Derive X25519 key** from Ed25519 (for ECIES envelope encryption)
3. (No token is made: decision 2026-12-23 (socket), rule 3)
4. **Derive entity ID** from public key (human-memorable: `<name>_<first4hex>`)
5. **Create personal channel** (auto-subscribe, realtime, invite_only, PSK generated)
6. **Write configuration** to `~/.cordelia/config.toml`
7. **Start node temporarily** in the foreground for bootstrap (P2P on 9474)
8. **Bootstrap peer discovery** (DNS SRV lookup + hardcoded seeds)
9. **Hand off to system service** -- install and enable launchctl/systemd service, then exit the init process. The system service is the long-running daemon.

### 2.3 Files Created

| Path | Mode | Contents |
|------|------|---------|
| `~/.cordelia/config.toml` | 0600 | Node configuration |
| `~/.cordelia/identity.key` | 0600 | Ed25519 seed (32 bytes, raw). X25519 key derived on demand, never persisted separately (ecies-envelope-encryption.md §2). |
| `~/.cordelia/api.sock` | 0600 | The local API's socket, made each time the node starts (decision 2026-12-23 (socket)) |
| `~/.cordelia/cordelia.db` | 0600 | SQLite database (items, groups, FTS5) |
| `~/.cordelia/channel-keys/` | 0700 | Directory for channel PSK files |
| `~/.cordelia/channel-keys/<personal_channel_id>.key` | 0600 | Personal channel PSK |

> **v1 status.** In this version the data directory of a personal node
> holds `config.toml`, `identity.key`, `api.sock`, `cordelia.db`,
> `history/` (local history, mode 0700), and `node.lock` (mode 0600, empty:
> the file that a running node holds its lock on, §10.5). No channel has a
> key file: the keys of a device's channels are derived from the person
> secret, which is in the database. A folder `channel-keys/`, empty or with
> the key files of an earlier version, and folders `before-<version>` that
> an earlier version's first start made, are read by nothing, and a person
> may remove them (decision 2026-11-10 (older kind), rule 9; §10.5).
>
> **The data directory itself is mode 0700, and `config.toml` in it 0600.**
> `cordelia init` and the install script make them so. One that is there
> already is set to 0700, with the configuration file in it to 0600, only
> where others than its owner and its group can read, write or enter it:
> by `init`, the install script and a node that starts, and each says so,
> the node once in its log. A directory shared with its group on purpose
> is left as it is (configuration.md §5.4).

### 2.4 Idempotency

`cordelia init` is safe to run multiple times:
- If `~/.cordelia/identity.key` exists: skip key generation, print existing identity
- If `~/.cordelia/config.toml` exists: skip config generation, use existing
- If node is already running: print status and exit
- Force re-initialisation: `cordelia init --force` (warns, requires confirmation)

### 2.5 Entity ID Format

The entity ID is derived from the Ed25519 public key:

```
entity_id = <name>_<first 4 hex chars of SHA-256(public_key)>
```

Where `<name>` is provided interactively during `cordelia init` or via `--name` flag. If omitted, defaults to the OS username (lowercased, non-alphanumeric chars replaced with hyphens).

**Name validation:** Names MUST match `^[a-z][a-z0-9-]{0,30}[a-z0-9]$` (lowercase alphanumeric + hyphens, 2-32 chars, starts with letter, doesn't end with hyphen). Underscore is reserved as the separator before the hex suffix.

```
$ cordelia init --name russwing
Entity ID: russwing_a1b2
```

Entity IDs are informational only. The Ed25519 public key is the canonical identity (ecies-envelope-encryption.md §2).

### 2.6 Non-Interactive Mode

For automated deployments (CI, containers, agent provisioning):

```bash
cordelia init --name agent-01 --non-interactive
```

Skips all prompts. Uses defaults. Prints JSON to stdout:

```json
{
  "entity_id": "agent-01_c3d4",
  "public_key": "cordelia_pk1...",
  "x25519_public_key": "cordelia_xpk1...",
  "config_path": "/home/agent/.cordelia/config.toml"
}
```

---

## 3. Device Pairing: `cordelia pair` / `cordelia join`

> **v1 status.** Not built, and replaced. No key is shared between devices.
> A second device is added with `cordelia add-device <its key>` on a device
> that is in, and `cordelia accept <that device's key>` on the new one,
> within an hour, each at a terminal with its yes. What is handed over is
> the person secret, sealed in an entry of a channel that only those two
> devices can derive (decision 2026-10-04 §6). The phrase is not typed to
> add. Every device shows the addition until a person clears it there
> (`cordelia devices --clear`).

### 3.1 First Device (Initiator)

```
$ cordelia pair
Pairing code: XXXX-XXXX-XXXX
Waiting for second device... (expires in 5 minutes)
Show QR? [y/n]
```

Under the hood:
1. Generate one-time pairing code: 12 chars from uppercase alphanumeric alphabet excluding ambiguous characters (0/O, 1/I/L), effective alphabet of 30 chars, grouped as XXXX-XXXX-XXXX. Entropy: 30^12 = 5.3e17 combinations.
2. Open temporary P2P listener on a random port
3. Register pairing code with configured bootnodes (`network.bootnodes` from config.toml) via Pair-Register message (network-protocol.md §4.8): the pairing code is sent over the TLS-encrypted QUIC connection; the bootnode computes `HMAC-SHA256(bootnode_secret, pairing_code)` and stores only the HMAC with 5-minute TTL.
4. Wait for second device to connect (accepts only ONE connection per pairing session)

### 3.2 Second Device (Joiner)

```
$ cordelia join XXXX-XXXX-XXXX
Connecting to peer... done.
Receiving identity bundle... done.
Syncing channels... 3 channels, 47 items.
Ready. Your node is running.
```

Under the hood:
1. Resolve pairing code via bootnode lookup
2. Connect to first device via QUIC
3. Exchange public keys (mutual authentication)
4. Both devices display fingerprint for visual verification. Initiator user must confirm match before proceeding (in `--non-interactive` mode, fingerprint verification is skipped -- acceptable for automated provisioning in trusted networks)
5. First device sends ECIES-encrypted bundle:
   - Ed25519 private key (ECIES envelope for joiner's X25519 key, derived from joiner's Ed25519)
   - All channel PSKs (one ECIES envelope per channel)
   - Personal channel PSK
6. Second device replaces its init-generated identity with received key, re-derives all keys, starts node, begins replication

### 3.3 Pairing Security

- Pairing code is single-use (consumed on successful join)
- 5-minute expiry (configurable via `--timeout`, max 10 minutes)
- Bootnode computes `HMAC-SHA256(bootnode_secret, pairing_code)` from raw code received over TLS. Only the HMAC is stored. HMAC key is per-bootnode, never shared, preventing offline brute-force even with database access.
- Pairing codes are only registered with configured bootnodes (`network.bootnodes`), not all hot peers. This limits exposure to trusted infrastructure.
- Bootnodes MUST rate-limit pairing lookups: max 10 Pair-Lookup requests per source IP per minute. Exceeding returns a rejection.
- MITM protection: both devices display fingerprint of exchanged public keys for visual verification. Initiator MUST NOT send PairBundle until user confirms fingerprint match.
- Initiator accepts only ONE pairing connection per session. Subsequent connections are rejected with reason `session_in_use`.
- If pairing fails, initiator must generate a new code

**Security warning:** Pairing shares the Ed25519 private key with the second device. A compromised paired device has full access to the identity and all channels. Revocation requires identity rotation (new keypair, re-subscribe to all channels). Phase 4 adds per-device derived keys and selective revocation.

### 3.4 Device Limit

Phase 1: no hard limit on paired devices. All devices share the same Ed25519 identity. Each device is a full node with independent storage that converges via replication.

Phase 4: device management UI, selective revocation via key rotation.

---

## 4. CLI Reference

### 4.1 Subcommands

| Command | Description | Requires Running Node |
|---------|-------------|----------------------|
| `cordelia init` | First-run setup | No |
| `cordelia pair` | Generate pairing code | Yes |
| `cordelia join <code>` | Join with pairing code | No (starts node) |
| `cordelia status` | Node health summary | Yes |
| `cordelia peers` | List connected peers | Yes |
| `cordelia channels` | List subscribed channels | Yes |
| `cordelia stats` | Detailed metrics | Yes |
| `cordelia stop` | Not built: a node is stopped through its service (§7), or by a signal | - |
| `cordelia start` | Start the daemon (see §7 for service integration) | No |
| `cordelia export` | Export channel data (§9.3) | Yes |
| `cordelia version` | Print version and build info | No |
| `cordelia help` | Print help | No |

> **v1 status.** The commands of this version (`cordelia --help`):
>
> | Command | What it does | Asks at a terminal |
> |---------|--------------|--------------------|
> | `cordelia init` | Create this device's key and database. `--new-key` gives the device a new key | `--new-key` does |
> | `cordelia start` | Run the node. (`cordelia stop` is not built: a node is stopped by its service, or by a signal) | |
> | `cordelia status [--line \| --json \| --waybar]` | This device, its peers and memory sync. `--line` for a status bar, `--json` for tools, `--waybar` for a bar module (§4.3) | |
> | `cordelia id` | Print this device's public key | |
> | `cordelia phrase [--name <label>]` | Make the recovery phrase of your devices on this one: twelve words, shown once with their numbers and typed back one at a time | Yes |
> | `cordelia add-device <key> [--name <label>]` | Add another of your devices; then `cordelia accept` on it, within the hour. A device ID that you named with `cordelia label`, as another person's, is refused until you take the name away | Yes |
> | `cordelia accept <key>` | Take what the device that added this one hands over | Yes |
> | `cordelia devices [--clear]` | Your devices, what each has applied, and what each relay holds. `--clear` goes through what this device has to tell you | `--clear` does |
> | `cordelia remove-device <key>` | Remove one of your devices. Given a key that this device knows nothing of (it is in no list of the last change, and was not added since), it says so, and that removing it refuses that key for good, and asks a typed answer, `refuse`, before it goes on as any removal | Yes, and the phrase |
> | `cordelia renew` | Give the devices that stay a new secret: of each device added since the last change, you say whether it stays | Yes, and the phrase |
> | `cordelia settle` | Join the changes that were made apart, on a device that keeps a head set aside (decision 2026-10-24 (removal), rule 21). On a device that keeps none it is refused: "There is nothing to settle."; a closed device there asks for `cordelia renew`. There `remove-device` and `renew` make such a change too, and every change lists as removed every key this device knows to be removed (rule 20) | Yes, and the phrase |
> | `cordelia recover [--name <label>]` | On a machine that follows no phrase, with no device left that you trust: bring back what the relays hold. It asks the relays that the machine is set up with, and takes no other. Of each device it asks a typed `have`, `lost` or `hands` (§9) | Yes, and the phrase, which it asks for first |
> | `cordelia sync claude [--dir <path>] [--mapped-only] [--no-home] [--reset]` | Turn on Claude Code memory sync. Nothing syncs until a folder is mapped. `--dir` sets the Claude Code directory, and `--reset` goes back to `~/.claude`; `--no-home` unmaps the home directory; `--mapped-only` is taken, and is the only scope there is. `--all` and `--exclude` are refused | |
> | `cordelia sync map <folder> [name] [--home]`, `cordelia sync unmap <folder or name>` | Sync Claude's memory for a folder under a name, and stop. `--home` maps the home directory itself | |
> | `cordelia sync home on\|off` | Map the home directory, or unmap it | |
> | `cordelia sync never [<folder or name>...] [--not] [--clear]` | Put folders and names on this device's never-sync list, which `sync map` refuses (cordelia-node#50). A mapped folder that is on it stops at once, and stays mapped. `--not` takes them off, and `--clear` empties the list. With none, it shows the list and each folder that it holds. It maps and unmaps nothing | `--not` and `--clear` do |
> | `cordelia sync off` | Stop syncing | |
> | `cordelia sync status` | Show what syncs, what was found and what your other devices sync | |
> | `cordelia sync carry [name]` | Bring into the channels of the last change what your devices that count had sent to the relays before it, in each generation that this device left in the last 90 days; with no name, for every name this device holds | |
> | `cordelia sync carry <name> --from [<label or six words>]` | Take what a removed device signed there, in the generations that this device left. `--from` is given once for each device, which it names by its label or by the first six words of its key's fingerprint, in quotes. With no device after it, it lists the removed keys that signed there, takes nothing and asks nothing: a key whose versions the new channel holds already, all of them, is marked "already brought back". It reads on for as long as a relay has more, and says how far each is (decision 2026-10-17 §14, rule 14.13). Before its second yes it says that the text which a version replaces is kept beside the file as a conflict copy, and that the status shows a conflict until that copy is deleted | With a device named: twice a yes at most, and then the phrase |
> | `cordelia sync carry --from [<label or six words>]` | List the names that a removed device listed, or that each did, in the generations that this device left. It takes nothing | |
> | `cordelia sync carry <name> --phrase` | Read the generations whose secret this device never held, and take what your devices that count signed there. `--from` and `--phrase` together are refused | Yes, and the phrase |
> | `cordelia history [<name or folder>] [--removed] [--since <time>]`, `cordelia history show <id>`, `cordelia history drop`, `cordelia restore <id>...` | Local history: the versions that sync replaced or removed here, printing one, removing kept versions, and putting versions back | |
> | `cordelia menu --json` | The whole menu for a bar: its rows, how each stands, and what a click does (channels-api §3.22) | |
> | `cordelia peers`, `cordelia channels`, `cordelia stats` | Connected peers; the names this device holds (on a relay, how many channels it holds); what the node stores, as counts | |
>
> - **A command that asks at a terminal refuses when its input is not one,**
>   before it asks or does anything. A yes is the word `yes`.
> - **The recovery phrase is typed at the command's own prompt, with echo
>   off:** never as an argument, never over the local API. Its words are
>   asked for by number, one at a time, and nothing that is typed is shown.
>   After each word the command says whether it is a word of the list, and
>   where the phrase is being proved it says nothing more of it (decision
>   2026-10-04 §16). The command signs in its own process and forgets the
>   words before it waits for anything.
>   `remove-device`, `renew`, `settle` and `sync carry --from` ask for it
>   last, after what they show and their yes. `recover` asks for it first and
>   holds it through its prompts, since it reads at the relays with it. What
>   a command waits for afterwards (the sending after a change, the look of a
>   recovery) it waits for in a new process, which never held the phrase.
> - **A command that makes or asks for a phrase asks how the node stands
>   first,** and shows no word where the node is held up (§10.5).
> - **A command that changes anything refuses a node of another version than
>   its own,** with the note that says how to restart it. Turning sync off is
>   the exception. `cordelia status`, `cordelia sync status`, `cordelia
>   devices` and `cordelia history` still answer beside such a node, with the
>   note (decision 2026-10-04 §10.1, rule 6).
> - **A command that opens the database itself asks the data directory's
>   lock first,** the one a node holds for as long as it runs (§10.5), and
>   asks the node only where the lock tells nothing (below): opening runs
>   the schema's steps, and would step the database under the node. Where a
>   node holds the lock, `cordelia init`, where it makes the database or is
>   given `--force`, opens nothing and names the command that stops the node;
>   `cordelia stats`, `cordelia channels` and what `cordelia status` says of
>   what is stored read the database for reading only, with no step run,
>   and only where it is at their own schema version: at another the node
>   is of another version, and they open nothing, and name `cordelia status`
>   and the restart instead. Where the directory has no lock file, or its
>   lock cannot be asked, a node that takes no lock may run there: the node's
>   socket is asked as well, and a node of another version there refuses them.
>   Where the lock file is there and no node holds it, each goes on, and a
>   node on another data directory never refuses them.
> - **A command that cannot reach the node says how it is started:** the
>   command that starts the service on the system (`systemctl --user start
>   cordelia` on Linux, `launchctl load
>   ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist` on macOS), and
>   `cordelia start` where the node does not run as that service. `cordelia
>   status` says the same where the node is not running.
> - `cordelia sync exclude`, `cordelia sync include`, `cordelia sync claude
>   --exclude` and `cordelia sync claude --all` are refused, before anything
>   is sent to the node, with what to do instead: only what is mapped syncs,
>   so there is nothing to exclude.
> - `cordelia pair`, `join`, `export` and `version` below are not commands.
>   `cordelia --version` prints the version.

`cordelia start` flags:

| Flag | Description |
|------|-------------|
| `--foreground` | Run in foreground (don't hand off to system service). Useful for debugging. |
| `--persistent` | Run persistently as a daemon process (default when started via system service). Does NOT fork -- the process runs in the foreground but suppresses interactive output. |

### 4.2 Global Flags

| Flag | Description | Default |
|------|-------------|---------|
| `--config <path>` | Config file path | `~/.cordelia/config.toml` |
| `--log-level <level>` | Log verbosity | `info` |
| `--json` | Output as JSON (machine-readable) | off |
| `--quiet` | Suppress non-error output | off |

### 4.3 `cordelia status`

```
$ cordelia status
Cordelia v0.1.0 (abc1234)
Uptime:     2h 15m
Entity:     russwing_a1b2 (cordelia_pk1...)
Peers:      5 hot, 12 warm
Channels:   7 subscribed
Storage:    24.5 MB
API:        ~/.cordelia/api.sock
P2P:        0.0.0.0:9474
```

JSON output (`--json`):

```json
{
  "version": "0.1.0",
  "commit": "abc1234",
  "uptime_seconds": 8100,
  "entity_id": "russwing_a1b2",
  "public_key": "cordelia_pk1...",
  "peers_hot": 5,
  "peers_warm": 12,
  "channels_subscribed": 7,
  "storage_bytes": 25690112,
  "p2p_listen_address": "0.0.0.0:9474",
  "p2p_external_address": "203.0.113.5:9474"
}
```

> **v1 status.** `cordelia status` says one line for each area when all is
> well: whether the node runs, memory sync, the devices, and each
> repository followed. It shows more when something waits or is wrong, and
> `-v` shows the rest: this device's key, storage and settings, and its
> peers. `cordelia status --json` gives everything as
> data, with a `state` of `synced`, `syncing`, `offline`, `attention`, `off`,
> `busy`, `stopped` or `uninitialised`. **The status has one level** beside its state
> (decision 2026-10-04 §8, §10.1): red, amber or none. The command works it
> out (`crates/cordelia-node/src/indicator.rs`), and a panel draws it. Red
> is what a person should act on now, and amber what a person should know
> of. The line shows the first thing of the gravest level (`▲` for red, `◆`
> for amber), and the tooltip everything that holds. `--json` carries
> `level` (`red`, `amber` or `null`) and `holds`: everything that holds, red
> first, each with its `level`, a word for what it is (`what`) and what the
> line says of it (`says`).
>
> - **Before any level:** a device that is not set up, a node that is
>   stopped, was not asked or did not answer in time, and a relay or a
>   bootnode have states of their own and no level.
> - **Red,** in this order. Whatever sync is set to: this device has stopped
>   (it was removed, or is in no list of the last change, or is closed: no
>   change that lists it is clear of a removed device, which the line says
>   as "a device that you removed has the secret of each change that
>   includes this device", or the change it
>   follows has a secret that a removed device holds, decision 2026-10-24
>   (removal), rule 10; or was answered with a change that it could not
>   open or apply); the node
>   is held up (its database is from a later version, or from before
>   0.2.0-alpha.19: §10.5). With sync on: it follows no phrase, where
>   something is mapped ("no recovery phrase yet"); sync errors; a cycle
>   that has stalled; conflict files; files too large; and files that a
>   secret's value stops. Whatever sync is set to: the node knew values of
>   secrets, and has no key to look for them with. No phrase is red
>   on every device that has sync on and a folder mapped, until a person
>   acts: nothing it holds syncs until then. A device that is not to be
>   added turns sync off. With nothing mapped, errors and a stalled cycle
>   are red all the same.
> - **Amber, of a person's devices,** wherever this device follows a phrase,
>   with sync on or off and with or without a folder mapped: a removal that
>   some device has not applied, for seven days from when this device
>   applied it (after that it is in `cordelia devices` only); a change made
>   apart that this device sets aside while it goes on under a clear one,
>   for seven days from when it set it aside ("a change to your devices was
>   made separately, and put aside"; after that in `cordelia devices` only, until a change joins
>   them, decision 2026-10-24 (removal), rule 11); a device added
>   since the last change, on every device until a person clears it there
>   (`cordelia devices --clear`) or a statement lists it, as a renewal does
>   (`cordelia renew`); a device that has said it left.
> - **Amber, of folders,** with sync on, something mapped and a report of a
>   cycle: no relay connected for more than five minutes; a running node
>   that is not the version the command is; a
>   relay that has been connected for more than five minutes and does not
>   hold the latest change; a relay that has refused something for room, or
>   for the address's allowance, in the last twenty minutes; names that a
>   device which still counts had listed and that no device lists in the
>   channels of the last change, once that has lasted for more than five
>   minutes and for seven days from when this device applied the change; or
>   names not yet sent, for more than five minutes.
> - **The state is as it was, whatever the level,** for a panel that draws
>   from it alone. With sync on, something mapped and no phrase it is
>   `attention`, and so it is on a device that has stopped, and on a node
>   that is held up. The line and the level never disagree:
>   where a state is `attention` and there is no level, the line and the bar
>   draw as the state alone has them.
> - `--waybar` gives an icon, a tooltip and a class: the state, then the
>   level (`red` or `amber`) where one holds, and `active` with red, or with
>   `attention` where there is no level.
>
> `cordelia devices` is the one place to look: every device of the last
> change with whether it has applied it and sent what it held, every device
> added since and who added it, every removed key with the label that this
> device knew it by, every key that is in neither list, every device that
> has said it left, the names that no device lists yet and for how many
> more days each can be brought in, what this device has still to send, and
> for each relay whether it holds the latest change. Beside a device that
> has not applied the change, or is still sending, it names `cordelia sync
> carry`. It names each change made apart that this device sets aside, with
> its lists, and, where it is not clear, the removed device it lists ("<the
> change> was put aside. It includes tablet, which a change made on desktop
> removed", decision 2026-10-24 (removal), rule 11).
>
> `cordelia status`, and not `cordelia devices`, says for seven days from
> the last how many edits a change set aside because a removed device wrote
> them or they were written over what one wrote, with `cordelia history`
> and `cordelia restore` named (rule 7). It says so only while the device
> has applied the change it follows: a device stored as `fork` (closed
> among changes made apart), or one that has stopped, does not say it.

### 4.4 `cordelia peers`

```
$ cordelia peers
ENTITY          STATE   LATENCY   ADDRESS
relay-eu1       hot     12ms      203.0.113.5:9474
keeper-uk1      hot     8ms       198.51.100.2:9474
alice_f3a1      hot     45ms      192.0.2.10:9474
boot1           warm    22ms      boot1.cordelia.seeddrill.ai:9474
boot2           warm    35ms      boot2.cordelia.seeddrill.ai:9474
```

### 4.5 `cordelia channels`

```
$ cordelia channels
CHANNEL              MODE       ITEMS   LAST ACTIVITY   TYPE
research-findings    realtime   47      2m ago          named
engineering          realtime   123     15m ago         named
archive-2025         batch      891     2d ago          named
__personal           realtime   156     1m ago          [system]

System channels (prefixed `__`) are hidden by default. Use `--all` to include them.
```

> **v1 status.** On a personal node `cordelia channels` lists the names that
> the device holds, each with how many entries it stores of the name's
> channel and when it stored the last. A device holds a name once it follows
> a recovery phrase and a folder is mapped to it. On a relay it says how
> many channels the relay holds (decision 2026-11-10 (older kind), rule 3).

### 4.6 `cordelia stats`

> **v1 status.** `cordelia stats` prints counts only: the database's size;
> the entries stored and their encrypted size, counted on a relay as a
> device counts them (decision 2026-11-10 (older kind), rule 3); the names
> held, or the channels a relay holds; the distinct peers seen in the last
> day and week; and the channels active in the last day and week. **On a
> relay it also prints** how many of the week's peers came before the week
> too, and how many are new (issue #39; `peers_returning` and `peers_new`
> in `--json`, on any node), and **its room against its cap,**
> `max_storage_bytes` (decision 2026-10-04 §2.5):
>
> ```
> Storage:          <used> used of <allowed> allowed (<n> channels, <m> entries)
> ```
>
> That is what the entries of the channels from their secrets are counted
> at, with how many such channels the relay holds and how many entries.
> `--json` gives the same for tools: `storage_max_bytes`, and under
> `entries` `storage_used_bytes` and `storage_max_bytes` with
> `channels_held`, `entries_stored` and `content_bytes_stored`. The room of
> the older kind is gone with it (decision 2026-11-10 (older kind), rule 3).
> The `storage_used_bytes` at the top of `--json`, which counted that room,
> was gone in alpha.20, and is back from alpha.21 as the same figure as
> under `entries`, for the tools that read it there.

```
$ cordelia stats
Storage:        24.5 MB / 1.0 GB (2.4%)
Bandwidth in:   1.2 MB (last hour)
Bandwidth out:  0.6 MB (last hour)
Items pushed:   97
Items synced:   45
Sync errors:    0
Replication lag:
  research-findings   0.5s
  engineering         1.2s
  archive-2025        12m (batch)
```

### 4.7 Exit Codes

| Code | Meaning |
|------|---------|
| 0 | Success |
| 1 | General error |
| 2 | Invalid arguments or usage |
| 3 | Configuration error (missing or invalid config.toml) |
| 4 | Node not running (for commands that require it) |
| 5 | Not used: there is no token (decision 2026-12-23 (socket), rule 3) |
| 6 | Network error (cannot reach bootnodes, peer connection failed) |
| 7 | Key error (missing keys, invalid format, permission denied on key files) |
| 8 | Storage error (database corruption, disk full) |

Exit codes are stable across versions. New codes may be added but existing codes will not change meaning.

---

## 5. Configuration

### 5.1 `config.toml` Schema

```toml
# ~/.cordelia/config.toml

[identity]
entity_id = "russwing_a1b2"           # Informational, derived from public key
public_key = "cordelia_pk1..."         # Ed25519 public key (Bech32)

[node]
p2p_port = 9474                        # P2P transport port (UDP, QUIC)
data_dir = "~/.cordelia"               # Base data directory (~ expanded at startup)
max_storage_bytes = 1073741824         # 1 GB default local storage limit

[network]
listen_addr = "0.0.0.0:9474"          # P2P listen address (UDP, QUIC)
role = "personal"                      # "personal" | "bootnode" | "relay" | "keeper"
bootnodes = [
    "boot1.cordelia.seeddrill.ai:9474",
    "boot2.cordelia.seeddrill.ai:9474",
]
dns_discovery = "_cordelia._tcp.seeddrill.ai"   # SRV record for bootnode discovery
# Governor settings are now in [governor] section (network-protocol.md §12.2).
# See network-protocol.md §8.6 for role-specific profiles:
#   Personal: hot_min=2, hot_max=2, warm_min=3, warm_max=10, cold_max=50
#   Relay:    hot_min=10, hot_max=50, warm_min=20, warm_max=100, cold_max=500
#   Bootnode: hot_min=1, hot_max=5, warm_min=50, warm_max=500, cold_max=1000

[logging]
level = "info"                         # trace, debug, info, warn, error
format = "text"                        # text or json
output = "stderr"                      # stderr, stdout, or file path
file_max_bytes = 10485760              # 10 MB per log file (if output is file path)
file_max_count = 5                     # Keep 5 rotated log files
```

### 5.2 Environment Variables

Environment variables override config.toml values. Prefix: `CORDELIA_`, but for `RUST_LOG`, which is the node's log filter in place of `logging.level` where it is set to one that can be read.

| Variable | Overrides | Example |
|----------|-----------|---------|
| `CORDELIA_P2P_PORT` | `node.p2p_port` | `9474` |
| `CORDELIA_DATA_DIR` | `node.data_dir` | `/data/cordelia` |
| `CORDELIA_LOG_LEVEL` | `logging.level` | `debug` |
| `CORDELIA_LOG_FORMAT` | `logging.format` | `json` |
| `CORDELIA_LISTEN_ADDR` | `network.listen_addr` | `0.0.0.0:9474` |

No variable sets the relays or the role; `CORDELIA_CONFIG` sets which file is read (configuration.md SS4.1).

### 5.3 Precedence Order

```
CLI flags  >  Environment variables  >  config.toml  >  Compiled defaults
```

**Path expansion:** The node expands `~` to the user's home directory at startup. Environment variables (`$HOME`) are NOT expanded in config.toml. Use absolute paths in non-interactive deployments (containers, CI).

### 5.4 Security Constraints

- The local API is a Unix socket in the data directory, and answers the node's own user alone, root included among those it refuses (decision 2026-12-23 (socket), rules 1 and 2). This is a hard security boundary.
- The key file (`~/.cordelia/identity.key`) MUST have mode 0600. The node MUST warn on startup if permissions are too open and SHOULD refuse to start if key files are world-readable (mode & 0044 != 0).

---

## 6. Logging

### 6.1 Log Levels

| Level | Usage |
|-------|-------|
| `error` | Unrecoverable failures: database corruption, key read failure, bind failure |
| `warn` | Recoverable issues: peer connection dropped, replication lag spike, file permission too open |
| `info` | Operational events: node started, peer connected, channel subscribed, item published |
| `debug` | Protocol detail: CBOR decode, QUIC stream events, forward-compatibility unknown fields |
| `trace` | Wire-level: raw bytes sent/received, encryption timing, GC cycles |

Default: `info`. Recommended for production: `info`. Recommended for debugging: `debug`.

### 6.2 Log Format

**Text format** (default, human-readable):

```
2026-03-11T15:30:00Z INFO  [node] Started on 0.0.0.0:9474 (P2P)
2026-03-11T15:30:01Z INFO  [p2p] Connected to boot1.cordelia.seeddrill.ai:9474 (hot)
2026-03-11T15:30:05Z INFO  [channel] Subscribed to research-findings (3 items synced)
2026-03-11T15:31:00Z WARN  [p2p] Peer relay-eu2 disconnected (timeout after 30s)
2026-03-11T15:31:00Z DEBUG [cbor] Unknown field "future_field" in ChannelDescriptor, ignoring
```

**JSON format** (structured, for log aggregation):

```json
{"ts":"2026-03-11T15:30:00Z","level":"info","module":"node","msg":"Started","p2p_addr":"0.0.0.0:9474"}
{"ts":"2026-03-11T15:30:01Z","level":"info","module":"p2p","msg":"Peer connected","peer":"boot1.cordelia.seeddrill.ai:9474","state":"hot"}
```

### 6.3 Log Rotation

When logging to a file:
- Rotate at `file_max_bytes` (default 10 MB)
- Keep `file_max_count` rotated files (default 5)
- Naming: `cordelia.log`, `cordelia.log.1`, ..., `cordelia.log.5`
- Oldest file deleted when count exceeded

When logging to stderr (default): no rotation. Rely on the system service manager (journald, launchd) for log management.

> **v1 status.** A node logs to its standard output, and the `[logging]` file settings are not built. Under systemd the journal keeps its own limits. On macOS launchd cuts nothing, so where the output is `~/.cordelia/logs/cordelia.log`, as the installer's plist sets it, the node cuts that file itself at `LOG_CUT_BYTES` (10 MiB): it is renamed to `cordelia.log.1`, in place of the one before, and a new file begins (issue #394).

### 6.4 Sensitive Data Redaction

The following MUST NOT appear in log output at any level:
- Private keys (Ed25519, X25519)
- Bearer tokens
- PSK values
- Decrypted content
- Decrypted application metadata

The following MAY appear at `debug` level but MUST NOT appear at `info` or above:
- Channel IDs (use channel names where available)
- Full public keys (truncate to first 8 chars in info logs)
- Peer IP addresses (acceptable at info for connection events)

Structured logging fields use `key_truncated`, `channel_name`, `peer_entity` rather than raw identifiers where possible.

**Access log clarification:** The access log (network-protocol.md §6.2 step 7) is an operational log for debugging, not a compliance audit trail. Phase 4 adds tamper-resistant audit logging with configurable retention suitable for SOC 2 / GDPR accountability.

**Note for keeper/relay operators:** In deployments with centralised log aggregation (e.g., Grafana Loki), peer IP addresses may constitute PII under GDPR. Consider setting log level to `warn` for aggregated logs or configuring IP address redaction at the log collector.

---

## 7. System Service

### 7.1 macOS LaunchAgent

Installed to `~/Library/LaunchAgents/ai.seeddrill.cordelia.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN"
  "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key>
  <string>ai.seeddrill.cordelia</string>
  <key>ProgramArguments</key>
  <array>
    <string>/Users/USERNAME/.cordelia/bin/cordelia</string>
    <string>start</string>
    <string>--persistent</string>
  </array>
  <key>RunAtLoad</key>
  <true/>
  <key>KeepAlive</key>
  <true/>
  <key>StandardOutPath</key>
  <string>/Users/USERNAME/.cordelia/logs/cordelia.log</string>
  <key>StandardErrorPath</key>
  <string>/Users/USERNAME/.cordelia/logs/cordelia.log</string>
  <key>EnvironmentVariables</key>
  <dict>
    <key>CORDELIA_DATA_DIR</key>
    <string>/Users/USERNAME/.cordelia</string>
  </dict>
</dict>
</plist>
```

Control:
```bash
launchctl load ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist     # start
launchctl unload ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist   # stop
cordelia status                                                        # check
# restart, onto a version just installed (one line):
launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist || (sleep 30; launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist)
```

A restart on macOS boots the agent out and bootstraps it again from its
plist; it does not kickstart it. A kickstart starts the job as it was
loaded, with the launch constraint macOS attached to it then, and never
reads the plist again: launchd may then refuse to start a new binary that
is signed ad hoc ("Unable to get updated LWCR", last exit code 78), every
ten seconds, and the node stays down. A job loaded afresh has no such
constraint. The bootstrap runs whether or not the bootout found the job.
Where it fails it is tried once more, 30 seconds later, and no more: a
bootout can return before the job has gone, and 30 seconds is as long as the
install script waits for it (§10.2). The line ends either way, so a person
who pastes it is never left at a loop.

**Login Items.** From macOS 13, System Settings lists the agent in Login
Items as "cordelia", with a black icon. Where the menu bar app is
installed, it is listed too, as "Cordelia", with the app's icon. What was
seen on macOS 27:

- Switching the node's item off stops the node at once, and unloads the
  job.
- A `launchctl bootstrap` of the plist then starts the node again, with the
  switch still off. The node then does not start at the next login.

So an upgrade of a node switched off finds no job. It restarts nothing and
starts nothing. A node that runs with the switch off is restarted by the
bootout and bootstrap, as any other. A first install's bootstrap starts the
node with the switch still off, where an earlier install left it so. At each run on a Mac the install
script asks macOS whether the item is switched off (`SMAppService`). Where
it is, the script says so, with the command that opens Login Items.

The script finds the job by its label: `launchctl list
ai.seeddrill.cordelia` exits 0 where the job is loaded, and 113 where it is
not. It does not search the whole list. The menu bar app's job has a label
that holds the node's (`application.ai.seeddrill.cordelia.menubar.<n>.<n>`).

### 7.2 Linux systemd Unit

Installed to `~/.config/systemd/user/cordelia.service`:

```ini
[Unit]
Description=Cordelia Node
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%h/.cordelia/bin/cordelia start --persistent
Restart=on-failure
RestartSec=5
Environment=CORDELIA_DATA_DIR=%h/.cordelia

[Install]
WantedBy=default.target
```

Control:
```bash
systemctl --user start cordelia       # start
systemctl --user stop cordelia        # stop
systemctl --user status cordelia      # check
journalctl --user -u cordelia -f      # follow logs
```

Enable lingering for the service to run without an active login session:
```bash
loginctl enable-linger $USER
```

---

## 8. Monitoring

### 8.1 Health Endpoint

```
GET /api/v1/health
```

Answered to the node's own user alone, on its socket, as every route is (decision 2026-12-23 (socket)). It returns `200 OK` with `{"status": "ok"}` for as long as the node answers, also while it is held up. It says nothing more: not whether a relay is connected, and not whether the database can be read. `cordelia status --json` says how a device stands, and §8.3 has the alerts for a relay.

The relay image's health check is `cordelia peers`, which runs as the node's user and fails where the node does not answer.

### 8.2 Prometheus Metrics

A monitoring host scrapes the metrics listener, where the operator turns it on (`[metrics] listen`, configuration.md §2.14; #105). `deploy/relay/README.md` §5 says how. The API has no port to scrape: `GET /api/v1/metrics` (channels-api.md §3.15) is on the socket, for the node's own user.

The listener's one route, `GET /metrics`, needs no token and reads no database. It holds four connections at most, each for one stream timeout. It serves:

- `cordelia_build_info` and `cordelia_start_time_seconds`;
- what `/api/v1/metrics/load` serves (channels-api.md §3.15a), less each series that a relay's key labels;
- four series that are there alone:

| Series | On | What it is |
|---|---|---|
| `cordelia_storage_used_bytes` | a relay | What it holds, counted as its cap counts it |
| `cordelia_storage_max_bytes` | a relay | Its cap, `max_storage_bytes` |
| `cordelia_channels_held` | a relay | The channels it holds |
| `cordelia_relay_connected{relay="1"}` | every node | 1 where that configured relay is connected, and 0 where it is not |

- **A relay counts once a minute,** and first as it starts. A scrape serves the last count from memory, so a figure can be a minute old. If a count fails, the first and the third series are absent until one succeeds.
- **`relay` is the place in the configuration,** from 1, in the order of the `[[network.bootnodes]]`. A device that names no relay has the default ones, in their order. So no label names a key, a host or an address. Whoever changes the order changes what `relay="1"` means.
- **Connected, and not hot.** A relay passes entries to each partner that is connected. It is what `cordelia peers` says, renewed each second.

### 8.3 Alerting Thresholds

Alerts for a Prometheus that scrapes the metrics listener. Each series is one that the listener serves (§8.2). The last three are for relays.

| Alert | Condition |
|---|---|
| The node is down | `up == 0` for 1 minute |
| Its loop has stopped | `rate(cordelia_governor_ticks_total[5m]) == 0` |
| A partner is lost | `cordelia_relay_connected == 0` for 5 minutes |
| It is filling up | `cordelia_storage_used_bytes / cordelia_storage_max_bytes > 0.8` |
| The relay cannot count its store | `cordelia_storage_max_bytes unless cordelia_storage_used_bytes` for 10 minutes |
| It refuses for room | `increase(cordelia_entries_refused_total{answer="refused_for_room"}[1h]) > 0` |

- **Why the fifth is there.** Where the count fails, its series is absent, and "It is filling up" can never fire.
- **It holds for each relay by itself.** A relay always serves its cap, so the condition is true for each one that serves its cap and no count. `absent(...)` would be true only where no relay at all serves the series.

### 8.4 Grafana Dashboard

No dashboard ships with Cordelia. A Grafana that reads from your Prometheus can draw each series of §8.2.

---

## 9. Backup and Recovery

> **v1 status.** What a person keeps is the **recovery phrase**: twelve
> words, written down when `cordelia phrase` shows them. A device's key file
> is that device's alone and is not copied to another: a machine that is
> lost is replaced, and its key removed. No node reads a file under
> `channel-keys/`: they were of the older kind. §9.1 to §9.4 below are of
> the design before; what stands in their place:
>
> - **A device is lost, and another remains:** `cordelia remove-device
>   <key>` on one that remains, with the phrase. A new machine is then
>   added with the two commands.
> - **No device remains that you trust:** `cordelia recover` on a new
>   machine, with the phrase. It asks the relays that the machine is set up
>   with; asks of each device a typed `have` (you still have it), `lost` (it
>   is lost or broken) or `hands` (it may be in someone else's hands); looks
>   once at what the relays hold, and brings it back; and stops every other
>   device until each is added again by hand. It takes nothing that a device
>   answered with `hands` wrote: that comes in by `cordelia sync carry <name>
>   --from <device>`, with the phrase. `cordelia sync carry --from <device>`
>   lists the names of such a device. Run again after a Ctrl-C or a power cut,
>   `cordelia recover` says that the machine has recovered, and what to run for
>   anything missing. It reaches back 90 days from when the
>   last device was on: a relay is a cache, not a backup.
> - **A device never returned, and had sent edits that no other device
>   took:** `cordelia sync carry <name>` on a device that remains brings in
>   what the relays hold of them, from each generation that the device left
>   in the last 90 days. `--phrase` reads the generations that the device
>   never held the secret of. Do either within 90 days of the change: as a
>   rule the relays have dropped the channels of an earlier change after that.
> - **The phrase is lost:** devices can still be added, and none can ever be
>   removed or recovered. The way on is to start again on every device:
>   `cordelia phrase` on one, and `cordelia init --new-key` and the two
>   commands on each other.
> - **The database is lost, the key file is not:** the device follows no
>   phrase when it starts. It is handed the last change again by the two
>   commands, from a device that has it, and its folders meet the channels as
>   on a first sync: a copy is kept beside each file that differs.
> - **You put `~/.cordelia` back from a copy of your own:** the device reads
>   the relays that it reaches before it sends any memory. What they have from
>   after the copy comes back. Where you edited a file before that, and it
>   changed since the copy too, your text is kept beside it, as a conflict
>   file. A file that you deleted before that comes back, if it changed since
>   the copy.
> - **One machine's mistake** (an edit or a delete that every device took):
>   `cordelia history` and `cordelia restore`, on any device, for 30 days.
>   A node that has reached no relay since it started publishes nothing yet.
>   If a file is edited more than once meanwhile, history has none of the
>   texts between.
>
> Keep your own backup of anything you cannot afford to lose.

### 9.1 What to Back Up

| Data | Location | Priority | Recovery Impact |
|------|----------|----------|-----------------|
| Ed25519 private key | `~/.cordelia/identity.key` | CRITICAL | Without this, identity is lost. All channels inaccessible. |
| Channel PSKs | `~/.cordelia/channel-keys/*.key` | HIGH | Without these, channel content is unreadable. Re-subscribing to open channels restores PSK. Invite-only channels require re-invitation. |
| Database | `~/.cordelia/cordelia.db` | MEDIUM | Rebuildable via replication from peers. Loss means re-sync delay, not data loss. |
| Config | `~/.cordelia/config.toml` | LOW | Recreatable via `cordelia init`. |

### 9.2 Key Backup

The Ed25519 private key is the most critical piece of data. If lost, the identity cannot be recovered (there is no "forgot password" flow in a decentralised system).

**Recommended backup methods (Phase 1):**

1. **Encrypted file copy**: Copy `~/.cordelia/identity.key` to a secure offline location (USB drive, encrypted cloud storage). The file is 32 bytes, raw.

2. **Paper backup**: `cordelia init --show-backup-key` displays a Bech32-encoded private key (`cordelia_sk1...`). Write it down and store securely. The key is NOT displayed by default (secrets should not appear in terminal output unless explicitly requested). Restore with `cordelia init --import-key cordelia_sk1...`.

3. **Device pairing**: A paired second device holds a copy of the private key. This is the simplest backup: pair your phone or a second machine.

**Phase 4:** Shamir secret sharing (k-of-n recovery across keepers). Distribute key shards to trusted keepers. Recover with any k shards. No single keeper can reconstruct the key.

### 9.3 Data Export

```bash
cordelia export --channel research-findings --output research.json
cordelia export --all --output backup.tar.gz
```

Single-channel export produces a `.jsonl` file (JSON Lines, one item per line), decrypted. `--all` produces a `.tar.gz` containing one `.jsonl` file per channel plus a `manifest.json` with channel metadata and export timestamp. Encrypted export (preserving ciphertext) available via `--encrypted` flag.

```json
{"item_id":"ci_01JARC9B0ETZFGV8QKM3DVNX5P","channel":"research-findings","content":{"type":"insight","text":"..."},"author":"cordelia_pk1...","published_at":"2026-03-10T19:36:00Z"}
```

**Security note:** Export files contain decrypted plaintext and should be treated as sensitive. Encrypt exports at rest if they contain PII. For GDPR data portability (Art. 20), the recipient is responsible for securing exported data. Delete export files after transfer.

### 9.4 Recovery Procedures

**Key loss (no backup):** Identity is permanently lost. Create new identity with `cordelia init`. Re-subscribe to open channels (new PSK distributed). Invite-only channels require re-invitation from owner. Historical items encrypted with old key are unreadable.

**Key loss (with backup):** Restore key file to `~/.cordelia/identity.key` (mode 0600). Run `cordelia init` (detects existing key, skips generation). Node rejoins network with original identity. Channel PSKs re-sync from peers if channels are open, or from paired devices.

**Database corruption:** Delete `~/.cordelia/cordelia.db`. Restart node. Database recreated empty. Items re-sync via replication from peers (may take minutes to hours depending on volume). FTS5 index rebuilt automatically on item arrival.

**Disk full:** Free space. Restart node. Check `cordelia stats` for storage usage. Consider increasing `max_storage_bytes` or pruning old channels via `cordelia channels --prune-older-than 90d` (Phase 2).

---

## 10. Upgrades

### 10.1 Version Checking

```bash
cordelia version
# Cordelia v0.1.0 (abc1234, built 2026-03-15)
```

The node does not auto-update. Operators choose when to upgrade.

### 10.2 Upgrade Procedure

```bash
curl -fsSL https://seeddrill.ai/install.sh | sh  # downloads latest, verifies checksum, restarts the service
cordelia status                                  # verify
```

The install script detects an existing installation and performs an in-place binary replacement. Configuration and data are preserved. The node is not stopped first: the script puts the new binary beside the old one, renames it into place, and restarts a node that runs as the service it set up.

The restart is the service manager's: `systemctl --user daemon-reload &&
systemctl --user restart cordelia` on Linux; on macOS `launchctl bootout` of
the agent, then `launchctl bootstrap` of the plist the script has just
written (§7.1 says why it is no kickstart). Before it boots anything out, the
script asks launchd whether the agent is in this login's GUI domain
(`launchctl print gui/<uid>/ai.seeddrill.cordelia`), the domain that the
restart acts on: a job loaded from another session, such as over ssh, is in
another domain, and is neither booted out from here nor given a second job
beside it. The script then restarts nothing, ends with `restart=needed`
and exit code 3, and says to run `launchctl unload` then `launchctl load`
of the plist in the session that started it, or the installer from a
terminal of the Mac's own login. A bootout that fails is let go:
the job is gone already, or the bootstrap says that it is still there. A
bootstrap that fails is tried again a second apart for 30 seconds
(`CORDELIA_BOOTSTRAP_WAIT_SECS`), since the job booted out may not have
finished going: the node stops within 30 seconds of being told to, and
launchd kills a job that has not exited 20 seconds after it was told to
stop. Two codes that no wait changes end it at once: 119 (the service is
disabled) and 125 (the domain does not support the action: no GUI login).
Others are tried again, since launchctl gives the same code for a job still
going as for some that will not pass. One that still fails then has failed
for good: the script prints what launchctl said, that the node is not
running where the bootout took, and the two commands to run by hand, on one
line, and ends with `restart=failed` and exit code 3. The node's own sentences that say
how to restart it (its version check, the commands it refuses until it is
restarted) name the same commands.

### 10.3 Version Compatibility

**Wire protocol versioning:** Mini-protocol IDs (network-protocol.md §3.3) identify protocol capabilities. Nodes that don't recognise a mini-protocol ID ignore it (forward-compatible via CBOR unknown field handling). Incompatible protocol changes use new mini-protocol IDs rather than versioning existing ones.

**Database schema versioning:** SQLite schema migrations run automatically on startup. Each migration is idempotent. The node checks `PRAGMA user_version` against the expected schema version and applies pending migrations in order.

**Backward compatibility guarantees:**
- REST API: Additive changes only (new fields, new endpoints). No field removal or type changes without major version bump.
- CLI output: `--json` output is stable. Text output may change formatting between versions.
- Config: New fields added with defaults. Existing fields never removed without deprecation cycle (warn for one minor version, remove in next major).
- Wire protocol: CBOR forward-compatibility (unknown fields ignored, logged at DEBUG). New capabilities via new mini-protocol IDs.

> **v1 status.** `cordelia --version` prints the version. The install
> script, run again with a later `CORDELIA_VERSION`, replaces the binary,
> restarts a node that is running as the service it set up, and waits until
> the node says that it is the new version. A node and a command that find
> the database at a later schema version than their own name both versions
> and change nothing; one from before 0.2.0-alpha.19 they refuse likewise.
> §10.5 is the upgrade to this version, from alpha.19 or later.

### 10.4 Rollback

> **v1 status.** The upgrade to this version steps the database, and every
> earlier version then refuses it as one from a later version, and changes
> nothing. The node keeps a copy of the database from before the steps, for 7
> days (decision 2026-12-24 (a copy before a step)): `cordelia status` has a
> line for it, and `--json` has `database_copy`. To go back, with the service
> stopped:
>
> ```bash
> cd ~/.cordelia
> rm -f cordelia.db-wal cordelia.db-shm      # they are the changed database's
> mv cordelia.db.before-<version> cordelia.db
> # on a Mac, so that Time Machine takes the database again:
> xattr -d com.apple.metadata:com_apple_backup_excludeItem cordelia.db
> ```
>
> Do so only where that file is there, and the version in its name is later than
> the one you go back to. Then install the earlier version, and start the
> service. The copy goes sooner
> where something is taken away (rule 3 of that record): there is no way back
> then.
>
> **Back to 0.2.0-alpha.27 or before** goes the same way. The file of the token,
> which that version does not start without, is still in the data directory, or
> where `[api] token_path` names it: the upgrade reads and removes none. The local
> API is then on a TCP port again.
>
> A device with no copy has no way back. A relay has one
> (`deploy/relay/README.md` §6).
>
> The short way below is for an upgrade that stepped no database.

If an upgrade causes issues:

```bash
# Stop the service
systemctl --user stop cordelia                                        # Linux
launchctl unload ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist   # macOS
# Restore previous binary (kept as ~/.cordelia/bin/cordelia.prev by install script)
mv ~/.cordelia/bin/cordelia.prev ~/.cordelia/bin/cordelia
# Start the service
systemctl --user start cordelia                                       # Linux
launchctl load ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist     # macOS
```

**Database rollback caveat:** If the new version applied a schema migration, rolling back the binary may fail if the old version doesn't understand the new schema. Schema migrations are designed to be forward-compatible where possible (additive columns, not destructive). If a migration is not forward-compatible, the release notes will state this explicitly.

### 10.5 The Upgrade to This Version

> **v1 status.** Decision 2026-11-10 (older kind), rules 4 to 6 and 9. The
> upgrade of decision 2026-10-04 §10 (nobody carried over, and the first
> start on that version, with its copy into `before-<version>` and the way
> back by that copy) was an earlier version's, and is gone from this one.
> What this section said of it is at
> [c3cc5756](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/specs/operations.md).

**From 0.2.0-alpha.19 or later.** This version takes over a data directory
that 0.2.0-alpha.19 or any later version left (schema step 33 or later), or
makes a new one. A device or a relay takes it as it takes any release
(§10.2). It keeps its key, its phrase, its settings, its mappings, what each
folder had agreed, and local history.

**From 0.2.0-alpha.24 or later,** upgrade a relay first, then the devices.
They work together meanwhile. **From 0.2.0-alpha.23 or before,** upgrade every
relay and every device on the same day, relays first: that version and this
one refuse each other at the handshake (decision 2026-12-16 (post-quantum
seals), rules 10 and 11). Then run `cordelia renew` once, on one device.

**When it starts on an earlier database,** it runs each step of the schema
that the database lacks (data-formats.md §5.2). On alpha.19's, step 34 drops the tables of the older kind
of channel, which no node carries, and what an earlier version's first
start kept. On a relay that held many items of the older kind it may take
seconds; the log says how long (`applied schema step 34`, in ms). The file
keeps its size.

**A data directory is one node's.** A node takes a lock on the directory (a
file in it, `node.lock`) before it opens the database. A second node that
is started on the same directory, whatever ports it was given, says that
another is running there, changes nothing, and stops, once it has found the
lock held for half a second (`NODE_LOCK_WAIT_MS`): a command that asks the
lock holds it for a moment only.

**A database from before 0.2.0-alpha.19 is refused** (rule 6): one at
schema steps 1 to 32. It is read before any pragma, and nothing in it is
changed. A personal node stays up, held up (`held.by` `earlier_database`),
over a database of its own in memory, and answers `GET` requests only; its
status line says "memory sync stopped: the database is from before
0.2.0-alpha.19". A relay or a bootnode does not start. A command that
opens the database says the same. The log names the step ("the database is
at schema step N"). The words, with the data directory in place of
`<data directory>`:

```text
This database is from a Cordelia before 0.2.0-alpha.19. This version cannot open it, and changed nothing.
To keep it, install 0.2.0-alpha.19 (CORDELIA_VERSION=v0.2.0-alpha.19, for the install command or a relay's image). Start it once. Then install this version again.
Or start again with no data. Move <data directory> to another place, and run cordelia init. Then run cordelia phrase on your first device. Or add this device from another device of yours. Or run cordelia recover.
```

**A database from a later version is refused.** A personal node stays up,
held up, and its status names both versions: it answers every `GET`, its
status among them, and no other request, and changes nothing. A relay or a
bootnode says the same, and stops. A command that opens the database itself
is refused likewise.

**Folders that an earlier version left.** A folder `channel-keys/`, and
folders `before-<version>` (some named with `.partial` or `.earlier` at the
end), that an earlier version's first start made, are read by nothing
(rule 9). Remove them once you are content. A `before-` folder is a
copy of what the device held before that version: keys of the older
channels, and text in the clear (removed lines of the index, the names and
paths of memory files).

**Going back.** Once the node has stepped the database, every earlier version
refuses it as one from a later version, and changes nothing. The node keeps a
copy of the database from before the steps, for 7 days, where the disk has room
for twice the database. Going back is by that (§10.4). A command never steps the database: it says that the node is to
be started first. A release before 0.2.0-alpha.9 that is started on the
database by mistake stops at its first write, with SQLite's words.

---

## 11. Troubleshooting

### 11.1 Node Won't Start

| Symptom | Likely Cause | Resolution |
|---------|-------------|------------|
| `Error: address already in use` | Another process on UDP port 9474, where the node listens | `lsof -i :9474` to find process. Stop it or change port in config.toml |
| `Error: permission denied on key file` | Key file permissions too restrictive | `chmod 0600 ~/.cordelia/identity.key` |
| `Error: database locked` | Another program has the database open: a second node, a backup or a database tool | Stop that program (`lsof ~/.cordelia/cordelia.db` names it), then start the node again. A lock ends with its program. **Never delete `cordelia.db-wal`:** it holds what was written last, and that is lost with it |
| `Error: config parse error` | Invalid TOML | Check `config.toml` syntax. Run `cordelia init` to regenerate |

> **v1 status.** More, of this version:
>
> | What is said | Why | What to do |
> |--------------|-----|------------|
> | `The node needs the path ... for its socket, and something else is there.` | Something that is no socket is at `api.sock` in the data directory. Cordelia did not make it, and leaves it | Move it away, and start the node again |
> | `another node runs on the data directory ...` | A data directory is one node's: the node that runs holds the lock on it. It is probably the service | `cordelia status` says whether one runs. Restart the service; do not start a second node. Or give this one a directory of its own. Nothing was changed |
> | A command says `The running node does not listen on its socket` | The node that runs is of a version before the socket: it keeps the version it started with | Restart it, with the command that the message names |
> | A command says `The socket ... belongs to another user of this machine` | A command asks only the node of its own user | Run it as the user that runs the node. Root is no exception |
> | `the database at ... is from a later version of Cordelia than this one` | The database was stepped by a later version | Install the later version again; or put back the copy from before that upgrade, `cordelia.db.before-<version>` (§10.4) |
> | A command says `The database at ... is still as an earlier version of Cordelia left it.` | The node was not started since the upgrade. It keeps a copy of the database before it changes it, and a command does not | Start the node, as the message says |
> | `This database is from a Cordelia before 0.2.0-alpha.19` | This version takes over only alpha.19's database (§10.5) | Install 0.2.0-alpha.19, start it once, then this version again; or start afresh, as the message says |
> | `cordelia status` says `Problem:   the node cannot go on:` | The database is from a later version, or from before 0.2.0-alpha.19 | As the two rows above |

### 11.2 No Peers Connecting

```bash
cordelia peers                         # check peer list
cordelia stats                         # check sync errors
```

| Cause | Resolution |
|-------|------------|
| Firewall blocking UDP 9474 | Open UDP 9474 outbound (QUIC requires UDP) |
| DNS resolution failing | Check `dig _cordelia._tcp.seeddrill.ai SRV` |
| Bootnodes unreachable | Try `cordelia status --json` for bootnode connection state. Check `network.bootnodes` in config |
| NAT traversal failing | QUIC handles most NAT. If behind symmetric NAT, need relay |

### 11.3 Replication Lag

```bash
cordelia stats                         # shows per-channel lag
```

| Cause | Resolution |
|-------|------------|
| Batch channel | Expected. Batch channels sync on anti-entropy interval (30s default) |
| Peer disconnected | Check `cordelia peers`. Reconnection is automatic |
| Large item backlog | Normal after extended offline period. Wait for sync to complete |
| Network congestion | Check bandwidth stats. Consider reducing concurrent channels |

### 11.4 Search Not Returning Results

FTS5 indexes are local-only and built from decrypted content.

| Cause | Resolution |
|-------|------------|
| Items not yet replicated | Check replication lag. Wait for sync |
| Index not built | Restart node (indexes rebuild on startup for missing items) |
| Query syntax error | Check FTS5 query syntax (channels-api.md §3.13) |

### 11.5 Diagnostic Commands

```bash
cordelia status --json                 # full status as JSON
cordelia peers --json                  # peer details as JSON
cordelia stats --json                  # all metrics as JSON
CORDELIA_LOG_LEVEL=debug cordelia start --foreground   # debug logging, no daemon
sqlite3 ~/.cordelia/cordelia.db "PRAGMA integrity_check;"   # verify database
```

---

## 12. Security Checklist

Pre-deployment verification:

| Check | Command | Expected |
|-------|---------|----------|
| Key file permissions | `ls -la ~/.cordelia/identity.key` | `-rw-------` |
| The API's socket | `ls -la ~/.cordelia/api.sock` | `srw-------` |
| Data directory permissions | `ls -ld ~/.cordelia` | `drwx------` |
| No secrets in logs | `grep -rE "cordelia_sk\|[0-9a-f]{64}" ~/.cordelia/logs/` | No matches (catches Bech32 private keys and hex-encoded 64-char strings such as tokens/PSKs; manual review recommended for base64-encoded secrets) |
| Binary checksum | `sha256sum ~/.cordelia/bin/cordelia` | Matches release checksum |

**Breach notification:** If a PSK or identity key is known to be compromised, rotate immediately (§3.11). For deployments processing personal data, establish an incident response procedure including ICO notification within 72 hours per UK DPA / GDPR Art. 33. Phase 4 adds structured incident response tooling.

---

## 13. Container Deployment (Phase 3)

Phase 3 adds Docker support for SPO keeper deployment:

```dockerfile
FROM debian:bookworm-slim
COPY cordelia /usr/local/bin/cordelia
COPY cordelia.sha256 /tmp/cordelia.sha256
RUN cd /usr/local/bin && sha256sum -c /tmp/cordelia.sha256 && rm /tmp/cordelia.sha256
VOLUME /data/cordelia
ENV CORDELIA_DATA_DIR=/data/cordelia
EXPOSE 9474/udp
ENTRYPOINT ["cordelia", "start", "--persistent"]
```

```bash
docker run -d \
  -v cordelia-data:/data/cordelia \
  -p 9474:9474/udp \
  ghcr.io/seed-drill/cordelia:latest
```

Note: The API is a socket in the data directory, and has no port to expose. Keepers expose only P2P port 9474.

---

## 14. References

- **specs/ecies-envelope-encryption.md**: Key types, encoding, ECIES envelope format
- **specs/channels-api.md**: REST API endpoints, metrics, error codes
- **specs/network-protocol.md**: P2P transport, peer management, replication, security
- **[decisions/2026-03-09-mvp-implementation-plan.md](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/docs/archive/decisions/2026-03-09-mvp-implementation-plan.md)**: WP5 (enrollment), WP7 (install), WP13 (CLI/metrics)
- **[decisions/2026-03-09-architecture-simplification.md](https://github.com/seed-drill/cordelia-node/blob/82f370f6/docs/decisions/2026-03-09-architecture-simplification.md)**: Two-component architecture, deployment profiles

---

*Draft: 2026-03-11. Review with Martin before implementation.*
