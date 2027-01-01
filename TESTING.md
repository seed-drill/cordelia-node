# Testing Guide

> **v1 status.** `cargo test --all` runs everything v1 needs,
> including the tests with real processes over QUIC through a relay
> (`crates/cordelia-node/tests/`, below; set `CORDELIA_E2E_KEEP=1` to
> keep the node directories). The toolchain is pinned in `rust-toolchain.toml`,
> so `rustup update stable` is not needed. The Docker topology and scale
> suites of before v1 are removed; they stay in history, at
> [`tests/e2e/`](https://github.com/seed-drill/cordelia-node/blob/c3cc5756/tests/e2e).

## Pre-flight Checks

Before running any tests:

```bash
# Ensure Rust toolchain is current
rustup update stable

# Check workspace compiles
cargo build --all
```

## Local Tests (cargo)

```bash
# All unit + integration tests
cargo test --all

# Specific crate
cargo test -p cordelia-network
cargo test -p cordelia-crypto
cargo test -p cordelia-storage
cargo test -p cordelia-core

# Single test by name
cargo test -p cordelia-network test_batched_sync_two_channels

# With output (for debugging)
cargo test -p cordelia-network -- --nocapture
```

**What one connection can make a node hold through the kernel's
receive batching of UDP** is measured with a counting allocator in
`crates/cordelia-network/tests/receive_batching.rs`: its test holds a node
under a threshold, and its ignored measurement prints the figures with
the batching off and on at five pacings, to set the threshold from:

```bash
cargo test -p cordelia-network --test receive_batching -- --ignored --nocapture
```

**Baseline:** every test of `cargo test --all` passes. (The count changes with
almost every change: the pull request that changed it last says what it is.)

## What CI runs, and cargo nextest

A pull request's gate (`.github/workflows/ci.yml`) is:

- fmt, `clippy -D warnings`, the doc tests and the install script's tests, in one job;
- every other test that `cargo test --all` runs, built once into an
  archive (`cargo nextest archive`) and run by `cargo nextest run` in
  eight shards at once;
- the tests of cordelia-crypto again, on Linux on ARM, where its libraries
  compile other code than on x86-64 (a Mac is no part of the gate: its
  machines are scarce, and `macos.yml`, below, runs on one);
- the job `test`, which passes only when all of the above passed, and
  the shards' JUnit reports, added up, count every test that the job
  "count the tests" listed from the archive (`.github/count-runs.py`);
- beside them, from the same archive, the ignored tests of cordelia-node
  (below) in two shards, and the job `out of reach`, which passes only
  when both passed and ran every test listed for them.

The workflow `advisories.yml` checks `Cargo.lock` against the published
RustSec advisories, with `sh scripts/check-advisories.sh`: on each pull
request, on each push to main and once a day, since a crate comes to match
an advisory with no change here. A match fails it. Update the crate. Where
there is no fix yet, or what is at fault is not in a node, waive it in
`scripts/advisories-waived.txt`, with the reason and a last day at most 93
days ahead, which the script holds it to. After that day the check fails
again. Give each waiver a last day of its own.

A new advisory, or a waiver that ends, can turn this check red on a pull
request that has nothing to do with it. **A match that a pull request did
not bring does not hold its merge.** Where the check fails on `main` for
the same advisory, the pull request did not bring it: merge, and mend the
match in a change of its own. The script's own tests are `sh
scripts/test-check-advisories.sh`, which the workflow runs first.

The workflow `macos.yml` runs on a Mac each night on `main`: the unit tests
of every crate, `api_socket_e2e` and `first_start_e2e`. No pull request
starts it or waits for it. Before a release, run it by hand on the release's
branch: `gh workflow run macos.yml --ref <branch>`. A red run is a test
that failed, or that did not end. A run that is cancelled tested nothing:
GitHub often has no Mac free, and the run cancels itself then. A test that
expects Linux has its condition and the reason beside it.

A merge into main waits for `test` and `out of reach`. A run that is
cancelled leaves both cancelled, not passed. The archive is kept three
days: to run a failed job again after that, run the whole run again.

nextest runs each test in a process of its own, as many at once as the
machine has threads. Each shard runs one part: the tests are dealt out in
turn, one to each shard, across every test binary (`--partition
slice:k/8`). The profile `ci` in `.config/nextest.toml` runs every test
whatever fails, runs none again, and stops a test that has run for 15
minutes. Five ignored tests that once kept apart by a lock of their
process (the timed reads of `personal_reads.rs`, and the scale test's
stage and small runs) are a nextest group that runs one at a time.

On a push to main, each night and when run by hand, coverage runs too.
It does not gate a pull request; when it fails, the run on main fails.

To run the tests as CI does (install nextest once, with
`cargo install cargo-nextest --locked`):

```bash
cargo nextest run                                      # what cargo test --all runs, but the doc tests
cargo test --doc --workspace                           # the doc tests
cargo nextest run --profile ci --partition slice:1/8   # shard 1 of 8, as CI runs it
cargo nextest run -p cordelia-node --test devices_e2e  # one test file
```

The real-process tests take their ports from 20000 to 29999 (`free_port`
in `crates/cordelia-node/tests/common/mod.rs`). Under nextest, a test
takes them from the block of 400 of its slot (`NEXTEST_TEST_GLOBAL_SLOT`),
so two tests of one run never share a port. There are 25 blocks: with
more than 25 test threads, a test whose slot has no block panics, as does
a test that would go through its block and give a port out again. Two
runs at once on one machine can share ports: each nextest run numbers its
slots from 0, and `cargo test` walks the whole range.

## Tests with real processes

They are in `crates/cordelia-node/tests/`, and `cargo test --all` runs them.
Each test starts the nodes it needs as processes of their own, on this
machine, with a relay of the test's own: nothing is dialled but localhost,
and each node has a directory of its own, which is removed afterwards.
`CORDELIA_E2E_KEEP=1` keeps each node's directory (its configuration, data
and log), and prints where.

**Tests that wait out a relay's five minutes out of reach,** or a dial's
wait growing to its cap (decision 2026-10-19 §11), are marked `#[ignore]`
with the reason, so that `cargo test --all` does not take longer. The CI
jobs "out of reach" in `ci.yml` run the ignored tests of cordelia-node's
test files, and no other crate's, on every pull request, in two shards
beside the others (profile `ci-out-of-reach`). The
scale test's ignored tests (`scale.rs`, decision 2026-10-22) are among
them and return at once there: its run of a stage does nothing unless
`CORDELIA_SCALE_STAGE` is set, and its small runs (§6, tests 4 and 5)
nothing unless `CORDELIA_SCALE_SMALL` is set (below). So does the
measurement of what a personal node costs at rest
(`tests/shared_e2e/cost.rs`), which runs on Linux and only where
`CORDELIA_COST` is set, to the seconds of each window. It takes about twenty
minutes in a release build, prints the processor time, the lock by kind and
one answer's cost, and judges nothing. To run the ignored tests here:

```bash
cargo test -p cordelia-node --tests --no-fail-fast -- --ignored
# or, each test in a process of its own, as CI runs them:
cargo nextest run -E 'package(cordelia-node)' --run-ignored only --no-fail-fast
```

`CORDELIA_TEST_BINARY_BEFORE` names the binary of the version before:
alpha.23, the one release this version takes over in place, and refuses
at the handshake (decision 2026-12-16 (post-quantum seals), rules 10 to
14). `devices_e2e.rs` runs it in
`a_node_of_alpha_23_is_refused_at_the_handshake`: a device and a relay of
it, each refused by a node of this build, both ways. `baseline_e2e.rs`
runs it in its two tests: its `init` makes the database that this
build's baseline and step 34 make; and a person's two devices and a relay
that ran it, one device added to the other and a change made there, are
started on this build, red until `renew`, and sync on. `shared_e2e.rs`
runs it in `a_shared_channel_of_alpha_23_is_reset_once_by_its_maker`:
two people share a channel on it, and after the update the one who made
it resets it once, and the other moves. Main's workspace may say the same
version as the release before until the next release is cut, so a test
tells the binary from this build by its bytes, not by the version it
prints. CI downloads it from the release that
`ci.yml` names in `VERSION_BEFORE`, and checks it against the SHA-256
that `ci.yml` names beside it (`VERSION_BEFORE_SHA256`), and not against
a checksum taken from the same release, which would not catch an asset
replaced there. The checkout of each job that runs it keeps no token on
disk.
Where the variable is not set, each test says so and passes without
running, but where `CI` is `true`, as GitHub sets it, it fails. To run
them here:

```bash
v=v0.2.0-alpha.23
sha=e3fadd6611a303eb13963f15bc8a7c8f15f2d114e47330b695c81d1fbe6ec434
d=$(mktemp -d)
base=https://github.com/seed-drill/cordelia-node/releases/download/$v
curl -fsSL -o $d/cordelia-linux-amd64 $base/cordelia-linux-amd64
echo "$sha  $d/cordelia-linux-amd64" | sha256sum -c - && chmod +x $d/cordelia-linux-amd64
CORDELIA_TEST_BINARY_BEFORE=$d/cordelia-linux-amd64 \
  cargo test -p cordelia-node --test devices_e2e a_node_of_alpha_23
```

`CORDELIA_TEST_BINARY_BETA_1` names the binary of v0.2.0-beta.1, the last
version that knows nothing of the channel of the names of secrets.
`secrets_e2e.rs` runs it beside this build in
`a_device_of_beta_1_says_nothing_of_the_names_of_secrets` (decision 2026-12-22
(secrets), rule 8). Where it is not set, the test says so and passes without
running, and in CI it fails. CI downloads the release's binary and checks its
SHA-256, which stand in `VERSION_BETA_1` and `VERSION_BETA_1_SHA256` in
`.github/workflows/ci.yml`. They stay as they are at a release.

The two values change together: when the version before is to be
another, set `VERSION_BEFORE` to its tag and `VERSION_BEFORE_SHA256` to
the SHA-256 of its `cordelia-linux-amd64`, worked out from the binary
downloaded and checked against the release's published `.sha256`, in one
commit.

`CORDELIA_TEST_BAO` names OpenBao's program, `bao`, for the tests in
`secrets_openbao.rs` (decision 2026-12-22 (secrets)). Each starts OpenBao's
dev server on this machine's loopback, with invented names and values, and
stops it at its end. CI downloads the version that `ci.yml` names in
`OPENBAO_VERSION`, and checks it against `OPENBAO_SHA256` beside it. Where
the variable is not set, each test says so and passes without running, but
in CI it fails. To run them here, on Linux:

```bash
v=2.7.4
sha=07da74902ea02b35acf06dd5e446e02fd8dd982f82ca06a0ae6c4e27a38d0cd4
d=$(mktemp -d)
f=openbao_${v}_linux_amd64.tar.gz
curl -fsSL -o $d/$f https://github.com/openbao/openbao/releases/download/v$v/$f
echo "$sha  $d/$f" | sha256sum -c - && tar -xzf $d/$f -C $d bao
CORDELIA_TEST_BAO=$d/bao cargo test -p cordelia-node --test secrets_openbao
```

One of them, `a_program_that_crashes_under_a_run_leaves_no_core_dump`, sets
where the kernel of the whole machine sends a core dump. So it runs on
GitHub's own machines alone, which are thrown away after, and says so
anywhere else. `secrets_e2e.rs` needs no OpenBao: a program of the test's own
stands in its place, and asks for a token at the terminal as `bao` does.

`secret_setup_e2e.rs`, `secret_set_e2e.rs` and `secret_kept_e2e.rs` have no chip. They
put a stand-in in the place of systemd's service that has a chip keep a seed
(`common/chip.rs`), in a mount namespace of its own, so nothing outside the test
changes. One ignored test of `devices_e2e.rs` has a network namespace of its own in the
same way: `a_relay_whose_packets_are_held_costs_a_device_that_relay_alone`. Linux lets an
ordinary user do that. Ubuntu 24.04 forbids it, and then the
tests fail and name the setting. They do not pass without running. CI sets it. To
allow it on your machine until its next start:

```bash
sudo sysctl -w kernel.apparmor_restrict_unprivileged_userns=0
```

**The program as it ships, with systemd's own service and a chip that is a program,** is
tried in a virtual machine by `scripts/test-chip-vm.sh`: the script says what each of its
four boots tries. The workflow `chip.yml` runs it on Debian 13 where a pull request changes
the native lock. By hand it runs on Debian 13 and on Arch, as before each release (`gh
workflow run chip.yml --ref <branch>`). Nothing runs it each night: the images are pinned,
so it would show nothing new. It needs qemu, swtpm, OVMF and genisoimage, no root, and the
image of the system, which it downloads once (Debian's has 343 MB, Arch's 570 MB) and checks
against the hash in the script. **Arch's mirrors keep an image for about three months:** then
put a newer one in the script, with its hash. To run it here:

```bash
cargo build --release --locked --target x86_64-unknown-linux-musl --bin cordelia
tests=$(cargo test --locked -p cordelia-node --test secret_setup_e2e --no-run --message-format=json \
  | jq -r 'select(.target.name == "secret_setup_e2e") | .executable')
scripts/test-chip-vm.sh debian target/x86_64-unknown-linux-musl/release/cordelia "$tests"
```

```bash
cargo test -p cordelia-node --test person_e2e
cargo test -p cordelia-node --test memory_e2e
cargo test -p cordelia-node --test carry_e2e
cargo test -p cordelia-node --test recover_e2e
cargo test -p cordelia-node --test devices_e2e
cargo test -p cordelia-node --test relay_entries_e2e
cargo test -p cordelia-node --test device_entries_e2e
cargo test -p cordelia-node --test first_start_e2e
cargo test -p cordelia-node --test baseline_e2e
cargo test -p cordelia-node --test msg_e2e
cargo test -p cordelia-node --test shared_e2e
cargo test -p cordelia-node --test joining_e2e
cargo test -p cordelia-node --test watch_e2e
cargo test -p cordelia-node --test threat_model
```

| File | What it covers |
|------|----------------|
| `person_e2e.rs` | The commands a person types for their devices (decision 2026-10-04 §5 to §8), each run as a person runs it: `cordelia phrase`, `add-device`, `accept`, `devices`, `remove-device`, `renew`, `settle` and `init --new-key`. A phrase is made and the relay holds its first change; a device is added by the two commands and every device shows it until it is cleared; a device is removed and the others apply; a key that this device knows nothing of is removed by key, after a typed answer; two changes made apart are settled; a command with no terminal refuses; the phrase is typed a word at a time, with nothing shown of it, and where it is proved a tick says only that a word is of the list; the words typed back at `cordelia phrase` are each held against the word shown, a miss is said after its pause, and the third stops the command; no word of a phrase reaches the node, its log or its files; a command that changes anything refuses a node of another version, and one that makes or asks for a phrase shows no word where the node is held up. The wait after a change and its three ends (decision 2026-10-19 §4, rule 8), with real processes and ignored for their length: a relay that lacks the change and cannot be reached, one that refuses it, one with the wrong key at the address of another, one that comes back within five minutes, and one that holds the change and cannot be reached, said of it by `cordelia devices` after a restart; the status line of a relay not known to hold the latest change after a removal made before the upgrade (decision 2026-10-19, rules 11 and 12); and a wait that cannot be started, which ends with status 3 |
| `memory_e2e.rs` | Memory syncing between a person's devices, in channels from the person's secret, set up with the commands a person types: a phrase is made and the folders are published, and a second device's folders meet them; a removed device's later edit reaches nobody and the others go on syncing; an edit made before a device heard of a change arrives as an edit of the carried version; a device that was off during a removal, where a relay it reaches holds the change and where none does; a relay that is lost before the names went does not end the wait after a change |
| `carry_e2e.rs` | A carry that a person asks for (decision 2026-10-04 §7.3): `cordelia sync carry` brings in what a device that never returned had sent to the relay; a device that comes to sync a name carries it first; what a removed device wrote comes in only by `--from`, at a terminal, with the phrase, and above a version only on a second yes; a generation that a device never held is read with `--phrase` |
| `recover_e2e.rs` | `cordelia recover` (decision 2026-10-04 §9), on a machine that follows no phrase: a person who lost both devices recovers what either had sent, and no word of the phrase reaches the node, a log or a file; nothing of a device in someone else's hands comes in but by `--from`; a device that the person still has stops, and is added again; a recovery that was cut short is recovered from; two changes made apart are found and settled, and what was sent under either comes back. A recovery beside a thief and one bad relay (decision 2026-10-17 (recovery), section 14): lists that a stolen device plants, every name that it listed, a relay that gives no leave, a phone that the thief added again, a relay that is away for a moment while the command is stopped, and a name of many files; and, ignored for their length, a relay that stalls, with how long a person waits, a name that the thief filled, and what stands behind it, which `sync carry --from` reads, from the only relay and beside one that hides it. A recovery's wait for the change at each relay and its judgement of the device it recovers from (decision 2026-10-19 §4, rules 9 and 10), with real processes and ignored for their length: a recovery ends with status 3 where a relay that lacks the change cannot be reached, and with 0 where every relay holds it; and it says before its yes where what was carried is at a relay that it did not read, with both endings |
| `devices_e2e.rs` | Two devices of one person, driven through the command line and the local API: a phrase, `add-device` and `accept`, and what one publishes under a name that both hold reaches the other through the relay. Claude memory between two machines; home memory under any name; an edit overtaken while apart; the line of a memory that comes back; local history and its restore. Relays that are down, that lose their database and are filled again; a node's stopping on each signal; a personal node that listens on nothing. No node carries the older kind of channel: a device and a relay answer what is asked of it with nothing (decision 2026-11-10 (older kind), rule 7). A node of alpha.23 is refused at the handshake, both ways: its device is `memory offline`, then amber, and the device of this build is red until `renew` and names it, as not updated (decision 2026-12-16 (post-quantum seals), rules 9 to 12). A relay that cannot be reached from here, dialled as today until a change and amber after it (decision 2026-10-19 §6, rule 11), ignored for its length. And the harness itself: it starts no node that would dial another machine |
| `relay_entries_e2e.rs` | A relay that carries channels from their secrets (decision 2026-10-04 §2.4, §2.5). The test is the client: it opens the streams itself. A client with a channel's secret pushes, proves and pulls; one with only the channel's ID gets nothing; a show, whole and short; a relay near its cap; the allowance of new channels; an entry over the size limit; the limits by address, and small entries counted for what they take; two relays that work together; a channel unused for 90 days; a personal node that answers none of these streams |
| `device_entries_e2e.rs` | A device's side of its relays (decision 2026-10-04 §4.6, §7.3). The device is in the test's process: the node's own engine over real connections, with a clock of its own that a test runs ahead where a wait is tested. The relays are processes. The show, whole once and short after; leave, when it is given and when it ends; a device that wakes; a device that applies the change its relay holds before it sends anything; what a relay refuses for room; a hand-over that is dropped after two hours; the pair channel of a typed key; the door through which a carry reads a channel that was left; a read of a channel of the device's own with places of its own, round by round and outside the database's lock (decision 2026-10-17 §4.2); the sweep of the deletes that a device has held for 90 days; a node that is held up makes no pass. The pass of shared channels (decision 2026-10-10 §8.4), against a stand-in: a shared channel asked only at its relays that the device knows by key, after its own channels; the shared pass's own counter of requests; shared traffic that never refuses the device's own requests or bytes, pages in turn and the two byte shares; a shared request refused for now; and the door of a share pair channel against a relay. What a device knows of each relay (decision 2026-10-19 §1): each answer to a show that says whether the relay holds the change is kept, and every other is a failed attempt; a relay out of reach, refusing, or stuck, through the pass; for how long a relay has lacked the change, and when the device woke, as a status reads them (rule 11); and, with real processes and ignored for its length, a relay that lacks the change dialled every half minute |
| `first_start_e2e.rs` | A node's start (decision 2026-10-04 §10.1): a node that cannot make its socket changes nothing, alpha.19's database among it; a node makes its data directory its owner's alone; a second node on the same data directory says so and changes nothing; a database from a later version, and one from before alpha.19 (decision 2026-11-10 (older kind), rule 6), is refused by the node, which stays up, held, or by a relay, which does not start, and by each command, and nothing of it is changed; a node that is killed as it copies its database or as it commits the steps ends with a whole copy, and its status never names a part of one; `init --force` repairs a configuration beside a database that the node has yet to change; and with no room for the copy it starts, and says that there is none (decision 2026-12-24 (a copy before a step), rule 1) |
| `baseline_e2e.rs` | The update in place from alpha.23 (decision 2026-12-16 (post-quantum seals), rules 12 and 14; decision 2026-11-10 (older kind), rule 5), with the binary of alpha.23: its `init` makes a database at step 34, which this build takes over; and a person's desktop and laptop and a relay that ran it, a renewal made under alpha.23 among them, are taken over by this build: each device is red until `renew`, the laptop opens the old change it had not applied, a file goes each way again, every file is intact, and a phone added then is handed every file through the relay. It prints how long the steps took on the relay's database. And a laptop that this build took over goes back to alpha.23 with the copy that the node kept, by the README's commands, and a file goes each way again (decision 2026-12-24 (a copy before a step)) |
| `msg_e2e.rs` | Messages between a person's own agents (decision 2026-10-09 §3, §4, §6), each command run as an agent runs it, in a mapped folder: `cordelia msg send`, `msg summary` and `msg read` between two devices through a relay, and `msg log` run by a person at a terminal and into a pipe: every name at a terminal and the folder's agent anywhere else, the hold between two agents that a yes at a terminal ends, and a message that arrives during its question; a person's display (decision 2026-12-26 (a display), section 7): off until a yes at a terminal, the read and the mark that the node refuses until then, a mark that counts for a hold as a yes does, one with sync off, what the log and the status say of it, and what a person has read, given again at a display and at a terminal and nowhere else (the rest of its tests are in `crates/cordelia-api/src/display/tests.rs`); the summary announces once, marks only the lines it printed, counts the rest, prints nothing on any error and keeps to its 100 ms; the folder from Claude Code's variable, the hook's input and the working directory; the frame a body cannot close; the names `send` takes, a reply's recipient, the rates of a folder and of the device, a body that is too large or does not end; sync off, no phrase and a removed device; that a message changes nothing and reaches no file; the status's `messages` object; a statement, and what a removed device reads; the summary's help |
| `shared_e2e.rs` | Making, sharing and taking a shared channel (decision 2026-10-10, slice 6), each command run as a person runs it, at a terminal: `cordelia shared new`, `share`, `accept <key> --channel`, `label`, `shared list` and `id --words`, between two people's devices that know one relay by its key; a share and an accept in either order, and each device then holding the other's key from its empty anew record; a device added later holding the channel; the two `accept`s kept apart; nothing of the person's own shared; a name never both kinds on one device; a yes at a terminal for each command; the refusals on their streams; a channel only at its relays known by key; and, against a stand-in relay, two shares waiting that take none. Subscribing and messages (slice 7): `subscribe` and `unsubscribe`, the summary's one line and count, a folder that does not subscribe shown nothing, the frame of another person's agent and of the person's own device, a reply that needs its channel, `--to` and `--all` that never reach a shared channel, nothing of reading written in the channel, `log` with a body only at a terminal, no body in any file, and the messages record's routes unchanged. Making anew, moving, a removal and a recovery (slice 8). The status (slice 9): `cordelia status --json` carries the node's `shared` object and sets no level of it, and the device that makes a removal, having made each channel anew, is not amber for it. After the update from alpha.23 (decision 2026-12-16 (post-quantum seals), rule 13): a shared channel the maker made anew on alpha.23 is reset once, by the maker's device, and the other person's device says who resets it, then moves by the offer |
| `joining_e2e.rs` | Joining a repository's shared channel by pull request (decision 2026-11-06 (joining), section 12), run as people run it, at a terminal, with real nodes, a relay of the test's own, and real git clones. A bare repository on the disk stands for the host: a merge is a commit pushed there, and a person's `git fetch` brings it into a clone whose `origin` names `github.com/example/project`. The node reads the list from the clone only, and runs git through a script that writes down each command, so a test can say that the node fetched nothing. Each device reads its lists every few seconds, with `[members] read_interval_secs`, which only a test sets (configuration.md §2.13): a member's every 20, a joiner's every 5. Its seven tests are listed below the table. The git of a list's read has its own tests in `crates/cordelia-api/tests/git_list.rs`, against a server of git over HTTPS on loopback (`git http-backend`, in that crate's `tests/common`): a read at the remote's default branch only, never back, a partial clone read without a fetch, and nothing of the person's reaching git, so that nothing asks, at a terminal too. Both need `git` on the `PATH` |
| `watch_e2e.rs` | A relay that its operator can watch (#105): `[logging] format = "json"` writes one JSON object a line with no colour; at info a relay writes neither periodic line, and its text has no colour; the metrics listener serves the counts at `GET /metrics` with no token, nothing else, and no series labelled by a key; what a relay holds is there as `cordelia stats` says it, within a minute, also at a relay that nobody uses, and never at a device; a partner that stops is the one whose series goes to 0; a scrape is answered at once while another program holds the database; four connections that stop are closed after one stream timeout, and a scrape that waited behind them is then answered; a node whose metrics listener cannot listen does not start, and says why in one JSON line where the log is JSON |
| `removal_e2e.rs` | A removal that fails safe (decision 2026-10-24 (removal), section 7), with relays of the test's own, devices set up with one relay or more, and the secrets a device holds read from its database: a removal made apart from a renewal takes effect without `settle` (test 1); relays that work together spread it (test 2); a removed device that shows old changes pushes no head out (test 5); a device that slept through changes made apart follows the clear one (test 4); a closed device shows every head at a relay that keeps heads, and none above the change followed at one that does not (test 18); nothing a removed device sends after its removal is taken by a device that knows, and what it wrote late is set aside (test 7); a record that hands a removed device the secret closes a device; a device marked to judge the change entries it kept judges them when it starts (rule 12). The window before a device reads a removal is bounded to 90 seconds (test 6): ignored for its length, some minutes, and run in CI's job of the ignored tests |
| `forgetting_e2e.rs` | What a device says it forgot, it forgets (decision 2026-12-23 (forgetting)): a secret that a device left 91 days ago stays while no relay is reached, and once one has agreed what time it is the secret goes, from the database's file and its log too, by the node's own hourly work; and `cordelia phrase` says before its yes that a shared channel goes from the device. And the copy of the database from before an upgrade goes after 7 days by an agreed time, on a relay and on a device, and at once with `history drop` and a renewal (decision 2026-12-24 (a copy before a step), rules 2 to 4) |
| `scale.rs` | The scale test of R1's gate 10 (decision 2026-10-22, §4 and §6): a harness of real processes, the release binary, two relays and a stage's devices on loopback, each person on an address of their own. Its run of a stage is ignored, and does nothing without `CORDELIA_SCALE_STAGE` (`100` or `190`; `small` for the small run): `CARGO_BUILD_TARGET=x86_64-unknown-linux-musl CORDELIA_SCALE_STAGE=100 CORDELIA_SCALE_SEED=1 CORDELIA_SCALE_OUT=/path/to/out cargo test --release -p cordelia-node --test scale a_stage_of_the_scale_test -- --ignored --nocapture`. A stage of the gate runs on the build that a release ships, static with musl, and is refused on another: with glibc's allocator a relay holds more than half as much again. It leaves `SUMMARY.md`, `report-inputs.json` (every input of the report, §4.4), `samples.jsonl`, `edits.csv` and `pids` in the output; the report is made again from a run's folder alone, as `SUMMARY-again.md` beside the first: `CORDELIA_SCALE_REPORT_FROM=/path/to/out/stage-100-seed-1-relays-2 cargo test --release -p cordelia-node --test scale report_again -- --ignored --nocapture` (with `CORDELIA_SCALE_DEVICE_GROWTH`, bar 6 is judged by it over the run's threshold, and the summary says so). Its tests of itself that start no node run with the others: the population of each stage, the schedule over ten simulated hours and the steps that follow the churns, the observer of edits, the configurations it writes, the checks before a run, the report's bars and checks read from made-up samples, a stage of the gate refused on a build that no release ships, the report made again from a run's folder the same byte for byte, by the run's constants, with bar 6's threshold given to it, and a folder without its inputs, or a file of another version or with a key missing or not known, refused, what it reads of a removal from made-up answers, a read of a node bounded, and a node going with the harness. The small run end to end and the small run that must fail (§6, tests 4 and 5) are ignored, and run only with `CORDELIA_SCALE_SMALL` set, in a release build: `CORDELIA_SCALE_SMALL=1 cargo test --release -p cordelia-node --test scale a_small_run -- --ignored --nocapture`, some minutes each, one after the other. The workflow `scale.yml` runs them when asked for; a machine busy with other work makes a run INVALID (§6, rule 5), and test 5 then fails. The parts of the harness are in `tests/scale/` |
| `api_socket_e2e.rs` | The local API on a socket (decision 2026-12-23 (socket)): no command and no hook connects to the port that the API had; a node listens on no TCP port; a command beside a node of an earlier version, a stand-in and the binary of alpha.23, says to restart it; the socket a crash left, a data directory with a long path, and the settings that are gone |
| `menu_e2e.rs` | The menu of a bar (cordelia-node#50): a device from before it is set up to a folder that syncs, by the rows of `cordelia menu --json` alone. Each row that a bar runs does what it says, and what is copied is read by a real shell. That the menu comes in time from a busy node is in `api_socket_e2e.rs` |
| `threat_model.rs` | That `docs/security/threat-model.md` names, for every claim it marks as tested, tests that exist and run; and the claims that need real processes |

**The seven tests of `joining_e2e.rs`,** each a part of section 12 of the joining record:

- `two_people_join_by_a_merged_pull_request_alone`: the whole join, a message between the two, the amber of a key new on the list until `shared seen`, the list from the clone only, and `unsubscribe` in a clone, after which a new follow names the device already listed.
- `a_device_that_follows_before_the_channel_is_named_waits_and_says_why`: order does not matter; a device that follows first waits, and says what for; its first list with a channel line names the member already listed.
- `a_clone_behind_the_last_commit_read_gives_no_new_list_across_a_restart`: a read of the clone never goes back, across a restart too.
- `only_the_named_channel_is_taken_and_only_keys_on_the_list_are_handed_it`: a share of another channel is not taken, and a key on a local branch or in the working tree is handed nothing.
- `nine_new_keys_with_eight_off_the_ninth_is_handed_the_channel_at_the_third_read`: the turns of rule 4.2.
- `leaving_by_hand_and_coming_back_by_a_pull_request`: a dropped key's amber, `shared reset`'s line, nothing handed before it is merged (by a device left out either), rule 1's gate, and a key brought back, which renames its old channel first.
- `a_removed_device_still_listed_is_never_handed_the_new_channel`: after a removal, by any follower, two of them off at the removal.

**The saved menus** are in `docs/reference/menus`: statuses that were saved, and
the menu that is made of each (`docs/specs/channels-api.md`, §3.22). The bars
test their drawing against them. After a change of the menu that was meant,
`CORDELIA_WRITE_MENUS=1 cargo test -p cordelia-node --bins menu::` writes the
menus again: read the difference before you commit it.

`crates/cordelia-node/tests/common/mod.rs` is the harness they share: it
starts a node, runs a command against it, and asks its local API.

**A relay with an IPv4 and an IPv6 address** is a name that gives 127.0.0.1
and `::1` (decision 2026-12-31). The harness takes `localhost`, or
`relay.localhost`, which systemd-resolved gives both (`name_of_both`). Where
neither has both, the test fails and says which line `/etc/hosts` needs.
A test that has a relay's name fail while the node runs gives the node a file
of aliases (`Alias`, by glibc's `HOSTALIASES`). Where lookups do not read that
file, it says so and passes without running, except in CI.

**Commands are run at a pseudo-terminal.** A command that asks a yes, or the
recovery phrase, asks at a terminal, and refuses where its input is not one.
So a test runs the built `cordelia` binary with a pseudo-terminal for its
input and its output, holds the other end, reads what the command says and
types what a person would (`Node::at_terminal`, `AtTerminal`). That a program
with a shell can give a command a terminal is the limit that the decision
record states (§5), and these tests show it. They need a Unix: the tests of
a process that cannot be dumped or traced run on Linux only.

**`CORDELIA_SEQUENCES`.** `crates/cordelia-sync/src/claude/sequences.rs` runs
sequences of edits, deletes, syncs and changes of a person's devices over
several devices, written and generated, and asks where each text ends. A
device checks both signatures of every entry each time it reads a slot, and
in a test build that is most of what a cycle takes. `CORDELIA_SEQUENCES` is
how many generated sequences a test runs for each number of devices: 1 by
default (a test that runs more runs a small multiple of it), with the
written sequences at one seed each. From `CORDELIA_SEQUENCES=12` everything
is run: every written sequence with every seed and every mix of kinds, and
the generated ones for two, three and four devices.

```bash
CORDELIA_SEQUENCES=12 cargo test -p cordelia-sync sequences
```

**Test vectors.** `docs/reference/step4-test-vectors.json` holds the
derivations of a channel from its secret, the recovery phrase and two
statements. A test in `crates/cordelia-crypto/src/vectors.rs` checks the code
against the file, and fails on any change of a value until the file is
written again, on purpose:

```bash
CORDELIA_WRITE_VECTORS=1 cargo test -p cordelia-crypto vectors
```

The change entry's, an entry's and the native lock's are in files of their own
beside it, written by the same command. What is random in them is kept.

**The install script** has tests of its own, which download nothing and
touch no service: `sh scripts/test-install.sh`. CI runs them.

## Test Suites Summary

| Suite | Location | What it tests | Run command |
|-------|----------|---------------|-------------|
| Unit | `crates/*/src/**` | Per-module logic | `cargo test --all` |
| Integration | `crates/cordelia-network/tests/` | Two-node QUIC | `cargo test -p cordelia-network` |
| API | `crates/cordelia-api/tests/` | The local API: the routes of a person's devices (`commands_api.rs`), and a relay's identity, status and metrics | `cargo test -p cordelia-api` |
| Adapter | `crates/cordelia-sync/tests/`, `crates/cordelia-sync/src/claude/sequences.rs` | The Claude Code adapter over memory folders; sequences over several devices | `cargo test -p cordelia-sync` |
| Real processes | `crates/cordelia-node/tests/` | A person's devices, memory sync, a carry by command, recovery, a relay, a device's passes, a node's start, alpha.19's baseline and its takeover, the threat model (above) | `cargo test -p cordelia-node` |
| Install script | `scripts/test-install.sh` | What `install.sh` does about a node that is running, the first start, Login Items on a Mac, and what it says and ends with | `sh scripts/test-install.sh` |

## Common Failure Modes

| Symptom | Cause | Fix |
|---------|-------|-----|
| Pull-sync rate limited | 3+ channels per stream (pre-batch) | Batched sync (§4.5) fixes this |
| `cargo build` fails on VM | Missing musl target | `rustup target add x86_64-unknown-linux-musl` |
