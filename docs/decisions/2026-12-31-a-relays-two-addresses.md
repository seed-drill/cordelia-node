# Decision: a relay has an IPv4 and an IPv6 address

**Date**: 2026-12-31
**Status**: Accepted, and built with this record.
**Cited as**: "decision 2026-12-31, rule 2".
**Amends**: decision 2026-10-17 §1 (which address of a relay is meant). The rules of decision 2026-10-24 (removal), section 8, do not change. A dial that they count can take twice as long (section 2).
**Issue**: #485.

## 0. Why

Some networks have IPv6 only. They reach an IPv4 host through NAT64: the network's own DNS gives an IPv6 address for a name that has IPv4 alone. On such a network a device reached no relay, for two reasons:

- The device kept one address of a relay's name, the IPv4 one where there is one. It tried no other.
- The device dialled from an IPv4 socket, since `init` writes `listen_addr = "0.0.0.0:9474"`.

## 1. The rules

**Rule 1. A relay has two addresses at most:** the first IPv4 and the first IPv6 that the system gives for its name.
- An IPv4 address that is written into IPv6 (`::ffff:203.0.113.7`) is the IPv4 address.
- IPv4 is tried first, until the relay connects at the other one. After that, the address where it last connected is first.
- A connection that did not last one tick of the governor puts the other address first.
- The node keeps the last address by the relay's name and key.

**Rule 2. One dial of a relay tries both addresses.** It tries the first. Where that does not connect, it tries the second at once.
- All that counts dials counts one: the wait after a failure, the wake, and whether the relay is out of reach.
- The dial failed only where each address that it tried failed. It timed out only where each address that it tried timed out.
- **A dial is for each relay that has the same addresses, and the key of any of them may answer.** It was always so for relays with the same one address. With two, it is so for relays that were given keys, and are not connected. So two entries for one relay, with an old and a new key, have one dial.
- Where the key of one of them answers at the first address, another did not fail yet. It is dialled at the second address for itself.

**Rule 3. An address where another relay's connection is open is left out of the dial.** Only one key answers at an address.
- The node passes a relay over where no address is left.
- **A relay given no key that shares any address with a connected relay given one is passed over.** It is not dialled at its other address either. The same relay mostly answers there, and it closes the first connection when it gets a second. The status and the dial use one check for this. It holds also where the name of the one given a key never resolved: the address of its connection is then its address.
- There is one dial at an address at a time. Of the relays due a dial, the one tried the longest ago is first. One that was never tried is before all. So of two relays that share one address of their two, neither holds it at each turn. With rule 2, an entry with an old key does not hold back the one with the new key.

**Rule 4. Where a dial failed and no relay is connected, the node looks the names up again.** It does so once in 30 seconds at most (`BOOTNODE_RESOLVE_RETRY_SECS`). A laptop that moves to a network with NAT64 has addresses that do not work there.

**Rule 5. A device dials from one socket for IPv4 and IPv6,** where `listen_addr` names no address (`0.0.0.0` or `[::]`).
- Where the system refuses that socket, the device opens an IPv4 one.
- An address that `listen_addr` names is kept.
- A personal node that listens keeps the socket that its configuration says. On `[::]` it would be open to IPv6, where no home router hides it.

**Rule 6. A device with an IPv4 socket leaves an IPv6 address out,** where the name gives an IPv4 one too. Otherwise the status would say that the name does not resolve.

**Rule 7. The address of a connection is the one kept when it was made,** and every check reads that. On a socket for both, QUIC shows an IPv4 address written into IPv6. A relay given no key is known by its address, so without this rule it is never connected. Rules 5 and 7 go together.

**Rule 8. A lookup leaves the address of a connected relay alone.** What the lookup found is used once the connection ends. The node compares only then. So the log does not say every five minutes that the addresses changed.
- **A relay keeps its last addresses where a lookup of its name fails.** By rule 4 the names are looked up just as a network comes back. One name can then fail while another resolves. Without its addresses, that relay would not be dialled for five minutes, and no wake would have it dialled.
- The failed lookup counts as an attempt that failed, as before.
- The status of such a relay says how its dial ended. It says that the name does not resolve only where it never did, and the relay was never connected.

**Rule 9. A person sees each address and how its dial ended.**
- The state goes by the gravest end: another version first, then another key, then the rest.
- `cordelia status` says how each relay stands while none is connected.
- A relay given no key that is passed over by rule 3 has no end of a dial. There the status says what to do.

## 2. What it costs

- **A dial of a relay that is down and has two addresses takes 20 seconds, not 10.** A start with such a relay down waits all the 30 seconds of the wake (`WAKE_WAIT_SECS`), not about 23.
- **Where IPv4 does not work, a start takes about 11 seconds to connect.** The same is so where the address that worked last does not work now.
- **A laptop that moves to a network with NAT64 takes up to a minute and a half.** The old connection must end first (60 seconds at most). Then a dial fails (10), and the names are looked up. The node waits (10), and tries IPv4 once more (10).
- **Relays that share one address of their two wait for each other.** The one that answers there is dialled up to 20 seconds later, if another is dialled first. Two entries given keys, with the same addresses, do not wait.
- **An entry with an old or wrong key is dialled for as long as it is listed.** It is dialled at the address where no relay is connected. Before, it was passed over. So the wait after a change says that the device dials it.
- **A relay whose name is gone for good is dialled at its last address** until the node starts again. Another machine can have that address by then. A relay that was given its key is safe: the node refuses any other key inside TLS. For a relay given no key, whoever has the address now can answer, and is taken for it. Give each relay its key.
- **One relay can be listed twice: with its key under a name that does not resolve, and with no key.** The dial of the second entry reaches it. The connection is the first entry's. The second is passed over from then on, and its status says what to do.
- **Two relays given no key that share one address of their two:** while a connection is open there, both count as connected, and neither is dialled at its own address. The relay of the second is then never asked, also in a wake. The log warns of such a configuration. Give each relay its key.
- **A relay given no key can move to another machine.** The device follows its name only once the old connection ends (rule 8).
- **A name with two IPv4 addresses has the first alone,** as before.
- **A relay that is given by an IPv4 address stays out of reach** where IPv4 does not work. A name can have both.
- **A relay's own dials keep one address for each name.** On a relay with a `[::]` socket, a relay that is listed with no key now counts as listed. That is what the configuration means.

**Why two addresses and not more.** A wake waits 30 seconds. The worst case is a dial that began just before it. Its second address is tried at 10 seconds, and the wake's own dial tries the first again at 21. So each address is tried within the wait. With three addresses, the first would be tried again at 31 seconds, which is too late.

**What was not chosen.** A dial of both addresses at the same time would be faster. It would also change each rule that counts a dial. A removal rests on those rules (decision 2026-10-24 (removal), section 8).

## 3. The tests that hold it

- **Real processes** (`devices_e2e.rs`): `a_device_reaches_a_relay_that_answers_by_ipv6_alone`, with a name that gives 127.0.0.1 and `::1`, `a_relay_that_drops_each_connection_at_ipv6_is_reached_at_ipv4`, `a_relay_whose_name_fails_as_the_network_comes_back_is_connected_in_seconds`, `a_relays_own_dials_keep_one_address`, `an_old_key_listed_first_does_not_hold_back_the_new_one_at_a_start`, `a_keyed_relay_whose_name_never_resolved_keeps_its_one_connection`, and `a_status_names_each_address_of_a_relay_that_is_not_reached`.
- **Rule 1:** `a_relay_has_the_first_ipv4_and_the_first_ipv6_address_of_its_name` (`bootstrap.rs`), `the_address_where_a_relay_last_connected_is_first` (`relay_addresses.rs`), and `a_relay_whose_connection_did_not_last_says_at_which_address` (`p2p.rs`).
- **Rule 2** (`p2p.rs`): `a_dial_of_two_addresses_is_one_dial_and_timed_out_only_where_each_did`, `a_dial_counts_as_timed_out_only_for_the_addresses_that_it_had`, `a_dial_tries_the_second_address_where_the_first_does_not_connect`, `a_relay_that_comes_back_at_ipv4_is_asked_within_the_wake`, `a_dial_of_two_addresses_is_for_each_keyed_relay_with_the_same_ones`, `a_relay_is_dialled_at_its_second_address_where_another_answered_at_the_first`, `an_old_key_does_not_hold_the_new_one_back_through_a_wake`, and `a_relay_with_one_address_is_dialled_at_the_pace_that_it_was`.
- **Rule 3** (`p2p.rs`): `an_address_where_another_relay_is_connected_is_left_out_of_the_dial`, `a_relay_given_no_key_that_shares_an_address_with_a_keyed_one_is_passed_over`, `a_relay_is_busy_where_either_of_its_addresses_is_dialled`, `the_turns_go_by_the_last_try_with_one_dial_at_an_address`, and `a_shared_address_is_not_held_by_one_relay_through_a_wake`. Also `a_connected_relay_is_listed_though_its_name_never_resolved` (`relay_addresses.rs`).
- **Rule 3, with real processes** (`devices_e2e.rs`): `a_wrong_key_at_a_shared_address_is_said_beside_an_address_of_its_own` and `a_relay_given_no_key_is_passed_over_at_each_address_of_a_keyed_one`.
- **Rule 4:** `the_names_are_looked_up_again_once_in_half_a_minute` (`p2p.rs`), and the last test with real processes.
- **Rules 5 and 6:** `one_socket_dials_ipv4_and_ipv6` and `with_no_socket_for_both_a_device_has_the_ipv4_one` (`transport.rs`), and `a_device_dials_ipv4_and_ipv6_unless_it_names_an_address` (`main.rs`). Rule 6 is in the first test of rule 1.
- **Rule 7:** `a_relay_given_no_key_is_connected_on_a_socket_for_both` (`p2p.rs`), and `the_address_of_a_connection_is_read_where_it_was_kept` (`outbound.rs`), which reads the source of each crate.
- **Rule 8** (`p2p.rs`): `a_lookup_leaves_a_connected_relays_address_alone`, and `a_relay_whose_name_failed_in_a_lookup_is_dialled_in_a_wake`.
- **Rule 9:** `a_relays_status_says_the_gravest_of_its_addresses_and_names_each` (`p2p.rs`), and `the_plain_status_says_one_line_for_each_area_when_all_is_well` (`main.rs`).

**What no test shows.** No test ran on a network with NAT64, and none on a Mac. On a socket for both, a Mac does not set "do not fragment" for IPv4, and does not read ECN there (read in `quinn-udp`). No harm of that is known.
