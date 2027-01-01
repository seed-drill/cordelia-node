# Decision: a socket for each dial

**Date**: 2027-01-01
**Status**: Accepted, and built with this record.
**Cited as**: "decision 2027-01-01, rule 1".
**Amends**: decision 2026-12-31 (a relay's two addresses), rules 5 and 6: which socket a device dials from.
**Issue**: #495.

## 0. Why

A device sent to all its relays from one UDP socket. A packet that the system holds back stays charged to the socket that sent it. When such packets fill the socket's send buffer, the system takes no packet on that socket for any address. So one relay could stop all the others.

**It was shown on Linux.** A device had two good relays, and twelve at addresses of its own network that nobody had. The system keeps what goes to such an address while it asks who has it. By default Linux asks for about 3 seconds and then drops the packets. The trial had it ask for much longer. After about 90 packets, 30 seconds, both good relays were gone, and no relay could be reached.

**It fits a report from a Mac** (#478). A third relay at a private address did not answer, and both good relays were closed 20 seconds after the start. A Mac's send buffer for UDP is much smaller. What held the packets there is not known, and so it is not shown that this was the cause.

A relay that is only silent did not do this. Its packets leave the machine.

## 1. The rules

**Rule 1. A node that does not listen opens a new UDP socket for each address that it dials.** The connection that is made keeps it.
- The next dial of that relay has another socket. So a socket that is stuck does not stay so.
- The socket is opened in `outbound_connect` and `outbound_connect_to_listed`. So each dial has one, whoever asks for it.
- A socket that the system refuses is a dial that failed, and no dial that timed out. The node tries again, as after any other failure.

**Rule 2. The socket goes with the dial or the connection.** Nothing of ours has to close it: quinn ends an endpoint that has no connection and no handle. That is about three seconds after a dial that nothing answered.

**Rule 3. A device dials an IPv4 address from an IPv4 socket, and an IPv6 address from an IPv6 one,** where `listen_addr` names no address (`0.0.0.0` or `[::]`).
- The node asks once, at its start, whether the system opens an IPv6 socket. Where it does not, the device dials IPv4 alone.
- An address that `listen_addr` names is the one that it dials from, as before.

**Rule 4. At its end the node closes each connection, and waits until each socket sent that.** It waits for all of them together, at most one stream timeout, as before.

**Rule 5. A node that listens keeps its one socket:** a relay, a bootnode, and a personal node that is set to listen. Others know it by that port.

## 2. What it costs

- **One socket for each relay that is connected,** and a new port at each dial.
- **A receive buffer for each socket.** On Linux it is 2.9 MB of address space, and the system gives memory only for what is used of it. On a Mac it is 1.5 KB.
- **A dial that is under way when the node stops ends with no word to the relay.** The relay lets go of it by its own timeouts, after a minute at most.
- **A relay still has one socket.** What its system holds back for one address can stop it for all. Linux's buffer is large, and a relay sends little to an address that does not answer. This stays open.

## 3. What was not chosen

- **A larger send buffer.** It only puts the same failure off.
- **One socket for each relay, for as long as the node runs.** A stuck one would stay stuck.
- **No dial of a relay after some failures.** The packets that are held would still be held.

## 4. The tests that hold it

- **Rule 1, with real processes** (`devices_e2e.rs`): `a_relay_whose_packets_are_held_costs_a_device_that_relay_alone`, in a network of its own. It fails with v0.2.0-beta.2.
- **Rules 1 and 2** (`connection.rs`): `a_dial_that_ended_leaves_no_socket_open`.
- **Rule 3:** `a_device_dials_each_address_from_a_socket_of_its_own`, `where_the_system_has_no_ipv6_a_device_dials_ipv4_alone` and `a_device_dials_from_the_address_that_it_names` (`transport.rs`), and `a_device_dials_ipv4_and_ipv6_unless_it_names_an_address` (`main.rs`).
- **Rule 4** (`connection.rs`): `a_node_that_only_dials_tells_each_relay_that_it_ends`.

**What no test shows.** No test holds packets back on a Mac.
