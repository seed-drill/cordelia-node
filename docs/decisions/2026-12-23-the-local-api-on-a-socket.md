# Decision: the local API on a socket

**Date**: 2026-12-23
**Status**: Accepted, and built with this record. The owner ruled on 23 December that the local API leaves TCP for a Unix socket inside the data directory, and that other users of the machine are refused. He ruled the same day that the token goes, with the confined program of section 2 in front of him.
**Cited as**: "decision 2026-12-23 (socket), rule 2".
**Amends**: decision 2026-10-04 §10.1 (a node bound its port first; now it takes the data directory's lock first, rule 4) and its §5, with decisions 2026-10-09 §4.2 and §4.3, 2026-10-10 §5.6, 2026-10-22 §1.1 and 2026-10-25: **where an earlier record says "holds the node's token", read "runs as the same user"**. Threat T17 of the threat model is worded so, and T27 is new.

## 0. Why

The local API is for the user's own programs alone. On a Unix socket each end can ask the system whose process is at the other.

The aim: **no command ever sends anything to a process that is not the user's own.**

## 1. The rules

**Rule 1. One way in.** A node serves the local API on one Unix socket, `api.sock`, in its data directory. It has no port and no address, and there is no setting that moves it. A command asks there and nowhere else: it never falls back to TCP. The HTTP on the socket is the same as before, with the same routes.

**Rule 2. Each end checks whose process the other is.**
- The node asks the system for the user at the other end of each connection, once, when it takes the connection. It answers a request of its own user only. Any other gets a 403, which is sent before any of the request's body is read.
- A command asks the same of the socket that it connected to, before it writes a byte. Where that is another user's, it sends nothing and says so.
- "The user" is the effective user ID, from `SO_PEERCRED` on Linux and `getpeereid` on macOS. Where the system does not answer, the other end is refused.
- **Root is no exception, on either side.** A command that root runs does not reach the node of another user: root runs it as that user.

**Rule 3. There is no token.** The node makes none, reads none and asks for none (the owner's ruling, section 2). **A sandbox must block the socket too:** a program that you confine, and that may not read the data directory, can still ask the node unless its sandbox also denies `api.sock`, or Unix sockets as a whole.

**Rule 4. The socket is made under the data directory's lock.** A node that starts:
1. binds its metrics listener, where one is set;
2. takes the lock on the data directory (decision 2026-10-04 §10.1);
3. looks at the directory's mode, and sets it to 0700 where others than its owner and group can read, write or enter it, as before;
4. makes the socket, with mode 0600;
5. opens the database.

At step 4 it looks at what is at the socket's path, and follows no link there:
- nothing: it makes the socket;
- a socket: it is what an earlier run left, since the lock says that no node runs here. The node removes it, whoever made it, and makes its own;
- anything else, a link or a file among them: Cordelia did not make it, so the node does not remove it. It does not start, and says what is in the way.

Where no lock can be taken (the volume knows none, or the lock's file is another user's), a node goes on without one, as before. Then it looks at a socket that it finds:
- another user's, as one that root left by starting a node here: the node does not start. It says whose the socket is, and to remove it and the lock's file if that node has gone;
- its own user's: the node connects to it. Unless the connection is refused, another node runs, and this one does not start.

With no lock, nothing sees a node of an earlier version that still runs on the directory, because it has no socket. A new node then starts beside it, on one database. Only a start by hand can do that, since a service stops its old node first. Where the log says that no lock could be taken, stop the old node before you start the new one.

A node leaves its socket where it is when it stops. A socket that nobody listens on refuses a connection, so a command sees that no node runs.

**Rule 5. A long path works.** A system takes a socket's path of at most 103 bytes on macOS, and 107 on Linux. Where the path is longer, the node and the command reach the socket through a link. They make the link in a directory of their own in `/tmp`, of mode 0700 and a random name, and remove both as soon as the socket is bound or connected. Rule 2's check comes after, as always.

**Rule 6. The settings that are gone stop nothing.** `[node] http_port`, `[api] bind_address`, `[api] token_path`, `CORDELIA_HTTP_PORT` and `CORDELIA_BIND_ADDRESS` are read by nothing, whatever they hold. A configuration with them loads as any does. The release notes say that they can be removed. `cordelia init` writes none of them.

**Rule 7. At the update, each command says to restart the node.** The node that runs keeps the version it started with, and has no socket. A new command finds that no socket takes its connection, and that the data directory's lock is held. It says that the running node does not listen on its socket, that it is probably an earlier version, and the command that restarts it. (Where the socket is there and takes no connection for another reason, as of a node that hangs, it gives that reason and the same command.)
- `cordelia status` shows it, `--line` and `--waybar` need the person's attention, and `--json` has `running: true` with the reason in `not_asked` and no `node_version`. The install script restarts a node that it finds so, as it restarts one of another version.
- The hook's `msg summary` prints nothing: the lock says that a node runs (decision 2026-10-09, property 13).
- An old command beside a new node cannot be taught anything. It finds nothing at its port, and says that the node is not reached and how to start it.
- **To go back needs a copy of the data directory made before the update,** with the node stopped. The release that brings this record also steps the database, and an earlier version refuses a database that a later one has stepped, and changes nothing in it (decision 2026-10-04 §10.1). Stop the node, put the copy back in the place of the data directory, and start the version before. The copy holds the token's file, which that version does not start without. Where `[api] token_path` named a file elsewhere, that file is still there: the update leaves each where it is, and no later version reads one. A device with no copy has no way back. A relay has one: it can start with an empty database (`deploy/relay/README.md` §6).

**Rule 8. A node that is only slow is not said to be stopped** (24 December 2026, issue #433). It took the connection, so it runs, and no whole answer came in time. Each output of `cordelia status` says the same of it, and none of them says to start it or to restart it:
- The plain status says that it runs, and did not answer in time. `--line` and `--waybar` say `memory: the node is busy`, with no level.
- `--json` has the state `busy` and `slow: true`. Its `running` is null, as wherever the node did not say. **A reader goes by `state`.** With `running: true` and no `node_version`, a panel made before this rule would take the node for one of an earlier version, and tell its person to restart it. The install script would restart it at once, and not wait for its answer.
- Where the connection ends before a whole answer came, the data directory's lock says which it is: held, the node is busy, and otherwise it is stopped.
- A node that says its status, and not in time whether sync is on, is `busy` too, with `running: true`. Sync is not said to be off.
- **The cost:** a node that hangs, and still takes connections, is said to be busy for as long as it hangs. Which version it is, is not known meanwhile, and is not said.

## 2. Why the token goes

The token was a file in the data directory, mode 0600. It told the node that whoever asked could read that file.

| Who asks | Passes rule 2 | Could read the token |
|---|---|---|
| Another user of the machine | No | No |
| Root | No | Yes |
| A program of the same user | Yes | Yes |
| **A program of the same user that is confined, and may not read the data directory** | **Yes, unless its sandbox denies the socket too** | **No** |
| A web page, through the user's browser | No: a page cannot connect to a Unix socket | No |
| Another machine | No: nothing listens | No |

**In one row the token would refuse what rule 2 lets through: the confined program.** A sandbox can deny the files of the data directory and still let a program connect to a socket there. Checked on Linux with Landlock (ABI 4, kernel 6.8): the program could read neither the key nor the database, and the node answered it.

**The owner's ruling, 23 December, with that case in front of him: the token goes.** What was set aside: to keep it, and send it only after the check of rule 2. It would close that one case, at the cost of a second mechanism beside the first, with a secret to make, keep and lose. A sandbox that leaves Unix sockets open also leaves the user's other sockets open, such as that of the desktop's message bus. So the answer is the sandbox's: it must block the socket too (rule 3).

For any other program of the same user the token was a promise that it did not keep: the threat model has always said that such a program is not defended against (T17).

## 3. What it costs

- **The data directory must be on a volume that holds sockets.** Every ordinary disk does. exFAT, and some folders shared into a virtual machine, do not. There the node does not start, and says why.
- **Root must become the user.** On a relay's host, `docker exec` runs as the image's user, and nothing changes. Where a console gives root, as on Fly.io, run a command as the user `cordelia`.
- **Nothing on the machine can read the API over TCP.** For metrics, there is a listener apart (#105): `[metrics] listen`. By hand, as the node's user: `curl --unix-socket <data directory>/api.sock http://localhost/api/v1/metrics`.
- **Whoever can write in the data directory is not stopped by this.** The binary, the key and the database are there. That was so before.
- **A process in a user namespace with no user map cannot tell users apart.** The system gives it one number for every user, its own among them. A command run so is not protected by rule 2.
- **Between the update and the restart** no command reaches the node, and the hook shows no messages. The install script restarts the node itself, so for most people that is a moment.
- **It is for Linux and macOS,** as the releases are.

## 4. What was not taken

- **A proof over TCP** (each side shows that it holds the token, with a nonce). It would do, but it keeps the port, the token and a protocol of our own to get right. The system's answer needs none.
- **Both ways in, for a time.** Rule 2 would then hold for one of the two alone.
- **A setting for the socket's path.** It would make the path one more thing that the node and each command must agree on. Rule 5 leaves no need of it.
- **To let root in.** Root can read everything already, so refusing it protects nothing on the node's side. It is refused because a rule with no exception is one to rely on, and because a command that root runs would otherwise hand what it sends to another user's process.

## 5. The tests

- `crates/cordelia-node/tests/api_socket_e2e.rs`: no command connects to the port that the API had; a node listens on no TCP port; a command beside a node of an earlier version says to restart it, and `status --json` says that it runs; every output of the status says the same of a slow node, which is not called another version; the update from the version before, and the way back; the socket's mode; a socket left by a crash; a data directory with a long path; the settings that are gone.
- `crates/cordelia-node/src/api_socket.rs`: another user is refused by each side, with nothing sent and no body read, by the function that a node serves its API with; the system says that a socket of root's is root's; a file, a link or another user's socket in the socket's place.
- `scripts/test-install.sh`: the install script restarts a node of an earlier version, which the new command cannot ask, and waits for one that is busy.
