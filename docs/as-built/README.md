# As built

These pages say what Cordelia does today. They are written from the code,
so a reader need not trace a chain of decision records and their
amendments. Where the code and a record disagree, the page follows the code.

- [`network.md`](network.md): the three roles, connections and the governor, the loop's turns, the passes between a device and its relays, and what a relay keeps.
- [`devices.md`](devices.md): a person's devices, the recovery phrase, the changes (add, remove, renew, recover), and what a removal does.
- [`memory-sync.md`](memory-sync.md): folders mapped, what syncs, the personal channel, conflicts and history.
- [`messages.md`](messages.md): messages between your own agents, shared channels with other people, the hold and `msg allow`.
- [`command-line.md`](command-line.md): each command in a line or two, and what `status` and the status line say.

The records in `docs/decisions/` are the why and the history. They stay as
they were written. A page cites one as "decision 2026-10-24 (removal),
rule 25" where the reason is worth reading.

Code is named as `crates/<crate>/src/<file>.rs` and a function, never a
line number, which drifts. A page says what a thing is and how it works,
not every rule: the code and the records have those.

Examples say laptop and desktop.
