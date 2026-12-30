//! What a personal node costs at rest, and what one answer of it costs:
//! a measurement, which asserts nothing of time. The tests that hold the
//! work to its bound count it, and are beside the code
//! (`docs/specs/parameter-rationale.md` §16).
//!
//! ```bash
//! CORDELIA_COST=120 cargo test --release -p cordelia-node --test shared_e2e \
//!   what_a_personal_node_costs_at_rest -- --ignored --nocapture
//! ```
//!
//! `CORDELIA_COST` is how long each window lasts, in seconds. The nodes
//! are real processes on this machine, as in every test here: two relays
//! listed together; a person's laptop, desktop and phone, and a tablet that
//! the laptop removed; two more people, with a device each; eight names of
//! some files each; and four shared channels between the three people, each
//! reset by the removal, and one reset once more by hand.

use super::*;

/// The names that the laptop and the desktop both sync, and the files of
/// each.
const NAMES: usize = 8;
const FILES: usize = 10;
const CHANNELS: [&str; 4] = ["design", "review", "release", "support"];

/// The processor time that the process of `n` has had, in seconds, by
/// `/proc`: user and system, to a hundredth.
fn cpu_secs(n: &Node) -> f64 {
    let pid = n.child.as_ref().unwrap().id();
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).unwrap();
    // Past the command's name, which is in parentheses and may hold spaces.
    let after = stat.rsplit_once(')').unwrap().1;
    let ticks: u64 = after
        .split_whitespace()
        .skip(11)
        .take(2)
        .map(|ticks| ticks.parse::<u64>().unwrap())
        .sum();
    ticks as f64 / 100.0
}

/// The memory of `n` that is resident, in MB.
fn resident_mb(n: &Node) -> f64 {
    let pid = n.child.as_ref().unwrap().id();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let kib = status
        .lines()
        .find_map(|line| line.strip_prefix("VmRSS:"))
        .and_then(|rest| rest.split_whitespace().next()?.parse::<f64>().ok());
    kib.unwrap() / 1024.0
}

/// The bytes that `n` had written to a disk so far.
fn written(n: &Node) -> u64 {
    let pid = n.child.as_ref().unwrap().id();
    let io = std::fs::read_to_string(format!("/proc/{pid}/io")).unwrap();
    io.lines()
        .find_map(|line| line.strip_prefix("write_bytes:")?.trim().parse().ok())
        .unwrap()
}

/// How often the lock of `n` was taken and for how many milliseconds it
/// was held, by kind of take, as `/api/v1/metrics/load` says.
fn held_by_kind(n: &Node) -> Vec<(String, f64, f64)> {
    let text = n.get_text("/api/v1/metrics/load");
    let value = |name: &str| -> f64 {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.trim().parse().ok())
            .unwrap_or(0.0)
    };
    ["pass", "cycle", "api", "sweep", "checkpoint", "other"]
        .iter()
        .map(|kind| {
            let of = |part: &str| {
                value(&format!(
                    "cordelia_lock_hold_microseconds_{part}{{kind=\"{kind}\"}}"
                ))
            };
            (kind.to_string(), of("count"), of("sum") / 1000.0)
        })
        .collect()
}

/// What `cordelia status --line` asks its node, in its order.
fn asks_as_a_status_line(n: &Node) {
    n.get("/api/v1/status").unwrap();
    n.post("/api/v1/sync/status", json!({}));
    n.post("/api/v1/devices/list", json!({}));
}

/// One window of `secs` seconds over `nodes`, with `asked` asked what a
/// status line asks every `every` seconds where it is given: a line for
/// each node.
fn window(what: &str, nodes: &[&Node], secs: u64, asked: &Node, every: Option<u64>) {
    let before: Vec<_> = nodes
        .iter()
        .map(|n| (held_by_kind(n), written(n), cpu_secs(n)))
        .collect();
    let started = std::time::Instant::now();
    let mut next = Duration::ZERO;
    while started.elapsed() < Duration::from_secs(secs) {
        if let Some(every) = every
            && started.elapsed() >= next
        {
            asks_as_a_status_line(asked);
            next += Duration::from_secs(every);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    for (n, (held, wrote, cpu)) in nodes.iter().zip(before) {
        let ran = started.elapsed().as_secs_f64();
        let cpu = cpu_secs(n) - cpu;
        println!(
            "COST {what} | {} | {:.2} % of a core | {:.0} ms a minute | {:.0} KB written a minute | {:.1} MB",
            n.name,
            cpu * 100.0 / ran,
            cpu * 60_000.0 / ran,
            (written(n) - wrote) as f64 / 1024.0 * 60.0 / ran,
            resident_mb(n),
        );
        for ((kind, takes, ms), (_, takes_before, ms_before)) in held_by_kind(n).iter().zip(&held) {
            if takes > takes_before {
                println!(
                    "COST    lock | {} | {kind} | {:.0} takes a minute | {:.1} ms held a minute",
                    n.name,
                    (takes - takes_before) * 60.0 / ran,
                    (ms - ms_before) * 60.0 / ran,
                );
            }
        }
    }
}

/// What one answer of `n` costs, over `times` in a row: in the node, and
/// as the one who asks waits for it, at the median.
fn one_answer(n: &Node, what: &str, times: usize, mut ask: impl FnMut()) {
    let before = cpu_secs(n);
    let mut waits: Vec<Duration> = (0..times)
        .map(|_| {
            let asked = std::time::Instant::now();
            ask();
            asked.elapsed()
        })
        .collect();
    waits.sort();
    println!(
        "COST one answer | {} | {what} | {:.2} ms in the node | {:.2} ms waited at the median, {:.2} at the longest",
        n.name,
        (cpu_secs(n) - before) * 1000.0 / times as f64,
        waits[times / 2].as_secs_f64() * 1000.0,
        waits[times - 1].as_secs_f64() * 1000.0,
    );
}

/// Give `n` the folder `name`, with its memory, and sync it: `files` files
/// where it writes them, and none where it takes another device's.
fn syncs(n: &Node, name: &str, files: usize) {
    let dir = folder_of(n, name);
    let memory = claude_folder(&n.home(), &dir);
    for file in 0..files {
        let text = format!("What {name} remembers, part {file}.\n").repeat(40);
        std::fs::write(memory.join(format!("part-{file}.md")), text).unwrap();
    }
    n.cli(&["sync", "map", &path(&dir), name]);
}

/// The processor time, the lock and the memory of a personal node at rest,
/// asked and not asked, and the cost of one answer. It prints, and judges
/// nothing: run it before a change and after it on one machine.
#[test]
#[ignore = "a measurement of some minutes, made only where CORDELIA_COST is set"]
fn what_a_personal_node_costs_at_rest() {
    let Some(secs) = std::env::var("CORDELIA_COST")
        .ok()
        .and_then(|secs| secs.parse::<u64>().ok())
    else {
        return;
    };
    let (mut one, mut two) = (
        node("relay-one", "relay", None),
        node("relay-two", "relay", None),
    );
    for (relay, other) in [(&one, &two), (&two, &one)] {
        relay.add_relay(&format!("127.0.0.1:{}", other.p2p), Some(&key_of(other)));
    }
    one.start();
    two.start();
    wait_for("the relays answer", &[&one, &two], 30, || {
        healthy(&one)?;
        healthy(&two)
    });
    let device = |name| with_both_relays(name, &one, &two);
    let laptop = device("laptop");
    let words = makes_a_phrase(&laptop, "laptop");
    sync_on(&laptop);
    let (desktop, phone, tablet) = (device("desktop"), device("phone"), device("tablet"));
    let (bob, carol) = (device("bob"), device("carol"));
    let all = [&one, &two, &laptop, &desktop, &phone, &tablet, &bob, &carol];
    for (n, label) in [
        (&desktop, "desktop"),
        (&phone, "phone"),
        (&tablet, "tablet"),
    ] {
        adds(&laptop, n, label);
        has_applied(n, 1, &all);
        sync_on(n);
    }
    for other in [&bob, &carol] {
        makes_a_phrase(other, other.name);
        sync_on(other);
    }
    println!("COST set up | the devices are added");
    for name in 0..NAMES {
        let name = format!("project-{name}");
        syncs(&laptop, &name, FILES);
        syncs(&desktop, &name, 0);
    }
    for channel in CHANNELS {
        makes(&laptop, channel, &[]);
        for other in [&bob, &carol] {
            shares(&laptop, channel, &key_of(other));
            accepting(other, &key_of(&laptop), channel).ends();
            holds_in_the_end(&all, other, channel);
        }
    }
    for other in [&bob, &carol] {
        labels_key(&laptop, &key_of(other), other.name);
    }
    let holds_all = |n: &Node, keys: u64| {
        wait_for("each key of each channel is held", &all, 600, || {
            CHANNELS
                .iter()
                .all(|channel| {
                    channel_of(n, channel).is_some_and(|c| c["keys"].as_u64() >= Some(keys))
                })
                .then_some(())
        });
    };
    for n in [&laptop, &desktop, &phone, &tablet, &bob, &carol] {
        holds_all(n, 5);
    }
    println!("COST set up | the channels are shared");
    // Each agent subscribes, and says something in each channel.
    let dirs: Vec<_> = [&laptop, &bob, &carol]
        .map(|n| (n, maps_folder(n, "repo", AGENT)))
        .into_iter()
        .collect();
    for (n, dir) in &dirs {
        for channel in CHANNELS {
            subscribes(n, dir, channel);
            sends_into(&all, n, dir, channel, &[], "What we agreed about the plan.");
        }
    }
    // The removal, which resets each channel, and the moves of the people
    // who stay.
    let mut at = removes(&laptop, &key_of(&tablet), &["stays", "stays"], &words);
    at.says("The wait has ended.");
    at.ends();
    for n in [&desktop, &phone] {
        has_applied(n, 2, &all);
    }
    for channel in CHANNELS {
        for other in [&bob, &carol] {
            moves(&all, other, channel, None);
        }
    }
    println!("COST set up | the tablet is removed");
    // And one reset by hand.
    let kept = [(key_of(&bob), "keep"), (key_of(&carol), "keep")];
    wait_for("the laptop holds their ML-KEM keys", &all, 300, || {
        holds_the_kem_keys_of(&laptop, &[&bob, &carol, &desktop, &phone])
    });
    makes_anew(&laptop, CHANNELS[0], &kept, &[]);
    for other in [&bob, &carol] {
        moves(&all, other, CHANNELS[0], None);
    }
    let mut tablet = tablet;
    tablet.stop();
    let nodes = [&laptop, &desktop, &phone, &bob];
    for n in nodes {
        wait_for("the same channels are held", &[&laptop, n], 600, || {
            CHANNELS
                .iter()
                .all(|channel| id_filed(n, channel) == id_filed(&laptop, channel))
                .then_some(())
        });
    }
    println!("COST set up | done");
    // What the changes set going ends first.
    std::thread::sleep(Duration::from_secs(180));

    window("at rest, not asked", &nodes, secs, &laptop, None);
    window(
        "at rest, a status line every 10 s",
        &nodes,
        secs,
        &laptop,
        Some(10),
    );
    for n in [&laptop, &bob] {
        one_answer(n, "GET /api/v1/status", 100, || {
            n.get("/api/v1/status").unwrap();
        });
        one_answer(n, "POST /api/v1/sync/status", 100, || {
            n.post("/api/v1/sync/status", json!({}));
        });
        one_answer(n, "POST /api/v1/devices/list", 100, || {
            n.post("/api/v1/devices/list", json!({}));
        });
        one_answer(n, "all that a status line asks", 100, || {
            asks_as_a_status_line(n)
        });
    }
    println!("COST answer | {}", laptop.get_text("/api/v1/status"));
}
