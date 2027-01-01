//! `cordelia secret setup` (decision 2026-12-22 (native lock), rules 2 and 3): this
//! device becomes one that opens the secrets that Cordelia keeps itself.
//!
//! **Each step can refuse, and until the last one nothing is changed:**
//!
//! 1. Secrets are on, a person is at the terminal, which is guarded before any phrase, and
//!    this device is one of theirs.
//! 2. The chip keeps a new seed, and gives it back ([`super::seed`]). This is the one check
//!    of the chip, and it comes before anybody waits for a relay.
//! 3. The node reads each relay to its end. Where it could read none, this stops: a
//!    value that is sealed again has no copy for a device that is not known here.
//! 4. Where seven other devices open the secrets, there is no place.
//! 5. It says what it is about to do, and for which devices. **The phrase is the yes.**
//! 6. The phrase makes the opener, and seals each value again
//!    (`cordelia_crypto::native_lock::setup`), of what the node holds by then.
//! 7. The node keeps all of it in one call, or nothing.
//!
//! The seed is new each time. So this one command is what a person runs on a second laptop,
//! after a chip was cleared, and after a thief was on the machine.

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordelia_core::protocol::{
    CARRY_READ_MAX_SECS, PUSH_BYTES_PER_PEER_PER_MINUTE, SECRET_ASKS_NOTHING, SECRET_OPENERS_MAX,
    SECRET_SETUP_WAIT_SECS, SECRET_VALUE_PREFIX, SECRETS_MAX, STREAM_TIMEOUT_SECS,
};
use cordelia_crypto::native_lock::setup::{Left, Named, NewOpener, NotSetUp, Values, set_up};
use cordelia_crypto::native_lock::{NotOpened, Opener};
use serde_json::{Value, json};

use super::chip::{self, Refused};
use super::seed::{self, Made};
use super::{Device, NODE_NOT_UNDERSTOOD, asks_within, more_lines};
use crate::history_cmd::printable;
use crate::local_api::refuse_before_a_phrase;
use crate::person_cmd::typed_phrase;
use crate::terminal::Terminal;

/// `cordelia secret setup`.
pub fn setup(config_path: &str) -> anyhow::Result<()> {
    let device = Device::of(config_path)?;
    device.is_on()?;
    let at = Terminal::for_a_phrase()?;
    refuse_before_a_phrase(config_path)?;
    // Refused by the node where this device is none of a person's.
    Holds::of_the_node(config_path, false)?;

    println!("{THE_CHIP_FIRST}");
    let made = seed::turn(&device.places).and_then(|turn| seed::make(&turn));
    let made =
        made.map_err(|why| anyhow::anyhow!("{}\nNothing was changed.", not_kept_says(why)))?;

    println!("{}", reads_says());
    let not_read = reads_the_relays(config_path)?;

    let holds = Holds::of_the_node(config_path, false)?;
    let others = holds.others()?;
    if others.len() >= SECRET_OPENERS_MAX - 1 {
        anyhow::bail!(no_place_says(&others));
    }
    if !not_read.is_empty() {
        println!("{}", not_read_says(&not_read));
    }
    println!("{}", about_says(holds.count, &others));

    let (records, left, more) = sealed_again(config_path, &at, &made)?;
    let opens = records.len() - 2;
    let (opens, left) = hands_over(config_path, &records, &made.block, opens, left)?;
    println!("{}", done_says(opens, &left, &more));
    println!("{}", sent_says(is_at_a_relay(config_path)));
    if !not_read.is_empty() {
        println!("{IF_ANOTHER_HAS_NONE}");
    }
    println!("{THEN_SET_ONE}");
    Ok(())
}

// ── What the node holds ──────────────────────────────────────────────

/// How long the node may take to give what it holds, and to keep what was made.
const WAIT: Duration = Duration::from_secs(SECRET_SETUP_WAIT_SECS);

/// What the node says that it holds.
struct Holds {
    /// This device's key.
    device: [u8; 32],
    /// The public key of the phrase that it follows.
    follows: [u8; 32],
    /// The record of each opener that counts, with the name of its device: none for this
    /// one, for the phrase, and for a key of the person's own.
    openers: Vec<(Named, Option<String>)>,
    /// How many values there are.
    count: u64,
    /// How many records that this device wrote no relay was sent.
    sent_nowhere: u64,
    /// The date for the phrase's words, and the values, where they were asked for.
    values: Option<(u64, Values)>,
    /// What is said of the values past the first 128: how many each device set.
    more: Vec<String>,
}

impl Holds {
    fn of_the_node(config_path: &str, values: bool) -> anyhow::Result<Self> {
        let asked = json!({ "values": values });
        let answer = asks_within(config_path, "setup/held", asked, WAIT)?;
        let read = Self::read(&answer).filter(|holds| holds.values.is_some() == values);
        read.ok_or_else(|| anyhow::anyhow!(NODE_NOT_UNDERSTOOD))
    }

    fn read(answer: &Value) -> Option<Self> {
        let key = |part: &str| -> Option<[u8; 32]> {
            hex::decode(answer[part].as_str()?).ok()?.try_into().ok()
        };
        let named = |of: &Value| -> Option<Named> {
            let record = BASE64.decode(of["record"].as_str()?).ok()?;
            Some((of["name"].as_str()?.into(), record))
        };
        let opener = |of: &Value| Some((named(of)?, of["device"].as_str().map(printable)));
        let openers = answer["openers"].as_array()?.iter().map(opener);
        let values = match answer["values"].as_array() {
            None => None,
            Some(values) => Some((
                answer["date"].as_u64()?,
                Values {
                    first: values.iter().map(named).collect::<Option<_>>()?,
                    others: serde_json::from_value(answer["others"].clone()).ok()?,
                },
            )),
        };
        Some(Self {
            device: key("device")?,
            follows: key("phrase")?,
            openers: openers.collect::<Option<_>>()?,
            count: answer["count"].as_u64()?,
            sent_nowhere: answer["sent_nowhere"].as_u64()?,
            values,
            more: more_lines(&answer["more"]),
        })
    }

    /// The other openers that open unasked, as this one is to, each by the name of its device.
    /// They are counted from the records: a list of whom a value is sealed to leaves out
    /// the one that is too many.
    fn others(&self) -> anyhow::Result<Vec<String>> {
        let mut others = Vec::new();
        for ((name, record), device) in &self.openers {
            let opener = Opener::read(&self.follows, name, record)
                .ok_or_else(|| anyhow::anyhow!(NODE_NOT_UNDERSTOOD))?;
            let word = opener.word();
            let is_another = !opener.is_the_phrase() && *word.whose() != self.device;
            if is_another && word.asks() == SECRET_ASKS_NOTHING {
                others.push(device.clone().unwrap_or_else(|| "a key of your own".into()));
            }
        }
        Ok(others)
    }
}

/// Have the node read each relay to its end: the names of those that it did not. Refused
/// where it read none.
fn reads_the_relays(config_path: &str) -> anyhow::Result<Vec<String>> {
    // A little longer than the node takes at most.
    let limit = Duration::from_secs(CARRY_READ_MAX_SECS + 30);
    let answer = asks_within(config_path, "setup/read", json!({}), limit)?;
    let relays = answer["relays"].as_array();
    let relays = relays.ok_or_else(|| anyhow::anyhow!(NODE_NOT_UNDERSTOOD))?;
    not_read_to_the_end(relays).map_err(|why| anyhow::anyhow!(why))
}

/// Of `relays`, as the node says them, the names of those that were not read to their end.
/// Where that is all of them, or there is none, why: one that is connected can still hand this
/// device its memory, as to one that was just added, and the secrets come last.
fn not_read_to_the_end(relays: &[Value]) -> Result<Vec<String>, String> {
    let not = relays.iter().filter(|relay| relay["read"] != true);
    let not: Vec<String> = not
        .map(|relay| printable(relay["relay"].as_str().unwrap_or_default()))
        .collect();
    let one_is_connected = relays.iter().any(|relay| relay["connected"] == true);
    match not.len() < relays.len() {
        true => Ok(not),
        false if one_is_connected => Err(still_reads_says()),
        false => Err(NO_RELAY_WAS_READ.into()),
    }
}

// ── With the phrase ──────────────────────────────────────────────────

/// The values that do not open here, by the names of their entries, each with why.
type DoNotOpen = Vec<(String, &'static str)>;

/// Ask for the phrase, and make this device an opener with it, of what the node holds
/// then. **The phrase is in this function and nowhere else:** it is dropped, and
/// overwritten, as this returns. The records, what does not open, and what is said of the
/// values past the first 128, which stay as they are.
fn sealed_again(
    config_path: &str,
    at: &Terminal,
    made: &Made,
) -> anyhow::Result<(Vec<Named>, DoNotOpen, Vec<String>)> {
    let phrase = typed_phrase(at)?;
    let holds = Holds::of_the_node(config_path, true)?;
    if phrase.public_key()? != holds.follows {
        anyhow::bail!(ANOTHER_PHRASE);
    }
    let not_understood = || anyhow::anyhow!(NODE_NOT_UNDERSTOOD);
    let (date, values) = holds.values.ok_or_else(not_understood)?;
    let new = NewOpener {
        device: holds.device,
        keeper: chip::KEEPER,
        key: made.key,
        kem: made.kem.clone(),
    };
    let openers: Vec<Named> = holds.openers.into_iter().map(|(named, _)| named).collect();
    let its = set_up(&phrase, &new, date, &openers, values);
    let its = its.map_err(|why| match why {
        NotSetUp::NoPlace => anyhow::anyhow!(CHANGED_MEANWHILE),
        NotSetUp::NotUnderstood(_) => not_understood(),
    })?;
    let left = its.left.into_iter().filter_map(|(name, why)| match why {
        Left::NotOpened(why) => Some((name, not_opened_says(why))),
        // A thief can have planted hundreds: how many each device set is said, and no name.
        Left::PastTheMost => None,
    });
    Ok((its.records, left.collect(), holds.more))
}

/// Hand all of it to the node in one call. How many values open here then, of the `opens`
/// that were sealed again, and `left` with those that the node left as they are.
fn hands_over(
    config_path: &str,
    records: &[Named],
    block: &[u8],
    opens: usize,
    mut left: DoNotOpen,
) -> anyhow::Result<(usize, DoNotOpen)> {
    let one = |(name, record): &Named| json!({ "name": name, "record": BASE64.encode(record) });
    let records: Vec<Value> = records.iter().map(one).collect();
    let asked = json!({ "records": records, "block": BASE64.encode(block) });
    let route = "/api/v1/secrets/setup/keep";
    let told = crate::local_api::api_post_told(config_path, route, asked, Some(WAIT));
    let answer = match told {
        Ok(crate::local_api::Told::Yes(answer)) => answer,
        Ok(crate::local_api::Told::No { message, .. }) => anyhow::bail!("{message}"),
        // The node may have done it all the same.
        Err(why) => anyhow::bail!("{why}\n{NOT_KNOWN}"),
    };
    let not = answer["left"].as_array();
    let not = not.ok_or_else(|| anyhow::anyhow!("{NODE_NOT_UNDERSTOOD}\n{NOT_KNOWN}"))?;
    for one in not {
        let name = one["name"].as_str().unwrap_or_default().to_string();
        left.push((name, left_says(one["why"].as_str().unwrap_or_default())));
    }
    Ok((opens.saturating_sub(not.len()), left))
}

/// Whether a relay has all that this device wrote there: the node sends it at once, and this
/// waits a moment for it. It asks every two seconds: the node reads all that it holds for each
/// answer, under the one lock that the sending needs too.
fn is_at_a_relay(config_path: &str) -> bool {
    let until = Instant::now() + Duration::from_secs(STREAM_TIMEOUT_SECS);
    loop {
        match Holds::of_the_node(config_path, false) {
            Ok(holds) if holds.sent_nowhere == 0 => return true,
            Ok(_) if Instant::now() < until => std::thread::sleep(Duration::from_secs(2)),
            _ => return false,
        }
    }
}

// ── The words ────────────────────────────────────────────────────────

const THE_CHIP_FIRST: &str = "Cordelia asks the chip of this machine first...";

fn reads_says() -> String {
    format!(
        "Cordelia reads your relays now. This takes up to {} minutes...",
        CARRY_READ_MAX_SECS / 60
    )
}

/// What a person can still do on a machine that has no chip for this.
macro_rules! carries_them_all_the_same {
    () => {
        "This machine still carries your secrets, and cannot open them. Run cordelia secret setup \
         on a device with a chip. Here, an agent can use a vault: cordelia secret login."
    };
}

/// Why no chip kept the seed, and the next step (rule 2). `set`, `rm` and a run say so too, where
/// no chip can be asked.
pub fn not_kept_says(why: Refused) -> &'static str {
    match why {
        Refused::NotOnThisSystem => {
            "This version of Cordelia keeps no secrets on a Mac yet. This Mac still carries your \
             secrets, and cannot open them."
        }
        Refused::NoService => concat!(
            "This machine cannot keep secrets in its chip. That needs systemd 256 or later.\n",
            carries_them_all_the_same!()
        ),
        Refused::ChipNotUsed => {
            "This machine has a chip, but systemd cannot use it. To see what is missing, run \
             systemd-analyze has-tpm2. On Debian 13, run this command:\n  sudo apt install \
             libtss2-esys-3.0.2-0t64 libtss2-rc0t64\nThen run the same command again."
        }
        Refused::NoChip => concat!(
            "This machine has no chip that Cordelia can use. On a PC it can be off in the \
             firmware's settings, as TPM, fTPM or PTT.\n",
            carries_them_all_the_same!()
        ),
        Refused::Busy => "The chip is busy. Run the same command again.",
        Refused::Failed | Refused::DoesNotOpen => {
            "The chip did not keep what opens your secrets. Run cordelia secret setup again. If it \
             says so again, update Cordelia."
        }
    }
}

fn still_reads_says() -> String {
    format!(
        "This device still reads your relays. That takes about a minute for each {} MB of \
         memory. Nothing was changed. Run cordelia secret setup again in a few minutes.",
        PUSH_BYTES_PER_PEER_PER_MINUTE / (1024 * 1024)
    )
}

const NO_RELAY_WAS_READ: &str = "This device could not read any of your relays to the end, so \
                                 nothing was changed. Run cordelia status to see why. Then run \
                                 cordelia secret setup again.";

fn not_read_says(relays: &[String]) -> String {
    format!(
        "! This device could not read these relays to the end: {}. Another device can be set up \
         there that this one does not know.",
        relays.join(", ")
    )
}

/// What is said at the end where a relay was not read.
const IF_ANOTHER_HAS_NONE: &str = "Not every relay was read. If another device then has no copy \
                                   of a secret, run cordelia secret setup there.";

fn no_place_says(others: &[String]) -> String {
    format!(
        "Seven other devices open your secrets, and there is no place for one more:\n  {}\nNothing \
         was changed. Run cordelia devices, and remove one that you no longer use.",
        others.join("\n  ")
    )
}

/// What the command is about to do. It asks for no yes: the phrase is one.
fn about_says(count: u64, others: &[String]) -> String {
    let secrets = match count {
        0 => "This device then opens each secret that you set. You have none yet.".into(),
        1 => "This device then opens your secret.".into(),
        count if count > SECRETS_MAX as u64 => {
            format!("This device then opens up to {SECRETS_MAX} of your {count} secrets.")
        }
        count => format!("This device then opens your {count} secrets."),
    };
    let devices = match others {
        [] => "No other device opens them.".into(),
        others => format!("These devices open them too:\n  {}", others.join("\n  ")),
    };
    format!(
        "\n{secrets}\n{devices}\nRemove a device that you lost first. To see your devices, run \
         cordelia devices. To stop now, press Ctrl-C.\nOn a virtual machine the chip is a program, and keeps less.\nTo do it, type your \
         recovery phrase."
    )
}

const ANOTHER_PHRASE: &str = "That is a recovery phrase, but not the one that this device is \
                              under. Nothing was changed.";

const CHANGED_MEANWHILE: &str = "Your devices changed while this command ran, so nothing was \
                                 changed here. Run cordelia secret setup again.";

const NOT_KNOWN: &str = "So this command does not know if this device is set up now. Run cordelia \
                         secret setup again.";

/// Why a value has no copy for this device: the phrase could not seal it again.
fn not_opened_says(why: NotOpened) -> &'static str {
    match why {
        NotOpened::OfALaterVersion => A_NEWER_VERSION,
        NotOpened::DidNotOpen => "your recovery phrase does not open it, so it is damaged.",
        NotOpened::NoCopy => "it has no copy for your recovery phrase.",
    }
}

/// Why the node left a value as it is, by its word for it.
fn left_says(why: &str) -> &'static str {
    match why {
        "newer" => A_NEWER_VERSION,
        "out_of_reach" => {
            "this device can write nothing under its name. Somebody can have a copy of the files of \
             this device. Remove this device, and add it again."
        }
        "ahead" => {
            "its date is more than a day after the clock of this machine. Run this command again in \
             a few minutes."
        }
        _ => "another device changed it while this command ran. Run this command again.",
    }
}

const A_NEWER_VERSION: &str = "a newer version of Cordelia set it. Update Cordelia on this device.";

/// How many secrets open here now, and each that does not, with why. Of those past the first 128
/// `more` says how many each device set, and this device opens none of them.
fn done_says(opens: usize, left: &[(String, &'static str)], more: &[String]) -> String {
    let mut says = match (opens, left) {
        (0, []) => "This device is set up. It opens each secret that you set from now on.".into(),
        (1, _) => "This device is set up. It opens 1 secret now.".into(),
        (opens, _) => format!("This device is set up. It opens {opens} secrets now."),
    };
    if !left.is_empty() {
        says.push_str("\nThese do not open here:");
    }
    for (name, why) in left {
        let name = name.strip_prefix(SECRET_VALUE_PREFIX).unwrap_or(name);
        says.push_str(&format!("\n  {}: {why}", printable(name)));
    }
    if !more.is_empty() {
        says.push_str("\nThis device opens 128 secrets at most.");
    }
    for line in more {
        says.push_str(&format!("\n{line}"));
    }
    says
}

/// The next step, at the end: an agent learns of a secret once there is one.
const THEN_SET_ONE: &str = "To set a secret, run this command:\n  cordelia secret set <name>";

fn sent_says(is_at_a_relay: bool) -> &'static str {
    match is_at_a_relay {
        true => "A relay has it, so your other devices get it too.",
        false => {
            "No relay has all of it yet. The node sends it when it can. Keep this machine on until \
             then."
        }
    }
}

#[cfg(test)]
mod tests;
