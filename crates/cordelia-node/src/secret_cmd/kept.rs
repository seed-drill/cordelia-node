//! `cordelia secret set` and `rm` (decision 2026-12-22 (native lock), rule 5; decision
//! 2026-12-22 (secrets), rule 1): a value that Cordelia keeps itself, and the end of a name.
//!
//! **A value that Cordelia keeps stands nowhere else.** So whoever writes over one or removes
//! one is shown it first, by its day and its device, and is told that it is the only copy. And
//! the one call that does it carries what they were shown: the node compares, and changes
//! nothing where another is there by then.
//!
//! What both do, in order:
//!
//! 1. The node says what is under the name, and how this device stands ([`Holds`]). What
//!    cannot be done is refused here, before anything is typed.
//! 2. The value is typed, or comes by a pipe, or the yes is said.
//! 3. The node gives the date. The chip opens this device's seed in the short process
//!    ([`super::seed`]), which makes the record, and the node keeps it.

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use cordelia_api::native_lock::values::NO_CHECKED_CLOCK;
use cordelia_api::secrets::NO_ROOM;
use cordelia_core::protocol::{
    SECRET_NATIVE_VALUE_MAX_BYTES, SECRET_TYPED_VALUE_MAX_BYTES, SECRET_VALUE_PREFIX,
};
use cordelia_crypto::native_lock::setup::Named;
use zeroize::Zeroizing;

use super::chip::{Chip, Refused};
use super::places::{NotRead, all_of};
use super::seed::{self, Seals};
use super::setup::not_kept_says;
use super::*;

// ── What the node says of one name ───────────────────────────────────

/// What is under a name, and how this device stands.
struct Holds {
    stands: Stands,
    /// Cordelia keeps a value under the name itself.
    value: Option<KeptValue>,
    /// What the name stands for in a vault.
    reference: Kept,
    /// There are 128 values without this name.
    is_full: bool,
    /// The leak check knows a value of the name.
    is_looked_for: bool,
    /// The names sync: this device is one of a person's.
    syncs: bool,
    /// What a value is dated that is set now: `None` where no relay checked the clock.
    date: Option<u64>,
}

/// A value that Cordelia keeps, as a person is shown it.
struct KeptValue {
    /// The hash of its record, in hex: by this the node knows what was shown.
    hash: String,
    /// When it was set, and by which device, in words.
    set: String,
    is_of_a_newer_version: bool,
}

/// Whether this device opens the secrets that Cordelia keeps (rule 3).
enum Stands {
    Opens(AsOpener),
    IsNotSetUp,
    HasNoPlace,
}

/// What this device signs a value with, as the node has it.
struct AsOpener {
    block: Vec<u8>,
    phrase: [u8; 32],
    openers: Vec<Named>,
    /// The device of each opener but the recovery phrase, in words.
    devices: Vec<String>,
}

impl Holds {
    fn of_the_node(config_path: &str, name: &SecretName) -> anyhow::Result<Self> {
        let answer = asks(config_path, "value/held", json!({ "name": name.as_str() }))?;
        Self::read(&answer, now()).ok_or_else(|| anyhow::anyhow!(NODE_NOT_UNDERSTOOD))
    }

    fn read(answer: &Value, now: i64) -> Option<Self> {
        let value = match &answer["value"] {
            Value::Null => None,
            value => Some(KeptValue {
                hash: value["hash"].as_str()?.into(),
                set: format!(
                    "set at {} by {}",
                    when(i64::try_from(value["date"].as_u64()?).ok()?, now),
                    device_says(&value["set_by"])
                ),
                is_of_a_newer_version: value["newer"].as_bool()?,
            }),
        };
        Some(Self {
            stands: match answer["stands"].as_str()? {
                "opens" => Stands::Opens(AsOpener::read(&answer["opener"])?),
                "is_not_set_up" => Stands::IsNotSetUp,
                "has_no_place" => Stands::HasNoPlace,
                _ => return None,
            },
            value,
            reference: kept_of(&answer["reference"]),
            is_full: answer["is_full"].as_bool()?,
            is_looked_for: answer["looked_for"].as_bool()?,
            syncs: answer["sync"].as_bool()?,
            date: answer["date"].as_u64(),
        })
    }

    /// Refuse a name that only a newer version of Cordelia may change.
    fn is_of_this_version(&self, name: &SecretName) -> Result<(), Refusal> {
        let value = self.value.as_ref();
        match value.is_some_and(|value| value.is_of_a_newer_version)
            || matches!(self.reference, Kept::Newer)
        {
            true => Err(Refusal::NeedsANewerVersion(name.clone())),
            false => Ok(()),
        }
    }

    /// This device as one that signs, with the date of what it signs now, or why it does not.
    /// Its chip is not asked here.
    fn signs(&self) -> anyhow::Result<(&AsOpener, u64)> {
        if let Err(why) = Chip::of_this_machine() {
            anyhow::bail!(not_kept_says(why));
        }
        let opener = match &self.stands {
            Stands::Opens(opener) => opener,
            Stands::IsNotSetUp => anyhow::bail!(NOT_SET_UP),
            Stands::HasNoPlace => anyhow::bail!(NO_PLACE),
        };
        let date = self.date.ok_or_else(|| anyhow::anyhow!(NO_CHECKED_CLOCK))?;
        Ok((opener, date))
    }
}

impl AsOpener {
    fn read(opener: &Value) -> Option<Self> {
        let bytes = |text: &Value| BASE64.decode(text.as_str()?).ok();
        let all = opener["openers"].as_array()?;
        let named = |one: &Value| -> Option<Named> {
            Some((one["name"].as_str()?.into(), bytes(&one["record"])?))
        };
        let devices = all.iter().filter_map(|one| one.get("device"));
        let phrase = hex::decode(opener["phrase"].as_str()?).ok()?;
        Some(Self {
            block: bytes(&opener["block"])?,
            phrase: phrase.try_into().ok()?,
            openers: all.iter().map(named).collect::<Option<_>>()?,
            devices: devices.map(|one| device_says(&one["named"])).collect(),
        })
    }
}

/// Have the chip sign `value` under `name`, or that the name is removed, by what the node says
/// now. What the node is then to put in the place of what the person was `shown`, and the
/// devices that have a copy.
fn signed(
    config_path: &str,
    name: &SecretName,
    shown: Option<&KeptValue>,
    value: Option<SecretValue>,
) -> anyhow::Result<(Value, Vec<String>)> {
    let holds = Holds::of_the_node(config_path, name)?;
    let (opener, date) = holds.signs()?;
    let record = seed::seal(Seals {
        block: opener.block.clone(),
        phrase: opener.phrase,
        openers: opener.openers.clone(),
        name: format!("{SECRET_VALUE_PREFIX}{name}"),
        date,
        value,
    });
    let record = record.map_err(|why| anyhow::anyhow!(not_opened_says(why)))?;
    let shown = shown.map(|value| &value.hash);
    let in_its_place = json!({ "shown": shown, "record": BASE64.encode(record) });
    Ok((in_its_place, opener.devices.clone()))
}

/// Have the node change what is under the name. Where its answer is lost, it may have done it all
/// the same, and the command says so.
fn hands_over(config_path: &str, route: &str, body: Value) -> anyhow::Result<Value> {
    let limit = Duration::from_secs(STREAM_TIMEOUT_SECS);
    match api_post_told(config_path, &route_of(route), body, Some(limit)) {
        Ok(Told::Yes(answer)) => Ok(answer),
        Ok(Told::No { message, .. }) => anyhow::bail!(says_no(&message)),
        Err(why) => anyhow::bail!("{why}\n{NOT_KNOWN}"),
    }
}

// ── set ──────────────────────────────────────────────────────────────

/// `cordelia secret set <name>`: have Cordelia keep a value itself, sealed to each device that
/// was set up and to the recovery phrase. At a terminal it asks for the value, and for a yes
/// first where there is one already. From a pipe it takes only a name that has none.
pub fn set(config_path: &str, name: &str) -> anyhow::Result<()> {
    let device = Device::of(config_path)?;
    device.is_on()?;
    let name = SecretName::of(name)?;
    cannot_be_dumped(Guarded::Secret)?;
    refuse_another_version(config_path)?;
    let at = Terminal::at().ok();
    let holds = Holds::of_the_node(config_path, &name)?;
    holds.signs()?;
    holds.is_of_this_version(&name)?;
    let over = holds.value.as_ref();
    if !matches!(holds.reference, Kept::None) {
        anyhow::bail!(points_to_a_vault_says(&name));
    }
    if over.is_none() && holds.is_full {
        anyhow::bail!(NO_ROOM);
    }
    let mut rows = rows::Given::none(&device.places)?;
    let value = match (&at, over) {
        (Some(at), over) => typed(at, &name, over)?,
        (None, None) => from_a_pipe(&name, standard_input()?)?,
        (None, Some(_)) => anyhow::bail!(has_a_value_says(&name)),
    };

    let is_looked_for = rows.has(&Whose::Secret(name.clone()), value.bytes());
    let (in_its_place, devices) = signed(config_path, &name, over, Some(value))?;
    let set = json!({
        "name": name.as_str(), "value": in_its_place, "short": !is_looked_for,
        "rows": rows.all(),
    });
    hands_over(config_path, "value/set", set)?;
    println!("{}", set_says(&name, &devices, !is_looked_for));
    Ok(())
}

/// Ask for the value, and first for a yes where there is one.
fn typed(
    at: &Terminal,
    name: &SecretName,
    over: Option<&KeptValue>,
) -> anyhow::Result<SecretValue> {
    if let Some(over) = over
        && !at.yes(&takes_its_place_says(name, over))?
    {
        anyhow::bail!(NOTHING_CHANGED);
    }
    let typed = at.value(&asks_says(name), SECRET_TYPED_VALUE_MAX_BYTES)?;
    a_value(typed.ok_or_else(|| anyhow::anyhow!(more_than_a_line_says(name)))?)
}

/// The value that comes by a pipe or from a file. **One of one line loses the line end behind
/// it,** as `$(...)` in a shell does: a token with one does not work. One of several lines, as a
/// private key is, is kept to the byte.
fn from_a_pipe(name: &SecretName, from: impl std::io::Read) -> anyhow::Result<SecretValue> {
    // The most bytes on one line, and its end as any system writes it.
    let mut value = match all_of(from, SECRET_NATIVE_VALUE_MAX_BYTES + 2) {
        Ok(value) => value,
        Err(NotRead::TooLong) => anyhow::bail!(too_long_says()),
        Err(_) => anyhow::bail!(NOT_READ),
    };
    if value.is_empty() {
        anyhow::bail!(no_value_came_says(name));
    }
    let line = value.len() - value.iter().rev().take_while(|b| **b == b'\n').count();
    if line < value.len() && !value[..line].contains(&b'\n') {
        value.truncate(line);
        value.pop_if(|last| *last == b'\r');
    }
    a_value(value)
}

/// `value`, where Cordelia can keep it and a program can be given it.
fn a_value(value: Zeroizing<Vec<u8>>) -> anyhow::Result<SecretValue> {
    if value.is_empty() {
        anyhow::bail!(AN_EMPTY_VALUE);
    }
    if value.contains(&0) {
        anyhow::bail!(A_ZERO_BYTE);
    }
    if value.len() > SECRET_NATIVE_VALUE_MAX_BYTES {
        anyhow::bail!(too_long_says());
    }
    Ok(SecretValue::of(value))
}

// ── rm ───────────────────────────────────────────────────────────────

/// `cordelia secret rm <name>`: at a terminal, a person deletes a name, and
/// never a value in a vault. **Where Cordelia keeps the value itself, that is
/// destroyed,** and they are told so first. Of a name that is both, both are shown and both go.
///
/// The leak check forgets its values with it (rule 7 of the other record), so an
/// agent whose message was refused must not do this by itself. It works with
/// secrets off (rule 10 there).
pub fn rm(config_path: &str, name: &str) -> anyhow::Result<()> {
    let name = SecretName::of(name)?;
    let Ok(at) = Terminal::at() else {
        anyhow::bail!(a_person_removes_says(&name));
    };
    refuse_another_version(config_path)?;
    let holds = Holds::of_the_node(config_path, &name)?;
    holds.is_of_this_version(&name)?;
    let points_to = match &holds.reference {
        Kept::Reference(to) | Kept::Waits(Waits { to, .. }) => Some(Parts::of(to)),
        Kept::None | Kept::Newer | Kept::Damaged => None,
    };
    let is_a_reference = !matches!(holds.reference, Kept::None);
    // Of a name that is not there and has no value here there is nothing to
    // ask: the node says why.
    let asked = match &holds.value {
        Some(value) => {
            holds.signs()?;
            let also = is_a_reference.then_some(points_to.as_ref());
            Some(destroys_says(&name, value, also))
        }
        None if is_a_reference => Some(removes_says(&name, points_to.as_ref(), holds.syncs)),
        None if holds.is_looked_for => Some(forgets_says(&name)),
        None => None,
    };
    if let Some(asked) = asked
        && !at.yes(&asked)?
    {
        anyhow::bail!(NOT_REMOVED);
    }
    let value = match &holds.value {
        Some(value) => Some(signed(config_path, &name, Some(value), None)?.0),
        None => None,
    };
    let asked = json!({ "name": name.as_str(), "value": value });
    let removed = hands_over(config_path, "remove", asked)?;
    let was_at = serde_json::from_value::<Parts>(removed["at"].clone()).ok();
    let says = match (&holds.value, is_a_reference) {
        (Some(_), _) => destroyed_says(&name, was_at.as_ref()),
        (None, true) => removed_says(&name, was_at.as_ref(), removed["sync"] == true),
        (None, false) => forgotten_says(&name),
    };
    println!("{says}");
    Ok(())
}

// ── The words ────────────────────────────────────────────────────────

/// Why this device opens nothing that Cordelia keeps (rule 3), with both ways on.
const NOT_SET_UP: &str = "\
This device is not set up to open the secrets that Cordelia keeps. Nothing was changed. A person \
can set it up at a terminal:\n  cordelia secret setup\nOr run this command on a device that is set \
up.";

const NO_PLACE: &str = "\
Seven other devices open your secrets, and there is no place for this one. Nothing was changed. \
Run cordelia devices, and remove one that you no longer use. Or run this command on one of those \
seven.";

/// Why the chip signed nothing, and the next step. Only where it works and does not open what
/// this device keeps is `setup` the cure.
fn not_opened_says(why: Refused) -> &'static str {
    match why {
        Refused::DoesNotOpen => {
            "The chip of this machine does not open what this device keeps for your secrets. It \
             can be another chip, or somebody cleared it. Nothing was changed. A person can set \
             this device up again, at a terminal:\n  cordelia secret setup"
        }
        Refused::Failed => {
            "The chip of this machine gave no answer. Nothing was changed. Run the same command \
             again. If it says so again, update Cordelia."
        }
        Refused::NotOnThisSystem
        | Refused::NoService
        | Refused::ChipNotUsed
        | Refused::NoChip
        | Refused::Busy => not_kept_says(why),
    }
}

fn points_to_a_vault_says(name: &SecretName) -> String {
    format!(
        "The name {name} points to a vault, so nothing was changed. Use another name. Or remove \
         this one first:\n  cordelia secret rm {name}"
    )
}

/// What is said from a pipe of a name that has a value: with the way of a file, since the yes
/// needs a terminal, and a value of several lines a pipe.
fn has_a_value_says(name: &SecretName) -> String {
    format!(
        "The secret {name} has a value already, so nothing was changed. Only a person can put \
         another in its place, at a terminal:\n  cordelia secret set {name}\nTo set it from a \
         file, a person removes the old one first. Run both commands at a terminal:\n  cordelia \
         secret rm {name}\n  cordelia secret set {name} < <file>"
    )
}

/// What a person says yes to where a value takes the place of another.
fn takes_its_place_says(name: &SecretName, over: &KeptValue) -> String {
    format!(
        "There is a secret {name} already, {}. The new value takes its place on all your \
         devices. Cordelia has the only copy of the old one. Nobody can get it back.",
        over.set
    )
}

/// What is said before the yes to an `rm` of a value (rule 5), with the next one.
const THE_ONLY_COPY: &str = "Cordelia has the only copy. Nobody can get it back.";

const IF_SOMEBODY_SAW_IT: &str = "If somebody saw the value, change it where it is from.";

const NOTHING_CHANGED: &str = "Nothing was changed.";

const NOT_KNOWN: &str = "So this command does not know if anything was changed. Run the same \
                         command again. It says what is there.";

fn asks_says(name: &SecretName) -> String {
    format!("Nothing that you type is shown. Type or paste the value of {name}, and press Enter: ")
}

fn more_than_a_line_says(name: &SecretName) -> String {
    format!(
        "That is more than one line, or too long. Set it from a file: cordelia secret set {name} \
         < <file>."
    )
}

const AN_EMPTY_VALUE: &str = "That value is empty. Nothing was changed.";

const A_ZERO_BYTE: &str = "\
The value has a zero byte in it. No program can take that in a variable. Nothing was changed. \
Write it in another form, such as base64. Then run the same command again.";

const NOT_READ: &str = "Cordelia could not read the value. Nothing was changed.";

fn too_long_says() -> String {
    format!(
        "The value is too long. Nothing was changed. A value can have \
         {SECRET_NATIVE_VALUE_MAX_BYTES} bytes at most."
    )
}

/// What is said where the input is no terminal and gave nothing, as an agent's is.
fn no_value_came_says(name: &SecretName) -> String {
    format!(
        "No value came, so nothing was changed. A person can type it at a terminal:\n  cordelia \
         secret set {name}\nOr set it from a file:\n  cordelia secret set {name} < <file>"
    )
}

/// What is said of a value that was set.
fn set_says(name: &SecretName, devices: &[String], short: bool) -> String {
    let short = match short {
        true => format!("\n! {}", short_says()),
        false => String::new(),
    };
    format!(
        "Set the secret {name}. Your recovery phrase has a copy, and so have these devices:\n  \
         {}\nAny other device needs cordelia secret setup first.{short}\n{}\n{}\nKeep the value \
         where you got it from, too.",
        devices.join("\n  "),
        runs_it_says(name),
        tells_your_agents_says(),
    )
}

/// What a person says yes to where a value that Cordelia keeps is destroyed: with what the name
/// points to in a vault, where it does that `also`.
fn destroys_says(name: &SecretName, value: &KeptValue, also: Option<Option<&Parts>>) -> String {
    let also = match also {
        None => String::new(),
        Some(at) => format!(
            "\nThe same name points to a vault, and that goes too. The vault still has what is \
             there{}",
            at.map_or(".".into(), |at| format!(":\n  {}", place_of(at)))
        ),
    };
    format!(
        "This removes the secret {name} from all your devices. Its value was {}. {THE_ONLY_COPY} \
         {IF_SOMEBODY_SAW_IT}{also}\nThis device then does not look for the value in your memory \
         files and messages. Where it is in one, it goes out.",
        value.set
    )
}

fn destroyed_says(name: &SecretName, was_at: Option<&Parts>) -> String {
    let was_at = match was_at {
        Some(at) => format!("\nThe vault still has what is there:\n  {}", place_of(at)),
        None => String::new(),
    };
    format!(
        "Removed the secret {name} from this device, and from the others once they \
         sync.{was_at}\nThis device does not look for its value in your memory files and messages \
         any more. If it stopped a file, cordelia sync status says what to do."
    )
}

#[cfg(test)]
mod tests;
