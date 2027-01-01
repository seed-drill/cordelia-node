//! What a change of devices takes of the secrets that Cordelia keeps itself (decision
//! 2026-12-22 (native lock), rule 4), as its person is told of it: before the yes, and once the
//! change is made.
//!
//! **Such a value stands nowhere else.** The cut of a removal takes back what the removed device
//! set, where it came here in the last ten minutes. On a new machine that is everything which
//! the old one ever set, so a person who replaces a laptop is told to wait.
//!
//! **Every name is shown, however many there are.** The person is to act on each, and no order of
//! them is safe from a thief: with a bound he would push theirs past it by names that he plants.
//! What else is to be read before the yes stands below them: the devices, and the question.

use cordelia_api::carry::naming_words;
use cordelia_core::protocol::{LEFT_SECRET_KEPT_DAYS, REMOVAL_TAKEN_MARGIN_SECS, SECRETS_MAX};
use cordelia_core::secrets::SecretName;

use super::*;

// What the words below say of the margin.
const _: () = assert!(REMOVAL_TAKEN_MARGIN_SECS == 600);

/// What the node says that a change takes, or took.
#[derive(Debug, Clone, Default)]
pub(super) struct Taken {
    back: Vec<TakenBack>,
    /// What finds no place among those that go along, and who set it.
    past: Vec<(SecretName, [u8; 32])>,
}

#[derive(Debug, Clone)]
struct TakenBack {
    name: SecretName,
    by: [u8; 32],
    then: Then,
    /// The same change takes nothing of it ten minutes later.
    stays_later: bool,
}

/// What is under a name after the change.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Then {
    /// Nothing, also where the name was removed before: the value can be brought in again.
    Nothing,
    /// An older value.
    Older,
    /// The value that the removed device had removed.
    Again,
}

impl Taken {
    /// `None` where the node's answer cannot be read.
    pub(super) fn read(said: &Value) -> Option<Self> {
        let one = |one: &Value| -> Option<(SecretName, [u8; 32])> {
            let name = SecretName::of(one["name"].as_str()?).ok()?;
            Some((name, decode_public_key(one["by"].as_str()?).ok()?))
        };
        let back = |it: &Value| {
            let (name, by) = one(it)?;
            let then = match it["then"].as_str()? {
                "nothing" | "removed" => Then::Nothing,
                "older" => Then::Older,
                "again" => Then::Again,
                _ => return None,
            };
            Some(TakenBack {
                name,
                by,
                then,
                stays_later: it["stays_later"].as_bool()?,
            })
        };
        Some(Self {
            back: said["back"]
                .as_array()?
                .iter()
                .map(back)
                .collect::<Option<_>>()?,
            past: said["past"]
                .as_array()?
                .iter()
                .map(one)
                .collect::<Option<_>>()?,
        })
    }

    /// Of what goes back, the names that `of` takes, by the device that set them.
    fn by_device(&self, of: impl Fn(&TakenBack) -> bool) -> Vec<([u8; 32], Vec<String>)> {
        let name = |one: &TakenBack| match one.then {
            Then::Older => format!("{} (an older value comes back)", one.name),
            Then::Nothing | Then::Again => one.name.to_string(),
        };
        let those = self.back.iter().filter(|one| of(one));
        grouped(those.map(|one| (one.by, name(one))))
    }

    /// What is said before the yes, a paragraph each.
    pub(super) fn before_the_yes(&self, named: &dyn Fn(&[u8; 32]) -> String) -> Vec<String> {
        let goes = |one: &TakenBack| one.then != Then::Again;
        let mut says = Vec::new();
        for (device, names) in self.by_device(|one| goes(one) && one.stays_later) {
            says.push(goes_now_says(&named(&device), &names.join(", ")));
        }
        for (device, names) in self.by_device(|one| goes(one) && !one.stays_later) {
            says.push(goes_whenever_says(&named(&device), &names.join(", ")));
        }
        for (device, names) in self.by_device(|one| !goes(one)) {
            says.push(comes_back_says(&named(&device), &names.join(", ")));
        }
        let past = self.past.iter().map(|(name, by)| (*by, name.to_string()));
        let past: Vec<String> = grouped(past)
            .iter()
            .map(|(device, names)| format!("  set by {}: {}", named(device), names.join(", ")))
            .collect();
        if !past.is_empty() {
            says.push(stays_behind_says(&past.join("\n")));
        }
        says
    }

    /// What is said once the change is made, at `now`: with the line that brings in again what it
    /// took, for each device.
    pub(super) fn once_it_is_made(
        &self,
        named: &dyn Fn(&[u8; 32]) -> String,
        now: i64,
    ) -> Vec<String> {
        let mut says = Vec::new();
        for (device, names) in self.by_device(|one| one.then == Then::Nothing) {
            let names = names.join(", ");
            says.push(went_says(&named(&device), &names, &device, now));
        }
        let older = self.back.iter().filter(|one| one.then == Then::Older);
        let older: Vec<String> = older.map(|one| one.name.to_string()).collect();
        if !older.is_empty() {
            says.push(older_says(&older.join(", ")));
        }
        says
    }
}

/// What is said of the secrets once the change is `made`, which is what the node answered. Where that
/// answer was lost, what it said `before` stands. Where no secret came along, it is said in the
/// words that `cordelia secret list` and the status have for it.
pub(super) fn after_the_change(
    made: &Value,
    before: Option<Taken>,
    named: &dyn Fn(&[u8; 32]) -> String,
    now: i64,
) -> Vec<String> {
    let took = match made.get("secrets") {
        Some(Value::Null) => return vec![cordelia_api::secrets::LEFT_BEHIND.into()],
        Some(said) => Taken::read(said),
        None => before,
    };
    took.map_or(Vec::new(), |it| it.once_it_is_made(named, now))
}

/// What the look of a recovery says of the secrets that it did not copy in: a device that may be
/// in someone else's hands set them. Under some there is an older value now, of another device.
/// Nobody is told of these before the yes, since they are read after it.
pub(crate) fn left_out_lines(found: &Value) -> Vec<String> {
    let now = chrono::Utc::now().timestamp();
    let mut labels: BTreeMap<[u8; 32], String> = BTreeMap::new();
    let all = list(found, "secrets_left").filter_map(|one| {
        let name = SecretName::of(one["name"].as_str()?).ok()?;
        let key = cordelia_api::carry::key_named(one["key"].as_str()?)?;
        labels.insert(key, text(one, "label").into());
        Some((key, name.to_string()))
    });
    let all = grouped(all.collect::<Vec<_>>().into_iter());
    let mut says: Vec<String> = Vec::new();
    for (device, names) in &all {
        let label = labels.get(device).map_or("", String::as_str);
        let went = went_says(&named(label, device), &names.join(", "), device, now);
        says.push(format!("\n{went}\n{SET_THEM_AGAIN}"));
    }
    let older = list(found, "secrets_older").filter_map(|name| SecretName::of(name.as_str()?).ok());
    let older: Vec<String> = older.map(|name| name.to_string()).collect();
    if !older.is_empty() {
        says.push(format!("\n{}", older_says(&older.join(", "))));
    }
    says
}

/// `all` by device, in the order in which each came first.
fn grouped(all: impl Iterator<Item = ([u8; 32], String)>) -> Vec<([u8; 32], Vec<String>)> {
    let mut of: Vec<([u8; 32], Vec<String>)> = Vec::new();
    for (device, name) in all {
        match of.iter_mut().find(|(known, _)| *known == device) {
            Some((_, names)) => names.push(name),
            None => of.push((device, vec![name])),
        }
    }
    of
}

// ── The words ────────────────────────────────────────────────────────

/// What is said of the secrets that `device` set and that came here in the last ten minutes.
fn goes_now_says(device: &str, names: &str) -> String {
    format!(
        "These secrets came here from {device} in the last ten minutes: {names}.\nIf you remove \
         it now, this device loses them.\nIf nobody else has it: answer no, and run this again in \
         ten minutes.\n{IF_SOMEBODY_HAS_IT}"
    )
}

/// The same where no wait helps: another change had removed the device before.
fn goes_whenever_says(device: &str, names: &str) -> String {
    format!(
        "With this change, this device loses these secrets, which {device} set: {names}.\nIf \
         nobody else has it, this command then says how to get them back.\n{IF_SOMEBODY_HAS_IT}"
    )
}

const IF_SOMEBODY_HAS_IT: &str = "If somebody else has it: go on. Change each of these secrets \
                                  where it is from, and set it again.";

const SET_THEM_AGAIN: &str = "If somebody else has it: change each of these secrets where it is \
                              from, and set it again.";

fn comes_back_says(device: &str, names: &str) -> String {
    format!(
        "Somebody removed these secrets on {device} a short time ago: {names}.\nIf you remove the \
         device now, they come back. Then remove each of them again."
    )
}

/// What is said of those that find no place, `past` a line for each device that set them.
fn stays_behind_says(past: &str) -> String {
    format!(
        "This device takes {SECRETS_MAX} secrets along to the new change. These stay \
         behind:\n{past}\nA device that stays brings its own. Set the others again after the \
         change, if you need them."
    )
}

/// What is said of the secrets that went, with the line that brings them back. It works for as
/// long as this device can read what it left.
fn went_says(device: &str, names: &str, key: &[u8; 32], now: i64) -> String {
    let until = now.saturating_add(i64::from(LEFT_SECRET_KEPT_DAYS) * 24 * 60 * 60);
    let until = chrono::DateTime::from_timestamp(until, 0)
        .map_or("then".into(), |at| at.format("%-d %B %Y").to_string());
    format!(
        "This device does not have these secrets now, which {device} set: {names}.\nIf nobody \
         else had it, this brings them back. It works until {until}, and asks for your recovery \
         phrase:\n  cordelia sync carry :secrets --from \"{}\"",
        naming_words(key)
    )
}

fn older_says(names: &str) -> String {
    format!("These secrets have an older value now: {names}. Set each of them again.")
}

/// What is said where the node did not say what the change takes.
pub(super) fn not_known_says(why: &str) -> String {
    format!(
        "Cordelia could not find which secrets this change takes away: {why}\nAfter the change, \
         run cordelia secret list."
    )
}

#[cfg(test)]
mod tests;
