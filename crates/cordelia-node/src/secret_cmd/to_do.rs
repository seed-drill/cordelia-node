//! `cordelia secret removed`: what there is to do at each vault that a removed
//! device used, and the person's word that it is done (decision 2026-12-22
//! (secrets), rule 9).
//!
//! **One question for each vault, and not one for each name.** The person ends
//! the logins, changes the values and says yes once. So Cordelia does not know
//! which of the names of a vault are changed, where somebody stops half way: the
//! whole vault stays in the list. **A yes is for the logins that were shown.**
//! Another device that knows of one more goes on asking for that.
//!
//! **Nothing here says as a fact that there is nothing to do.** It says what this
//! device knows of.

use cordelia_api::secrets::Parts;
use serde_json::{Value, json};

use super::{asks, device_says, place_in_the_vault, place_of};
use crate::local_api::{note_another_version, refuse_another_version};
use crate::person_cmd::list;
use crate::terminal::Terminal;

/// `cordelia secret removed`: show what there is to do, and at a terminal ask
/// of each vault whether it is done. With no terminal it shows, and changes
/// nothing. It works with secrets off too (rule 10).
pub fn removed(config_path: &str) -> anyhow::Result<()> {
    let at = Terminal::at().ok();
    match at {
        Some(_) => refuse_another_version(config_path)?,
        None => note_another_version(config_path),
    }
    let answer = asks(config_path, "to-do", json!({}))?;
    let vaults: Vec<&Value> = list(&answer, "vaults").collect();
    if vaults.is_empty() {
        println!("{NOTHING_TO_DO}");
        return Ok(());
    }
    for vault in vaults {
        for line in to_do_lines(vault) {
            println!("{line}");
        }
        let name = vault["vault"].as_str().unwrap_or_default();
        let Some(at) = &at else {
            println!("{A_PERSON_SAYS_SO}\n");
            continue;
        };
        let typed = at.answer(&format!("\n{}", is_it_done(name)))?;
        if typed.is_none_or(|typed| typed.trim() != "yes") {
            println!("{STAYS}\n");
            continue;
        }
        let devices: Vec<&Value> = list(vault, "devices")
            .map(|device| &device["key"])
            .collect();
        let logins: Vec<&Value> = list(vault, "logins")
            .map(|login| &login["accessor"])
            .collect();
        let done = json!({ "vault": name, "devices": devices, "logins": logins });
        asks(config_path, "done", done)?;
        println!("{MARKED}\n");
    }
    Ok(())
}

const NOTHING_TO_DO: &str = "This device knows of nothing to do. No device that you removed used a \
                             vault that it knows of, or you said that it is done.";

const A_PERSON_SAYS_SO: &str = "\nWhen all of it is done, a person says so at a terminal: \
                                cordelia secret removed";

const STAYS: &str = "It stays in the list. When all of it is done, run this again.";

const MARKED: &str = "It is marked as done. Your other devices show it no more once they sync.";

/// The question after the list of a vault.
fn is_it_done(vault: &str) -> String {
    format!(
        "Is all of this done for the vault {vault}? Cordelia cannot see the vault.\nType yes, or \
         anything else to keep it in the list: "
    )
}

/// What there is to do at one vault, in lines: what is live first.
fn to_do_lines(vault: &Value) -> Vec<String> {
    let name = vault["vault"].as_str().unwrap_or_default();
    let devices: Vec<String> = list(vault, "devices").map(named).collect();
    let one = devices.len() == 1;
    let (them, device) = match one {
        true => ("it", "that device"),
        false => ("them", "those devices"),
    };
    let used = match vault["used"] == true {
        true => "used",
        false => "may have used",
    };
    let mut lines = vec![format!(
        "The vault {name}: {} {used} it before you removed {them}.",
        cordelia_api::look::joined(&devices)
    )];
    let mut steps = 0;
    let mut step = |lines: &mut Vec<String>, says: String| {
        steps += 1;
        lines.push(format!("{steps}. {says}"));
    };

    let logins: Vec<&Value> = list(vault, "logins").collect();
    if logins.is_empty() {
        step(
            &mut lines,
            format!(
                "Look at the vault for any login of {device}, and end it. This device knows of \
                 none that can still work, but it does not see them all."
            ),
        );
    } else {
        step(
            &mut lines,
            format!(
                "End each login of {device} at the vault. You need a login that can end others, \
                 as an admin has. You can use any machine:"
            ),
        );
        for login in logins {
            let accessor = login["accessor"].as_str().unwrap_or_default();
            lines.push(format!("     bao token revoke -accessor {accessor}"));
            for also in list(login, "also") {
                lines.push(format!(
                    "       ! This is also the login of {}. After this, log in again there.",
                    device_says(also)
                ));
            }
        }
        lines.push(format!(
            "   The newest is first. If the vault does not know one, it has ended already. This \
             device does not see every login. So look at the vault for any other login of \
             {device}, and end it too."
        ));
    }
    let each = |field: &str| -> Vec<String> { list(vault, field).map(at_its_place).collect() };
    let mut all_of = |lines: &mut Vec<String>, names: Vec<String>, says: String| {
        if !names.is_empty() {
            step(lines, says);
            lines.extend(names);
        }
    };
    all_of(
        &mut lines,
        each("ran"),
        format!(
            "Change each of these values where it comes from, and write the new one to the vault. \
             A program on {device} had it:"
        ),
    );
    all_of(
        &mut lines,
        each("others"),
        format!(
            "Change these too. A login of {device} could read them, if its policy at the vault let \
             it:"
        ),
    );
    if let Some(more @ 1..) = vault["more"].as_u64() {
        lines.push(format!(
            "     and {more} more. Look in the vault for each other value that is there."
        ));
    }
    all_of(
        &mut lines,
        list(vault, "check").map(where_it_points).collect(),
        format!(
            "Check that each of these names points to the right place. This device has the place \
             from {device}:"
        ),
    );
    all_of(
        &mut lines,
        each("not_copied"),
        format!(
            "These names are not on this machine, because {device} set them. Check each place. If \
             it is right, add the name again with cordelia secret add:"
        ),
    );
    lines.push("If your vault has an audit log, it shows what those logins read.".into());
    lines
}

/// A device in a line, by its words and the name you gave it.
fn named(device: &Value) -> String {
    let text = |field: &str| device[field].as_str().unwrap_or_default();
    cordelia_api::look::named_device(&crate::history_cmd::printable(text("label")), text("words"))
}

/// A name with where its value is, on a line of a list. A device that was taken
/// over can have deleted the name, or pointed it elsewhere: the value is where it
/// was all the same.
fn at_its_place(one: &Value) -> String {
    let name = one["name"].as_str().unwrap_or_default();
    let is = match serde_json::from_value::<Parts>(one["at"].clone()) {
        Ok(at) => format!("     {name}: {}", place_in_the_vault(&at)),
        Err(_) => return format!("     {name} (this device does not know where its value is)"),
    };
    match one["gone"] == true {
        true => format!("{is} (the name is gone, or points elsewhere now)"),
        false => is,
    }
}

/// A name with where it points now, which can be another vault than the one of
/// the list.
fn where_it_points(one: &Value) -> String {
    let name = one["name"].as_str().unwrap_or_default();
    match serde_json::from_value::<Parts>(one["at"].clone()) {
        Ok(at) => format!("     {name}: {}", place_of(&at)),
        Err(_) => format!("     {name}"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn one(name: &str) -> Value {
        json!({ "name": name, "at": {
            "vault": "work", "mount": "secret", "path": format!("team/{name}"), "field": "token",
        }})
    }

    fn laptop() -> Value {
        json!({ "key": "k", "label": "laptop", "words": "a b c d" })
    }

    /// The list of a vault, for a person who just lost a laptop: the login first,
    /// as a command to copy, then what to change, then what to check. Each name is
    /// one line with its place, and a part with nothing in it is not there.
    #[test]
    fn a_vault_says_what_to_do_in_the_order_to_do_it() {
        let mut moved = one("old");
        moved["gone"] = true.into();
        let mut elsewhere = one("api");
        elsewhere["at"]["vault"] = "home".into();
        let vault = json!({
            "vault": "work", "used": true, "devices": [laptop()],
            "logins": [
                { "accessor": "Ab.1", "also": [] },
                { "accessor": "Cd-2", "also": [null, "(e f g h) \"desktop\""] },
            ],
            "ran": [one("github"), { "name": "lost", "at": null, "gone": true }],
            "others": [one("db"), moved], "more": 3, "check": [elsewhere], "not_copied": [],
        });
        let lines = to_do_lines(&vault);
        let whole = lines.join("\n");
        assert!(
            whole.starts_with(
                "The vault work: (a b c d) \"laptop\" used it before you removed it.\n1. End \
                 each login of that device at the vault."
            ),
            "{whole}"
        );
        let at = |text: &str| {
            let line = lines.iter().position(|line| line == text);
            line.unwrap_or_else(|| panic!("no line {text:?} in:\n{whole}"))
        };
        let in_order = [
            at("     bao token revoke -accessor Ab.1"),
            at("     bao token revoke -accessor Cd-2"),
            at("       ! This is also the login of this device. After this, log in again there."),
            at(
                "       ! This is also the login of (e f g h) \"desktop\". After this, log in \
                again there.",
            ),
            at("     github: mount secret, path team/github, field token"),
            at("     lost (this device does not know where its value is)"),
            at("     db: mount secret, path team/db, field token"),
            at(
                "     old: mount secret, path team/old, field token (the name is gone, or points \
                elsewhere now)",
            ),
            at("     and 3 more. Look in the vault for each other value that is there."),
            at("     api: vault home, mount secret, path team/api, field token"),
        ];
        assert!(in_order.is_sorted(), "{whole}");
        let steps = |lines: &[String]| -> Vec<String> {
            let is_a_step = |line: &&String| line.starts_with(|c: char| c.is_ascii_digit());
            lines
                .iter()
                .filter(is_a_step)
                .map(|line| line[..2].into())
                .collect()
        };
        assert_eq!(steps(&lines), ["1.", "2.", "3.", "4."]);
        assert!(!whole.contains("not on this machine"), "{whole}");

        // Of two devices, with no login that is known, after a recovery.
        let phone = json!({ "key": "p", "label": "", "words": "i j k l" });
        let vault = json!({
            "vault": "work", "devices": [laptop(), phone], "logins": [], "ran": [],
            "others": [], "check": [], "not_copied": [one("api")],
        });
        let lines = to_do_lines(&vault);
        let whole = lines.join("\n");
        assert_eq!(steps(&lines), ["1.", "2."]);
        for says in [
            "(a b c d) \"laptop\" and the device (i j k l) may have used it before you removed \
             them.",
            "1. Look at the vault for any login of those devices, and end it.",
            "2. These names are not on this machine, because those devices set them.",
            "\n     api: mount secret, path team/api, field token",
        ] {
            assert!(whole.contains(says), "{says}\n{whole}");
        }
        assert!(!whole.contains("revoke"), "{whole}");
    }

    /// **Forty names are forty lines, and one question.** A name that another
    /// device chose is one line whatever is in it.
    #[test]
    fn a_vault_with_many_names_has_a_line_for_each_and_one_question() {
        let many: Vec<Value> = (0..40).map(|n| one(&format!("n{n}"))).collect();
        let odd = json!({ "key": "k", "label": "a\nb\u{1b}[2J", "words": "a b c d" });
        let vault = json!({
            "vault": "work", "devices": [odd], "logins": [{ "accessor": "A1", "also": [] }],
            "ran": many, "others": [], "check": [], "not_copied": [],
        });
        let lines = to_do_lines(&vault);
        assert_eq!(lines.len(), 40 + 6, "{lines:?}");
        assert!(lines.iter().all(|line| !line.contains(['\n', '\u{1b}'])));
        assert!(is_it_done("work").contains("for the vault work?"));
    }
}
