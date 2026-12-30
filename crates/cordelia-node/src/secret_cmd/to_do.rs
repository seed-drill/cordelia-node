//! `cordelia secret removed`: what there is to do at your vaults for a device that
//! is removed, and the person's word that it is done (decision 2026-12-22 (secrets),
//! rule 9).
//!
//! **What to do comes first, and holds whatever Cordelia knows:** end every login of
//! that device, and change every value that its login could read. The logins and the
//! names under it are a help to work from.
//!
//! **One question for each device,** on the one where the person removed it. Any other
//! shows its list and asks nothing.
//!
//! **Nothing here says as a fact that there is nothing to do.** It says what this
//! device knows of.

use cordelia_api::secrets::Parts;
use serde_json::{Value, json};

use super::{asks, device_says, place_in_the_vault, place_of};
use crate::local_api::{note_another_version, refuse_another_version};
use crate::person_cmd::list;
use crate::terminal::Terminal;

/// `cordelia secret removed`: show what there is to do, and at a terminal ask of each
/// device whether it is done. With no terminal it shows, and changes nothing. It works
/// with secrets off too (rule 10).
pub fn removed(config_path: &str) -> anyhow::Result<()> {
    let at = Terminal::at().ok();
    match at {
        Some(_) => refuse_another_version(config_path)?,
        None => note_another_version(config_path),
    }
    let answer = asks(config_path, "to-do", json!({}))?;
    let devices: Vec<&Value> = list(&answer, "devices").collect();
    if devices.is_empty() {
        println!("{NOTHING_TO_DO}");
        return Ok(());
    }
    for of in devices {
        for line in to_do_lines(of, answer["lacks"] == true) {
            println!("{line}");
        }
        let at = match &at {
            _ if of["asks"] != true => {
                println!("{ELSEWHERE}\n");
                continue;
            }
            None => {
                println!("{A_PERSON_SAYS_SO}\n");
                continue;
            }
            Some(at) => at,
        };
        let typed = at.answer(&format!("\n{}", is_it_done(&named(&of["device"]))))?;
        if typed.is_none_or(|typed| typed.trim() != "yes") {
            println!("{STAYS}\n");
            continue;
        }
        asks(
            config_path,
            "done",
            json!({ "device": of["device"]["key"] }),
        )?;
        println!("{MARKED}\n");
    }
    Ok(())
}

const NOTHING_TO_DO: &str = "This device knows of nothing to do. No device that you removed used a \
                             vault that it knows of, or you said that it is done.";

const ELSEWHERE: &str = "\nYou removed it on another device. That one reminds you, until you say \
                         there that all is done.";

const A_PERSON_SAYS_SO: &str = "\nWhen all of it is done, a person says so at a terminal: \
                                cordelia secret removed";

const STAYS: &str = "This device goes on reminding you. When all is done, run this again.";

const MARKED: &str = "This device reminds you of it no more.";

/// The question after the list of a device.
fn is_it_done(device: &str) -> String {
    format!(
        "Has every login of {device} ended, and is every value that it could read \
         changed?\nCordelia cannot see your vaults. Type yes, or anything else to be reminded \
         again: "
    )
}

/// What there is to do for one device, in lines. `lacks` is whether the list can lack
/// something, since a device wrote more than is kept.
fn to_do_lines(of: &Value, lacks: bool) -> Vec<String> {
    let mut lines = vec![
        format!(
            "{} may have used your vaults before you removed it. Do this at each vault that it \
             could use:",
            named(&of["device"])
        ),
        "1. End every login of that device. You need a login that can end others, as an admin \
         has. You can use any machine."
            .into(),
        "2. Change every value that its login could read. Change it where it comes from, and \
         write the new one to the vault."
            .into(),
        "If a vault has an audit log, it shows what those logins read.".into(),
    ];
    if list(of, "vaults").next().is_some() {
        lines.push("\nTo help you, this is what this device knows of. There can be more:".into());
    }
    let part = |lines: &mut Vec<String>, says: &str, of_it: Vec<String>| {
        if !of_it.is_empty() {
            lines.push(says.into());
            lines.extend(of_it);
        }
    };
    let more = |of: &Value, field: &str| of[field].as_u64().filter(|more| *more > 0);
    for at in list(of, "vaults") {
        lines.push(format!(
            "The vault {}",
            at["vault"].as_str().unwrap_or_default()
        ));
        part(
            &mut lines,
            "   Logins to end, the newest first. If the vault does not know one, it has ended:",
            list(at, "logins").flat_map(login_lines).collect(),
        );
        part(
            &mut lines,
            "   Values that a program on that device had:",
            list(at, "ran").map(at_its_place).collect(),
        );
        part(
            &mut lines,
            "   Other values that were in this vault:",
            list(at, "others").map(at_its_place).collect(),
        );
        lines.extend(more(at, "more").map(|more| format!("     and {more} more")));
    }
    lines.extend(more(of, "more_vaults").map(|more| {
        let vaults = if more == 1 { "vault" } else { "vaults" };
        format!("and {more} more {vaults}")
    }));
    part(
        &mut lines,
        "\nCheck that each of these names points to the right place. This device has the place \
         from that device:",
        list(of, "check").map(where_it_points).collect(),
    );
    part(
        &mut lines,
        "\nThese names are not on this machine, because that device set them. Check each place. \
         If it is right, add the name again with cordelia secret add:",
        list(of, "not_copied").map(where_it_points).collect(),
    );
    if lacks {
        lines.push(
            "\n! One of your devices wrote more than Cordelia keeps. So this list can lack \
             vaults, logins and names. Go by what each vault shows."
                .into(),
        );
    }
    lines
}

/// The line that ends a login, and one for each other device that has the same.
fn login_lines(login: &Value) -> Vec<String> {
    let accessor = login["accessor"].as_str().unwrap_or_default();
    let mut lines = vec![format!("     bao token revoke -accessor {accessor}")];
    lines.extend(list(login, "also").map(|also| {
        format!(
            "       ! This is also the login of {}. After this, log in again there.",
            device_says(also)
        )
    }));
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

/// A name with where it points now, its vault with it.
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

    /// The list of a device, for a person who just lost a laptop: what to do, which
    /// holds whatever this device knows; then for each vault the logins, each as a
    /// command to copy, and the values; then what to check. Each name is one line with
    /// its place, and a part with nothing in it is not there.
    #[test]
    fn a_device_says_what_to_do_and_then_what_is_known() {
        let mut moved = one("old");
        moved["gone"] = true.into();
        let mut elsewhere = one("api");
        elsewhere["at"]["vault"] = "home".into();
        let of = json!({
            "device": laptop(), "asks": true,
            "vaults": [
                {
                    "vault": "work",
                    "logins": [
                        { "accessor": "Ab.1", "also": [] },
                        { "accessor": "Cd-2", "also": [null, "(e f g h) \"desktop\""] },
                    ],
                    "ran": [one("github"), { "name": "lost", "at": null, "gone": true }],
                    "others": [one("db"), moved], "more": 3,
                },
                { "vault": "home", "logins": [], "ran": [], "others": [], "more": 0 },
            ],
            "more_vaults": 1, "check": [elsewhere], "not_copied": [one("planted")],
        });
        let lines = to_do_lines(&of, true);
        let is = [
            "(a b c d) \"laptop\" may have used your vaults before you removed it. Do this at \
             each vault that it could use:",
            "1. End every login of that device. You need a login that can end others, as an \
             admin has. You can use any machine.",
            "2. Change every value that its login could read. Change it where it comes from, and \
             write the new one to the vault.",
            "If a vault has an audit log, it shows what those logins read.",
            "\nTo help you, this is what this device knows of. There can be more:",
            "The vault work",
            "   Logins to end, the newest first. If the vault does not know one, it has ended:",
            "     bao token revoke -accessor Ab.1",
            "     bao token revoke -accessor Cd-2",
            "       ! This is also the login of this device. After this, log in again there.",
            "       ! This is also the login of (e f g h) \"desktop\". After this, log in again \
             there.",
            "   Values that a program on that device had:",
            "     github: mount secret, path team/github, field token",
            "     lost (this device does not know where its value is)",
            "   Other values that were in this vault:",
            "     db: mount secret, path team/db, field token",
            "     old: mount secret, path team/old, field token (the name is gone, or points \
             elsewhere now)",
            "     and 3 more",
            "The vault home",
            "and 1 more vault",
            "\nCheck that each of these names points to the right place. This device has the \
             place from that device:",
            "     api: vault home, mount secret, path team/api, field token",
            "\nThese names are not on this machine, because that device set them. Check each \
             place. If it is right, add the name again with cordelia secret add:",
            "     planted: vault work, mount secret, path team/planted, field token",
            "\n! One of your devices wrote more than Cordelia keeps. So this list can lack \
             vaults, logins and names. Go by what each vault shows.",
        ];
        assert_eq!(lines, is);
        // One of which nothing more is known: what to do is the same.
        let bare = json!({ "device": laptop(), "vaults": [], "check": [], "not_copied": [] });
        assert_eq!(to_do_lines(&bare, false), is[..4]);
    }

    /// Forty names are forty lines and one question, and nothing in a line that a
    /// device named can move a cursor.
    #[test]
    fn many_names_have_a_line_each_and_one_question() {
        let names: Vec<Value> = (0..40).map(|n| one(&format!("n{n}"))).collect();
        let named_so = json!({ "key": "k", "label": "a\nb\u{1b}[2J", "words": "a b c d" });
        let of = json!({ "device": named_so, "vaults": [{ "vault": "work", "ran": names }] });
        let lines = to_do_lines(&of, false);
        assert_eq!(lines.len(), 40 + 7, "{lines:?}");
        assert!(
            lines.iter().all(|line| !line.contains('\u{1b}')),
            "{lines:?}"
        );
        let asked = is_it_done(&named(&laptop()));
        assert!(
            asked.starts_with(
                "Has every login of (a b c d) \"laptop\" ended, and is every value that it could \
                 read changed?\n"
            ),
            "{asked}"
        );
    }
}
