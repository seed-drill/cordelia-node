//! `cordelia secret removed`: what there is to do at your vaults for a device that
//! is removed, and the person's word that it is done (decision 2026-12-22 (secrets),
//! rule 9). And under that, which of the secrets that Cordelia keeps itself are to be changed,
//! where a removed device could open them (decision 2026-12-22 (native lock), rule 6).
//!
//! **What to do comes first, and holds whatever Cordelia knows:** end every login of
//! that device, and change every value that its login could read. The logins and the
//! names under it are a help to work from. **Each command names the address of its
//! vault,** where this device has it: at another vault `bao` says of a login that it
//! does not find that it was a success.
//!
//! **One question for each device,** on the one where the person removed it. Any other
//! shows its list and asks nothing.
//!
//! **Nothing here says as a fact that there is nothing to do.** It says what this
//! device knows of.

use std::collections::BTreeMap;

use cordelia_api::secrets::Parts;
use cordelia_core::config::{Config, VaultConfig, expand_tilde};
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
    let kept = &answer["kept"];
    if devices.is_empty() && kept.is_null() {
        println!("{NOTHING_TO_DO}");
        return Ok(());
    }
    let vaults = Config::load(&expand_tilde(config_path));
    let vaults = vaults
        .map(|config| config.secrets.vaults)
        .unwrap_or_default();
    for of in devices {
        for line in to_do_lines(of, answer["lacks"] == true, &vaults) {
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
    match kept.is_null() {
        true => Ok(()),
        false => asks_of_the_kept(config_path, at.as_ref(), kept),
    }
}

/// Show which of the secrets that Cordelia keeps itself are to be changed, and at a terminal ask
/// whether that is done: one question for all of them.
fn asks_of_the_kept(config_path: &str, at: Option<&Terminal>, kept: &Value) -> anyhow::Result<()> {
    for line in to_change_lines(kept) {
        println!("{line}");
    }
    if kept["is_reading"] == true {
        println!("{STILL_READS}\n");
        return Ok(());
    }
    let Some(at) = at else {
        println!("{A_PERSON_SAYS_SO}\n");
        return Ok(());
    };
    let them = it_or_them(list(kept, "devices").count());
    let typed = at.answer(&format!("\n{}", are_they_changed(them)))?;
    if typed.is_none_or(|typed| typed.trim() != "yes") {
        println!("{STAYS}\n");
        return Ok(());
    }
    asks(config_path, "done", json!({ "kept_since": kept["since"] }))?;
    println!("{MARKED}\n");
    Ok(())
}

const NOTHING_TO_DO: &str = "This device knows of nothing to do. You removed no device here, or you \
                             said that all is done, or this device knows of no secret.\nIf you \
                             removed a device on another one, run this command there.";

const ELSEWHERE: &str = "\nOnly the device where you removed it can remind you. If you did not do \
                         this yet, do it now.";

const A_PERSON_SAYS_SO: &str = "\nWhen all of it is done, a person says so at a terminal: \
                                cordelia secret removed";

const STAYS: &str = "This device goes on reminding you. When all is done, run this again.";

const MARKED: &str = "This device reminds you of it no more.";

const STILL_READS: &str = "\nThis device still reads your secrets at the relays, so there can be more. \
                           Run this command again in a minute.";

fn it_or_them(devices: usize) -> &'static str {
    if devices == 1 { "it" } else { "them" }
}

/// The question after the secrets that Cordelia keeps itself.
fn are_they_changed(them: &str) -> String {
    format!(
        "Is each of these secrets changed, or can nobody else have {them}?\nType yes, or anything \
         else to be reminded again: "
    )
}

/// Which of the secrets that Cordelia keeps itself are to be changed, in lines. **Every name is
/// shown, however many there are:** the person is to act on each.
fn to_change_lines(kept: &Value) -> Vec<String> {
    let devices = list(kept, "devices").map(|one| {
        let day = one["removed_at"].as_i64();
        let day = day.and_then(|at| chrono::DateTime::from_timestamp(at, 0));
        let day = day.map(|day| format!(" on {}", day.format("%Y-%m-%d")));
        format!(
            "{} could open your secrets until you removed it{}.",
            named(&one["device"]),
            day.unwrap_or_default()
        )
    });
    let mut lines: Vec<String> = devices.collect();
    let them = it_or_them(lines.len());
    let name = |one: &Value| one.as_str().unwrap_or_default().to_string();
    let names: Vec<String> = list(kept, "names")
        .map(|one| match one["is_here"] == true {
            true => format!("     {}", name(&one["name"])),
            false => format!("     {} (its value is not here now)", name(&one["name"])),
        })
        .collect();
    if names.is_empty() {
        lines.push("This device knows of no secret that is still to be changed.".into());
    } else {
        lines.push(format!(
            "If somebody else can have {them}: change each of these where it is from. Then set the \
             new value: cordelia secret set <name>"
        ));
        lines.extend(names);
        lines.push("A secret is off this list once you set it again.".into());
    }
    let removed: Vec<String> = list(kept, "removed_there")
        .map(|one| format!("     {}", name(one)))
        .collect();
    if !removed.is_empty() {
        lines.push(format!(
            "\nThese were removed on {}. If that was not you, change them too:",
            if them == "it" {
                "that device"
            } else {
                "one of those devices"
            }
        ));
        lines.extend(removed);
    }
    lines
}

/// The question after the list of a device.
fn is_it_done(device: &str) -> String {
    format!(
        "Has every login of {device} ended, and is every value that it could read \
         changed?\nCordelia cannot see your vaults. Type yes, or anything else to be reminded \
         again: "
    )
}

/// What there is to do for one device, in lines. `lacks` is whether the list can lack
/// something, since a device wrote more than is kept. `vaults` are those of this
/// device's configuration.
fn to_do_lines(of: &Value, lacks: bool, vaults: &BTreeMap<String, VaultConfig>) -> Vec<String> {
    let removed_at = of["removed_at"].as_i64();
    let day = removed_at.and_then(|at| chrono::DateTime::from_timestamp(at, 0));
    let day = day.map(|day| format!(" on {}", day.format("%Y-%m-%d")));
    let mut lines = vec![
        format!(
            "{} may have used your vaults before you removed it{}. Do this at each vault that it \
             could use:",
            named(&of["device"]),
            day.unwrap_or_default()
        ),
        "1. End every login of that device. Do this first: a login that still works reads the \
         new values too. You need a login that can end others, as an admin has."
            .into(),
        "   If you cannot tell which logins are its own, end every login that you do not know. \
         Then log in again on your devices."
            .into(),
        "2. Change every value that its login could read. Change it where it comes from, and \
         write the new one to the vault."
            .into(),
        "If a vault has an audit log, it shows what those logins read.".into(),
    ];
    if list(of, "vaults").next().is_some() {
        lines.push("\nTo help you, this is what this device knows of. There can be more:".into());
    }
    if list(of, "vaults").any(|at| list(at, "logins").next().is_some()) {
        lines.push(CHECK_THAT_IT_ENDED.into());
    }
    let part = |lines: &mut Vec<String>, says: &str, of_it: Vec<String>| {
        if !of_it.is_empty() {
            lines.push(says.into());
            lines.extend(of_it);
        }
    };
    let more = |of: &Value, field: &str| of[field].as_u64().filter(|more| *more > 0);
    for at in list(of, "vaults") {
        let name = at["vault"].as_str().unwrap_or_default();
        let is_at = vaults.get(name).and_then(options_of);
        lines.push(match &is_at {
            Some((address, _)) => format!("The vault {name}, at {address}"),
            None => format!("The vault {name}. This device does not know its address."),
        });
        let options = is_at.map(|(_, options)| options).unwrap_or_default();
        part(
            &mut lines,
            "   Logins to end, the newest first:",
            list(at, "logins")
                .flat_map(|login| login_lines(login, &options))
                .collect(),
        );
        part(
            &mut lines,
            "   Names that a program on that device used:",
            list(at, "ran").map(at_its_place).collect(),
        );
        part(
            &mut lines,
            "   Other names in this vault:",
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
        "\nCheck these names. The removed device chose where they point. If a place is wrong, \
         set it again: cordelia secret add <name> --vault <vault> --path <path> --field <field>",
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

/// Said once, before the first login: what tells that a login has ended. **It has to be
/// seen first.** At a vault that never knew it, as at the wrong one, `bao` says
/// `Success!` where it ends it, and `invalid accessor` where it looks it up.
const CHECK_THAT_IT_ENDED: &str = "Look at each login before you end it: run its line with lookup in place of revoke. If bao \
     shows the login, you are at the right vault. End it, and look again: now bao says \"invalid \
     accessor\". If bao says that the first time, the login has ended, or this is another vault. \
     bao says \"Success!\" at another vault too.\n";

/// The address of a vault, and the options with which `bao` goes to it, also where the
/// shell has another address: `None` where the configuration has none that Cordelia
/// takes. What else that vault needs, as a certificate of its own, is the shell's: `bao`
/// fails without it, and says so.
fn options_of(vault: &VaultConfig) -> Option<(String, String)> {
    let settings = vault.checked().ok()?;
    let address = settings.address;
    // An IPv6 address has brackets, which a shell can read as a pattern.
    let quote = if address.contains('[') { "'" } else { "" };
    let mut options = format!("-address={quote}{address}{quote} ");
    if let Some(namespace) = settings.namespace {
        options += &format!("-namespace={namespace} ");
    }
    Some((address, options))
}

/// The line that ends a login, with these `options`, and one for each other device that
/// has the same.
fn login_lines(login: &Value, options: &str) -> Vec<String> {
    let accessor = login["accessor"].as_str().unwrap_or_default();
    let mut lines = vec![format!(
        "     bao token revoke {options}-accessor {accessor}"
    )];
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

    fn a_vault(address: &str, namespace: Option<&str>) -> VaultConfig {
        VaultConfig {
            address: Some(address.into()),
            namespace: namespace.map(String::from),
            ..VaultConfig::default()
        }
    }

    /// The list of a device, for a person who just lost a laptop: what to do, which
    /// holds whatever this device knows, the logins first; then for each vault its
    /// address, the logins, each as a command to copy that goes to that vault, and the
    /// names; then once how to see that a login has ended; then what to check. Each name
    /// is one line with its place, and a part with nothing in it is not there.
    #[test]
    fn a_device_says_what_to_do_and_then_what_is_known() {
        let mut moved = one("old");
        moved["gone"] = true.into();
        let mut elsewhere = one("api");
        elsewhere["at"]["vault"] = "home".into();
        let of = json!({
            "device": laptop(), "asks": true, "removed_at": 1_798_627_489,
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
                {
                    "vault": "home", "logins": [{ "accessor": "Ef3", "also": [] }],
                    "ran": [], "others": [], "more": 0,
                },
            ],
            "more_vaults": 1, "check": [elsewhere], "not_copied": [one("planted")],
        });
        let work = a_vault("https://vault.example.org:8200", None);
        let vaults = BTreeMap::from([("work".to_string(), work)]);
        let lines = to_do_lines(&of, true, &vaults);
        let is = [
            "(a b c d) \"laptop\" may have used your vaults before you removed it on 2026-12-30. Do \
             this at each vault that it could use:",
            "1. End every login of that device. Do this first: a login that still works reads the \
             new values too. You need a login that can end others, as an admin has.",
            "   If you cannot tell which logins are its own, end every login that you do not know. \
             Then log in again on your devices.",
            "2. Change every value that its login could read. Change it where it comes from, and \
             write the new one to the vault.",
            "If a vault has an audit log, it shows what those logins read.",
            "\nTo help you, this is what this device knows of. There can be more:",
            CHECK_THAT_IT_ENDED,
            "The vault work, at https://vault.example.org:8200",
            "   Logins to end, the newest first:",
            "     bao token revoke -address=https://vault.example.org:8200 -accessor Ab.1",
            "     bao token revoke -address=https://vault.example.org:8200 -accessor Cd-2",
            "       ! This is also the login of this device. After this, log in again there.",
            "       ! This is also the login of (e f g h) \"desktop\". After this, log in again \
             there.",
            "   Names that a program on that device used:",
            "     github: mount secret, path team/github, field token",
            "     lost (this device does not know where its value is)",
            "   Other names in this vault:",
            "     db: mount secret, path team/db, field token",
            "     old: mount secret, path team/old, field token (the name is gone, or points \
             elsewhere now)",
            "     and 3 more",
            "The vault home. This device does not know its address.",
            "   Logins to end, the newest first:",
            "     bao token revoke -accessor Ef3",
            "and 1 more vault",
            "\nCheck these names. The removed device chose where they point. If a place is wrong, \
             set it again: cordelia secret add <name> --vault <vault> --path <path> --field \
             <field>",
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
        let lines = to_do_lines(&bare, false, &vaults);
        assert_eq!(lines[0], is[0].replace(" on 2026-12-30", ""));
        assert_eq!(lines[1..], is[1..5]);
    }

    /// What is to be changed of the secrets that Cordelia keeps: each removed device, what to do
    /// if somebody else can have it, every name on a line, and under them those that it removed.
    #[test]
    fn what_a_removed_device_could_open_is_listed_name_by_name() {
        let removed = |device: Value, at: i64| json!({ "device": device, "removed_at": at });
        let kept = json!({
            "since": 1_798_627_489, "devices": [removed(laptop(), 1_798_627_489)],
            "names": [
                { "name": "github-token", "is_here": true },
                { "name": "npm-token", "is_here": false },
            ],
            "removed_there": ["old-token"],
        });
        assert_eq!(
            to_change_lines(&kept),
            [
                "(a b c d) \"laptop\" could open your secrets until you removed it on 2026-12-30.",
                "If somebody else can have it: change each of these where it is from. Then set the \
                 new value: cordelia secret set <name>",
                "     github-token",
                "     npm-token (its value is not here now)",
                "A secret is off this list once you set it again.",
                "\nThese were removed on that device. If that was not you, change them too:",
                "     old-token",
            ]
        );
        assert!(are_they_changed("it").starts_with(
            "Is each of these secrets changed, or can nobody else have it?\nType yes, "
        ));
        let phone = json!({ "key": "l", "label": "phone", "words": "e f g h" });
        let two = json!({
            "since": 9, "names": [], "removed_there": ["old-token"],
            "devices": [removed(laptop(), 1_798_627_489), removed(phone, 1_798_627_489)],
        });
        assert_eq!(
            to_change_lines(&two)[1..],
            [
                "(e f g h) \"phone\" could open your secrets until you removed it on 2026-12-30.",
                "This device knows of no secret that is still to be changed.",
                "\nThese were removed on one of those devices. If that was not you, change them too:",
                "     old-token",
            ]
        );
    }

    /// **A command goes to the vault that it is for,** with its namespace: an address
    /// that a shell can read as a pattern is quoted, and one that Cordelia does not take
    /// is not given.
    #[test]
    fn a_command_names_the_vault_that_it_is_for() {
        let options = |vault: &VaultConfig| options_of(vault).map(|(_, options)| options);
        assert_eq!(
            options(&a_vault("https://[2001:db8::7]:8200", Some("team/one"))).as_deref(),
            Some("-address='https://[2001:db8::7]:8200' -namespace=team/one ")
        );
        for bad in ["http://vault.example.org", "https://a;id", ""] {
            assert_eq!(options(&a_vault(bad, None)), None, "{bad}");
        }
        assert_eq!(options(&VaultConfig::default()), None);
    }

    /// Forty names are forty lines and one question, and nothing in a line that a
    /// device named can move a cursor.
    #[test]
    fn many_names_have_a_line_each_and_one_question() {
        let names: Vec<Value> = (0..40).map(|n| one(&format!("n{n}"))).collect();
        let named_so = json!({ "key": "k", "label": "a\nb\u{1b}[2J", "words": "a b c d" });
        let of = json!({ "device": named_so, "vaults": [{ "vault": "work", "ran": names }] });
        let lines = to_do_lines(&of, false, &BTreeMap::new());
        assert_eq!(lines.len(), 40 + 8, "{lines:?}");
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
