//! `cordelia sync carry`: a carry that a person asks for (decision
//! 2026-10-04 §7.3).
//!
//! A device that applies a change carries what it holds, and reads the
//! channels it left no more. What the relays hold of a generation that
//! was left, beyond what the remaining devices had taken, stays where it
//! is until a person asks for it: the last edits of a device that never
//! returned, or a name that no device syncs any more.
//!
//! `cordelia sync carry <name>` asks for one name, and with no name for
//! every name that this device holds. The node reads the name's channel
//! in each generation that the device left and still holds the secret
//! of, the newest first, and takes what keys that count signed there:
//! each version as this device's own entry, at its revision, where the
//! new channel holds neither that version nor an entry at a higher
//! revision. The command says what was brought in, what was left and
//! why, and what could not be read.
//!
//! `cordelia sync map` does the same for a name that the device comes to
//! sync, where the new channel holds nothing for it, and prints it with
//! the same words ([`carried_lines`]).
//!
//! ## With the recovery phrase
//!
//! **What a removed key signed comes in only by `--from`,** at a
//! terminal, with the phrase ([`from`]). The command says what it found
//! before it asks for anything: the keys, each by the first words of its
//! fingerprint, worked out here from the key itself; how many versions
//! would go into slots where the new channel holds none; which stand
//! above a version that the new channel holds; and that a device in
//! someone else's hands may have written any of them since. It brings in
//! the first kind on a yes, and the second only on a second yes that
//! names the files, for a name that has a folder here. With no key it
//! lists the removed keys that signed there, and takes nothing.
//!
//! **`--phrase` reads the generations whose secret this device never
//! held** ([`with_the_phrase`]): the part of the change entry that is for
//! the phrase holds their secrets, and the command opens it in this
//! process. It makes the proofs of each channel's key here, has the node
//! pull, reads what the relays handed here, and hands the node the
//! versions that keys which count signed.
//!
//! **A proof goes with the session it was made over** (§16): it holds on
//! that connection and on no other. Where the node says that a relay's
//! connection has changed since, the command asks for the sessions again
//! and makes its proofs again ([`read_with_secret`]); where it still
//! cannot read, it says which relay it did not read. It never takes that
//! for a relay that holds none.
//!
//! **The phrase stays in this process,** as in every command that reads
//! one (decision 2026-10-04 §5): it is typed with echo off, signs a word
//! that says what may be taken ([`cordelia_api::carry::Word`]), and is
//! dropped before anything is read at a relay or handed to the node.
//! The node is handed that word, and no secret.
//!
//! **What `--phrase` hands the node is bound to its word** (§16): the
//! word names a key that this command makes for the one run, and each
//! batch of versions is signed by that key over its number and its
//! hash. The key is overwritten once the last batch is handed, and the
//! secrets that the phrase opened once the last channel is read.

use std::collections::{BTreeSet, HashSet};
use std::time::{Duration, Instant};

use serde_json::{Value, json};
use zeroize::Zeroizing;

use cordelia_api::carry::{self, Allows, Handed, Word};
use cordelia_api::carrying;
use cordelia_api::change::read_with;
use cordelia_api::person::PersonError;
use cordelia_core::protocol::{
    CARRY_FIRST_MAX_SECS, CARRY_HANDED_MAX_BYTES, CARRY_PROOFS_MADE_AGAIN, CARRY_READ_MAX_SECS,
    SECRET_VALUE_PREFIX, SECRETS_CHANNEL_NAME,
};
use cordelia_crypto::entry::{CheckedEntry, Entry};
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::statement::StatementError;
use cordelia_crypto::{derive, fingerprint, proof};

use crate::person_cmd::{
    NOT_A_YES, counted, entry_of, file_shown, list, look, names_this_device, own_key, text,
    typed_phrase, words_then,
};
use crate::terminal::Terminal;
use crate::{Told, api_post_told, api_post_within, refuse_another_version, refuse_before_a_phrase};

/// How long `cordelia sync map` waits for the node's answer: a device
/// that comes to sync a name carries it first, before the node answers.
pub(crate) const MAP_WAITS: Duration = Duration::from_secs(CARRY_FIRST_MAX_SECS + 30);

/// How long `cordelia sync carry` waits for the node's answer about one
/// name: the node reads for no longer than a carry may, and then waits
/// for the last page that it had asked for.
const CARRY_WAITS: Duration = Duration::from_secs(CARRY_READ_MAX_SECS + 90);

/// How long `--from` waits for what the node does with what it has read: it
/// opens each version, and signs each that it takes, which is minutes where
/// a name holds as many files as a relay keeps of one.
const TAKE_WAITS: Duration = Duration::from_secs(CARRY_READ_MAX_SECS + 10 * 60);

/// `cordelia sync carry [<name>] [--from [<key>]...] [--phrase]`
/// (decision 2026-10-04 §7.3). Each `--from` names one removed key, by
/// its label, by the first six words of its key's fingerprint, or by the
/// key written whole; with no key after it, the removed keys that signed
/// there are listed. And with no name, `--from` lists the names that a
/// removed key listed (decision 2026-10-17 (recovery), rule 14.13).
pub(crate) fn carry(
    config_path: &str,
    name: Option<String>,
    from: Option<Vec<String>>,
    phrase: bool,
) -> anyhow::Result<()> {
    // In its one spelling, as `map` sends a name that is typed.
    let name = name.map(|name| cordelia_core::sync_name::tidy(&name));
    let needs_a_name = |with: &str| {
        anyhow::anyhow!(
            "cordelia sync carry {with} needs a name: cordelia sync carry <name> {with}"
        )
    };
    match (from, phrase) {
        (Some(_), true) => anyhow::bail!(
            "--from and --phrase are two different copies. Run each by itself. --from copies in \
             what a removed device wrote, from changes that this device was in. --phrase copies \
             in what your devices that are not removed wrote, from changes that this device \
             missed. Nothing was done."
        ),
        (Some(named), false) => {
            // Each `--from` names one key; one with nothing after it
            // names none.
            let named: Vec<String> = named
                .into_iter()
                .filter(|named| !named.trim().is_empty())
                .collect();
            match name {
                Some(name) => from_keys(config_path, &name, &named),
                None => names_of(config_path, &named),
            }
        }
        (None, true) => {
            let name = name.ok_or_else(|| needs_a_name("--phrase"))?;
            with_the_phrase(config_path, &name)
        }
        (None, false) => {
            refuse_another_version(config_path)?;
            of_the_keys_that_count(config_path, name)
        }
    }
}

/// `cordelia sync carry [<name>]`: with a name, that name; with none,
/// every name that this device holds.
fn of_the_keys_that_count(config_path: &str, name: Option<String>) -> anyhow::Result<()> {
    let names: Vec<String> = match name {
        Some(name) => vec![name],
        None => {
            let seen = look(config_path)?;
            let mut held: Vec<String> = list(&seen["names"], "sent")
                .chain(list(&seen["names"], "to_go"))
                .filter_map(|name| name.as_str().map(str::to_string))
                .collect();
            held.sort();
            held.dedup();
            if held.is_empty() {
                println!(
                    "This device has no name. Run cordelia sync carry <name> to copy one over by \
                     its name. Run cordelia devices to see the names that no device lists yet."
                );
                return Ok(());
            }
            held
        }
    };
    println!(
        "Cordelia now asks the relays for what your devices sent before each change of the last \
         90 days. It reads only the changes that this device was in. This takes up to {} for \
         each name...",
        minutes(CARRY_READ_MAX_SECS)
    );
    for name in names {
        let done = api_post_within(
            config_path,
            "/api/v1/carry",
            json!({ "name": name }),
            Some(CARRY_WAITS),
        )?;
        for line in carried_lines(&done).into_iter().chain(the_rest_says(&done)) {
            println!("{line}");
        }
    }
    Ok(())
}

/// What the node answered, or its refusal as this command's own error:
/// nothing was taken where it refused.
fn told(asked: anyhow::Result<Told>) -> anyhow::Result<Value> {
    match asked? {
        Told::Yes(answer) => Ok(answer),
        Told::No { message, .. } => anyhow::bail!("{message}\nNothing was copied in."),
    }
}

/// 32 bytes, from their hex.
fn bytes_of(hex_bytes: &str, what: &str) -> anyhow::Result<[u8; 32]> {
    carry::key_named(hex_bytes)
        .ok_or_else(|| anyhow::anyhow!("the node sent {what} that is not 32 bytes in hex"))
}

/// What is said of a removed device before anything of it is taken
/// (decision 2026-10-04 §7.3), and of several.
const MAY_HAVE_CHANGED: &str = "This is what that device wrote, as the relays have it now. If \
    someone else had that device, they may have changed it since. Say no unless you know that it \
    was not in someone else's hands.";
const MAY_HAVE_CHANGED_SEVERAL: &str = "This is what those devices wrote, as the relays have it \
    now. If someone else had one of them, they may have changed it since. Say no unless you know \
    that none was in someone else's hands.";

/// `cordelia sync carry <name> --from [<key>]...`: what the named removed
/// devices signed in the name's channel, in the generations that this
/// device left (decision 2026-10-04 §7.3). With no key, the removed keys
/// that signed there are listed, and nothing is taken.
fn from_keys(config_path: &str, name: &str, named: &[String]) -> anyhow::Result<()> {
    // With a key named it asks for the phrase: at a terminal, in a
    // guarded process, before anything is read.
    let at = match named.is_empty() {
        true => {
            refuse_another_version(config_path)?;
            None
        }
        false => {
            let at = Terminal::for_a_phrase()?;
            refuse_before_a_phrase(config_path)?;
            Some(at)
        }
    };
    let own = own_key(config_path)?;
    println!(
        "Cordelia now asks the relays for what they have of {} before each change of the last 90 \
         days. It reads only the changes that this device was in. This takes up to {}, and longer \
         where a relay has more...",
        file_shown(name),
        minutes(CARRY_READ_MAX_SECS)
    );
    let read = match read_from(config_path, at.as_ref(), Some(name), named)? {
        ReadFrom::Nothing(why) => {
            println!("{}: nothing can be read. {why}.", file_shown(name));
            return Ok(());
        }
        ReadFrom::Read(read) => read,
    };
    let found = found_in(config_path, read)?;
    names_this_device(&found, &own)?;
    for line in not_read_lines(&found) {
        println!("{line}");
    }
    for line in signed_lines(&found, name) {
        println!("{line}");
    }
    let Some(at) = at else {
        println!(
            "Nothing was copied in. To copy in what one of them wrote: cordelia sync carry {} \
             --from \"<its name, those fingerprint words, or its device ID>\"",
            file_shown(name)
        );
        return Ok(());
    };
    // Which slots are empty is judged only where the new channel was read
    // at one relay just before (§7.3): where it could not be, nothing is
    // asked, and nothing is taken.
    if let Some(says) = new_not_read_says(&found, name) {
        println!("{says}");
        return Ok(());
    }

    // What it found, before anything is asked (§7.3).
    let found = Found::of(&found)?;
    for line in found.lines(name) {
        println!("{line}");
    }
    if found.empty == 0 && (found.above.is_empty() || !found.has_folder) {
        println!("Nothing was copied in.");
        return Ok(());
    }
    println!(
        "\n{}",
        match found.keys.len() {
            1 => MAY_HAVE_CHANGED,
            _ => MAY_HAVE_CHANGED_SEVERAL,
        }
    );
    if found.empty > 0
        && !at.yes(&format!(
            "\nCopy in {} where the new channel has nothing?",
            counted(found.empty, "version")
        ))?
    {
        println!("{NOT_A_YES}");
        return Ok(());
    }
    // The second kind, only on a second yes, which names the files.
    let mut above: Vec<String> = Vec::new();
    if !found.above.is_empty() && found.has_folder {
        let files: Vec<String> = found.above.iter().map(|file| file_shown(file)).collect();
        let second = at.yes(&above_asks(&files))?;
        match second {
            true => above = found.above.clone(),
            false if found.empty == 0 => {
                println!("{NOT_A_YES}");
                return Ok(());
            }
            false => println!("Those stay where they are."),
        }
    }

    // The phrase signs what was shown, and is dropped before the node is
    // asked anything more.
    let allows = Allows::From {
        name: name.to_string(),
        keys: found.keys.iter().map(hex::encode).collect(),
        above,
    };
    let mut word = word_for(config_path, &at, &own, &found.under, &allows)?;
    loop {
        println!(
            "Cordelia asks the relays for the new channel once more, and copies in what it \
             showed you..."
        );
        let done = saying_who_is_waited_for(config_path, CARRY_READ_MAX_SECS, || {
            told(api_post_told(
                config_path,
                "/api/v1/carry/from",
                json!({ "word": word, "read": read }),
                Some(TAKE_WAITS),
            ))
        })?;
        if done["kept"] != true {
            for line in carried_lines(&done) {
                println!("{line}");
            }
            return Ok(());
        }
        // No relay was there: nothing was taken, and the node keeps what it
        // read (decision 2026-10-17 (recovery), rule 14.13).
        println!("{}", not_yet_says(name, &done));
        if !at.yes(TRY_AGAIN)? {
            println!("Nothing was copied in.");
            return Ok(());
        }
        // The word stands for ten minutes: one that would end meanwhile is
        // given again.
        let stands = word.until - chrono::Utc::now().timestamp();
        if stands < 2 * CARRY_READ_MAX_SECS as i64 {
            word = word_for(config_path, &at, &own, &found.under, &allows)?;
        }
    }
}

/// What is said where the new channel could be read at no relay after the
/// yes, so that nothing was taken.
fn not_yet_says(name: &str, done: &Value) -> String {
    let at: Vec<&str> = list(done, "new_not_at").filter_map(Value::as_str).collect();
    let at = match at.is_empty() {
        true => "No relay is connected.".to_string(),
        false => format!("It was not read to its end at {}.", at.join(", ")),
    };
    format!(
        "{}: nothing was copied in. Cordelia could not read the new channel at any relay. {at} \
         So it cannot tell where the new channel has nothing.",
        file_shown(name)
    )
}

/// What is asked then.
const TRY_AGAIN: &str = "\nCordelia keeps what it showed you for an hour. Try again when a relay \
                         can be reached?";

/// What came of the reading for `--from`: what the node names it by, or why
/// there is nothing to read.
enum ReadFrom {
    Read(u64),
    Nothing(String),
}

/// Have the node read `name` for `--from`, or the lists of names where it is
/// `None`, a reading at a time (decision 2026-10-17 (recovery), rule 14.13).
///
/// **It reads on by itself for as long as a relay sends as it should,** and
/// says after each reading how far each relay is. Where the relays that have
/// more send little, and after every few readings whatever they send, the
/// person says whether it goes on: a slow line is waited for as long as they
/// like, and neither a relay that sends a little at a time nor a device that
/// writes on holds anybody. With no terminal it stops there. What was read is
/// then what it goes on with.
fn read_from(
    config_path: &str,
    at: Option<&Terminal>,
    name: Option<&str>,
    named: &[String],
) -> anyhow::Result<ReadFrom> {
    let mut asks = json!({ "name": name, "from": named });
    let mut said_so = false;
    loop {
        let read = saying_who_is_waited_for(config_path, CARRY_READ_MAX_SECS, || {
            told(api_post_told(
                config_path,
                "/api/v1/carry/from/look",
                asks,
                Some(CARRY_WAITS),
            ))
        })?;
        if let Some(nothing) = read["nothing"].as_str() {
            return Ok(ReadFrom::Nothing(nothing.to_string()));
        }
        let id = read["read"].as_u64().unwrap_or(0);
        let more = list(&read, "relays").any(|relay| relay["more"] == true);
        if said_so || more {
            for line in read_so_far_lines(&read) {
                println!("{line}");
            }
        }
        let goes_on = match (read["goes_on"] == true, at) {
            (true, _) => {
                if !said_so {
                    println!("{READS_ON}");
                }
                said_so = true;
                true
            }
            (false, Some(at)) if read["may_go_on"] == true => {
                at.answer(&read_on_asks(&read))?.as_deref() == Some("yes")
            }
            _ => false,
        };
        if !goes_on {
            return Ok(ReadFrom::Read(id));
        }
        asks = json!({ "on": id });
    }
}

/// What is said where a relay has more than one reading takes.
const READS_ON: &str = "This is more than one read. Cordelia reads on from where it is. Press \
    Ctrl-C to stop. Then nothing is copied in.";

/// How far each relay is, a line each.
fn read_so_far_lines(read: &Value) -> Vec<String> {
    let line = |at: &Value| {
        let relay = text(at, "relay");
        let bytes = |field: &str| at[field].as_u64().unwrap_or(0);
        match (at["more"] == true, bytes("sent")) {
            (false, _) => format!(
                "  {relay}: Cordelia read all that it has, {}.",
                amount(bytes("bytes"))
            ),
            (true, 0) => format!("  {relay}: it sent nothing in this read."),
            (true, _) => format!("  {relay}: {} so far.", amount(bytes("bytes"))),
        }
    };
    list(read, "relays").map(line).collect()
}

/// What is asked before Cordelia reads on where the relays that have more
/// send little, or have sent for some time.
fn read_on_asks(read: &Value) -> String {
    let more: Vec<&str> = list(read, "relays")
        .filter(|at| at["more"] == true && at["sent"].as_u64().unwrap_or(0) > 0)
        .map(|at| text(at, "relay"))
        .collect();
    format!(
        "\n{} still {} more. Cordelia can read on there for up to {}. Or it can go on with what \
         it read so far.\nType yes to read on, or anything else to go on without the rest: ",
        more.join(", "),
        match more.len() {
            1 => "has",
            _ => "have",
        },
        minutes(CARRY_READ_MAX_SECS)
    )
}

/// What the node finds in the reading named `read`, with nothing more read.
fn found_in(config_path: &str, read: u64) -> anyhow::Result<Value> {
    told(api_post_told(
        config_path,
        "/api/v1/carry/from/look",
        json!({ "found": read }),
        Some(TAKE_WAITS),
    ))
}

/// `cordelia sync carry --from [<key>]...`, with no name (decision 2026-10-17
/// (recovery), rule 14.13): the names that each removed device named listed,
/// in the generations that this device left, or that each removed device
/// did where none is named. It asks for no phrase, and nothing is taken.
fn names_of(config_path: &str, named: &[String]) -> anyhow::Result<()> {
    refuse_another_version(config_path)?;
    let own = own_key(config_path)?;
    println!(
        "Cordelia now asks the relays for the names that your removed devices listed. It reads \
         only the changes of the last 90 days that this device was in. This takes up to {}, and \
         longer where a relay has more...",
        minutes(CARRY_READ_MAX_SECS)
    );
    let at = Terminal::at().ok();
    let read = match read_from(config_path, at.as_ref(), None, named)? {
        ReadFrom::Nothing(why) => {
            println!("No name can be read. {why}.");
            return Ok(());
        }
        ReadFrom::Read(read) => read,
    };
    let found = found_in(config_path, read)?;
    names_this_device(&found, &own)?;
    for line in names_lines(&found) {
        println!("{line}");
    }
    Ok(())
}

/// The names that the node found that each removed device listed, in lines.
/// **Every one of them is said, a line each:** first those that this device
/// does not have. One that it lists too is not said to be whole: a copy that
/// was cut off lists every name before it brings anything in. And for each
/// device the command that copies in what it
/// wrote under one.
fn names_lines(found: &Value) -> Vec<String> {
    let names = |of: &Value, field: &str| -> Vec<String> {
        let names = list(of, field).filter_map(Value::as_str);
        names.map(name_written).collect()
    };
    let mut lines = Vec::new();
    for device in list(found, "devices") {
        let Some(key) = carry::key_named(text(device, "key")) else {
            continue;
        };
        let who = words_then(&carry::naming_words(&key), text(device, "label"));
        let (not_here, here) = (names(device, "not_here"), names(device, "here"));
        let secrets = device["secrets"].as_u64().unwrap_or(0) as usize;
        if secrets > 0 {
            lines.push(format!(
                "\n{who} set the {} of {}. To copy in what you do not have, run this with the \
                 recovery phrase:\n  cordelia sync carry {SECRETS_CHANNEL_NAME} {}",
                match secrets {
                    1 => "name",
                    _ => "names",
                },
                counted(secrets, "secret"),
                from_written(device)
            ));
        }
        if not_here.is_empty() && here.is_empty() && secrets > 0 {
            continue;
        }
        if not_here.is_empty() && here.is_empty() {
            lines.push(format!("\n{who} listed no name in what Cordelia read."));
            continue;
        }
        if !not_here.is_empty() {
            lines.push(format!(
                "\n{who} listed {} that this device does not have:",
                counted(not_here.len(), "name")
            ));
            lines.extend(not_here.iter().map(|name| format!("  {name}")));
        }
        if !here.is_empty() {
            lines.push(format!(
                "\n{who} listed {} that this device lists too. Some of {} files can still be \
                 missing:",
                counted(here.len(), "name"),
                match here.len() {
                    1 => "its",
                    _ => "their",
                }
            ));
            lines.extend(here.iter().map(|name| format!("  {name}")));
        }
        lines.push(format!(
            "To copy in what it wrote under a name, run this with the recovery phrase:\n  \
             cordelia sync carry <name> {}",
            from_written(device)
        ));
    }
    if lines.is_empty() {
        lines.push("No removed device listed a name in what Cordelia read.".into());
    }
    lines.extend(not_read_lines(found));
    lines
}

/// A name as it is typed after a command: whole, since a name that is cut
/// names nothing. `~`, which a shell reads as a folder, is in quotes.
pub(crate) fn name_written(name: &str) -> String {
    match name {
        "~" => "\"~\"".to_string(),
        name => crate::history_cmd::printable(name),
    }
}

/// How `--from` names the removed key that `one` says: by its first six
/// words, and by the key written whole where the node says that those words
/// name another removed key too (decision 2026-10-04 §7.3).
pub(crate) fn from_written(one: &Value) -> String {
    let Some(key) = carry::key_named(text(one, "key")) else {
        return "--from <device>".to_string();
    };
    match one["by_words"] == false {
        true => format!("--from {}", key_written(&key)),
        false => format!("--from \"{}\"", carry::naming_words(&key)),
    }
}

/// A number of bytes, in MiB, to one place after the point.
pub(crate) fn mib(bytes: u64) -> String {
    format!("{:.1}", bytes as f64 / (1024.0 * 1024.0))
}

/// A number of bytes, as a person reads one: in MiB, or in KB where it comes
/// to less than one.
fn amount(bytes: u64) -> String {
    match bytes < 1024 * 1024 {
        true => format!("{} KB", bytes.div_ceil(1024)),
        false => format!("{} MiB", mib(bytes)),
    }
}

/// What the second yes of `--from` asks (decision 2026-10-04 §7.3): to
/// bring in the versions that stand above one that the new channel
/// holds, each named by its file. **It says what becomes of the text that
/// each replaces:** it is kept beside its file as a conflict copy, on
/// each device that holds the file. The status shows a conflict for as
/// long as that copy is in the folder: merging alone does not clear it,
/// and deleting the copy does.
fn above_asks(files: &[String]) -> String {
    format!(
        "\nAlso copy in {} newer than {} in the new channel?\n  {}\nThe text that each \
         replaces stays as a conflict copy beside its file, on each device with that file.\nThe \
         status shows a conflict until you delete that copy. First, merge what you want from it \
         into the file.",
        counted(files.len(), "version"),
        match files.len() {
            1 => "the version",
            _ => "the versions",
        },
        files.join("\n  ")
    )
}

/// Ask for the recovery phrase, and give its word for `allows` on this
/// device, under the change entry named `under`. The phrase is in this
/// function and nowhere else: it signs the word, and is dropped, and
/// overwritten, as this returns.
///
/// A phrase that is one, and not the one that this device follows, gives
/// no word: the node says which phrase the device follows by the first
/// words of its key's fingerprint, and the words of the phrase that was
/// typed are set beside them here.
fn word_for(
    config_path: &str,
    at: &Terminal,
    own: &[u8; 32],
    under: &[u8; 32],
    allows: &Allows,
) -> anyhow::Result<Word> {
    let phrase = typed_phrase(at)?;
    let follows = look(config_path)?;
    if text(&follows, "phrase_words") != fingerprint::shown(&phrase.public_key()?) {
        anyhow::bail!(
            "that is a recovery phrase, but not the one that this device is under. Nothing was \
             copied in."
        );
    }
    let now = chrono::Utc::now().timestamp();
    Ok(Word::give(&phrase, own, under, allows.says()?, now)?)
}

/// What `--from` says where the new channel could not be fetched whole
/// before anything was judged (decision 2026-10-04 §7.3): which of its
/// slots hold nothing is not known, so nothing is taken. `None` where it
/// was read.
fn new_not_read_says(found: &Value, name: &str) -> Option<String> {
    if found["new_read"] != false {
        return None;
    }
    Some(format!(
        "Cordelia could not read the new channel of {} to its end at any relay. Cordelia cannot \
         tell where the new channel has nothing, so nothing is copied in. Run this again when a \
         relay can be read.",
        file_shown(name)
    ))
}

/// What `--from` found, read from the node's answer. The keys are read
/// from their bytes, and their words are worked out here.
struct Found {
    /// The keys that were named.
    keys: Vec<[u8; 32]>,
    /// The label that this device knew each by.
    labels: Vec<String>,
    /// What the change entry that the device keeps is named by.
    under: [u8; 32],
    /// How many versions would go into slots where the new channel holds
    /// nothing.
    empty: usize,
    /// The files of which a version stands above one that the new
    /// channel holds.
    above: Vec<String>,
    /// How many deletes of theirs there are, which are never taken.
    deletes: usize,
    /// How many the cut leaves out: another removed key wrote them, or
    /// what they were written over (decision 2026-10-24 (removal), rule 7).
    cut: usize,
    /// How many the new channel holds already, or holds a higher
    /// revision of.
    held: usize,
    higher: usize,
    ties: Vec<String>,
    /// Whether a folder of this device's is mapped to the name.
    has_folder: bool,
}

impl Found {
    fn of(found: &Value) -> anyhow::Result<Self> {
        let mut keys = Vec::new();
        let mut labels = Vec::new();
        for key in list(found, "keys") {
            keys.push(bytes_of(text(key, "key"), "a device ID")?);
            labels.push(text(key, "label").to_string());
        }
        let number = |field: &str| found[field].as_u64().unwrap_or(0) as usize;
        let files = |field: &str| -> Vec<String> {
            list(found, field)
                .filter_map(|file| file.as_str().map(str::to_string))
                .collect()
        };
        Ok(Self {
            keys,
            labels,
            under: bytes_of(text(found, "under"), "the ID of the change")?,
            empty: number("empty"),
            above: files("above"),
            deletes: number("deletes"),
            cut: number("cut"),
            held: number("held"),
            higher: number("higher"),
            ties: files("ties"),
            has_folder: found["has_folder"] == true,
        })
    }

    /// What was found, in lines (decision 2026-10-04 §7.3): the keys; how
    /// many versions would go into slots where the new channel holds
    /// none; which stand above a version that the new channel holds; and
    /// that a device in someone else's hands may have written any of
    /// them since.
    fn lines(&self, name: &str) -> Vec<String> {
        let name = file_shown(name);
        let mut lines = vec![match self.keys.len() {
            1 => format!("\nWhat this removed device wrote in {name}:"),
            _ => format!(
                "\nWhat these removed devices wrote in {name} (the newest version of each file):"
            ),
        }];
        for (key, label) in self.keys.iter().zip(&self.labels) {
            lines.push(format!(
                "  {}",
                words_then(&carry::naming_words(key), label)
            ));
        }
        lines.push(format!(
            "  {} can go where the new channel has nothing.",
            counted(self.empty, "version")
        ));
        if !self.above.is_empty() {
            let is_of_secrets = name == SECRETS_CHANNEL_NAME;
            let files: Vec<String> = self
                .above
                .iter()
                .map(|file| in_a_list(&name, file))
                .collect();
            lines.push(format!(
                "  {} newer than the version in the new channel: {}.",
                match files.len() {
                    1 => "1 version is".to_string(),
                    n => format!("{n} versions are"),
                },
                files.join(", ")
            ));
            lines.push(match self.has_folder {
                // No folder can have these.
                _ if is_of_secrets => format!("    {}", SET_IT_AGAIN[files.len().min(2) - 1]),
                true => "    Those come in only after a second yes, which names them.".to_string(),
                false => format!(
                    "    Those are not copied in. No folder of this device is mapped to {name}, \
                     so the text that each replaces would be lost. First, map a folder to it \
                     with cordelia sync map."
                ),
            });
        }
        if self.deletes > 0 {
            lines.push(format!(
                "  {} not copied in. Cordelia never copies in a delete from a removed device.",
                match self.deletes {
                    1 => "1 delete is".to_string(),
                    n => format!("{n} deletes are"),
                }
            ));
        }
        if self.cut > 0 {
            lines.push(format!(
                "  {} out. Another removed device wrote {}, or what {} written over. Name that \
                 device too to copy {} in. For the index, or a file with many versions, name \
                 every removed device that wrote there.",
                match self.cut {
                    1 => "1 version is left".to_string(),
                    n => format!("{n} versions are left"),
                },
                match self.cut {
                    1 => "it",
                    _ => "them",
                },
                match self.cut {
                    1 => "it was",
                    _ => "they were",
                },
                match self.cut {
                    1 => "it",
                    _ => "them",
                },
            ));
        }
        let there = self.held + self.higher + self.ties.len();
        if there > 0 {
            lines.push(format!(
                "  {} not needed. The new channel has {}, or a newer version.",
                match there {
                    1 => "1 version is".to_string(),
                    n => format!("{n} versions are"),
                },
                match there {
                    1 => "it",
                    _ => "them",
                }
            ));
        }
        lines.push(
            "  If someone else had a device, they may have written any of these after you \
             removed it. A relay keeps what a device last sent it."
                .to_string(),
        );
        lines
    }
}

/// What a person does to have a secret of which a newer value is not copied in, and several. It
/// stands in no folder, so nothing can be mapped for it.
const SET_IT_AGAIN: [&str; 2] = [
    "To have it, set it again.",
    "To have one of them, set it again.",
];

/// A file of `name` as a list shows it, and a secret that Cordelia keeps itself by its own name.
fn in_a_list(name: &str, file: &str) -> String {
    let of_a_secret = file.strip_prefix(SECRET_VALUE_PREFIX);
    file_shown(
        of_a_secret
            .filter(|_| name == SECRETS_CHANNEL_NAME)
            .unwrap_or(file),
    )
}

/// Each removed key that signed in the generations that were read, with
/// how much, in lines (decision 2026-10-04 §7.3). The words that name a
/// key are worked out here, from the key.
fn signed_lines(found: &Value, name: &str) -> Vec<String> {
    let name = file_shown(name);
    let mut lines = Vec::new();
    for signed in list(found, "signed") {
        let Some(key) = carry::key_named(text(signed, "key")) else {
            continue;
        };
        let entries = signed["entries"].as_u64().unwrap_or(0) as usize;
        let mut line = format!(
            "  {}: {}",
            words_then(&carry::naming_words(&key), text(signed, "label")),
            counted(entries, "entry").replace("entrys", "entries")
        );
        // What the new channel holds already, all of it, is said to be
        // so: nothing of that key's is missing.
        if signed["brought_back"] == true {
            line.push_str(", already copied back");
        }
        // Where the node says that those words name another removed key
        // too, the key is given written whole: that names it alone.
        if signed["by_words"] == false {
            line.push_str(&format!(
                ". Those words name another removed device here too. Name this one by its \
                 device ID, {}",
                key_written(&key)
            ));
        }
        lines.push(line);
    }
    // What was left out because this device saw those files deleted: a
    // removed device can have written them, so it is not said that none
    // did.
    let swept = swept_line(found);
    match (lines.is_empty(), swept) {
        (true, None) => vec![format!(
            "No removed device wrote anything in {name} that the relays have and this device can \
             read."
        )],
        (true, Some(swept)) => vec![swept.trim_start().to_string()],
        (false, swept) => {
            let says = format!(
                "Removed devices that wrote in {name}, as this device can read it, each by its \
                 first six fingerprint words:"
            );
            lines.insert(0, says);
            lines.extend(swept);
            lines
        }
    }
}

/// A key written whole, as `--from` takes one (decision 2026-10-04 §7.3).
pub(crate) fn key_written(key: &[u8; 32]) -> String {
    cordelia_crypto::bech32::encode_public_key(key).unwrap_or_else(|_| hex::encode(key))
}

/// What could not be read, by generation and relay, in lines; and each
/// relay that did not hand the new channel, by which what is brought in is
/// not judged (decision 2026-10-17 (recovery), rule 14.4). Last, how a
/// relay that fell short is taken out, where it stays so
/// ([`taken_out_says`]).
fn not_read_lines(done: &Value) -> Vec<String> {
    let mut lines = Vec::new();
    let mut relays: BTreeSet<String> = BTreeSet::new();
    for generation in list(done, "generations") {
        let of_it = list(generation, "relays").map(|relay| text(relay, "relay").to_string());
        relays.extend(of_it);
    }
    lines.extend(generations_not_read(list(done, "generations")));
    let names = |field: &str| -> Vec<String> {
        let names = list(done, field).filter_map(Value::as_str);
        names.map(str::to_string).collect()
    };
    let new_not_at = names("new_not_at");
    let judged = done["nothing"].is_null() && done["new_read"] != false;
    if !new_not_at.is_empty() && judged {
        lines.push(format!(
            "  Cordelia could not read the new channel to its end at {}. It goes by the other \
             relays. A newer version is possibly there.",
            new_not_at.join(", ")
        ));
    }
    let mut short: BTreeSet<String> = names("short").into_iter().collect();
    short.extend(new_not_at);
    relays.extend(short.iter().cloned());
    relays.extend(sessions_named(done));
    let short: Vec<String> = short.into_iter().collect();
    lines.extend(taken_out_says(&short, relays.len()).map(|says| format!("  {says}")));
    lines
}

/// What could not be read of each of `generations`, at which relay, in lines.
/// **Where a part was read, how much is said, and not to run this again:**
/// that would stop at the same place.
fn generations_not_read<'a>(generations: impl Iterator<Item = &'a Value>) -> Vec<String> {
    let mut lines = Vec::new();
    for generation in generations {
        let change = generation["number"].as_u64().unwrap_or(0);
        for relay in list(generation, "relays") {
            match text(relay, "read") {
                "whole" | carrying::NOT_HELD => {}
                "part" => lines.push(format!(
                    "  Cordelia read only a part of change {change} at {}, {}.",
                    text(relay, "relay"),
                    amount(bytes_handed(relay))
                )),
                read => lines.push(format!(
                    "  Could not read all of change {change} at {} ({}). Run this again when it can \
                     be read.",
                    text(relay, "relay"),
                    // The relay may have chosen words in the reason: it is
                    // one line all the same (decision 2026-10-04 §16).
                    crate::history_cmd::printable(read)
                )),
            }
        }
        if list(generation, "relays").next().is_none() {
            lines.push(format!(
                "  Could not read change {change}, because Cordelia reached no relay. Run this \
                 again when it can reach one."
            ));
        }
    }
    lines
}

/// Whether a relay handed only a part of the generation that `generation`
/// says.
fn read_in_part(generation: &Value) -> bool {
    list(generation, "relays").any(|relay| text(relay, "read") == "part")
}

/// What a carry of what devices that count wrote adds where it read only a
/// part (decision 2026-10-17 (recovery), section 11): how the rest comes in.
pub(crate) fn the_rest_says(done: &Value) -> Option<String> {
    let in_part = list(done, "generations").any(read_in_part);
    in_part.then(|| {
        "  What a device wrote after that comes in when it is on again. If it is gone, remove it, \
         then use `--from`."
            .to_string()
    })
}

/// Each relay that this device is set up with, by its name, where the node
/// says the sessions of them all.
fn sessions_named(answer: &Value) -> Vec<String> {
    let relays = list(answer, "sessions").map(|at| text(at, "relay").to_string());
    relays.collect()
}

/// What `cordelia sync carry <name> --phrase` says before it asks its
/// yes (decision 2026-10-04 §7.3): which generations it reads, and what
/// it takes from them. **A device never held a generation's secret where
/// it was off through two changes or more, or was added after a change.**
/// One that was off through a single change held the secret before it,
/// and takes the one after it: a change entry gives a device the new
/// secret alone, and the earlier ones are in the part for the phrase.
fn with_the_phrase_says(shown: &str) -> String {
    format!(
        "With the recovery phrase, this reads what the relays have of {shown} from changes that \
         this device missed. A device misses a change when it was off through two changes or \
         more, or was added after it. From those changes, this copies in what your devices that \
         are not removed wrote. cordelia sync carry {shown} does the same for the changes that \
         this device was in. Do each within 90 days of the change. As a rule, the relays have \
         dropped it after that. This copies what your own devices wrote, as the relays have it \
         now."
    )
}

/// `cordelia sync carry <name> --phrase`: what your devices that count
/// signed in the name's channel, in the generations whose secret this
/// device never held (decision 2026-10-04 §7.3). The part of the change
/// entry that is for the phrase holds those secrets: it is opened here,
/// the channels are read through the node with proofs made here, and
/// the node is handed the versions, and no secret.
fn with_the_phrase(config_path: &str, name: &str) -> anyhow::Result<()> {
    let at = Terminal::for_a_phrase()?;
    refuse_before_a_phrase(config_path)?;
    let own = own_key(config_path)?;
    let shown = file_shown(name);
    println!("{}", with_the_phrase_says(&shown));
    if !at.yes(&format!(
        "\nRead those changes of {shown}, and copy in what the new channel does not have?"
    ))? {
        println!("{NOT_A_YES}");
        return Ok(());
    }
    println!("First, Cordelia fetches what the relays have of the new channel...");
    let handed = told(api_post_told(
        config_path,
        "/api/v1/carry/phrase/look",
        json!({ "name": name }),
        Some(CARRY_WAITS),
    ))?;
    names_this_device(&handed, &own)?;
    // What the word is given under is worked out here, from the entry.
    let entry = entry_of(text(&handed, "entry"))?;
    let under = entry.id();
    let held: Vec<[u8; 32]> = list(&handed, "held")
        .filter_map(|channel| carry::key_named(channel.as_str()?))
        .collect();
    let counts: Vec<[u8; 32]> = list(&handed, "counts")
        .filter_map(|key| carry::key_named(key.as_str()?))
        .collect();
    for line in not_read_lines(&handed) {
        println!("{line}");
    }
    let mut sessions = sessions_of(&handed);
    if sessions.is_empty() {
        anyhow::bail!("No relay is connected, so nothing can be read. Nothing was copied in.");
    }

    // The key of this run, which the word names: each batch that is
    // handed under the word is signed by it. It is made here, and
    // overwritten when it is dropped.
    let run = NodeIdentity::generate()?;

    // The phrase opens the secrets, signs its word, and is dropped
    // before anything is read at a relay.
    let (word, generations) = {
        let phrase = typed_phrase(&at)?;
        let (statement, for_phrase) = match read_with(&phrase, &entry) {
            Ok(read) => read,
            Err(PersonError::Statement(StatementError::AnotherPhrase))
            | Err(PersonError::ChangeEntry(_)) => anyhow::bail!(
                "that is a recovery phrase, but not the one that this device is under. Nothing \
                 was copied in."
            ),
            Err(e) => anyhow::bail!("{e}. Nothing was copied in."),
        };
        let allows = Allows::Handed {
            name: name.to_string(),
            run: hex::encode(run.public_key()),
        };
        let now = chrono::Utc::now().timestamp();
        let word = Word::give(&phrase, &own, &under, allows.says()?, now)?;
        // The secret of the name's channel in each generation that the
        // entry gives the phrase, the newest first. Each person secret
        // is read where it lies, in the part that the phrase opened,
        // and is overwritten with that part: no copy of it is made. The
        // list has its size from the start, so that it never moves what
        // it holds as it grows.
        let mut generations: Vec<(u64, Zeroizing<[u8; 32]>)> =
            Vec::with_capacity(1 + for_phrase.earlier.len());
        let its_own = (statement.statement.number, &for_phrase.secret);
        let earlier = for_phrase.earlier.iter().map(|e| (e.number, &e.secret));
        for (number, secret) in std::iter::once(its_own).chain(earlier) {
            generations.push((number, Zeroizing::new(derive::own_secret(secret, name)?)));
        }
        (word, generations)
    };

    let mut versions = Vec::new();
    let mut by_other_keys = 0;
    let mut read_any = false;
    let mut in_part = false;
    for (number, secret) in &generations {
        let channel = derive::channel_id(secret)?;
        if held.contains(&channel) {
            // The node holds this generation's secret: the plain command
            // reads it.
            continue;
        }
        read_any = true;
        let (entries, relays) = read_with_secret(
            config_path,
            secret,
            &mut sessions,
            &own,
            CARRY_READ_MAX_SECS,
        )?;
        let relays = [json!({ "number": number, "relays": relays })];
        in_part |= relays.iter().any(read_in_part);
        for line in generations_not_read(relays.iter()) {
            println!("{line}");
        }
        let was = carry::read(&entries, secret, *number, |key| counts.contains(key))?;
        by_other_keys += was.signed_by(|key| !counts.contains(key));
        versions.extend(was.versions);
    }
    drop(generations);
    if !read_any {
        println!(
            "{shown}: this device already has the secret of each of those changes. Run \
             cordelia sync carry {shown} to read them."
        );
        return Ok(());
    }

    // The newest version of each file, handed to the node in the clear,
    // a batch at a time.
    let newest: Vec<Handed> = carry::newest(versions)
        .iter()
        .filter_map(|version| Handed::of(version, &own))
        .collect();
    let mut total = json!({
        "name": name, "generations": [], "carried": 0, "held": 0, "higher": 0,
        "ties": [], "above": [], "deletes": 0, "by_other_keys": by_other_keys, "nothing": null,
    });
    for (number, batch) in batches(&newest, CARRY_HANDED_MAX_BYTES).iter().enumerate() {
        let signature = run.sign(&carry::batch_signed(number as u64, batch)?);
        let done = told(api_post_told(
            config_path,
            "/api/v1/carry/handed",
            json!({
                "word": word,
                "number": number,
                "signature": hex::encode(signature),
                "versions": batch,
            }),
            Some(CARRY_WAITS),
        ))?;
        add_to(&mut total, &done);
    }
    // The last batch is handed: the key of the run is overwritten.
    drop(run);
    for line in carried_lines(&total) {
        println!("{line}");
    }
    if in_part {
        println!("{THE_REST_WITH_THE_PHRASE}");
    }
    Ok(())
}

/// What is said where `--phrase` read a part: running it again stops at the
/// same place. This device never held the secret of that change, so only one
/// that did reads on there.
const THE_REST_WITH_THE_PHRASE: &str = "  What a device wrote after that comes in when it is on \
    again. If it is gone, remove it, then use `--from` on a device that was in that change.";

/// Each relay that is connected, by its name, with the value of the
/// session of its connection: what a proof for that connection is made
/// over.
pub(crate) type Sessions = Vec<(String, [u8; 32])>;

/// The sessions that an answer of the node's lists: each relay that has
/// a connection, with its session.
pub(crate) fn sessions_of(answer: &Value) -> Sessions {
    list(answer, "sessions")
        .filter_map(|at| {
            let session = carry::key_named(at["session"].as_str()?)?;
            Some((text(at, "relay").to_string(), session))
        })
        .collect()
}

/// The sessions, as the node says them now.
pub(crate) fn sessions_now(config_path: &str) -> anyhow::Result<Sessions> {
    let answer = told(api_post_told(
        config_path,
        "/api/v1/carry/sessions",
        json!({}),
        Some(Duration::from_secs(60)),
    ))?;
    Ok(sessions_of(&answer))
}

/// A proof of the key of the channel whose secret is `secret`, for each
/// connection in `sessions`, as the node is handed them: each with the
/// relay's name and with the session that it was made over.
pub(crate) fn proofs_for(
    secret: &[u8; 32],
    sessions: &Sessions,
    own: &[u8; 32],
) -> anyhow::Result<Vec<Value>> {
    let mut proofs = Vec::new();
    for (relay, session) in sessions {
        let proof = proof::make(secret, session, own)?;
        proofs.push(json!({
            "relay": relay,
            "session": hex::encode(session),
            "proof": hex::encode(proof),
        }));
    }
    Ok(proofs)
}

/// How often a command that waits for the node to read says which relay it
/// waits for (decision 2026-10-17 (recovery), rule 14.8).
const WAITS_SAID_EVERY: Duration = Duration::from_secs(10);

/// Do `work`, which has the node read at the relays for `secs` at most,
/// and say every WAITS_SAID_EVERY meanwhile which relay it waits for
/// ([`waits_says`]), in a thread beside it. Nothing more is said once the
/// work is done.
pub(crate) fn saying_who_is_waited_for<T>(
    config_path: &str,
    secs: u64,
    work: impl FnOnce() -> T,
) -> T {
    use std::sync::mpsc::{RecvTimeoutError, TryRecvError};
    let (working, done) = std::sync::mpsc::channel::<()>();
    std::thread::scope(|threads| {
        threads.spawn(move || {
            let began = Instant::now();
            while done.recv_timeout(WAITS_SAID_EVERY) == Err(RecvTimeoutError::Timeout) {
                let asked = api_post_told(
                    config_path,
                    "/api/v1/recover/progress",
                    json!({}),
                    Some(Duration::from_secs(3)),
                );
                let Ok(Told::Yes(at)) = asked else { continue };
                let line = waits_says(&at["reading"], began.elapsed().as_secs(), secs);
                if done.try_recv() == Err(TryRecvError::Empty)
                    && let Some(line) = line
                {
                    println!("{line}");
                }
            }
        });
        let out = work();
        drop(working);
        out
    })
}

/// What a command says while the node reads (decision 2026-10-17
/// (recovery), rule 14.8): each relay that has not sent everything yet,
/// with how much it has sent, of how many of the channels all of it, and
/// whether it is not reached now, `so_far` seconds after the read began, and
/// how long it waits at most.
/// `None` where nothing is read now.
fn waits_says(reading: &Value, so_far: u64, at_most: u64) -> Option<String> {
    let all: Vec<&Value> = reading.as_array()?.iter().collect();
    let number = |at: &Value, field: &str| at[field].as_u64().unwrap_or(0);
    let (sent, waits): (Vec<&Value>, Vec<&Value>) = all
        .into_iter()
        .partition(|at| number(at, "done") >= number(at, "of"));
    if waits.is_empty() {
        return None;
    }
    let named = |at: &&Value| {
        let mut so_far = Vec::new();
        // Before its first page has come nothing is said of how much it
        // sent: a slow relay can be sending it.
        if number(at, "bytes") > 0 {
            so_far.push(format!("{} sent", amount(number(at, "bytes"))));
        }
        if number(at, "of") > 1 {
            let (done, of) = (number(at, "done"), number(at, "of"));
            so_far.push(format!("{done} of {of} read"));
        }
        // One that is slow and one that is gone read the same otherwise.
        if at["away"] == true {
            so_far.push("not reached now".into());
        }
        let relay = text(at, "relay");
        match so_far.is_empty() {
            true => relay.to_string(),
            false => format!("{relay} ({})", so_far.join(", ")),
        }
    };
    let waits: Vec<String> = waits.iter().map(named).collect();
    let sent: Vec<&str> = sent.iter().map(|at| text(at, "relay")).collect();
    let done = match sent.is_empty() {
        true => String::new(),
        false => format!(" Cordelia is done at {}.", sent.join(", ")),
    };
    Some(format!(
        "  Cordelia waits for {}: {so_far} seconds so far, {at_most} at most.{done}",
        waits.join(", ")
    ))
}

/// How each of `relays`, which did not answer or sent too little, is left
/// out where it stays so (decision 2026-10-17 (recovery), rule 14.8). `of`
/// is how many relays this machine is set up with: **where those are all of
/// them nothing is said,** since what there is to read is there.
pub(crate) fn taken_out_says(relays: &[String], of: usize) -> Option<String> {
    let (relays, stays, it) = match relays {
        [] => return None,
        all if all.len() >= of => return None,
        [one] => (one.clone(), "stays", "it"),
        all => (all.join(", "), "stay", "them"),
    };
    Some(format!(
        "{relays} did not answer, or sent too little. If {relays} {stays} so, take {it} out of \
         `[[network.bootnodes]]` in the configuration of this machine. Then restart the node."
    ))
}

/// Read the channel whose secret is `secret` at each relay, through the
/// node, for `secs` at most, with proofs that are made here over each
/// connection's session (decision 2026-10-04 §16). **Where the node says
/// that a relay's connection has changed since the sessions were said,
/// they are asked for again, and the proofs are made again:** `sessions`
/// is then what the node says now. Returns the entries, and what is said
/// of each relay. The secret is held here for as long as this takes, and
/// no longer than whoever asks holds it.
pub(crate) fn read_with_secret(
    config_path: &str,
    secret: &[u8; 32],
    sessions: &mut Sessions,
    own: &[u8; 32],
    secs: u64,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    let read = read_with_secrets(config_path, &[secret], sessions, own, None, secs);
    read.map(|(entries, said)| (entries, said.into_iter().next().unwrap_or_default()))
}

/// [`read_with_secret`], of the channels of several secrets, which the
/// node reads in turns (decision 2026-10-17 (recovery), rule 14.2), all of
/// them within `secs`; and at the relays named in `asked` alone, where it
/// names any. Returns the entries of them all, and what is said of each
/// relay for each channel, in their order. What is read again where a
/// connection changed takes its time from the same `secs`.
pub(crate) fn read_with_secrets(
    config_path: &str,
    secrets: &[&[u8; 32]],
    sessions: &mut Sessions,
    own: &[u8; 32],
    asked: Option<&[String]>,
    secs: u64,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Vec<Value>>)> {
    let began = Instant::now();
    let is_asked = |relay: &str| asked.is_none_or(|asked| asked.iter().any(|a| a == relay));
    each_read_again_where_changed(
        sessions,
        secrets.len(),
        |sessions, which, again_at| {
            let is_asked = |relay: &str| {
                is_asked(relay) && again_at.is_none_or(|at| at.iter().any(|a| a == relay))
            };
            let mut at = sessions.clone();
            at.retain(|(relay, _)| is_asked(relay));
            let asks: anyhow::Result<Vec<Value>> = which
                .iter()
                .map(|n| channel_asked(secrets[*n], &at, own, &[]))
                .collect();
            let left = secs.saturating_sub(began.elapsed().as_secs());
            let (entries, mut said) = read_through_the_node(config_path, &asks?, left)?;
            for relays in &mut said {
                relays.retain(|said| is_asked(text(said, "relay")));
            }
            Ok((entries, said))
        },
        || sessions_now(config_path),
    )
}

/// What the node is asked to read of the channel whose secret is
/// `secret`: its ID, a proof for each connection in `sessions`, and the
/// places of `from`.
fn channel_asked(
    secret: &[u8; 32],
    sessions: &Sessions,
    own: &[u8; 32],
    from: &[Value],
) -> anyhow::Result<Value> {
    Ok(json!({
        "channel": hex::encode(derive::channel_id(secret)?),
        "proofs": proofs_for(secret, sessions, own)?,
        "from": from,
    }))
}

/// One round of a read on (decision 2026-10-17 §3.2): [`read_with_secret`],
/// at the relays named in `asked` alone where it names any, and at each
/// relay that `from` gives a place for, on from that place, read once.
/// What is said of each relay read there, whole or in part, carries the
/// place it reached: its `mark` and `place`, as `from` is given them
/// ([`read_through_the_node`]). Where a connection changed, the relay is
/// not read again here ([`one_reading`]): the read on reads it again.
pub(crate) fn read_round(
    config_path: &str,
    secret: &[u8; 32],
    sessions: &mut Sessions,
    own: &[u8; 32],
    asked: Option<&[String]>,
    from: &[Value],
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    one_reading(
        sessions,
        asked,
        from,
        |sessions, from| {
            let ask = channel_asked(secret, sessions, own, from)?;
            let read = read_through_the_node(config_path, &[ask], CARRY_READ_MAX_SECS)?;
            Ok((read.0, read.1.into_iter().next().unwrap_or_default()))
        },
        || sessions_now(config_path),
    )
}

/// One reading of a round of a read on, with what reads and what asks for
/// the sessions given (decision 2026-10-17 §3.2): `read` reads the channel
/// with proofs over the sessions it is handed, from the places it is
/// handed; `ask` gives the sessions as the node says them now.
///
/// The relays named in `asked` (every relay where it names none) are read
/// once, each from its place in `from` ([`at_those_alone`]). **No relay is
/// read again here:** where the node says of one that its connection
/// changed, the sessions are asked for again, so that the next reading
/// makes its proofs over the connection there is then. The read on asks
/// that relay again, as one of its own readings: alone, within the first
/// round, and in the next round after that. So a relay whose connection
/// keeps changing costs no other relay a reading.
pub(crate) fn one_reading(
    sessions: &mut Sessions,
    asked: Option<&[String]>,
    from: &[Value],
    read: impl FnOnce(&Sessions, &[Value]) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)>,
    ask: impl FnOnce() -> anyhow::Result<Sessions>,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    let (entries, relays) = at_those_alone(asked, sessions, |of_those| read(of_those, from))?;
    if relays.iter().any(connection_changed) {
        *sessions = ask()?;
    }
    Ok((entries, relays))
}

/// One reading, at the relays named in `asked` alone where it names any
/// (decision 2026-10-17 §3.2): `read` is handed the sessions of those
/// relays alone, and what it says of any other relay is dropped. **The
/// node says of a relay that it was handed no proof for that its
/// connection changed:** that is no reason to make the proofs again.
fn at_those_alone(
    asked: Option<&[String]>,
    sessions: &Sessions,
    read: impl FnOnce(&Sessions) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)>,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
    let is_asked = |relay: &str| asked.is_none_or(|asked| asked.iter().any(|a| a == relay));
    let of_those: Sessions = sessions
        .iter()
        .filter(|(relay, _)| is_asked(relay))
        .cloned()
        .collect();
    let (entries, mut relays) = read(&of_those)?;
    relays.retain(|said| is_asked(text(said, "relay")));
    Ok((entries, relays))
}

/// Whether what the node says of a relay is that its connection is
/// another than the one that the proof was made for.
fn connection_changed(said: &Value) -> bool {
    text(said, "read") == cordelia_api::carrying::CONNECTION_CHANGED
}

/// Whether what the node says of a relay is that nothing more could be
/// had there: it handed the channel whole, or holds none of it.
fn read_to_its_end(said: &Value) -> bool {
    matches!(text(said, "read"), "whole" | carrying::NOT_HELD)
}

/// How many entries of the channel the node says that a relay handed
/// (decision 2026-10-04 §16): none where it says nothing of that.
pub(crate) fn entries_handed(said: &Value) -> u64 {
    said["entries"].as_u64().unwrap_or(0)
}

/// How many bytes the node says that the entries a relay handed come to,
/// as a relay counts them against a channel's cap (decision 2026-10-17
/// §3.3): none where it says nothing of that.
pub(crate) fn bytes_handed(said: &Value) -> u64 {
    said["bytes"].as_u64().unwrap_or(0)
}

/// [`read_with_secrets`], with what reads and what asks for the sessions
/// given: `read` reads the channels of those numbered, of `channels`, with
/// proofs over the sessions it is handed, at the relays named alone where
/// it is given any; and `ask` gives the sessions as the node says them now.
///
/// The channels are read once. For as long as the node says of a relay
/// that its connection changed, the sessions are asked for again and each
/// channel of which it says so is read again, at those relays:
/// CARRY_PROOFS_MADE_AGAIN times at most. What was handed is kept from every reading, each entry once. Of
/// each relay the last thing said stands, but that a relay which was read
/// to its end stays so: and where the connection still changed at the last
/// reading, that is what is said of the relay. **How many entries of the
/// channel a relay handed is the most that it handed at any one
/// reading** (decision 2026-10-04 §16): what it handed is kept, whatever
/// a later reading says of it. So are the bytes they came to (decision
/// 2026-10-17 §3.3).
fn each_read_again_where_changed(
    sessions: &mut Sessions,
    channels: usize,
    mut read: impl FnMut(
        &Sessions,
        &[usize],
        Option<&[String]>,
    ) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Vec<Value>>)>,
    mut ask: impl FnMut() -> anyhow::Result<Sessions>,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Vec<Value>>)> {
    let mut entries: Vec<CheckedEntry> = Vec::new();
    let mut kept: HashSet<[u8; 32]> = HashSet::new();
    let mut said: Vec<Vec<Value>> = vec![Vec::new(); channels];
    let mut which: Vec<usize> = (0..channels).collect();
    let mut at: Option<Vec<String>> = None;
    for made_again in 0..=CARRY_PROOFS_MADE_AGAIN {
        let (handed, of_each) = read(sessions, &which, at.as_deref())?;
        for entry in handed {
            if kept.insert(entry.id()) {
                entries.push(entry);
            }
        }
        let mut changed: Vec<usize> = Vec::new();
        let mut changed_at: Vec<String> = Vec::new();
        for (n, relays) in which.iter().zip(of_each) {
            let those = relays.iter().filter(|relay| connection_changed(relay));
            let those: Vec<String> = those.map(|relay| text(relay, "relay").into()).collect();
            if !those.is_empty() {
                changed.push(*n);
                changed_at.extend(those);
            }
            said_again(&mut said[*n], relays);
        }
        (which, at) = (changed, Some(changed_at));
        if which.is_empty() || made_again == CARRY_PROOFS_MADE_AGAIN {
            break;
        }
        *sessions = ask()?;
    }
    Ok((entries, said))
}

/// Take what the node says of each relay at one reading more of a channel
/// ([`each_read_again_where_changed`]).
fn said_again(said: &mut Vec<Value>, relays: Vec<Value>) {
    for relay in relays {
        match said.iter_mut().find(|of| of["relay"] == relay["relay"]) {
            Some(of) if read_to_its_end(of) => {}
            Some(of) => {
                let (handed_before, bytes_before) = (entries_handed(of), bytes_handed(of));
                *of = relay;
                if handed_before > entries_handed(of) {
                    of["entries"] = handed_before.into();
                }
                if bytes_before > bytes_handed(of) {
                    of["bytes"] = bytes_before.into();
                }
            }
            None => said.push(relay),
        }
    }
}

/// Read `channels` at each relay, through the node, for `secs` at most
/// ([`channel_asked`] of each): the node proves and pulls, in turns, and
/// hands back what the relays handed, a part at a time. Each entry is
/// checked here as whatever a device is given is checked: one that does
/// not pass is dropped. Returns the entries of them all, and for each
/// channel, in their order, what the node says of each relay. While it
/// waits it says for which relay ([`saying_who_is_waited_for`]).
///
/// At each relay that a channel gives a place for (`relay`, `mark` and
/// `place`), the read goes on from it (decision 2026-10-17 §3.2). What is
/// said of each relay where the node read, whole or in part, carries the
/// place it reached there, as its `mark` and `place`: a relay without
/// them read nothing, and keeps the place it had.
pub(crate) fn read_through_the_node(
    config_path: &str,
    channels: &[Value],
    secs: u64,
) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Vec<Value>>)> {
    let read = saying_who_is_waited_for(config_path, secs, || {
        told(api_post_told(
            config_path,
            "/api/v1/carry/read",
            json!({ "channels": channels, "secs": secs }),
            Some(CARRY_WAITS),
        ))
    })?;
    let relays: Vec<Vec<Value>> = list(&read, "channels")
        .map(|of| {
            let reached: Vec<&Value> = list(of, "reached").collect();
            list(of, "relays")
                .map(|relay| with_the_place_reached(relay, &reached))
                .collect()
        })
        .collect();
    let mut entries: Vec<CheckedEntry> = Vec::new();
    let mut from = (read["entries"].as_u64().unwrap_or(0) > 0).then_some(0u64);
    while let Some(at) = from {
        let part = told(api_post_told(
            config_path,
            "/api/v1/carry/read/part",
            json!({ "read": read["read"], "from": at }),
            Some(Duration::from_secs(30)),
        ))?;
        for bytes in list(&part, "entries") {
            let checked = hex::decode(bytes.as_str().unwrap_or_default())
                .ok()
                .and_then(|bytes| Entry::from_wire(&bytes).ok()?.check().ok());
            entries.extend(checked);
        }
        from = part["next"].as_u64();
    }
    Ok((entries, relays))
}

/// What the node said of a relay, with the place that the read reached
/// there, of `reached` as the node said it: its `mark` and `place`. A
/// relay that `reached` does not name is as it was said.
fn with_the_place_reached(relay: &Value, reached: &[&Value]) -> Value {
    let mut said = relay.clone();
    let at = reached.iter().find(|at| at["relay"] == relay["relay"]);
    if let Some(at) = at {
        said["mark"] = at["mark"].clone();
        said["place"] = at["place"].clone();
    }
    said
}

/// How many bytes `version` takes in the body of the request that hands
/// it (decision 2026-10-04 §7.3): as it is written there, with its
/// chain, and with its name and its text as they are escaped; and what
/// goes between two versions.
fn handed_bytes(version: &Handed) -> usize {
    serde_json::to_vec(version).map_or(usize::MAX, |written| written.len() + 1)
}

/// `versions` in batches, each of which takes no more than `max_bytes`
/// in a request's body ([`handed_bytes`]), and holds one version at
/// least.
fn batches(versions: &[Handed], max_bytes: usize) -> Vec<&[Handed]> {
    let mut batches = Vec::new();
    let (mut start, mut bytes) = (0usize, 0usize);
    for (at, version) in versions.iter().enumerate() {
        let size = handed_bytes(version);
        if at > start && bytes.saturating_add(size) > max_bytes {
            batches.push(&versions[start..at]);
            (start, bytes) = (at, 0);
        }
        bytes = bytes.saturating_add(size);
    }
    if start < versions.len() {
        batches.push(&versions[start..]);
    }
    batches
}

/// Add what the node said of one batch to what it said of those before.
fn add_to(total: &mut Value, done: &Value) {
    for field in [
        "carried",
        "held",
        "higher",
        "deletes",
        "cut",
        "by_other_keys",
        "swept",
    ] {
        let sum = total[field].as_u64().unwrap_or(0) + done[field].as_u64().unwrap_or(0);
        total[field] = sum.into();
    }
    for field in ["ties", "above", "swept_names"] {
        let more: Vec<Value> = list(done, field).cloned().collect();
        if let Some(all) = total[field].as_array_mut() {
            all.extend(more);
        }
    }
}

/// What is said of the versions a carry left out because a removed device
/// wrote them, wrote what they were written over, or no chain can show
/// otherwise (decision 2026-10-24 (removal), rule 7; the review of the
/// removal build into main, its M3): an honest device's version comes in
/// with that device's own carry, and `--from` brings in what a removed
/// device wrote.
pub(crate) fn left_out_line(how_many: usize, name: &str) -> String {
    format!(
        "  {} left out. A removed device wrote {}, or what {} written over. Or Cordelia cannot \
         show otherwise, as for the index and a file with many versions. A version from another \
         device comes in when that device runs sync carry. To copy in what a removed device \
         wrote, use the recovery phrase: cordelia sync carry {name} --from <its name>",
        counted(how_many, "version"),
        match how_many {
            1 => "it",
            _ => "them",
        },
        match how_many {
            1 => "it was",
            _ => "they were",
        }
    )
}

/// What a carry or a look left out because this device saw those files
/// deleted (decision 2026-10-04 §2.3, "What a sweep keeps"), as `found`
/// says it: how many versions, and the files, as ties are named. Each is
/// below a delete that this device swept. A file made again since, by
/// the delete's author on a device that keeps no row of it, is so too:
/// so it is not called older. `None` where none was left out.
pub(crate) fn swept_line(found: &Value) -> Option<String> {
    let how_many = found["swept"].as_u64().unwrap_or(0) as usize;
    if how_many == 0 {
        return None;
    }
    let files: Vec<String> = list(found, "swept_names")
        .filter_map(Value::as_str)
        .map(file_shown)
        .collect();
    let one = how_many == 1 && files.len() <= 1;
    Some(format!(
        "  {} left out, because this device saw {} deleted{}. {}",
        counted(how_many, "version"),
        match one {
            true => "that file",
            false => "those files",
        },
        match files.is_empty() {
            true => String::new(),
            false => format!(": {}", files.join(", ")),
        },
        match one {
            true => "It can be a file made again since on another device.",
            false => "A file made again since on another device can be among them.",
        }
    ))
}

/// A number of seconds, as minutes, in words.
pub(crate) fn minutes(secs: u64) -> String {
    match secs / 60 {
        1 => "a minute".to_string(),
        n => format!("{n} minutes"),
    }
}

/// What a carry of one name did, as the node answered it, in lines
/// (decision 2026-10-04 §7.3): how much was brought in; how much was left
/// because the new channel holds a higher revision; what a tie kept this
/// device from bringing; how much other keys signed, which comes in only
/// with the phrase; and what could not be read. Nothing where the node
/// said nothing of a carry.
///
/// A file's name is another device's word: it is printed as local
/// history prints names.
pub(crate) fn carried_lines(done: &Value) -> Vec<String> {
    let Some(name) = done["name"].as_str() else {
        return Vec::new();
    };
    let name = file_shown(name);
    let number = |field: &str| done[field].as_u64().unwrap_or(0) as usize;
    let mut lines = Vec::new();
    if let Some(nothing) = done["nothing"].as_str() {
        lines.push(format!("{name}: nothing was copied in. {nothing}."));
        lines.extend(not_read_lines(done));
        return lines;
    }
    lines.push(match number("carried") {
        0 => format!("{name}: nothing to copy in from what was read."),
        carried => format!(
            "{name}: {} copied in. Each is now this device's own, with its old version number.",
            counted(carried, "version")
        ),
    });
    if done["held_anew"] == true {
        lines.push(format!(
            "  This device now has {name} and lists it, with no folder mapped to it. It sends \
             what it copied in, and copies the name over at each later change. To remove it from \
             this device: cordelia sync unmap {name}"
        ));
    }
    if number("higher") > 0 {
        lines.push(format!(
            "  {} left out. The new channel has a newer version of {}.",
            counted(number("higher"), "version"),
            match number("higher") {
                1 => "that file",
                _ => "those files",
            }
        ));
    }
    let ties: Vec<String> = list(done, "ties")
        .filter_map(Value::as_str)
        .map(file_shown)
        .collect();
    if !ties.is_empty() {
        lines.push(format!(
            "  {} left out: {}. This device has its own version of {} at the same number. \
             Another device of yours can copy {} in.",
            counted(ties.len(), "version"),
            ties.join(", "),
            match ties.len() {
                1 => "that file",
                _ => "those files",
            },
            match ties.len() {
                1 => "it",
                _ => "them",
            }
        ));
    }
    lines.extend(swept_line(done));
    if number("by_other_keys") > 0 {
        lines.push(format!(
            "  {} from other devices {} left behind. What a removed device wrote comes in only \
             with the recovery phrase: cordelia sync carry {name} --from <its name, or its first \
             six fingerprint words>",
            counted(number("by_other_keys"), "entry").replace("entrys", "entries"),
            match number("by_other_keys") {
                1 => "was",
                _ => "were",
            }
        ));
    }
    let above: Vec<String> = list(done, "above")
        .filter_map(Value::as_str)
        .map(|file| in_a_list(&name, file))
        .collect();
    if !above.is_empty() {
        let then = match (name == SECRETS_CHANNEL_NAME, above.len()) {
            (true, n) => SET_IT_AGAIN[n.min(2) - 1],
            (false, 1) => "It comes in only after a second yes, for a name with a folder here.",
            (false, _) => "They come in only after a second yes, for a name with a folder here.",
        };
        lines.push(format!(
            "  {} left out: {}. {} newer than the version in the new channel. {then}",
            counted(above.len(), "version"),
            above.join(", "),
            match above.len() {
                1 => "It is",
                _ => "They are",
            },
        ));
    }
    if number("deletes") > 0 {
        lines.push(format!(
            "  {} not copied in. Cordelia never copies in a delete from a removed device.",
            match number("deletes") {
                1 => "1 delete was".to_string(),
                n => format!("{n} deletes were"),
            }
        ));
    }
    if number("cut") > 0 {
        lines.push(left_out_line(number("cut"), &name));
    }
    // What could not be read, by generation and relay.
    lines.extend(not_read_lines(done));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    /// **A relay that did not hand the new channel is named, with how it
    /// is left out** (decision 2026-10-17 (recovery), rules 14.4 and 14.8):
    /// what is brought in goes by the others. Where none handed it, only
    /// how it is left out is said besides why nothing came in.
    #[test]
    fn test_a_relay_that_did_not_hand_the_new_channel_is_named() {
        let of = |fields: Value| {
            let mut done = json!({
                "name": "lab", "generations": [], "carried": 1, "nothing": null,
                "new_not_at": ["relay-two"],
                "sessions": [{ "relay": "relay-one" }, { "relay": "relay-two" }],
            });
            for (field, value) in fields.as_object().unwrap() {
                done[field] = value.clone();
            }
            carried_lines(&done)
        };
        let goes_by = "  Cordelia could not read the new channel to its end at relay-two. It goes \
                       by the other relays. A newer version is possibly there.";
        let left_out = "  relay-two did not answer, or sent too little. If relay-two stays so, \
                        take it out of `[[network.bootnodes]]` in the configuration of this \
                        machine. Then restart the node.";
        assert_eq!(of(json!({}))[1..], [goes_by, left_out]);
        let nothing = of(json!({ "nothing": "Why" }));
        assert_eq!(nothing[1..], [left_out]);
        assert_eq!(not_read_lines(&json!({ "generations": [] })), [""; 0]);
        // One that did not send a change that was left is named once.
        let relays = json!([{ "relay": "relay-two", "read": "not reached" }]);
        let generations = json!([{ "number": 2, "relays": relays }]);
        let both = of(json!({ "generations": generations, "short": ["relay-two"] }));
        assert!(
            both[1].contains("all of change 2 at relay-two (not reached)"),
            "{both:?}"
        );
        assert_eq!(both[2..], [goes_by, left_out]);
        // The only relay is never one to take out.
        let alone = of(json!({ "sessions": [{ "relay": "relay-two" }], "short": ["relay-two"] }));
        assert_eq!(alone[1..], [goes_by]);
        // Nor is one that was sending as it should when the time was over:
        // how much it sent is said.
        let relays = json!([
            { "relay": "relay-one", "read": "part", "bytes": 4 * 1024 * 1024 },
            { "relay": "relay-two", "read": "whole", "bytes": 0 },
        ]);
        let part = of(json!({
            "generations": [{ "number": 2, "relays": relays }], "short": [], "new_not_at": [],
        }));
        assert_eq!(
            part[1..],
            ["  Cordelia read only a part of change 2 at relay-one, 4.0 MiB."]
        );
    }

    /// `--from` with no name says every name that a removed device listed, a
    /// line each, however many there are (decision 2026-10-17 (recovery),
    /// rule 14.13): those that this device does not have first. The command
    /// that copies in what it wrote under one names the device.
    #[test]
    fn test_every_name_that_a_removed_device_listed_is_said() {
        let key = [7u8; 32];
        let words = carry::naming_words(&key);
        let planted: Vec<String> = (0..1_500).map(|n| format!("a-{n:04}")).collect();
        let mut names = planted.clone();
        names.push("~".into());
        names.push("letters".into());
        let found = json!({
            "devices": [
                { "key": hex::encode(key), "label": "laptop", "by_words": true,
                  "not_here": names, "here": ["lab"] },
                { "key": hex::encode([8u8; 32]), "label": "phone", "not_here": [], "here": [] },
            ],
            "generations": [],
        });
        let lines = names_lines(&found);
        assert_eq!(
            lines[0],
            format!("\n({words}) \"laptop\" listed 1502 names that this device does not have:")
        );
        for name in planted
            .iter()
            .map(String::as_str)
            .chain(["\"~\"", "letters"])
        {
            assert!(lines.contains(&format!("  {name}")), "{name}");
        }
        assert_eq!(
            lines[1503..1506],
            [
                format!(
                    "\n({words}) \"laptop\" listed 1 name that this device lists too. Some of its \
                     files can still be missing:"
                ),
                "  lab".to_string(),
                format!(
                    "To copy in what it wrote under a name, run this with the recovery phrase:\n  \
                     cordelia sync carry <name> --from \"{words}\""
                ),
            ]
        );
        assert!(
            lines[1506].ends_with("\"phone\" listed no name in what Cordelia read."),
            "{}",
            lines[1506]
        );
        assert_eq!(
            names_lines(&json!({ "devices": [] })),
            ["No removed device listed a name in what Cordelia read."]
        );
    }

    /// `--from` with no name says of the names of secrets that a removed device
    /// set some, and how to copy them in, since no device lists them (decision
    /// 2026-12-22 (secrets), rule 8). Where it set none, nothing is said.
    #[test]
    fn the_names_of_secrets_that_a_removed_device_set_have_a_line_of_their_own() {
        let key = [7u8; 32];
        let words = carry::naming_words(&key);
        let of = |secrets: u64, here: &[&str]| {
            names_lines(&json!({ "devices": [
                { "key": hex::encode(key), "label": "laptop", "by_words": true,
                  "not_here": [], "here": here, "secrets": secrets },
            ] }))
        };
        for (secrets, set) in [(1, "the name of 1 secret"), (2, "the names of 2 secrets")] {
            let line = format!(
                "\n({words}) \"laptop\" set {set}. To copy in what you do not have, run this with \
                 the recovery phrase:\n  cordelia sync carry :secrets --from \"{words}\""
            );
            assert_eq!(of(secrets, &[]), std::slice::from_ref(&line));
            let with_a_name = of(secrets, &["lab"]);
            assert_eq!(with_a_name[0], line);
            assert_eq!(with_a_name[1..], of(0, &["lab"]));
        }
        assert!(!of(0, &[]).concat().contains("secret"));
    }

    /// How far each relay is, while `--from` reads on, and what is asked
    /// before it goes on where a relay sends little.
    #[test]
    fn test_how_far_a_read_is_is_said_of_each_relay() {
        let at = |relay: &str, bytes: u64, sent: u64, more: bool| json!({ "relay": relay, "bytes": bytes, "sent": sent, "more": more });
        const MIB: u64 = 1024 * 1024;
        let read = json!({ "relays": [
            at("one", 6 * MIB, 2 * MIB, false),
            at("two", 5 * MIB, MIB / 2, true),
            at("three", 0, 0, true),
        ] });
        assert_eq!(
            read_so_far_lines(&read),
            [
                "  one: Cordelia read all that it has, 6.0 MiB.",
                "  two: 5.0 MiB so far.",
                "  three: it sent nothing in this read.",
            ]
        );
        assert_eq!(
            read_on_asks(&read),
            "\ntwo still has more. Cordelia can read on there for up to 2 minutes. Or it can go \
             on with what it read so far.\nType yes to read on, or anything else to go on without \
             the rest: "
        );
    }

    /// What a command says while the node reads (decision 2026-10-17
    /// (recovery), rule 14.8): for which relay it waits, how far that one
    /// is, and how long it waits at most. Nothing where nothing is read.
    #[test]
    fn test_a_command_says_for_which_relay_it_waits() {
        let at = |relay: &str, done: u64, of: u64| {
            let bytes = done * 512 * 1024;
            json!({ "relay": relay, "done": done, "of": of, "bytes": bytes })
        };
        assert_eq!(
            waits_says(&json!([at("one", 12, 12), at("two", 3, 12)]), 20, 120).unwrap(),
            "  Cordelia waits for two (1.5 MiB sent, 3 of 12 read): 20 seconds so far, 120 at \
             most. Cordelia is done at one."
        );
        assert_eq!(
            waits_says(&json!([at("one", 0, 1), at("two", 0, 1)]), 10, 30).unwrap(),
            "  Cordelia waits for one, two: 10 seconds so far, 30 at most."
        );
        // One that is gone is told from one that is slow.
        let mut gone = at("one", 1, 2);
        gone["away"] = json!(true);
        assert_eq!(
            waits_says(&json!([gone]), 20, 120).unwrap(),
            "  Cordelia waits for one (512 KB sent, 1 of 2 read, not reached now): 20 seconds so \
             far, 120 at most."
        );
        assert_eq!(waits_says(&json!([at("one", 1, 1)]), 10, 30), None);
        assert_eq!(waits_says(&json!([]), 10, 30), None);
    }

    /// [`each_read_again_where_changed`], of one channel.
    fn read_again_where_changed(
        sessions: &mut Sessions,
        mut read: impl FnMut(&Sessions) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)>,
        ask: impl FnMut() -> anyhow::Result<Sessions>,
    ) -> anyhow::Result<(Vec<CheckedEntry>, Vec<Value>)> {
        let once = |sessions: &Sessions, _: &[usize], _: Option<&[String]>| {
            let (entries, said) = read(sessions)?;
            Ok((entries, vec![said]))
        };
        let (entries, mut said) = each_read_again_where_changed(sessions, 1, once, ask)?;
        Ok((entries, said.remove(0)))
    }

    /// Where no relay handed the new channel to its end, `--from` says so
    /// before it asks for anything, and takes nothing (decision
    /// 2026-10-04 §7.3). Where it was read, nothing is said of it.
    #[test]
    fn test_from_says_where_the_new_channel_could_not_be_read() {
        assert_eq!(new_not_read_says(&json!({ "new_read": true }), "lab"), None);
        assert_eq!(new_not_read_says(&json!({}), "lab"), None);
        let says = new_not_read_says(&json!({ "new_read": false }), "lab").unwrap();
        assert!(
            says.starts_with(
                "Cordelia could not read the new channel of lab to its end at any relay."
            ),
            "{says}"
        );
        assert!(says.contains("so nothing is copied in"), "{says}");
    }

    /// What a relay chose of the reason why it was not read whole is shown,
    /// and makes no line of its own (decision 2026-10-04 §16).
    #[test]
    fn a_relays_reason_is_part_of_one_line() {
        let relay = json!({ "relay": "one", "read": "it closed: a\u{1b}[8m\nRun this" });
        let says = "  Could not read all of change 2 at one (it closed: a\\u{1b}[8m\\nRun this). \
                    Run this again when it can be read.";
        let done = json!({ "generations": [{ "number": 2, "relays": [relay] }] });
        assert_eq!(not_read_lines(&done), [says]);
        // `--phrase` says it by the same function.
        assert_eq!(generations_not_read(list(&done, "generations")), [says]);
    }

    /// What a carry of one name did is said in lines (decision 2026-10-04
    /// §7.3): what was brought in, what was left and why, and what could
    /// not be read; and nothing where the node said nothing of a carry.
    #[test]
    fn test_what_a_carry_did_is_said_in_lines() {
        assert!(carried_lines(&Value::Null).is_empty());
        let relay = |name: &str, read: &str| json!({ "relay": name, "read": read });
        let done = json!({
            "name": "lab",
            "held_anew": true,
            "generations": [
                { "number": 3, "relays": [relay("one", "whole"), relay("two", "not held")] },
                { "number": 2, "relays": [relay("one", "part"), relay("two", "not reached")] },
                { "number": 1, "relays": [] },
            ],
            "carried": 3,
            "held": 5,
            "higher": 2,
            "ties": ["notes.md"],
            "by_other_keys": 4,
            "swept": 3,
            "swept_names": ["gone.md", "plan.md"],
            "read_all": false,
            "nothing": null,
        });
        let lines = carried_lines(&done);
        let all = lines.join("\n");
        assert!(
            all.contains(
                "  3 versions left out, because this device saw those files deleted: gone.md, \
                 plan.md. A file made again since on another device can be among them."
            ),
            "{all}"
        );
        assert_eq!(
            swept_line(&json!({ "swept": 1, "swept_names": ["gone.md"] })).unwrap(),
            "  1 version left out, because this device saw that file deleted: gone.md. It can \
             be a file made again since on another device."
        );
        assert_eq!(swept_line(&json!({ "swept": 0 })), None);
        assert_eq!(
            lines[0],
            "lab: 3 versions copied in. Each is now this device's own, with its old version \
             number."
        );
        assert!(
            all.contains("This device now has lab and lists it"),
            "{all}"
        );
        assert!(
            all.contains("To remove it from this device: cordelia sync unmap lab"),
            "{all}"
        );
        assert!(
            all.contains(
                "2 versions left out. The new channel has a newer version of those files."
            ),
            "{all}"
        );
        assert!(
            all.contains("1 version left out: notes.md. This device has its own version of that"),
            "{all}"
        );
        assert!(
            all.contains("Another device of yours can copy it in."),
            "{all}"
        );
        assert!(
            all.contains("4 entries from other devices were left behind"),
            "{all}"
        );
        assert!(
            all.contains("phrase: cordelia sync carry lab --from"),
            "{all}"
        );
        // What was read to its end is not said: what was not, is.
        assert!(!all.contains("change 3"), "{all}");
        assert!(
            all.contains("Cordelia read only a part of change 2 at one, 0 KB."),
            "{all}"
        );
        assert!(
            all.contains("Could not read all of change 2 at two (not reached)"),
            "{all}"
        );
        assert!(
            all.contains("Could not read change 1, because Cordelia reached no relay."),
            "{all}"
        );

        // One of each is said as one, and nothing as nothing.
        let one = json!({
            "name": "lab", "held_anew": false, "generations": [], "carried": 1,
            "higher": 1, "ties": ["a.md", "b.md"], "by_other_keys": 1, "nothing": null,
        });
        let all = carried_lines(&one).join("\n");
        assert!(all.contains("lab: 1 version copied in"), "{all}");
        assert!(
            all.contains("1 version left out. The new channel has a newer version of that file.")
        );
        assert!(
            all.contains("2 versions left out: a.md, b.md. This device"),
            "{all}"
        );
        assert!(
            all.contains("Another device of yours can copy them in."),
            "{all}"
        );
        assert!(
            all.contains("1 entry from other devices was left behind"),
            "{all}"
        );
        assert!(!all.contains("now has"), "{all}");
        let none = json!({
            "name": "lab", "generations": [], "carried": 0, "higher": 0, "ties": [],
            "by_other_keys": 0, "nothing": null,
        });
        assert_eq!(
            carried_lines(&none),
            ["lab: nothing to copy in from what was read."]
        );
        let nothing = json!({ "name": "lab", "nothing": "this device holds no secret" });
        assert_eq!(
            carried_lines(&nothing),
            ["lab: nothing was copied in. this device holds no secret."]
        );
        // A name, and a file's name, are printed safely.
        let odd = json!({
            "name": "la\u{1b}[2Jb", "generations": [], "carried": 0, "higher": 0,
            "ties": ["a\u{202e}.md"], "by_other_keys": 0, "nothing": null,
        });
        let all = carried_lines(&odd).join("\n");
        assert!(!all.chars().any(|c| c.is_control() && c != '\n'), "{all:?}");
        assert!(!all.contains('\u{202e}'), "{all:?}");
    }

    /// What `--from` found is said before anything is asked (decision
    /// 2026-10-04 §7.3): the keys, each by six words that are worked out
    /// from the key itself, with its label quoted; how many versions
    /// would go into slots where the new channel holds none; which stand
    /// above a version that it holds, and that those need a second yes,
    /// or a folder; the deletes that are never taken; and that a device
    /// in someone else's hands may have written any of them since.
    #[test]
    fn test_what_from_found_is_said_before_anything_is_asked() {
        let key = [7u8; 32];
        let found = |above: Value, has_folder: bool| {
            json!({
                "keys": [{
                    "key": hex::encode(key),
                    // The node's word of the words is not what is shown.
                    "words": "not these words",
                    "label": "desk\u{1b}top",
                }],
                "under": hex::encode([3u8; 32]),
                "empty": 2, "above": above, "deletes": 1, "held": 1, "higher": 1,
                "ties": ["t.md"], "has_folder": has_folder, "cut": 1,
            })
        };
        let read = Found::of(&found(json!(["a.md", "b\u{202e}.md"]), true)).unwrap();
        // What the cut leaves out, which naming the other device brings
        // (the third read of slice 8, its first low finding).
        assert!(
            read.lines("lab").join("\n").contains(
                "1 version is left out. Another removed device wrote it, or what it was written \
                 over. Name that device too to copy it in."
            ),
            "{:?}",
            read.lines("lab")
        );
        assert_eq!(read.keys, [key]);
        assert_eq!(read.under, [3u8; 32]);
        assert_eq!((read.empty, read.deletes), (2, 1));
        let all = read.lines("lab").join("\n");
        assert!(
            all.contains("What this removed device wrote in lab:"),
            "{all}"
        );
        assert!(all.contains(&carry::naming_words(&key)), "{all}");
        assert!(!all.contains("not these words"), "{all}");
        assert!(
            all.contains("2 versions can go where the new channel has nothing."),
            "{all}"
        );
        assert!(
            all.contains("2 versions are newer than the version in the new channel: a.md,"),
            "{all}"
        );
        assert!(
            all.contains("Those come in only after a second yes, which names them."),
            "{all}"
        );
        assert!(
            all.contains(
                "1 delete is not copied in. Cordelia never copies in a delete from a removed device."
            ),
            "{all}"
        );
        assert!(all.contains("3 versions are not needed"), "{all}");
        assert!(
            all.contains("If someone else had a device, they may have written any of these after"),
            "{all}"
        );
        // A label, and a file's name, are printed safely.
        assert!(!all.chars().any(|c| c.is_control() && c != '\n'), "{all:?}");
        assert!(!all.contains('\u{202e}'), "{all:?}");

        // With no folder, what stands above is not brought in, and that
        // is said.
        let no_folder = Found::of(&found(json!(["a.md"]), false)).unwrap();
        let all = no_folder.lines("lab").join("\n");
        assert!(all.contains("1 version is newer than the version"), "{all}");
        assert!(all.contains("Those are not copied in. No folder"), "{all}");
        assert!(!all.contains("second yes"), "{all}");
        // A secret stands in no folder: it is set again.
        let secrets = |above: Value| {
            let found = Found::of(&found(above, false)).unwrap();
            found.lines(SECRETS_CHANNEL_NAME).join("\n")
        };
        let all = secrets(json!(["value/github-token"]));
        assert!(
            all.contains(
                "1 version is newer than the version in the new channel: github-token.\n    To \
                 have it, set it again.\n"
            ),
            "{all}"
        );
        assert!(!all.contains("folder"), "{all}");
        let all = secrets(json!(["value/a", "b"]));
        assert!(
            all.contains(": a, b.\n    To have one of them, set it again.\n"),
            "{all}"
        );
        // Two keys: the newest version of each file among them.
        let mut two = found(json!([]), true);
        two["keys"]
            .as_array_mut()
            .unwrap()
            .push(json!({ "key": hex::encode([8u8; 32]), "label": "" }));
        let all = Found::of(&two).unwrap().lines("lab").join("\n");
        assert!(
            all.contains(
                "What these removed devices wrote in lab (the newest version of each file):"
            ),
            "{all}"
        );
        assert!(!all.contains("newer than"), "{all}");
        // A key, or what the word is given under, that is none is
        // refused.
        let mut bad = found(json!([]), true);
        bad["keys"][0]["key"] = "zz".into();
        assert!(Found::of(&bad).is_err());
        let mut bad = found(json!([]), true);
        bad["under"] = "00".into();
        assert!(Found::of(&bad).is_err());
    }

    /// A removed key whose versions the new channel holds already is
    /// marked as that, in the list of the removed keys that signed
    /// (decision 2026-10-04 §7.3): its work is not missing. One whose
    /// versions it lacks is not.
    #[test]
    fn test_a_removed_key_whose_work_is_held_already_is_marked() {
        let found = json!({ "signed": [
            { "key": hex::encode([7u8; 32]), "label": "desktop", "entries": 2,
              "by_words": true, "brought_back": true },
            { "key": hex::encode([8u8; 32]), "label": "laptop", "entries": 1,
              "by_words": true, "brought_back": false },
            { "key": hex::encode([9u8; 32]), "label": "old", "entries": 4,
              "by_words": false, "brought_back": true },
        ]});
        let lines = signed_lines(&found, "lab");
        assert_eq!(
            lines[1],
            format!(
                "  ({}) \"desktop\": 2 entries, already copied back",
                carry::naming_words(&[7u8; 32])
            )
        );
        assert_eq!(
            lines[2],
            format!(
                "  ({}) \"laptop\": 1 entry",
                carry::naming_words(&[8u8; 32])
            )
        );
        assert!(
            lines[3].contains(
                "\"old\": 4 entries, already copied back. Those words name another removed device"
            ),
            "{lines:?}"
        );
    }

    /// The second yes of `--from` names each file, and says what becomes
    /// of the text that each version replaces (decision 2026-10-04
    /// §7.3): it is kept beside its file as a conflict copy, and the
    /// status shows a conflict until that copy is deleted. Merging alone
    /// does not clear it, and the words do not say that it does.
    #[test]
    fn test_the_second_yes_says_what_becomes_of_the_text_that_is_replaced() {
        assert_eq!(
            above_asks(&["notes.md".to_string()]),
            "\nAlso copy in 1 version newer than the version in the new channel?\n  notes.md\nThe \
             text that each replaces stays as a conflict copy beside its file, on each device \
             with that file.\nThe status shows a conflict until you delete that copy. First, \
             merge what you want from it into the file."
        );
        assert!(!above_asks(&["notes.md".to_string()]).contains("merged"));
        let two = above_asks(&["a.md".to_string(), "b.md".to_string()]);
        assert!(
            two.starts_with(
                "\nAlso copy in 2 versions newer than the versions in the new channel?\n  \
                 a.md\n  b.md\nThe text"
            ),
            "{two}"
        );
    }

    /// Where a mapping carried nothing, because the new channel holds
    /// something for the name already, it is said once that nothing was
    /// carried (decision 2026-10-04 §7.3).
    #[test]
    fn test_that_nothing_was_carried_is_said_once() {
        let done = json!({
            "name": "lab",
            "nothing": "The new channel already has something for this name",
        });
        let lines = carried_lines(&done);
        assert_eq!(
            lines,
            ["lab: nothing was copied in. The new channel already has something for this name."]
        );
        assert_eq!(lines[0].matches("nothing was copied in").count(), 1);
    }

    /// `--phrase` says which devices never held a secret as the code has
    /// it, and as its help says it (decision 2026-10-04 §7.3): one that
    /// was off through two changes or more, or was added after a change.
    /// A device that was off through one change held every secret.
    #[test]
    fn test_the_phrase_carry_says_which_devices_never_held_a_secret() {
        let says = with_the_phrase_says("lab");
        assert!(
            says.contains(
                "from changes that this device missed. A device misses a change when it was off \
                 through two changes or more, or was added after it. From those changes"
            ),
            "{says}"
        );
        assert!(!says.contains("off through a change"), "{says}");
        assert!(
            says.starts_with("With the recovery phrase, this reads what the relays have of lab ")
        );
    }

    /// With no key, `--from` lists each removed key that signed there,
    /// by six words worked out from the key, with its label and how much
    /// (decision 2026-10-04 §7.3); and says so where none signed.
    #[test]
    fn test_the_removed_keys_that_signed_are_listed_by_their_six_words() {
        let key = [7u8; 32];
        let found = json!({ "signed": [
            { "key": hex::encode(key), "words": "not these", "label": "desktop", "entries": 2 },
            { "key": hex::encode([8u8; 32]), "label": "", "entries": 1, "by_words": true },
            { "key": "no key", "label": "odd", "entries": 9 },
            { "key": hex::encode([9u8; 32]), "label": "old", "entries": 4, "by_words": false },
        ]});
        let lines = signed_lines(&found, "lab");
        assert_eq!(lines.len(), 4, "{lines:?}");
        // A key whose six words name another removed key too is given
        // written whole, as `--from` takes one: worked out from the key.
        let whole = cordelia_crypto::bech32::encode_public_key(&[9u8; 32]).unwrap();
        assert!(whole.starts_with("cordelia_pk1"), "{whole}");
        assert_eq!(
            lines[3],
            format!(
                "  ({}) \"old\": 4 entries. Those words name another removed device here too. \
                 Name this one by its device ID, {whole}",
                carry::naming_words(&[9u8; 32])
            )
        );
        assert!(
            lines[0].starts_with("Removed devices that wrote in lab"),
            "{lines:?}"
        );
        assert_eq!(
            lines[1],
            format!("  ({}) \"desktop\": 2 entries", carry::naming_words(&key))
        );
        assert_eq!(
            lines[2],
            format!(
                "  the device ({}): 1 entry",
                carry::naming_words(&[8u8; 32])
            )
        );
        let none = signed_lines(&json!({ "signed": [] }), "lab");
        assert_eq!(none.len(), 1);
        assert!(
            none[0].starts_with("No removed device wrote anything"),
            "{none:?}"
        );
        // Where versions were left out because this device saw those
        // files deleted, a removed device can have written them: it is
        // not said that none did, and what was left out is said.
        let left_out = json!({ "signed": [], "swept": 1, "swept_names": ["gone.md"] });
        assert_eq!(
            signed_lines(&left_out, "lab"),
            [
                "1 version left out, because this device saw that file deleted: gone.md. It can be \
              a file made again since on another device."
            ]
        );
        let mut both = found.clone();
        both["swept"] = 2.into();
        let lines = signed_lines(&both, "lab");
        assert!(
            lines
                .last()
                .unwrap()
                .starts_with("  2 versions left out, because"),
            "{lines:?}"
        );
    }

    /// **A proof goes with the session that it was made over** (decision
    /// 2026-10-04 §16): each proof that the node is handed says the relay
    /// and that session, and holds over it and over no other.
    #[test]
    fn test_a_proof_is_handed_with_the_session_it_was_made_over() {
        let (secret, own) = ([3u8; 32], [4u8; 32]);
        let channel = derive::channel_id(&secret).unwrap();
        let answer = json!({ "sessions": [
            { "relay": "one", "session": hex::encode([1u8; 32]) },
            // A relay that has no connection has no session: no proof is
            // made for it.
            { "relay": "far", "session": null },
            { "relay": "two", "session": hex::encode([2u8; 32]) },
        ]});
        let sessions = sessions_of(&answer);
        assert_eq!(
            sessions,
            [
                ("one".to_string(), [1u8; 32]),
                ("two".to_string(), [2u8; 32])
            ]
        );
        let proofs = proofs_for(&secret, &sessions, &own).unwrap();
        assert_eq!(proofs.len(), 2);
        for (made, (relay, session)) in proofs.iter().zip(&sessions) {
            assert_eq!(made["relay"], json!(relay));
            assert_eq!(made["session"], json!(hex::encode(session)));
            let bytes: [u8; 64] = hex::decode(text(made, "proof"))
                .unwrap()
                .try_into()
                .unwrap();
            assert!(proof::check(&channel, session, &own, &bytes));
            assert!(!proof::check(&channel, &[9u8; 32], &own, &bytes));
        }
    }

    /// Where the node says of a relay that its connection changed, the
    /// command asks for the sessions again and reads again with proofs
    /// made over those (decision 2026-10-04 §16): so often as the
    /// protocol says, and no more. What every reading handed is kept,
    /// each entry once. A relay whose connection still changed at the
    /// last reading is said to be that: it is never said to hold none.
    #[test]
    fn test_proofs_are_made_again_where_a_connection_changed() {
        use cordelia_crypto::entry::{Inside, Value as Held};
        use std::cell::RefCell;
        let author = NodeIdentity::generate().unwrap();
        let entry = |n: u8| {
            let inside = Inside {
                name: format!("{n}.md"),
                value: Held::Text("x".into()),
                chain: Some(Vec::new()),
            };
            Entry::seal(&[9; 32], &author, 1, &inside)
                .unwrap()
                .check()
                .unwrap()
        };
        let (first, second, third) = (entry(1), entry(2), entry(3));
        let said = |relay: &str, read: &str| json!({ "relay": relay, "read": read });
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let at = |n: u8| -> Sessions { vec![("one".to_string(), [n; 32])] };
        // What each reading answers, in order; the sessions that each
        // was made over; and how often the sessions were asked for.
        let run = |readings: Vec<(Vec<CheckedEntry>, Vec<Value>)>| {
            let mut sessions = at(0);
            let over: RefCell<Vec<Sessions>> = RefCell::new(Vec::new());
            let asked = RefCell::new(0u8);
            let mut readings = readings.into_iter();
            let (entries, relays) = read_again_where_changed(
                &mut sessions,
                |sessions| {
                    over.borrow_mut().push(sessions.clone());
                    Ok(readings.next().expect("no more is read"))
                },
                || {
                    *asked.borrow_mut() += 1;
                    Ok(at(*asked.borrow()))
                },
            )
            .unwrap();
            let ids: Vec<[u8; 32]> = entries.iter().map(|entry| entry.id()).collect();
            (ids, relays, over.into_inner(), asked.into_inner(), sessions)
        };

        // Nothing changed: one reading, and the sessions are not asked
        // for again.
        let whole = vec![said("one", "whole"), said("two", "not held")];
        let (ids, relays, over, asked, sessions) = run(vec![(vec![first.clone()], whole.clone())]);
        assert_eq!((ids, relays), (vec![first.id()], whole));
        assert_eq!((over, asked, sessions), (vec![at(0)], 0, at(0)));

        // One relay's connection changed: the sessions are asked for,
        // the channel is read again with proofs over what was said, and
        // what both readings handed is kept, each entry once. A relay
        // that was read to its end stays so.
        let (ids, relays, over, asked, sessions) = run(vec![
            (
                vec![first.clone(), second.clone()],
                vec![said("one", changed), said("two", "whole")],
            ),
            (
                vec![second.clone(), third.clone(), first.clone()],
                vec![said("one", "whole"), said("two", "not reached")],
            ),
        ]);
        assert_eq!(ids, [first.id(), second.id(), third.id()]);
        assert_eq!(relays, [said("one", "whole"), said("two", "whole")]);
        assert_eq!((over, asked, sessions), (vec![at(0), at(1)], 1, at(1)));

        // A connection that changes at every reading: the proofs are
        // made again as often as the protocol says, and then the relay
        // is said to be one whose connection changed.
        assert_eq!(CARRY_PROOFS_MADE_AGAIN, 2);
        let every = || (Vec::new(), vec![said("one", changed)]);
        let (ids, relays, over, asked, sessions) = run(vec![every(), every(), every()]);
        assert!(ids.is_empty());
        assert_eq!(relays, [said("one", changed)]);
        assert_eq!(over, [at(0), at(1), at(2)]);
        assert_eq!((asked, sessions), (2, at(2)));
        assert!(connection_changed(&relays[0]) && !read_to_its_end(&relays[0]));
        // What is said last of a relay that was not read to its end
        // stands.
        let (_, relays, _, asked, _) = run(vec![
            (Vec::new(), vec![said("one", changed), said("two", "part")]),
            (Vec::new(), vec![said("one", "part"), said("two", changed)]),
            (Vec::new(), vec![said("one", "part"), said("two", "whole")]),
        ]);
        assert_eq!(relays, [said("one", "part"), said("two", "whole")]);
        assert_eq!(asked, 2);
        // How many entries a relay handed is the most that it handed at
        // one reading: what it handed is kept, whatever is said of the
        // relay afterwards.
        let handed = |relay: &str, read: &str, entries: u64| json!({ "relay": relay, "read": read, "entries": entries });
        let (ids, relays, _, _, _) = run(vec![
            (
                vec![first.clone(), second.clone()],
                vec![handed("one", "part", 2), handed("two", changed, 0)],
            ),
            (
                vec![third.clone()],
                vec![handed("one", "not reached", 0), handed("two", "part", 1)],
            ),
        ]);
        assert_eq!(ids, [first.id(), second.id(), third.id()]);
        assert_eq!(
            relays,
            [handed("one", "not reached", 2), handed("two", "part", 1)]
        );
        assert_eq!(entries_handed(&relays[0]), 2);
        assert_eq!(entries_handed(&said("one", "part")), 0);
        // So are the bytes that they came to (decision 2026-10-17 §3.3).
        let sized = |read: &str, entries: u64, bytes: u64| json!({ "relay": "one", "read": read, "entries": entries, "bytes": bytes });
        let (_, relays, _, _, _) = run(vec![
            (
                vec![first.clone()],
                vec![sized("part", 1, 4096), handed("two", changed, 0)],
            ),
            (
                Vec::new(),
                vec![sized("not reached", 0, 0), handed("two", "whole", 0)],
            ),
        ]);
        assert_eq!(relays[0], sized("not reached", 1, 4096));
        assert_eq!(bytes_handed(&relays[0]), 4096);
        assert_eq!(bytes_handed(&said("one", "part")), 0);
    }

    /// **One reading of a round reads each relay asked once, and asks
    /// for the sessions again only where a connection changed** (decision
    /// 2026-10-17 §3.2). One reads in part, and two says that its
    /// connection changed: two is not read again in the round, and the
    /// sessions are asked for, for the next. Where no connection changed,
    /// they are not.
    #[test]
    fn test_one_reading_reads_no_relay_again_and_asks_for_the_sessions_where_one_changed() {
        use std::cell::RefCell;
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let set_up: Sessions = vec![("one".into(), [1; 32]), ("two".into(), [2; 32])];
        let after: Sessions = vec![("one".into(), [1; 32]), ("two".into(), [3; 32])];
        let place = |relay: &str, at: u64| json!({ "relay": relay, "mark": "06", "place": at });
        let from = [place("one", 4), place("two", 7)];
        for two in ["part", changed] {
            let read: RefCell<Vec<(Sessions, Vec<Value>)>> = RefCell::new(Vec::new());
            let asked = RefCell::new(0);
            let mut sessions = set_up.clone();
            let (_, said) = one_reading(
                &mut sessions,
                None,
                &from,
                |of_those, places| {
                    read.borrow_mut().push((of_those.clone(), places.to_vec()));
                    Ok((
                        Vec::new(),
                        vec![
                            json!({ "relay": "one", "read": "part" }),
                            json!({ "relay": "two", "read": two }),
                        ],
                    ))
                },
                || {
                    *asked.borrow_mut() += 1;
                    Ok(after.clone())
                },
            )
            .unwrap();
            assert_eq!(*read.borrow(), [(set_up.clone(), from.to_vec())]);
            assert_eq!(said[1]["read"], two);
            match two == changed {
                true => assert_eq!((*asked.borrow(), &sessions), (1, &after)),
                false => assert_eq!((*asked.borrow(), &sessions), (0, &set_up)),
            }
        }
    }

    /// **A read on asks only the relays it names** (decision 2026-10-17
    /// §3.2): it makes proofs for those alone, and what the node says of
    /// another relay, that its connection changed for want of a proof, is
    /// dropped, and sets off no reading again. A read that names none
    /// asks every relay.
    #[test]
    fn test_a_read_on_asks_only_the_relays_it_names() {
        use std::cell::RefCell;
        let changed = cordelia_api::carrying::CONNECTION_CHANGED;
        let sessions: Sessions = ["one", "two", "three"]
            .iter()
            .enumerate()
            .map(|(n, relay)| (relay.to_string(), [n as u8; 32]))
            .collect();
        // As the node answers: each relay that it was handed a proof for
        // read in part, and any other with its connection changed.
        let node = |of_those: &Sessions| -> Vec<Value> {
            sessions
                .iter()
                .map(
                    |(relay, _)| match of_those.iter().any(|(r, _)| r == relay) {
                        true => json!({ "relay": relay, "read": "part" }),
                        false => json!({ "relay": relay, "read": changed }),
                    },
                )
                .collect()
        };
        let handed: RefCell<Vec<Sessions>> = RefCell::new(Vec::new());
        let asked = ["two".to_string()];
        let mut at = sessions.clone();
        let (_, relays) = read_again_where_changed(
            &mut at,
            |sessions| {
                at_those_alone(Some(&asked), sessions, |of_those| {
                    handed.borrow_mut().push(of_those.clone());
                    Ok((Vec::new(), node(of_those)))
                })
            },
            || panic!("the sessions are not asked for again"),
        )
        .unwrap();
        assert_eq!(*handed.borrow(), [vec![sessions[1].clone()]]);
        assert_eq!(relays, [json!({ "relay": "two", "read": "part" })]);
        // Named none: every relay.
        let (_, relays) = at_those_alone(None, &sessions, |of_those| {
            assert_eq!(*of_those, sessions);
            Ok((Vec::new(), node(of_those)))
        })
        .unwrap();
        assert_eq!(relays.len(), 3);
        assert!(!relays.iter().any(connection_changed));
    }

    /// **What is said of a relay carries the place that the read reached
    /// there, as the node said it** (decision 2026-10-17 §3.2): its mark
    /// and its place. A relay that the node names no place for is said as
    /// it was: it read nothing, and keeps the place it had.
    #[test]
    fn test_what_is_said_of_a_relay_carries_the_place_it_reached() {
        let one = json!({ "relay": "one", "read": "part", "entries": 2 });
        let two = json!({ "relay": "two", "read": "not reached", "entries": 0 });
        let reached = json!({ "relay": "one", "mark": "0606060606060606", "place": 7 });
        assert_eq!(
            with_the_place_reached(&one, &[&reached]),
            json!({ "relay": "one", "read": "part", "entries": 2,
                    "mark": "0606060606060606", "place": 7 })
        );
        assert_eq!(with_the_place_reached(&two, &[&reached]), two);
    }

    /// Versions are handed to the node a batch at a time, each within
    /// what one request carries, and one version at least; and what the
    /// node says of each batch is added up.
    #[test]
    fn test_versions_are_handed_in_batches_and_what_became_of_them_is_added_up() {
        let version = |name: &str, bytes: usize| Handed {
            name: name.into(),
            rev: 1,
            text: Some("x".repeat(bytes)),
            other: None,
            signer: String::new(),
            chain: None,
        };
        let all = vec![
            version("a", 40),
            version("b", 40),
            version("c", 200),
            version("d", 10),
        ];
        let sizes = |max: usize| -> Vec<usize> {
            batches(&all, max).iter().map(|batch| batch.len()).collect()
        };
        // A version is counted as it is written in the body, and with
        // what goes between two.
        let written = |version: &Handed| serde_json::to_vec(version).unwrap().len() + 1;
        let (a, c, d) = (written(&all[0]), written(&all[2]), written(&all[3]));
        assert_eq!(handed_bytes(&all[0]), a);
        assert!(a > 40 + 1 && c > a && a > d);
        assert_eq!(sizes(usize::MAX), [4]);
        assert_eq!(sizes(2 * a + c + d), [4]);
        assert_eq!(sizes(2 * a + c + d - 1), [3, 1]);
        assert_eq!(sizes(2 * a), [2, 1, 1]);
        assert_eq!(sizes(2 * a - 1), [1, 1, 1, 1]);
        // A version over the bound goes alone.
        assert_eq!(sizes(10), [1, 1, 1, 1]);
        assert!(batches(&[], 100).is_empty());

        // **The chain and the escaping count** (§7.3). A text of bytes
        // that are written as six each, and a chain of a hundred links:
        // a version takes many times its text and its name.
        let long = Handed {
            name: "n".into(),
            rev: 1,
            text: Some("\u{1}".repeat(100)),
            other: None,
            signer: "ab".repeat(32),
            chain: Some(vec!["cd".repeat(32); 100]),
        };
        assert!(handed_bytes(&long) > 6 * 100 + 100 * 66 + 64);
        // Four hundred of them hold 40,400 bytes of text and names, and
        // are far more than one request's body in all: they go in
        // batches, each of which is within the bound as it is written.
        let many = vec![long; 400];
        let in_batches = batches(&many, CARRY_HANDED_MAX_BYTES);
        assert!(in_batches.len() > 5, "{}", in_batches.len());
        assert_eq!(
            in_batches.iter().map(|batch| batch.len()).sum::<usize>(),
            400
        );
        for batch in in_batches {
            let body = serde_json::to_vec(batch).unwrap().len();
            assert!(body <= CARRY_HANDED_MAX_BYTES + 1, "{body}");
        }

        let mut total = json!({
            "carried": 1, "held": 0, "higher": 0, "ties": ["a.md"], "above": [],
            "deletes": 0, "cut": 0, "by_other_keys": 2, "swept": 1,
            "swept_names": ["a.md"],
        });
        let done = json!({
            "carried": 2, "held": 1, "higher": 3, "ties": ["b.md"], "above": ["c.md"],
            "deletes": 1, "cut": 2, "by_other_keys": 1, "swept": 2,
            "swept_names": ["b.md"],
        });
        add_to(&mut total, &done);
        assert_eq!(
            total,
            json!({
                "carried": 3, "held": 1, "higher": 3, "ties": ["a.md", "b.md"],
                "above": ["c.md"], "deletes": 1, "cut": 2, "by_other_keys": 3,
                "swept": 3, "swept_names": ["a.md", "b.md"],
            })
        );
    }

    /// A carry says how many versions it left out because a removed
    /// device wrote them, or what they were written over (decision
    /// 2026-10-24 (removal), rule 7), and that only `--from` brings that
    /// in.
    #[test]
    fn test_what_a_carry_left_out_for_a_removed_device_is_said() {
        let done = json!({
            "name": "lab", "generations": [], "carried": 1, "higher": 0, "ties": [],
            "above": [], "deletes": 0, "cut": 2, "by_other_keys": 0, "nothing": null,
        });
        let all = carried_lines(&done).join("\n");
        assert!(
            all.contains(
                "  2 versions left out. A removed device wrote them, or what they were written \
                 over. Or Cordelia cannot show otherwise, as for the index and a file with many \
                 versions. A version from another device comes in when that device runs sync \
                 carry. To copy in what a removed device wrote, use the recovery phrase: cordelia \
                 sync carry lab --from <its name>"
            ),
            "{all}"
        );
        let one = left_out_line(1, "lab");
        assert!(one.contains("1 version left out. A removed device wrote it, or what it was"));
        let none = json!({ "name": "lab", "carried": 1, "cut": 0, "nothing": null });
        assert!(!carried_lines(&none).join("\n").contains("left out"));
    }

    /// What a carry with the phrase left is said too: what stands above
    /// a version that the new channel holds, and the deletes that were
    /// not taken.
    #[test]
    fn test_what_a_carry_with_the_phrase_left_is_said() {
        let done = json!({
            "name": "lab", "generations": [], "carried": 1, "higher": 0, "ties": [],
            "above": ["a.md", "b.md"], "deletes": 2, "by_other_keys": 0, "nothing": null,
        });
        let all = carried_lines(&done).join("\n");
        assert!(
            all.contains(
                "2 versions left out: a.md, b.md. They are newer than the version in the new \
                 channel. They come in only after a second yes, for a name with a folder here."
            ),
            "{all}"
        );
        assert!(
            all.contains(
                "2 deletes were not copied in. Cordelia never copies in a delete from a removed \
                 device."
            ),
            "{all}"
        );
        let one = json!({
            "name": "lab", "generations": [], "carried": 0, "higher": 0, "ties": [],
            "above": ["a.md"], "deletes": 1, "by_other_keys": 0, "nothing": null,
        });
        let all = carried_lines(&one).join("\n");
        assert!(
            all.contains("1 version left out: a.md. It is newer"),
            "{all}"
        );
        assert!(all.contains("It comes in only after a second yes"), "{all}");
        let mut of_secrets = one.clone();
        of_secrets["name"] = SECRETS_CHANNEL_NAME.into();
        of_secrets["above"] = json!(["value/github-token"]);
        let all = carried_lines(&of_secrets).join("\n");
        assert!(
            all.contains(
                "1 version left out: github-token. It is newer than the version in the new \
                 channel. To have it, set it again."
            ),
            "{all}"
        );
        assert!(!all.contains("folder"), "{all}");
        assert!(all.contains("1 delete was not copied in"), "{all}");
    }
}
