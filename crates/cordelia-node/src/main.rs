//! Cordelia node binary: CLI, daemon lifecycle, signal handling.
//!
//! Spec: seed-drill/specs/operations.md

// First: its macros are the ones that every module below prints with.
#[macro_use]
mod out;

use std::sync::Mutex;

use actix_web::web;
use clap::Parser;

use cordelia_api::commands::restart_command;
use cordelia_core::config::{self, Config};
use cordelia_crypto::bech32::encode_public_key;
use cordelia_crypto::identity::NodeIdentity;

use cli::*;
use info_cmd::*;
use init_cmd::*;
use local_api::*;
use start_cmd::*;
use status_cmd::*;
use sync_cmd::*;

mod carry_cmd;
mod cli;
#[cfg(test)]
mod counting;
mod history_cmd;
mod indicator;
mod info_cmd;
mod init_cmd;
mod local_api;
#[cfg(unix)]
mod log_cut;
mod menu;
mod msg_cmd;
mod never_cmd;
mod p2p;
mod person_cmd;
mod recover_cmd;
mod relay_entries;
mod secret_cmd;
mod shared_cmd;
mod start_cmd;
mod status_cmd;
mod sync_cmd;
mod terminal;

/// What a command that fails says after "Error: ": its error, and what
/// caused it, as anyhow says them where no backtrace is asked for, and
/// never a backtrace. With `RUST_BACKTRACE` or `RUST_LIB_BACKTRACE` set,
/// anyhow keeps one with each error and its own `Debug` prints it after
/// what the command said (issue #354). A panic's backtrace is the panic
/// hook's, and stays.
struct Said(anyhow::Error);

impl std::fmt::Debug for Said {
    fn fmt(&self, to: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut said = String::new();
        self.write(&mut said)?;
        // An error may hold a name that another device chose, and the
        // standard library prints this one ([`out`]).
        to.write_str(&history_cmd::for_a_terminal(&said))
    }
}

impl Said {
    fn write(&self, f: &mut String) -> std::fmt::Result {
        use std::fmt::Write;
        write!(f, "{}", self.0)?;
        let causes: Vec<String> = self.0.chain().skip(1).map(ToString::to_string).collect();
        if causes.is_empty() {
            return Ok(());
        }
        write!(f, "\n\nCaused by:")?;
        let numbered = causes.len() > 1;
        for (n, cause) in causes.iter().enumerate() {
            for (i, line) in cause.split('\n').enumerate() {
                match (i, numbered) {
                    (0, true) => write!(f, "\n{n: >5}: ")?,
                    (0, false) => write!(f, "\n    ")?,
                    (_, true) => write!(f, "\n       ")?,
                    (_, false) => write!(f, "\n    ")?,
                }
                f.write_str(line)?;
            }
        }
        Ok(())
    }
}

fn main() -> Result<(), Said> {
    // `cordelia msg summary` keeps to its time from here, and is read
    // before the command line is parsed (decision 2026-10-09 §4.1).
    let started = std::time::Instant::now();
    let args: Vec<std::ffi::OsString> = std::env::args_os().collect();
    if let Some(asked) = msg_cmd::summary_asked(&args) {
        msg_cmd::summary(&asked.config, started, asked.folder, asked.others);
        return Ok(());
    }
    let cli = Cli::try_parse_from(args).unwrap_or_else(|e| not_parsed(&e));

    let done = match cli.command {
        Some(Commands::Init { new_key: true, .. }) => person_cmd::new_key(&cli.config),
        Some(Commands::Init {
            name,
            non_interactive,
            force,
            new_key: false,
        }) => cmd_init(&cli.config, name, non_interactive, force),
        Some(Commands::Status {
            line,
            json,
            waybar,
            verbose,
        }) => cmd_status(&cli.config, line, json, waybar, verbose),
        Some(Commands::Menu { json: _ }) => menu::cmd_menu(&cli.config),
        Some(Commands::Start) => cmd_start(&cli.config),
        Some(Commands::Stop) => {
            println!("cordelia stop does not work yet. It needs a PID file or a signal.");
            Ok(())
        }
        Some(Commands::Peers { json }) => cmd_peers(&cli.config, json),
        Some(Commands::Channels) => cmd_channels(&cli.config),
        Some(Commands::Stats { json }) => cmd_stats(&cli.config, json),
        Some(Commands::Id { words: false }) => cmd_pubkey(&cli.config),
        Some(Commands::Id { words: true }) => shared_cmd::id_words(&cli.config),
        Some(Commands::Phrase { name }) => person_cmd::phrase(&cli.config, name),
        Some(Commands::AddDevice { key, name }) => person_cmd::add_device(&cli.config, &key, name),
        // Two commands under one name, on two paths and two routes
        // (decision 2026-10-10 §3.2).
        Some(Commands::Accept { key, channel: None }) => person_cmd::accept(&cli.config, &key),
        Some(Commands::Accept {
            key,
            channel: Some(name),
        }) => shared_cmd::accept(&cli.config, &key, &name),
        Some(Commands::Share { name, key, words }) => {
            shared_cmd::share(&cli.config, &name, &key, words.as_deref())
        }
        Some(Commands::Label { key, label, none }) => {
            let label = if none { None } else { label };
            shared_cmd::label(&cli.config, &key, label.as_deref())
        }
        Some(Commands::Subscribe {
            name: Some(name),
            words,
            ..
        }) => shared_cmd::subscribe(&cli.config, &name, words.as_deref()),
        // With no name, it follows the repository it is run in (decision
        // 2026-11-06 (joining), rule 2).
        Some(Commands::Subscribe {
            name: None,
            new,
            remote,
            ..
        }) => shared_cmd::follow(&cli.config, new, remote.as_deref()),
        Some(Commands::Unsubscribe { name, agent, words }) => match name {
            Some(name) => {
                shared_cmd::unsubscribe(&cli.config, &name, agent.as_deref(), words.as_deref())
            }
            None => shared_cmd::unfollow(&cli.config),
        },
        Some(Commands::Shared { what }) => match what {
            SharedCommand::New { name, relays } => shared_cmd::new(&cli.config, &name, &relays),
            SharedCommand::List { keys, verbose } => shared_cmd::show(&cli.config, keys, verbose),
            SharedCommand::Seen { name, label } => {
                shared_cmd::seen(&cli.config, &name, label.as_deref())
            }
            SharedCommand::Rename {
                name,
                new_name,
                words,
            } => shared_cmd::rename(&cli.config, &name, &new_name, words.as_deref()),
            SharedCommand::Drop { name, words } => {
                shared_cmd::drop(&cli.config, &name, words.as_deref())
            }
            SharedCommand::Anew {
                name,
                relays,
                words,
            } => shared_cmd::anew(&cli.config, &name, &relays, words.as_deref()),
            SharedCommand::Move { name, to, words } => {
                shared_cmd::move_to(&cli.config, &name, to.as_deref(), words.as_deref())
            }
            SharedCommand::Stay { name, words } => {
                shared_cmd::stay(&cli.config, &name, words.as_deref())
            }
        },
        Some(Commands::RemoveDevice { key }) => person_cmd::remove_device(&cli.config, &key),
        Some(Commands::Renew) => person_cmd::renew(&cli.config),
        Some(Commands::Settle) => person_cmd::settle(&cli.config),
        // Its own exit status: 3 where the change is made and not known
        // to be at every relay (decision 2026-10-19 §4, rule 8).
        Some(Commands::ChangeMade { number, entry }) => std::process::exit(
            person_cmd::change_made(&cli.config, number, entry.as_deref()),
        ),
        Some(Commands::Recover { name }) => recover_cmd::recover(&cli.config, name),
        Some(Commands::RecoverMade {
            number,
            cut_short,
            channel_read,
            carried_to,
            carried_relays,
        }) => {
            let cut_short =
                recover_cmd::CutShort::handed(cut_short, channel_read, carried_to, carried_relays);
            std::process::exit(recover_cmd::recover_made(&cli.config, number, cut_short))
        }
        Some(Commands::Devices { clear }) => person_cmd::devices(&cli.config, clear),
        Some(Commands::Sync { what }) => cmd_sync(&cli.config, what),
        Some(Commands::History {
            of,
            removed,
            since,
            what,
        }) => match what {
            None => history_cmd::list(&cli.config, of.as_deref(), removed, since.as_deref()),
            Some(HistoryCommand::Show { id }) => history_cmd::show(&cli.config, &id),
            Some(HistoryCommand::Drop { of, file, all }) => {
                history_cmd::drop(&cli.config, of.as_deref(), file.as_deref(), all)
            }
        },
        Some(Commands::Restore { ids }) => history_cmd::restore(&cli.config, &ids),
        Some(Commands::Secret { what }) => match what {
            SecretCommand::Login { vault } => secret_cmd::login(&cli.config, &vault),
            SecretCommand::Logout { vault } => secret_cmd::logout(&cli.config, &vault),
            SecretCommand::Add {
                name,
                vault,
                mount,
                path,
                field,
            } => secret_cmd::add(
                &cli.config,
                &secret_cmd::Adds {
                    name,
                    vault,
                    mount,
                    path,
                    field,
                },
            ),
            SecretCommand::List => secret_cmd::list(&cli.config),
            SecretCommand::Accept { name } => secret_cmd::accept(&cli.config, &name),
            SecretCommand::Names { session: _ } => {
                secret_cmd::names(&cli.config, started);
                Ok(())
            }
            // Its exit code is the program's.
            SecretCommand::Run { env, program } => {
                match secret_cmd::run(&cli.config, &env, &program) {
                    Ok(code) => std::process::exit(code),
                    Err(why) => Err(why),
                }
            }
            SecretCommand::Set { name } => secret_cmd::set(&cli.config, &name),
            SecretCommand::Rm { name } => secret_cmd::rm(&cli.config, &name),
            SecretCommand::Clear { file } => secret_cmd::clear(&cli.config, &file),
            SecretCommand::Removed => secret_cmd::removed(&cli.config),
            SecretCommand::Setup => secret_cmd::setup(&cli.config),
            SecretCommand::Seed => secret_cmd::answers_with_a_seed(),
        },
        Some(Commands::Msg { what }) => match what {
            // Read before the command line was parsed: here only where
            // the parser printed its help and stopped.
            MsgCommand::Summary { folder } => {
                msg_cmd::summary(&cli.config, started, folder, false);
                Ok(())
            }
            MsgCommand::Read {
                id,
                next_shared,
                folder,
                verbose,
            } => match (id, next_shared) {
                // A shared message's header says its thread and counts
                // only with `-v`, as one of your own agents' does
                // (decision 2026-10-10 §5.3).
                (_, true) => msg_cmd::read_next_shared(&cli.config, folder.as_deref(), verbose),
                (Some(id), false) => msg_cmd::read(&cli.config, &id, folder.as_deref(), verbose),
                (None, false) => unreachable!("the parser asks for an id or --next-shared"),
            },
            MsgCommand::Send {
                channel,
                words,
                to,
                all,
                reply,
                ask,
                re,
                folder,
            } => msg_cmd::send(
                &cli.config,
                &msg_cmd::SendFlags {
                    channel,
                    words,
                    to,
                    all,
                    reply,
                    ask,
                    re,
                    folder,
                },
            ),
            MsgCommand::Log {
                json: true, read, ..
            } => msg_cmd::log_for_a_display(&cli.config, read),
            MsgCommand::Log {
                since,
                read,
                verbose,
                ..
            } => msg_cmd::log(&cli.config, since.as_deref(), read, verbose),
            MsgCommand::Mark { value } => msg_cmd::mark(&cli.config, &value),
            MsgCommand::Display { state } => {
                msg_cmd::display(&cli.config, state.map(|state| state == "on"))
            }
            MsgCommand::Allow {
                words,
                all,
                for_time,
            } => msg_cmd::allow(
                &cli.config,
                &msg_cmd::AllowArgs {
                    words,
                    all,
                    for_time,
                },
            ),
        },
        None => {
            println!("Cordelia v{}", env!("CARGO_PKG_VERSION"));
            println!("{ABOUT}");
            println!();
            println!("Run cordelia --help to see how to use it.");
            Ok(())
        }
    };
    done.map_err(Said)
}

/// What the parser said in the place of a command, and the end of the
/// process with its exit code. The help and the version are the program's
/// own words, and clap prints them. An error says back what was typed or
/// pasted: it goes out as every error does, without clap's colour, and
/// clap leaves out the escape sequences in it.
fn not_parsed(e: &clap::Error) -> ! {
    if !e.use_stderr() {
        e.exit()
    }
    let _ = out::say_error(&e.render().to_string());
    std::process::exit(e.exit_code())
}

// ── cordelia status ────────────────────────────────────────────────

/// The line of the plain `cordelia status` that says what the status line
/// says (decision 2026-10-24, rule 5): its label says "Memory" once, and
/// the words come without their first word, as a tooltip's do
/// ([`indicator::without_memory`]). The line itself, the bar and `--json`
/// keep their words.
fn memory_line(summary: &str) -> String {
    format!("  Memory:    {}", indicator::without_memory(summary))
}

/// The line of the plain `cordelia status` that says the one hold of a
/// shared channel (decision 2026-10-10 §9): its label says "Shared" once,
/// and the words come without their first word.
fn shared_line(says: &str) -> String {
    format!("  Shared:    {}", indicator::without_shared(says))
}

/// The line of the plain `cordelia status` that says the hold of agents
/// that wait for their person (decision 2026-10-25, rule 4): its label
/// says "Messages", and the words are the line's own.
fn messages_line(says: &str) -> String {
    format!("  Messages:  {says}")
}

// ── Signal handling ───────────────────────────────────────────────

/// Wait for SIGINT (Ctrl+C), SIGTERM (systemd, launchd, Docker) or SIGQUIT.
async fn shutdown_signal() {
    let ctrl_c = tokio::signal::ctrl_c();

    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let mut sigterm =
            signal(SignalKind::terminate()).expect("failed to register SIGTERM handler");
        // SIGQUIT stops the node as the others do. Left alone it would end
        // the process with a core, and the node's keys are in its memory.
        let mut sigquit = signal(SignalKind::quit()).expect("failed to register SIGQUIT handler");

        tokio::select! {
            _ = ctrl_c => { tracing::info!("received SIGINT"); }
            _ = sigterm.recv() => { tracing::info!("received SIGTERM"); }
            _ = sigquit.recv() => { tracing::info!("received SIGQUIT"); }
        }
    }

    #[cfg(not(unix))]
    {
        ctrl_c.await.expect("failed to listen for Ctrl+C");
        tracing::info!("received SIGINT");
    }
}

// ── Tracing ───────────────────────────────────────────────────────

/// What the log takes at `level`. At debug and below it has the warnings of the QUIC library
/// too, above all why the system did not send a packet. At any higher level a device that is
/// off the network would have such a line for each dial.
fn log_filter(level: &str) -> String {
    let quic = match level.to_ascii_lowercase().as_str() {
        "debug" | "trace" => ",quinn=warn,quinn_udp=warn",
        _ => "",
    };
    format!("cordelia={level},actix_web=warn{quic}")
}

/// The node's log, at `level` unless `RUST_LOG` says otherwise, on
/// stdout, in `format` (#105). Text is in colour only at a terminal, where
/// `NO_COLOR` is not set. JSON is one object a line, never in colour, with
/// each field of an event beside its message and the part of the node
/// that wrote it (`target`). Where stdout is the log's file in `data_dir`,
/// as launchd writes it on macOS, the node cuts the file itself (issue
/// #394, [`log_cut`]).
fn init_tracing(level: &str, format: config::LogFormat, data_dir: &std::path::Path) {
    use tracing_subscriber::EnvFilter;

    let filter =
        EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new(log_filter(level)));

    // A line that cannot be written, as on a full disk, is lost and nothing
    // more. The subscriber would report that on standard error, which a
    // service has in the same file, and a report that fails there ends the
    // process.
    let log = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .log_internal_errors(false);
    #[cfg(unix)]
    let log = log.with_writer(std::sync::Mutex::new(log_cut::NodeLog::cut_at(data_dir)));
    #[cfg(not(unix))]
    let _ = data_dir;
    match format {
        config::LogFormat::Text => {
            let colour =
                out::is_a_terminal() && std::env::var_os("NO_COLOR").is_none_or(|v| v.is_empty());
            log.fmt_fields(FieldsShown)
                .with_target(false)
                .with_ansi(colour)
                .init();
        }
        config::LogFormat::Json => log
            .json()
            .flatten_event(true)
            .with_current_span(false)
            .with_span_list(false)
            .with_ansi(false)
            .init(),
    }
}

/// The fields of an event as the text log writes them: as the subscriber
/// does, with no colour, and then shown as a name is printed (decision
/// 2026-10-04 §16). A field may hold a file's name that another device
/// chose, and a person reads the log at a terminal. (The JSON log writes
/// it as JSON does.)
struct FieldsShown;

impl<'to> tracing_subscriber::fmt::FormatFields<'to> for FieldsShown {
    fn format_fields<R: tracing_subscriber::field::RecordFields>(
        &self,
        mut to: tracing_subscriber::fmt::format::Writer<'to>,
        fields: R,
    ) -> std::fmt::Result {
        use tracing_subscriber::fmt::format::{DefaultFields, Writer};
        let mut said = String::new();
        DefaultFields::new().format_fields(Writer::new(&mut said), fields)?;
        to.write_str(&history_cmd::printable(&said))
    }
}

#[cfg(test)]
mod tests {
    /// The warnings of the QUIC library are in a log at debug, and in no log at info.
    #[test]
    fn a_log_at_debug_has_the_warnings_of_the_quic_library() {
        assert_eq!(log_filter("info"), "cordelia=info,actix_web=warn");
        for level in ["debug", "TRACE"] {
            let filter = log_filter(level);
            assert!(filter.ends_with(",quinn=warn,quinn_udp=warn"), "{filter}");
            assert!(tracing_subscriber::EnvFilter::try_new(filter).is_ok());
        }
    }

    /// The counts of one report agree: a folder that is not mapped does
    /// not sync, and is neither counted nor waits; a folder of a report
    /// that does not say whether it is mapped is taken to be, so that
    /// nothing disappears.
    #[test]
    fn test_the_counts_of_a_report_are_of_the_folders_that_sync() {
        use serde_json::json;
        let report = json!({ "folders": [
            { "project": "mapped", "mapped": true, "waiting": true, "files_so_far": 4,
              "unread": ["a.md", "b.md"], "unread_more": 3 },
            { "project": "found", "mapped": false, "waiting": true, "files_so_far": 9 },
            { "project": "older", "waiting": false },
        ]});
        let listed: Vec<&serde_json::Value> = super::folders_that_sync(&report)
            .map(|f| &f["project"])
            .collect();
        assert_eq!(listed, [&json!("mapped"), &json!("older")]);
        let mut facts = super::indicator::Facts::default();
        super::folder_facts(&mut facts, &report);
        assert_eq!((facts.folders, facts.projects_waiting), (2, 1));
        assert_eq!(facts.files_so_far, 4);
        // Those of no known name are counted too.
        assert_eq!(facts.unread_files, 5);
    }

    /// A folder on the never-sync list is said at once. One that git does not
    /// tell of is held from the start, and is said only once that has lasted:
    /// git can be slow while a computer starts (cordelia-node#50). One that
    /// was unmapped is said by no status.
    #[test]
    fn a_git_that_is_slow_at_a_start_is_no_alarm() {
        use serde_json::json;
        let of = |why: serde_json::Value, since: i64, mapped: bool| {
            let held = json!({ "folder": "/srv/app", "name": "app", "mapped": mapped,
                "why": why, "says": "it is so", "since": since });
            let mut facts = super::indicator::Facts::default();
            let never = json!({ "read": true, "held": [held] });
            super::never_facts(&mut facts, &never, 1_000);
            assert!(!facts.never_not_read);
            (
                facts.never_held.pop().map(|held| held.git),
                facts.never_waits,
            )
        };
        let by = json!({ "by": ["app", null] });
        let not_told = json!({ "not_told": ["/srv/a b", "late"] });
        let lasted = 1_000 - super::indicator::STALE_REPORT_SECS;
        assert_eq!(of(by.clone(), 1_000, true), (Some(None), 0));
        assert_eq!(of(by, 1_000, false), (None, 0));
        assert_eq!(of(not_told.clone(), lasted, true), (None, 1));
        let git = Some(Some("'/srv/a b'".to_string()));
        assert_eq!(of(not_told, lasted - 1, true), (git, 0));
        assert_eq!(of("not_asked".into(), 0, true), (None, 1));
        assert_eq!(of("not_read".into(), 0, true), (None, 0));
    }

    /// A folder's row says why it does not sync, or that it does and how
    /// many of its files failed in the last cycle: those listed, and those
    /// only counted.
    #[test]
    fn test_a_folders_row_says_how_many_files_failed() {
        use serde_json::json;
        let state = |folder: serde_json::Value| super::folder_state(&folder);
        assert_eq!(state(json!({})), "syncs");
        assert_eq!(state(json!({ "failed": [], "failed_more": 0 })), "syncs");
        let one = json!({ "name": "a.md", "error": "why" });
        assert_eq!(
            state(json!({ "failed": [one] })),
            "syncs, but 1 file did not sync"
        );
        assert_eq!(
            state(json!({ "failed": [one, one], "failed_more": 3 })),
            "syncs, but 5 files did not sync"
        );
        // Why the folder does not sync at all comes first.
        assert_eq!(
            state(json!({ "error": "it is gone", "failed": [one] })),
            "error: it is gone"
        );
        assert_eq!(
            state(json!({ "waiting": true })),
            "waits for its channel from a relay"
        );
        // And how far a first read is, so that it is said where a notice has
        // the line (#489).
        let far = |files| state(json!({ "waiting": true, "files_so_far": files }));
        assert_eq!(far(0), "waits for its channel from a relay");
        assert_eq!(far(1), "waits for its channel from a relay, 1 file so far");
        assert_eq!(
            far(412),
            "waits for its channel from a relay, 412 files so far"
        );
    }

    /// While the files of a folder come for the first time, `cordelia sync
    /// status` says how long that takes, and only then (#489): not where none
    /// came, as just after a new name was mapped, nor of a folder that waits
    /// with an edit, nor beside a node that does not say which it is.
    #[test]
    fn a_first_read_says_how_long_it_takes() {
        use serde_json::json;
        let says = |folder| super::first_read_says(&[json!({ "waiting": false }), folder]);
        let takes = "It takes about a minute to fetch 2 MB of memory. A folder gets its files \
                     when all of them are here.";
        for (files, said) in [(0, None), (1, Some(takes)), (412, Some(takes))] {
            let folder = json!({ "waiting": true, "files_so_far": files });
            assert_eq!(says(folder).as_deref(), said);
        }
        assert_eq!(says(json!({ "waiting": true })), None);
        assert_eq!(super::first_read_says(&[]), None);
    }

    /// A file that a secret stops is said with whose value it is, what to do,
    /// and the command that lets it go (decision 2026-12-22 (secrets), rule 7).
    /// The level says that there is one, by the same report.
    #[test]
    fn a_file_that_a_secret_stops_is_said_with_the_way_out() {
        use serde_json::json;
        let folder = json!({
            "folder": "/data/-work", "mapped": true,
            "holds_a_secret": [
                { "file": "a.md", "whose": "github-token", "took_too_long": false },
                { "file": "b c.md", "whose": "login/work", "took_too_long": true },
                { "file": "d.md", "whose": "later/kind", "took_too_long": false },
                { "file": "e.md", "whose": "pin", "took_too_long": false, "needs_clear": true },
                { "file": "f.md", "whose": "pin", "took_too_long": true, "needs_clear": true },
            ],
        });
        let lines = super::stopped_by_secrets(&folder);
        assert_eq!(
            lines[0],
            "not synced (it has the value of the secret github-token in it): \
             /data/-work/memory/a.md\n    Write the name in the place of the value. The file \
             syncs then.\n    If this is not the secret, run cordelia secret clear \
             /data/-work/memory/a.md"
        );
        assert_eq!(
            lines[1],
            "not synced (the check for secrets took too long): /data/-work/memory/b c.md\n    \
             Most of that time was for the login to the vault work. Split the file into smaller \
             ones.\n    Or run cordelia secret clear '/data/-work/memory/b c.md'\n    Then \
             Cordelia does not look for that secret in this file."
        );
        assert!(
            lines[2].contains("the value of the secret later/kind"),
            "{}",
            lines[2]
        );
        // Of one that the node cannot check again, `clear` is the only way.
        assert_eq!(
            lines[3],
            "not synced (it had the value of the secret pin in it): /data/-work/memory/e.md\n    \
             If the value is still in the file, take it out. Then run cordelia secret clear \
             /data/-work/memory/e.md"
        );
        assert_eq!(
            lines[4],
            "not synced (the check for secrets took too long): /data/-work/memory/f.md\n    Most \
             of that time was for the secret pin. If a secret is in the file, take it out. Then \
             run cordelia secret clear /data/-work/memory/f.md"
        );
        assert_eq!(super::stopped_by_secrets(&json!({})), [""; 0]);
        let mut facts = super::indicator::Facts::default();
        super::folder_facts(&mut facts, &json!({ "folders": [folder] }));
        assert_eq!(facts.holds_a_secret, lines);
    }

    /// A part of a node, for these tests: it runs until it is told to stop,
    /// and then takes `to_stop` to finish, or never does.
    async fn part(
        mut stop: tokio::sync::watch::Receiver<bool>,
        to_stop: Option<std::time::Duration>,
    ) -> Result<(), String> {
        while !*stop.borrow_and_update() {
            if stop.changed().await.is_err() {
                std::future::pending::<()>().await;
            }
        }
        match to_stop {
            Some(time) => tokio::time::sleep(time).await,
            None => std::future::pending::<()>().await,
        }
        Ok(())
    }

    /// Run two such parts as a node does. The node is told to stop after
    /// `told_after`, if at all. The parts take `server` and `p2p` to stop.
    /// Returns how the run ended and how long it took.
    async fn run_parts(
        told_after: Option<std::time::Duration>,
        server: Option<std::time::Duration>,
        p2p: Option<std::time::Duration>,
    ) -> (
        Stopped<Result<(), String>, Result<(), String>>,
        std::time::Duration,
    ) {
        let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let began = tokio::time::Instant::now();
        let stopped = run_until_stopped(
            part(stop_rx.clone(), server),
            part(stop_rx, p2p),
            async {
                match told_after {
                    Some(time) => tokio::time::sleep(time).await,
                    None => std::future::pending::<()>().await,
                }
            },
            move || {
                let _ = stop_tx.send(true);
            },
            AT_MOST,
        )
        .await;
        (stopped, began.elapsed())
    }

    const AT_MOST: std::time::Duration = std::time::Duration::from_secs(30);
    const DAY: std::time::Duration = std::time::Duration::from_secs(86_400);

    fn secs(n: u64) -> Option<std::time::Duration> {
        Some(std::time::Duration::from_secs(n))
    }

    /// A node that is told to stop exits within a bounded time, whatever
    /// one of its parts is waiting for: a part that never finishes is
    /// waited for only so long, and the node says which part it was.
    #[tokio::test(start_paused = true)]
    async fn a_node_told_to_stop_waits_for_its_parts_only_so_long() {
        // The HTTP server never finishes stopping.
        let (stopped, took) = tokio::time::timeout(DAY, run_parts(secs(5), None, secs(1)))
            .await
            .expect("a part that never finishes was waited for without end");
        assert_eq!(took, secs(5).unwrap() + AT_MOST);
        assert!(stopped.told);
        assert!(stopped.server.is_none(), "the server never finished");
        assert_eq!(stopped.p2p, Some(Ok(())));
        assert!(
            stopped.result().is_err(),
            "a node that gave up on a part did not stop cleanly"
        );

        // Nor does the peer-to-peer loop.
        let (stopped, took) = tokio::time::timeout(DAY, run_parts(secs(5), secs(1), None))
            .await
            .expect("a part that never finishes was waited for without end");
        assert_eq!(took, secs(5).unwrap() + AT_MOST);
        assert_eq!(stopped.server, Some(Ok(())));
        assert!(stopped.p2p.is_none(), "the loop never finished");

        // Parts that finish are waited for, and no longer.
        let (stopped, took) = run_parts(secs(5), secs(2), secs(1)).await;
        assert_eq!(took, secs(7).unwrap());
        assert_eq!((stopped.server, stopped.p2p), (Some(Ok(())), Some(Ok(()))));
    }

    /// The time a node waits is for both parts together, counted from when
    /// it is told to stop: a part does not get the whole of it again after
    /// the other has finished.
    #[tokio::test(start_paused = true)]
    async fn the_time_to_stop_is_for_the_whole_node() {
        let (stopped, took) = tokio::time::timeout(DAY, run_parts(secs(5), secs(20), None))
            .await
            .unwrap();
        assert_eq!(took, secs(5).unwrap() + AT_MOST);
        assert_eq!(stopped.server, Some(Ok(())));
        assert!(stopped.p2p.is_none());
    }

    /// A node that is not told to stop runs on, however long, and its parts
    /// are not told to stop.
    #[tokio::test(start_paused = true)]
    async fn a_node_that_is_not_told_to_stop_runs_on() {
        assert!(
            tokio::time::timeout(DAY, run_parts(None, secs(1), secs(1)))
                .await
                .is_err(),
            "a node stopped though it was not told to"
        );
    }

    /// A node whose part ends by itself stops: the other part is told to
    /// stop, and the node exits with a failure, so that whatever runs it
    /// starts it again. A node that ran on without its peer-to-peer loop
    /// would answer its local API and sync nothing.
    #[tokio::test(start_paused = true)]
    async fn a_node_whose_part_ends_by_itself_stops() {
        for which in ["the peer-to-peer loop", "the HTTP server"] {
            let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
            let ends = async {
                tokio::time::sleep(std::time::Duration::from_secs(10)).await;
                Err::<(), String>("it broke".into())
            };
            let other = part(stop_rx.clone(), secs(1));
            let began = tokio::time::Instant::now();
            let run = async {
                let stop = move || {
                    let _ = stop_tx.send(true);
                };
                let never = std::future::pending::<()>();
                if which == "the HTTP server" {
                    run_until_stopped(ends, other, never, stop, AT_MOST).await
                } else {
                    let stopped = run_until_stopped(other, ends, never, stop, AT_MOST).await;
                    Stopped {
                        told: stopped.told,
                        server: stopped.p2p,
                        p2p: stopped.server,
                    }
                }
            };
            let stopped = tokio::time::timeout(DAY, run)
                .await
                .unwrap_or_else(|_| panic!("the node ran on though {which} had ended"));
            // The part that ended is in `server` here, whichever it was.
            assert_eq!(began.elapsed(), secs(11).unwrap(), "{which}");
            assert!(!stopped.told, "{which}");
            assert_eq!(stopped.server, Some(Err("it broke".into())), "{which}");
            assert_eq!(
                stopped.p2p,
                Some(Ok(())),
                "{which}: the other part was told to stop"
            );
            assert!(*stop_rx.borrow(), "{which}");
            assert!(
                stopped.result().is_err(),
                "{which}: the node must exit with a failure"
            );
        }
    }

    /// What a node exits with: success only if it was told to stop, and
    /// both its parts stopped in time and without failing.
    #[test]
    fn a_node_exits_with_a_failure_unless_it_stopped_cleanly() {
        type Ended = Option<Result<(), String>>;
        let stopped = |told, server: Ended, p2p: Ended| Stopped { told, server, p2p };
        let ok = || Some(Ok(()));
        let failed = || Some(Err("it broke".to_string()));
        assert!(stopped(true, ok(), ok()).result().is_ok());
        for (told, server, p2p) in [
            (false, ok(), ok()),
            (true, None, ok()),
            (true, ok(), None),
            (true, failed(), ok()),
            (true, ok(), failed()),
            (false, None, failed()),
        ] {
            let why = stopped(told, server.clone(), p2p.clone()).result();
            assert!(why.is_err(), "{told} {server:?} {p2p:?}");
        }
        // It says what went wrong.
        let why = stopped(false, failed(), ok())
            .result()
            .unwrap_err()
            .to_string();
        assert!(
            why.contains("nothing told the node to stop. The HTTP server failed: it broke"),
            "{why}"
        );
    }

    use super::*;

    /// On a personal node `cordelia channels` says the names that the
    /// device holds, each with what it stores of the name's channel
    /// (decision 2026-10-04 §10): with none held, it says how one comes to
    /// be held.
    #[test]
    fn test_channels_on_a_device_lists_the_names_it_holds() {
        let conn = cordelia_storage::db::open_in_memory().unwrap();
        let none = names_held(&conn).unwrap();
        assert_eq!(none.len(), 1, "{none:?}");
        assert!(none[0].starts_with("No names yet."), "{none:?}");
        assert!(none[0].contains("cordelia sync map"), "{none:?}");

        let identity = NodeIdentity::generate().unwrap();
        let phrase = cordelia_crypto::phrase::Phrase::generate().unwrap();
        let now = 1_790_000_000;
        cordelia_api::person::first_statement(&conn, &identity, &phrase, "desktop", now).unwrap();
        cordelia_api::person::hold_name(&conn, "team", now).unwrap();
        cordelia_api::person::hold_name(&conn, "lab", now).unwrap();
        let listed = names_held(&conn).unwrap();
        assert_eq!(listed.len(), 3, "{listed:?}");
        assert!(listed[0].starts_with("NAME"), "{listed:?}");
        assert!(
            listed[1].starts_with("lab ") && listed[1].ends_with(" -"),
            "{listed:?}"
        );
        assert!(listed[2].starts_with("team "), "{listed:?}");
        // What it stores of a name's channel is counted.
        let team = cordelia_storage::person::channel_of_name(&conn, "team")
            .unwrap()
            .unwrap();
        assert_eq!(
            cordelia_storage::usage::stored_of_channel(&conn, &team).unwrap(),
            (0, None)
        );
    }

    #[test]
    fn test_p2p_bind_addr() {
        let v4 = p2p_bind_addr("0.0.0.0:9474", 9474).unwrap();
        assert_eq!(v4.to_string(), "0.0.0.0:9474");
        // The port always comes from p2p_port.
        assert_eq!(p2p_bind_addr("0.0.0.0:9474", 19474).unwrap().port(), 19474);
        // Names resolve (Fly's fly-global-services is a hosts-file name).
        assert!(
            p2p_bind_addr("localhost:9474", 9474)
                .unwrap()
                .ip()
                .is_loopback()
        );
        assert!(p2p_bind_addr("[::]:9474", 9474).unwrap().is_ipv6());
        // Missing host falls back to all interfaces.
        assert_eq!(
            p2p_bind_addr(":9474", 9474).unwrap().to_string(),
            "0.0.0.0:9474"
        );
        assert!(p2p_bind_addr("no-such-host.invalid:9474", 9474).is_err());
    }

    /// **A device dials IPv4 and IPv6, whatever address `init` wrote**
    /// (decision 2027-01-01, rule 3): `0.0.0.0` and `[::]` name none.
    /// An address that `listen_addr` names is kept, and so is the socket of a
    /// personal node that listens, and of a relay.
    #[tokio::test]
    async fn a_device_dials_ipv4_and_ipv6_unless_it_names_an_address() {
        let identity = NodeIdentity::generate().unwrap();
        // Where a socket of `[network]` so is bound, given a free port, and
        // whether it dials IPv6.
        let at = |role: &str, listen: Option<bool>, addr: &str| {
            let free = std::net::UdpSocket::bind("0.0.0.0:0").unwrap();
            let port = free.local_addr().unwrap().port();
            drop(free);
            let network = config::NetworkConfig {
                role: role.into(),
                listen,
                listen_addr: addr.into(),
                ..Config::default().network
            };
            use cordelia_network::connection::Sockets;
            let to = (std::net::Ipv4Addr::LOCALHOST, 1).into();
            let (bound, ipv6) = match p2p_sockets(&identity, &network, port).unwrap() {
                Sockets::Listens(endpoint) => (endpoint, false),
                Sockets::Dials(dialler) => (dialler.endpoint_to(to).unwrap(), dialler.dials_ipv6()),
            };
            (bound.local_addr().unwrap(), port, ipv6)
        };
        for none_named in ["0.0.0.0:9474", "[::]:9474", ":9474"] {
            let (at, _, ipv6) = at("personal", None, none_named);
            assert!(ipv6 && at.ip().is_unspecified(), "{none_named}: {at}");
        }
        for (role, listen) in [("personal", None), ("relay", Some(false))] {
            let (at, _, ipv6) = at(role, listen, "127.0.0.1:9474");
            assert_eq!((at.ip().to_string().as_str(), ipv6), ("127.0.0.1", false));
        }
        for (role, listen) in [("personal", Some(true)), ("relay", None)] {
            let (at, port, _) = at(role, listen, "0.0.0.0:9474");
            assert_eq!(at.to_string(), format!("0.0.0.0:{port}"), "{role}");
        }
    }

    #[test]
    fn test_what_a_run_of_sync_claude_changed() {
        let settings = |v: serde_json::Value| v;
        let off = settings(
            serde_json::json!({ "enabled": false, "all": false, "home": true,
            "exclude": [], "mappings": [] }),
        );
        let on = settings(serde_json::json!({ "enabled": true, "dir": "/srv/claude",
            "all": false, "home": true, "exclude": [], "mappings": [] }));
        assert_eq!(
            setting_changes(&off, &on),
            ["Sync turned on.", "Claude Code directory: /srv/claude."]
        );
        assert_eq!(setting_changes(&on, &on), ["No settings changed."]);

        // The scope that a node says, and the list of exclusions that it
        // stores, are no setting of the command's: nothing is said of
        // either.
        let other = settings(serde_json::json!({ "enabled": true, "dir": "/srv/other",
            "all": true, "home": false, "exclude": ["github.com/o/x"],
            "mappings": [{ "folder": "/srv/notes", "name": "lab-notes" }] }));
        assert_eq!(
            setting_changes(&on, &other),
            [
                "Claude Code directory: /srv/other (was /srv/claude).",
                "Home memory: kept off this device.",
            ]
        );
        assert_eq!(
            setting_changes(&other, &on),
            [
                "Claude Code directory: /srv/claude (was /srv/other).",
                "Home memory: no longer kept off this device.",
                "Unmapped: /srv/notes (lab-notes).",
            ]
        );
    }

    /// What a recovery hands the process that waits for its look is read
    /// back as it was handed (decision 2026-10-19, rule 10): a relay whose
    /// name begins with "-" is not read as a flag.
    #[test]
    fn what_a_recovery_hands_on_is_read_back_whatever_its_relays_are_called() {
        use clap::Parser;
        let held = "-relay.example:9474 and b.example:9474";
        let cut = recover_cmd::CutShort::handed(
            Some("(w1 w2 w3 w4) \"laptop\"".into()),
            recover_cmd::ChannelRead::Whole,
            Some(held.into()),
            2,
        )
        .unwrap();
        let line = [
            vec![
                "cordelia".to_string(),
                recover_cmd::MADE_COMMAND.into(),
                "3".into(),
            ],
            cut.args(),
        ]
        .concat();
        match super::Cli::try_parse_from(line).map(|cli| cli.command) {
            Ok(Some(super::Commands::RecoverMade {
                carried_to,
                carried_relays,
                ..
            })) => {
                assert_eq!(carried_to.as_deref(), Some(held));
                assert_eq!(carried_relays, 2);
            }
            Ok(_) => panic!("no recover-made"),
            Err(e) => panic!("{e}"),
        }
    }

    /// What is no more is refused by the command, before anything is sent
    /// (decision 2026-10-04 §10.1): `--all`, with whatever beside it;
    /// `--exclude`; and `exclude` and `include`, each with what to do
    /// instead. `--mapped-only` is taken, and so is everything else.
    #[test]
    fn test_what_is_no_more_is_refused_before_anything_is_sent() {
        use clap::Parser;
        let asked = |args: &[&str]| -> Option<&'static str> {
            let line = [&["cordelia", "sync"], args].concat();
            match super::Cli::parse_from(line).command {
                Some(super::Commands::Sync { what }) => refused_before_sending(&what),
                _ => panic!("{args:?} is no sync command"),
            }
        };
        for everything in [
            &["claude", "--all"][..],
            &["claude", "--all", "--dir", "/srv/claude"],
            &["claude", "--all", "--reset"],
            &["claude", "--all", "--no-home"],
            &["claude", "--all", "--exclude", "x"],
        ] {
            let said = asked(everything).unwrap_or_else(|| panic!("{everything:?} is sent"));
            assert!(said.contains("Only mapped folders sync"), "{said}");
            assert!(said.contains("nothing changed"), "{said}");
            assert!(said.contains("cordelia sync map <folder>"), "{said}");
        }
        for exclusion in [
            &["claude", "--exclude", "github.com/client-co/app"][..],
            &["claude", "--exclude", "a", "--exclude", "b", "--reset"],
            &["exclude", "github.com/client-co/app"],
            &["include", "github.com/client-co/app"],
        ] {
            let said = asked(exclusion).unwrap_or_else(|| panic!("{exclusion:?} is sent"));
            assert!(said.contains("there is nothing to exclude"), "{said}");
            assert!(said.contains("cordelia sync unmap <folder>"), "{said}");
            assert!(said.contains("cordelia sync map <folder>"), "{said}");
        }
        for sent in [
            &["claude"][..],
            &["claude", "--mapped-only"],
            &["claude", "--dir", "/srv/claude", "--no-home", "--reset"],
            &["map", "/srv/notes", "lab"],
            &["unmap", "lab"],
            &["home", "on"],
            &["home", "off"],
            &["off"],
            &["status"],
        ] {
            assert_eq!(asked(sent), None, "{sent:?}");
        }
        assert!(ONLY_MAPPED_FOLDERS_SYNC.contains("There is no other scope."));
    }

    /// The list of what is found prints `cordelia sync map` only where it
    /// maps what was found, and the reason in its place otherwise
    /// (decision 2026-10-04 §10.1): from the entry as the node carries
    /// it, for each kind of folder.
    #[test]
    fn test_a_map_command_is_printed_only_where_it_maps_what_was_found() {
        let home = real_home().display().to_string();
        let row = |found: serde_json::Value| found_row(&found, None, &[]);
        let json = |text: &str| serde_json::from_str::<serde_json::Value>(text).unwrap();
        let claude = format!("{home}/.claude/projects");

        // What `map` would sync: the command, with its directory.
        let project = serde_json::json!({
            "folder": format!("{claude}/-x-Work-cn"), "cwd": format!("{home}/Work/cn"),
            "name": "github.com/o/cn", "mappable": true,
        });
        assert_eq!(
            row(project.clone()),
            [
                "~/Work/cn",
                "github.com/o/cn",
                "cordelia sync map ~/Work/cn"
            ]
        );
        // One that needs a name: the command asks for one, and says why.
        let needs = serde_json::json!({
            "folder": format!("{claude}/-x-notes"), "cwd": format!("{home}/notes"), "name": null,
            "mappable": true, "needs_name": true, "says": "needs a name (not a git project)",
        });
        assert_eq!(
            row(needs),
            [
                "~/notes",
                "needs a name (not a git project)",
                "cordelia sync map ~/notes <name>"
            ]
        );
        let taken = serde_json::json!({
            "folder": format!("{claude}/-x-src-cn"), "cwd": format!("{home}/src/cn"),
            "name": "github.com/o/cn", "mappable": true, "needs_name": true,
            "says": "github.com/o/cn already syncs from ~/Work/cn. Give this one its own name, \
                     or unmap ~/Work/cn first",
        });
        assert_eq!(
            row(taken)[1..],
            [
                "github.com/o/cn already syncs from ~/Work/cn. Give this one its own name, or \
                 unmap ~/Work/cn first",
                "cordelia sync map ~/src/cn <name>"
            ]
        );
        // The home directory's own entry, with what maps it: as `~`, or
        // under the name it last had here.
        let home_entry = serde_json::json!({
            "folder": format!("{claude}/-x"), "cwd": home, "name": "~",
            "mappable": true, "home": true,
        });
        assert_eq!(
            row(home_entry.clone()),
            ["~", "home memory", "cordelia sync map ~ --home"]
        );
        assert_eq!(
            found_row(&home_entry, Some("team"), &[]),
            [
                "~",
                "home memory (last synced as team)",
                "cordelia sync home on"
            ]
        );
        // What the other devices sync is marked.
        let others = ["github.com/o/cn".to_string(), "~".to_string()];
        assert_eq!(
            found_row(&project, None, &others)[1],
            "github.com/o/cn (your other devices sync it)"
        );
        assert_eq!(
            found_row(&home_entry, Some("team"), &others)[1],
            "home memory (last synced as team)"
        );

        // What `map` would not sync: no command, and the reason in its
        // place, for each reason there is.
        for (why, says) in [
            (
                "outside_home",
                "it is outside your home directory, so it cannot be mapped",
            ),
            ("directory_gone", "its directory is gone"),
            (
                "home_not_set",
                "HOME is not set for the node. Nothing can be mapped until it is set",
            ),
            ("git_not_run", "the node cannot run git"),
            (
                "memory_elsewhere",
                "Claude Code now keeps its memory with /x, a git repository",
            ),
            ("path_too_long", "its path is longer than 200 characters"),
            (
                "another_claude_dir",
                "it is not under the Claude Code directory",
            ),
        ] {
            let cannot = serde_json::json!({
                "folder": format!("{claude}/-srv-app"), "cwd": null, "directory": "/srv/app",
                "name": "github.com/o/app", "mappable": false, "why_not": why, "says": says,
            });
            let printed = row(cannot);
            assert_eq!(printed, ["/srv/app", "github.com/o/app", says], "{why}");
            assert!(!printed.join(" ").contains("cordelia sync map"), "{why}");
        }
        let no_name = json(
            r#"{"folder":"/c/projects/-srv-n","cwd":null,"directory":"/srv/n","name":null,
                "mappable":false,"why_not":"outside_home","says":"outside your home directory"}"#,
        );
        assert_eq!(
            row(no_name),
            ["/srv/n", "not a git project", "outside your home directory"]
        );
        // No directory known: the folder, and that.
        let unknown = json(
            r#"{"folder":"/c/projects/-gone","cwd":null,"name":null,"mappable":false,
                "why_not":"no_directory","says":"its directory is not known"}"#,
        );
        assert_eq!(
            row(unknown),
            ["/c/projects/-gone", "its directory is not known"]
        );
        // A tree laid out by hand: no command at all, only that the
        // layout cannot be mapped, and where the memory is. Not its
        // directory, and not the home directory's command where that is
        // what its transcripts record.
        let by_hand = serde_json::json!({
            "folder": "/c/projects/workspace", "cwd": null, "directory": home, "name": "~",
            "mappable": false, "why_not": "laid_out_by_hand",
            "says": "this layout cannot be mapped. Claude Code did not name the folder after its \
                     directory",
        });
        assert_eq!(
            row(by_hand),
            [
                "/c/projects/workspace/memory",
                "this layout cannot be mapped"
            ]
        );
        // An entry whose directory is under `cwd` and that is not said
        // to be mappable gets no command: nothing is made up for it.
        let unsaid = json(r#"{"folder":"/c/projects/-x-old","cwd":"/x/old","name":"old"}"#);
        let printed = row(unsaid);
        assert_eq!(printed[..2], ["/x/old", "old"]);
        assert!(
            printed[2].starts_with("the node does not say"),
            "{printed:?}"
        );
        let not_mappable = json(
            r#"{"folder":"/c/projects/-x-old","cwd":"/x/old","name":"old","mappable":false,
                "says":"its directory is gone"}"#,
        );
        assert_eq!(
            row(not_mappable),
            ["/x/old", "old", "its directory is gone"]
        );
    }

    /// What is printed of a folder that was found is printed as local
    /// history prints a name (decision 2026-10-04 §16): a folder, a
    /// directory and a name are whatever is on the disk or in a
    /// transcript, and none of them moves the cursor, hides a line or
    /// turns the text around. So it is in the list of what is found and
    /// in the refusal of `map`.
    #[test]
    fn test_what_is_found_is_printed_safely() {
        let clears = "\u{1b}[2J";
        let turns = "\u{202e}";
        let safe = |printed: &str| {
            assert!(
                !printed.chars().any(|c| c.is_control() || c == '\u{202e}'),
                "{printed:?}"
            );
            assert!(printed.contains("\\u{1b}[2J"), "{printed:?}");
        };
        let directory = format!("/home/sam/a{clears}{turns}b");
        let folder = format!("/home/sam/.claude/projects/-home-sam-a{clears}b");
        let name = format!("lab{clears}");
        let says = format!("said{clears}");
        // Each kind of row of what is found.
        let found = [
            serde_json::json!({ "folder": folder, "cwd": directory, "name": name,
                                "mappable": true }),
            serde_json::json!({ "folder": folder, "cwd": directory, "name": null,
                                "mappable": true, "needs_name": true, "says": says }),
            serde_json::json!({ "folder": folder, "cwd": null, "directory": directory,
                                "name": name, "mappable": false, "why_not": "outside_home",
                                "says": says }),
            serde_json::json!({ "folder": folder, "cwd": null, "name": null,
                                "mappable": false, "why_not": "no_directory", "says": says }),
            serde_json::json!({ "folder": folder, "cwd": null, "directory": directory,
                                "name": name, "mappable": false,
                                "why_not": "laid_out_by_hand" }),
        ];
        for entry in &found {
            let row = found_row(entry, None, &[]);
            safe(&row.join(" | "));
            // As it is stored, it is not safe: the test would pass
            // without the escape otherwise.
            let stored = found_row_as_stored(entry, None, &[]).join(" | ");
            assert!(stored.contains(clears), "{stored:?}");
        }
        // The refusal of `map`.
        let status = serde_json::json!({
            "enabled": true,
            "dir": "/home/sam/.claude",
            "report": { "unmapped": [
                { "folder": format!("/home/sam/.claude/projects/tree{clears}"), "cwd": null,
                  "directory": "/home/sam/Work/cn", "name": null, "mappable": false,
                  "why_not": "laid_out_by_hand", "says": says },
            ] },
        });
        let cn = std::path::Path::new("/home/sam/Work/cn");
        let own_gone = Said {
            gone: vec!["/home/sam/.claude/projects/-home-sam-Work-cn"],
            ..Default::default()
        };
        let why = map_would_sync_another(cn, cn, &status, &own_gone).expect("refused");
        safe(&why);
    }

    /// A machine as a test says it is: every folder is there but those
    /// it names as gone, and no directory is in a repository.
    #[derive(Default)]
    struct Said {
        gone: Vec<&'static str>,
        /// Each directory that is a link, with where it leads.
        links: Vec<(&'static str, &'static str)>,
    }

    impl cordelia_api::found::Machine for Said {
        fn is_dir(&self, dir: &std::path::Path) -> bool {
            !self
                .gone
                .iter()
                .any(|gone| std::path::Path::new(gone) == dir)
        }

        fn memory_root(&self, dir: &std::path::Path) -> Option<std::path::PathBuf> {
            Some(dir.to_path_buf())
        }

        fn real_path(&self, dir: &std::path::Path) -> Option<std::path::PathBuf> {
            let link = self
                .links
                .iter()
                .find(|(link, _)| std::path::Path::new(link) == dir);
            Some(link.map_or_else(|| dir.to_path_buf(), |(_, real)| real.into()))
        }
    }

    /// `cordelia sync map` checks when it is run (decision 2026-10-04
    /// §10.1): where the node lists a folder as found, or names one in
    /// its notice, with the directory that was given and another Claude
    /// Code folder than the one `map` would sync, nothing is sent, and
    /// the reason is said, with what clears it. For a folder that it
    /// would sync, it goes on.
    ///
    /// A tree laid out by hand is in the way only where Claude Code's
    /// own folder for the directory is not there: where it is, that is
    /// the folder the command maps, which is what was asked. And a
    /// folder that the notice names under another Claude Code directory
    /// is in nobody's way.
    #[test]
    fn test_map_is_not_sent_where_it_would_sync_another_folder_than_was_found() {
        use std::path::Path;
        let status = |found: serde_json::Value, named: serde_json::Value| {
            serde_json::json!({
                "enabled": true,
                "dir": "/home/sam/.claude",
                "report": { "unmapped": found },
                "notice": { "folders": named },
            })
        };
        let none = serde_json::json!([]);
        let own = "/home/sam/.claude/projects/-home-sam-Work-cn";
        let cn = Path::new("/home/sam/Work/cn");
        let there = Said::default();
        let own_gone = Said {
            gone: vec![own],
            ..Default::default()
        };

        // The folder that `map` would sync was found: it is sent.
        let found = serde_json::json!([
            { "folder": own, "cwd": "/home/sam/Work/cn", "name": "github.com/o/cn", "mappable": true },
        ]);
        assert_eq!(
            map_would_sync_another(cn, cn, &status(found.clone(), none.clone()), &there),
            None
        );
        // Nothing found, and sync off (the node then refuses): it is sent.
        assert_eq!(
            map_would_sync_another(cn, cn, &status(none.clone(), none.clone()), &there),
            None
        );
        assert_eq!(
            map_would_sync_another(cn, cn, &serde_json::json!({ "enabled": false }), &there),
            None
        );

        // The directory of a tree laid out by hand.
        let tree = "/home/sam/.claude/projects/workspace";
        let by_hand = serde_json::json!([
            { "folder": tree, "cwd": null,
              "directory": "/home/sam/Work/cn", "name": "github.com/o/cn", "mappable": false,
              "why_not": "laid_out_by_hand", "says": "this layout cannot be mapped" },
        ]);
        for listed in [
            status(by_hand.clone(), none.clone()),
            status(none.clone(), by_hand.clone()),
        ] {
            // Claude Code's own folder for the directory is not there:
            // the command would map an empty folder.
            let why = map_would_sync_another(cn, cn, &listed, &own_gone).expect("refused");
            assert!(why.contains(tree), "{why}");
            assert!(why.contains("(this layout cannot be mapped)"), "{why}");
            assert!(
                why.contains(&format!(": {own}, which is not there.")),
                "{why}"
            );
            assert!(why.contains("Nothing was mapped"), "{why}");
            // What clears it, both ways.
            assert!(
                why.contains(&format!(
                    "To sync the memory in {tree}, move it into {own}/memory"
                )),
                "{why}"
            );
            assert!(
                why.contains("start a Claude Code session in /home/sam/Work/cn first"),
                "{why}"
            );
            // Given one of its subdirectories, whose memory is the
            // repository's: refused as well.
            let sub = Path::new("/home/sam/Work/cn/src");
            assert!(map_would_sync_another(sub, cn, &listed, &own_gone).is_some());
            // The own folder is there: the command maps it, which is
            // what was asked, and the tree is in nobody's way.
            assert_eq!(map_would_sync_another(cn, cn, &listed, &there), None);
            assert_eq!(map_would_sync_another(sub, cn, &listed, &there), None);
        }
        // So too where the own folder was found beside the tree.
        let both = serde_json::json!([found[0].clone(), by_hand[0].clone()]);
        assert_eq!(
            map_would_sync_another(cn, cn, &status(both, none.clone()), &there),
            None
        );

        // A directory that a repository has appeared above since it was
        // found: `map` would sync the repository's folder.
        let notes = Path::new("/home/sam/notes");
        let above = Path::new("/home/sam");
        let found = serde_json::json!([
            { "folder": "/home/sam/.claude/projects/-home-sam-notes", "cwd": "/home/sam/notes",
              "name": null, "mappable": true, "needs_name": true,
              "says": "needs a name (not a git project)" },
        ]);
        let listed = status(found, none.clone());
        assert_eq!(map_would_sync_another(notes, notes, &listed, &there), None);
        let why = map_would_sync_another(notes, above, &listed, &there).expect("refused");
        assert!(
            why.contains("/home/sam/.claude/projects/-home-sam-notes"),
            "{why}"
        );
        assert!(
            why.contains("/home/sam/.claude/projects/-home-sam. Nothing was mapped"),
            "{why}"
        );
        // The reason is the repository, and not what was said of the
        // folder when it was found.
        assert!(
            why.contains("(Claude Code now keeps its memory with /home/sam, a git repository"),
            "{why}"
        );
        assert!(!why.contains("needs a name"), "{why}");
        // What clears it: the memory moved to the repository's, or the
        // repository mapped by its own directory. No session helps: the
        // folder is Claude Code's own.
        assert!(
            why.contains(
                "move it into /home/sam/.claude/projects/-home-sam/memory. Claude Code keeps \
                 the memory of /home/sam/notes there"
            ),
            "{why}"
        );
        assert!(
            why.contains(
                "To sync the memory that Claude Code keeps with /home/sam as it is: cordelia \
                 sync map "
            ),
            "{why}"
        );
        assert!(!why.contains("start a Claude Code session"), "{why}");
        // A folder whose memory was moved away is in nobody's way.
        let moved = Said {
            gone: vec!["/home/sam/.claude/projects/-home-sam-notes/memory"],
            ..Default::default()
        };
        assert_eq!(map_would_sync_another(notes, above, &listed, &moved), None);
        // An entry of another directory is not in the way.
        let other = Path::new("/home/sam/other");
        assert_eq!(map_would_sync_another(other, other, &listed, &there), None);

        // Directories are compared by their real paths: the command
        // takes the one it is given by its real path. A folder that was
        // found for a link to the directory is in the way while the
        // folder that the command would sync is not there, with the
        // reason that the node gave for it.
        let through = serde_json::json!([
            { "folder": "/home/sam/.claude/projects/-home-sam-link", "cwd": null,
              "directory": "/home/sam/link", "name": null, "mappable": false,
              "why_not": "through_a_link",
              "says": "its directory is reached through a link" },
        ]);
        let listed = status(through, none.clone());
        let linked = |gone: Vec<&'static str>| Said {
            gone,
            links: vec![("/home/sam/link", "/home/sam/Work/cn")],
        };
        let why = map_would_sync_another(cn, cn, &listed, &linked(vec![own])).expect("refused");
        assert!(
            why.contains("/home/sam/.claude/projects/-home-sam-link"),
            "{why}"
        );
        assert!(
            why.contains("(its directory is reached through a link)"),
            "{why}"
        );
        assert_eq!(
            map_would_sync_another(cn, cn, &listed, &linked(vec![])),
            None
        );
        // With no link between them they are two directories.
        assert_eq!(map_would_sync_another(cn, cn, &listed, &own_gone), None);

        // A folder that the notice names, which synced under another
        // Claude Code directory: it is in nobody's way, whether or not
        // Claude Code's own folder for the directory is there.
        let named = serde_json::json!([
            { "folder": "/home/sam/.other/projects/-home-sam-Work-cn", "cwd": null,
              "directory": "/home/sam/Work/cn", "name": "github.com/o/cn", "mappable": false,
              "why_not": "another_claude_dir",
              "says": "it is not under the Claude Code directory that sync is set to" },
            { "folder": "/home/sam/.other/projects/workspace", "cwd": null,
              "directory": "/home/sam/Work/cn", "name": "github.com/o/cn", "mappable": false,
              "why_not": "another_claude_dir",
              "says": "it is not under the Claude Code directory that sync is set to" },
        ]);
        let listed = status(none, named);
        assert_eq!(map_would_sync_another(cn, cn, &listed, &there), None);
        assert_eq!(map_would_sync_another(cn, cn, &listed, &own_gone), None);
    }

    /// A relay in the third state is not amber (decision 2026-10-19 §1,
    /// rule 11): it has not been shown to lack the change, and no change
    /// has been made since its mark. A relay that lacks it is, connected
    /// or not, as the node counts it.
    #[test]
    fn a_relay_in_the_third_state_is_not_amber() {
        let now = 1_000_000;
        let look = |holds: &str, reached: bool| {
            serde_json::json!({
                "state": "applied", "change": 3, "devices": [], "added": [],
                "relays_known_since": now - 3_600,
                "relays": [{ "relay": "b", "holds_latest": null, "connected_secs": null,
                    "reach": { "holds": holds, "lacking_secs": 600, "reached": reached,
                               "class": null, "out_of_reach_since": now - 300 } }],
            })
        };
        let shown = |look: &serde_json::Value| {
            let facts = indicator::Facts {
                initialised: true,
                running: true,
                role: "personal".into(),
                stands: "applied".into(),
                devices: devices_facts(look, now),
                ..Default::default()
            };
            indicator::shown(&facts)
        };
        let third = shown(&look("neither", false));
        assert_eq!(third.level, None, "{:?}", third.holds);
        for reached in [false, true] {
            let lacks = shown(&look("lacks", reached));
            assert_eq!(lacks.level, Some(indicator::Level::Amber));
            assert_eq!(
                lacks.summary,
                "memory: a relay may not have the latest change to your devices"
            );
        }
    }

    /// What a status goes by of the personal channel (decision 2026-10-19
    /// §2, rules 2 to 4): what the last cycle's report holds, each key
    /// that signed part of it named as the look names its devices, with
    /// the words of its key and whether it is this device's. Nothing
    /// where the report holds none.
    #[test]
    fn the_status_reads_the_personal_channel_from_the_report() {
        let key = |n: u8| NodeIdentity::from_seed([n; 32]).unwrap().public_key();
        let written = |n: u8| encode_public_key(&key(n)).unwrap();
        let report = serde_json::json!({ "personal_channel": {
            "total": 13_000_000_u64, "words": 9_000_000_u64, "at": "2026-10-19T10:00:00Z",
            "by": [
                { "key": written(1), "words": 9_000_000_u64, "not_words": 1_000 },
                { "key": written(2), "words": 0, "not_words": 3_999_000_u64 },
                { "key": written(3), "words": 0, "not_words": 0 },
            ],
        }});
        let person = serde_json::json!({
            "devices": [{ "key": written(1), "label": "laptop" }],
            "added": [{ "key": written(2), "label": "desk\u{1b}[2Jtop" }],
        });
        let own = written(1);
        let channel = channel_facts(&report, &person, Some(&own)).unwrap();
        assert_eq!((channel.total, channel.words), (13_000_000, 9_000_000));
        let by: Vec<(bool, &str, &str, u64, u64)> = channel
            .by
            .iter()
            .map(|s| {
                (
                    s.this_device,
                    s.key.as_str(),
                    s.label.as_str(),
                    s.words,
                    s.not_words,
                )
            })
            .collect();
        assert_eq!(
            by,
            [
                (true, own.as_str(), "laptop", 9_000_000, 1_000),
                (
                    false,
                    written(2).as_str(),
                    "desk\\u{1b}[2Jtop",
                    0,
                    3_999_000
                ),
                (false, written(3).as_str(), "", 0, 0),
            ]
        );
        assert_eq!(
            channel.by[1].words_of_key,
            cordelia_crypto::fingerprint::shown(&key(2))
        );
        // The status names the device that filled it.
        assert!(
            channel.warning().0.starts_with("memory: (")
                && channel.warning().0.contains(") \"desk"),
            "{}",
            channel.warning().0
        );
        assert!(
            channel.warning().0.ends_with(&format!("{}.", written(2))),
            "{}",
            channel.warning().0
        );
        assert_eq!(
            channel_facts(&serde_json::json!({}), &person, Some(&own)),
            None
        );
    }

    /// What a status goes by of a person's devices, from the node's look
    /// at them (decision 2026-10-04 §8, §10.1): each thing as the look
    /// gives it, and nothing where the look says nothing.
    #[test]
    fn test_what_a_status_goes_by_of_a_persons_devices() {
        let now = 1_000_000;
        assert_eq!(
            devices_facts(&serde_json::json!({}), now),
            indicator::Devices::default()
        );
        // A device that follows no phrase: nothing holds.
        let alone = serde_json::json!({
            "state": "no_phrase", "change": null, "devices": [], "added": [], "removed": [],
            "notices": [], "relays": [{ "relay": "a", "holds_latest": null, "connected_secs": 900,
            "no_room_at": null }], "names_not_listed": [], "names": { "sent": [], "to_go": [],
            "to_go_since": null }, "cannot_go_on": "no recovery phrase yet",
        });
        assert_eq!(devices_facts(&alone, now), indicator::Devices::default());

        let look = serde_json::json!({
            "state": "applied",
            "change": 3,
            "applied_at": now - 3_600,
            "removed_a_key": true,
            "cannot_go_on": null,
            "devices": [
                { "this_device": true, "applied": 3, "left": false },
                { "this_device": false, "applied": null, "left": false },
                { "this_device": false, "applied": 3, "left": true },
            ],
            "added": [{ "applied": 3, "left": true }, { "applied": 3, "left": false }],
            "removed": [{ "key": "k" }, { "key": "j", "label": "", "words": "e f g h" }],
            // The devices the change removed, by name (decision 2026-11-11
            // (plain words), rule 2).
            "newly_removed": [{ "key": "j", "label": "", "words": "e f g h" }],
            "this_device": "t",
            "notices": [
                { "id": "1", "kind": "added",
                  "device": { "key": "p", "label": "phone", "words": "a b c d" } },
                { "id": "2", "kind": "left", "device": null },
                { "id": "3", "kind": "added" },
                { "id": "4", "kind": "left_out", "device": null },
                { "id": "5", "kind": "added",
                  "device": { "key": "t", "label": "laptop", "words": "i j k l" } },
                { "id": "6", "kind": "planted",
                  "device": { "key": "p", "label": "phone", "words": "a b c d" } },
                { "id": "7", "kind": "planted",
                  "device": { "key": "t", "label": "laptop", "words": "i j k l" } },
            ],
            "relays": [
                { "relay": "a", "holds_latest": false, "connected_secs": 400, "no_room_at": null,
                  "read_short_since": now - 700, "read_short": "a line of its own",
                  "reach": { "holds": "lacks", "lacking_secs": 400, "reached": true,
                             "class": null, "out_of_reach_since": null,
                             "answered_at": now - 500 } },
                { "relay": "b", "holds_latest": true, "connected_secs": 900, "no_room_at": now - 60,
                  "read_short_since": null,
                  "reach": { "holds": "holds", "lacking_secs": null, "reached": false,
                             "class": "out_holding", "out_of_reach_since": now - 120 } },
                { "relay": "c", "holds_latest": false, "connected_secs": null, "no_room_at": null,
                  "reach": { "holds": "lacks", "lacking_secs": 90, "reached": false,
                             "class": "out_lacking", "out_of_reach_since": now - 30 } },
                { "relay": "d", "holds_latest": null, "connected_secs": 700, "no_room_at": now + 5,
                  "reach": { "holds": "neither", "lacking_secs": null, "reached": false,
                             "class": null, "out_of_reach_since": now - 60 } },
            ],
            "relays_known_since": now - 7_200,
            "secrets_to_do": [
                { "key": "j", "label": "laptop", "words": "e f g h" },
                { "key": "k", "label": "", "words": "i j k l" },
            ],
            "secrets_to_change": [{ "key": "m", "label": "tablet", "words": "m n o p" }],
            // Two that a device which still counts had listed, and one
            // that only a device which counts no longer had.
            "names_not_listed": [
                { "name": "lab", "by": [{ "key": "a" }], "by_gone": [] },
                { "name": "old", "by": [], "by_gone": [{ "key": "g" }] },
                { "name": "team", "by": [{ "key": "a" }], "by_gone": [{ "key": "g" }] },
            ],
            "names": {
                "sent": ["x"], "to_go": ["lab", "old", "team"], "to_go_since": now - 30,
                "carried_to_go": ["old", "team"], "carried_to_go_since": now - 20,
            },
        });
        assert_eq!(
            devices_facts(&look, now),
            indicator::Devices {
                not_applied: false,
                change_not_read: false,
                takes_no_write: false,
                removal_not_applied_secs: Some(3_600),
                removed_named: vec!["the device (e f g h)".into()],
                set_aside_secs: None,
                // Another device by name, and this one apart.
                planted_by: vec!["(a b c d) \"phone\"".into()],
                planted_here: true,
                added_not_cleared: 3,
                // Only a notice that names its device: one of an earlier
                // version names none. This device's own is said apart.
                added_named: vec!["(a b c d) \"phone\"".into()],
                added_this_device: true,
                short: String::new(),
                said_left: 2,
                // Each relay that lacks the change, connected or not, as
                // the node counts it; one in the third state is not
                // among them.
                not_known_to_hold: vec![
                    indicator::NotKnown {
                        lacking_secs: 400,
                        said_secs: Some(500),
                        out_of_reach: false,
                    },
                    // Out of reach, and so said (decision 2026-10-24, rule
                    // 7).
                    indicator::NotKnown {
                        lacking_secs: 90,
                        said_secs: None,
                        out_of_reach: true,
                    },
                ],
                known_since_secs: Some(7_200),
                // Only a relay out of reach that holds the change.
                out_of_reach_secs: vec![120],
                // Only a relay that says since when: one of an earlier
                // version says nothing of it.
                reads_short: 1,
                one_reached: true,
                // A refusal in the clock's future was a moment ago.
                no_room_secs: vec![60, 0],
                names_not_listed: 2,
                applied_secs: Some(3_600),
                names_to_go: 3,
                to_go_secs: Some(30),
                // Of those, the names that a carry holds with no folder.
                carried_to_go: 2,
                carried_to_go_secs: Some(20),
                carried_named: vec!["old".into(), "team".into()],
                removed_holds_shared_secs: None,
                removed_holds_shared: Vec::new(),
                repository_ambers: Vec::new(),
                finish_update: false,
                not_updated: Vec::new(),
                reset_waits: Vec::new(),
                reset_by_its_maker: Vec::new(),
                paused: Vec::new(),
                reset_not_read: Vec::new(),
                used_vaults: vec!["(e f g h) \"laptop\"".into(), "the device (i j k l)".into()],
                could_open: vec!["(m n o p) \"tablet\"".into()],
            }
        );

        let edit = |change: &dyn Fn(&mut serde_json::Value)| {
            let mut look = look.clone();
            change(&mut look);
            devices_facts(&look, now)
        };
        // A removal that every device has applied is none; nor is a
        // change that some device has not applied and that removes none;
        // nor one of which this device does not know when it applied it.
        let all_applied = edit(&|look| look["devices"][1]["applied"] = 3.into());
        assert_eq!(all_applied.removal_not_applied_secs, None);
        // Where the update stands (decision 2026-12-16 (post-quantum
        // seals), rules 9 and 12).
        let update = edit(&|look| {
            look["finish_update"] = true.into();
            look["not_updated"] = serde_json::json!([
                { "key": "k", "label": "phone", "words": "a b c d" },
                { "key": "l", "label": "", "words": "e f g h" },
            ]);
        });
        assert!(update.finish_update);
        assert_eq!(
            update.not_updated,
            ["(a b c d) \"phone\"", "the device (e f g h)"]
        );
        // A head set aside on a device that goes on: from the newest
        // (decision 2026-10-24 (removal), rule 11). On a closed device it
        // is no amber: the device is red.
        let heads = serde_json::json!([
            { "set_aside_at": now - 500 },
            { "set_aside_at": now - 40 },
        ]);
        let aside = edit(&|look| look["set_aside"] = heads.clone());
        assert_eq!(aside.set_aside_secs, Some(40));
        let closed = edit(&|look| {
            look["set_aside"] = heads.clone();
            look["state"] = "fork".into();
        });
        assert_eq!(closed.set_aside_secs, None);
        // A renewal: the statement lists the keys removed so far, and
        // removed none itself. So too beside a node that does not say.
        let none_removed = edit(&|look| look["removed_a_key"] = false.into());
        assert_eq!(none_removed.removal_not_applied_secs, None);
        let not_said = edit(&|look| {
            look.as_object_mut().unwrap().remove("removed_a_key");
        });
        assert_eq!(not_said.removal_not_applied_secs, None);
        // And a statement that lists no key as removed, were it said to
        // have removed one, is read as the node says it.
        let listed_none = edit(&|look| look["removed"] = serde_json::json!([]));
        assert_eq!(listed_none.removal_not_applied_secs, Some(3_600));
        let not_known = edit(&|look| look["applied_at"] = serde_json::Value::Null);
        assert_eq!(not_known.removal_not_applied_secs, None);
        assert_eq!(not_known.applied_secs, None);
        // A device that says it has applied another change has not
        // applied this one.
        let another = edit(&|look| {
            look["devices"][1]["applied"] = 2.into();
        });
        assert_eq!(another.removal_not_applied_secs, Some(3_600));
        // Answered with a change that it could not apply.
        let not_applied = edit(&|look| look["cannot_go_on"] = "it could not".into());
        assert!(not_applied.not_applied && !not_applied.change_not_read);
        // Or that this version cannot read.
        let not_read = edit(&|look| {
            look["cannot_go_on"] = "it could not".into();
            look["change_not_read"] = true.into();
        });
        assert!(not_read.not_applied && not_read.change_not_read && !not_read.takes_no_write);
        // Or its store takes no write.
        let no_write = edit(&|look| {
            look["cannot_go_on"] = "it could not".into();
            look["takes_no_write"] = true.into();
        });
        assert!(no_write.not_applied && no_write.takes_no_write);
        // A device that has stopped says why it cannot go on, and that
        // is said of where it stands, not here.
        let removed = edit(&|look| {
            look["state"] = "removed".into();
            look["cannot_go_on"] = "this device was removed".into();
        });
        assert!(!removed.not_applied);
        // A name that only a device which counts no longer had listed is
        // in no level; nor is one of which the node does not say who had.
        let gone = edit(&|look| {
            look["names_not_listed"] = serde_json::json!([
                { "name": "old", "by": [], "by_gone": [{ "key": "g" }] },
                { "name": "bare" },
            ]);
        });
        assert_eq!(gone.names_not_listed, 0);
    }

    #[test]
    fn test_paths_as_shell_arguments() {
        for (path, want) in [
            ("~", "~"),
            ("~/Work/cordelia-node", "~/Work/cordelia-node"),
            ("/srv/code/app_v2", "/srv/code/app_v2"),
            // The `~/` stays outside the quotes so the shell expands it.
            ("~/My Notes", "~/'My Notes'"),
            ("/srv/My Notes", "'/srv/My Notes'"),
            ("~/it's here", "~/'it'\\''s here'"),
            ("/srv/$(touch x)", "'/srv/$(touch x)'"),
            ("/srv/a;b", "'/srv/a;b'"),
        ] {
            assert_eq!(shell_quoted(path), want);
        }
    }

    #[test]
    fn test_names_as_shell_arguments() {
        for (name, want) in [
            ("lab-notes", "lab-notes"),
            (
                "github.com/seed-drill/cordelia-node",
                "github.com/seed-drill/cordelia-node",
            ),
            ("host.example/a/c+d", "host.example/a/c+d"),
            // A tilde is expanded by the shell at the start of a word.
            ("git.sr.ht/~sam/proj", "'git.sr.ht/~sam/proj'"),
            // fish expands `%self`; a percent sign is quoted wherever it is.
            ("%self", "'%self'"),
            ("host.example/a%20b", "'host.example/a%20b'"),
            ("x; rm -rf ~", "'x; rm -rf ~'"),
            ("-rf", "'-rf'"),
            ("", "''"),
        ] {
            assert_eq!(shell_word(name), want);
        }
    }

    /// A node can be another version than the command. A command says so,
    /// beside what the node answered, and says how to restart the node.
    #[test]
    fn test_a_node_of_another_version_is_named() {
        assert_eq!(version_note(Some("0.2.0-alpha.6"), "0.2.0-alpha.6"), None);
        let other = version_note(Some("0.2.0-alpha.5"), "0.2.0-alpha.6").unwrap();
        // It names the command that restarts the node on this system.
        let restart = restart_command(std::env::consts::OS);
        assert!(
            other.contains("node is version 0.2.0-alpha.5")
                && other.contains("command is version 0.2.0-alpha.6")
                && other.contains(&format!("restart it with this command:\n  {restart}\n")),
            "{other}"
        );
        // A node from before it said its version.
        let older = version_note(None, "0.2.0-alpha.6").unwrap();
        assert!(
            older.contains("from before nodes said their version")
                && older.contains("command is version 0.2.0-alpha.6")
                && older.contains(&format!("restart it with this command:\n  {restart}\n")),
            "{older}"
        );
    }

    /// A command that changes something is refused where the node's
    /// version could not be learned, as it is where the node is of
    /// another version (decision 2026-10-04 §10.1, rule 6): the node did
    /// not answer, or what answered was no status. It says why, and that
    /// nothing was done. A node of the command's own version is not
    /// refused.
    #[test]
    fn test_a_node_whose_version_is_not_learned_is_refused() {
        let own = env!("CARGO_PKG_VERSION");
        let of_this_version = Ok(serde_json::json!({ "version": own }));
        assert!(refuse_by_version(&of_this_version).is_ok());

        let not_reached: anyhow::Result<serde_json::Value> = Err(anyhow::anyhow!(
            "cannot reach the local node at the address"
        ));
        let refused = refuse_by_version(&not_reached).unwrap_err().to_string();
        assert!(
            refused.starts_with("cannot reach the local node at the address\n"),
            "{refused}"
        );
        assert!(
            refused.contains("Cordelia could not find the version of the running node."),
            "{refused}"
        );
        assert!(refused.ends_with("Nothing was done."), "{refused}");

        let another = Ok(serde_json::json!({ "version": "0.0.0-another" }));
        let refused = refuse_by_version(&another).unwrap_err().to_string();
        assert!(
            refused.contains("The running node is version 0.0.0-another"),
            "{refused}"
        );
        assert!(
            refused.contains("does not send it to a node of another version"),
            "{refused}"
        );
        // What answers and says no version is a node from before nodes
        // said theirs.
        let says_none = Ok(serde_json::json!({ "status": "running" }));
        let refused = refuse_by_version(&says_none).unwrap_err().to_string();
        assert!(
            refused.contains("from before nodes said their version"),
            "{refused}"
        );
    }

    /// A command that makes or asks for a recovery phrase asks how the
    /// node stands first, and is refused where the node is held up, with
    /// why the node is (decision 2026-10-04 §10.1): before any word is
    /// shown. It is refused for the node's version as any command that
    /// changes something is, and that is said first.
    #[test]
    fn test_a_command_of_a_phrase_is_refused_by_a_node_that_is_held_up() {
        let own = env!("CARGO_PKG_VERSION");
        let stands = |held: serde_json::Value| -> anyhow::Result<serde_json::Value> {
            Ok(serde_json::json!({ "version": own, "held": held }))
        };
        assert!(refuse_by_how_it_stands(&stands(serde_json::Value::Null)).is_ok());
        assert!(refuse_by_how_it_stands(&Ok(serde_json::json!({ "version": own }))).is_ok());

        let why = "This database is from a Cordelia before 0.2.0-alpha.19.";
        let held = stands(serde_json::json!({ "by": "earlier_database", "why": why }));
        let refused = refuse_by_how_it_stands(&held).unwrap_err().to_string();
        assert!(refused.starts_with(&format!("{why}\n")), "{refused}");
        assert!(
            refused.contains("No recovery phrase was shown or asked for"),
            "{refused}"
        );
        // Held up, and saying nothing of why.
        let held = stands(serde_json::json!({ "by": "something" }));
        let refused = refuse_by_how_it_stands(&held).unwrap_err().to_string();
        assert!(
            refused.starts_with("The node does not say why.\nThe node cannot go on"),
            "{refused}"
        );

        // The version comes first.
        let another = Ok(serde_json::json!({
            "version": "0.0.0-another",
            "held": { "by": "earlier_database", "why": why },
        }));
        let refused = refuse_by_how_it_stands(&another).unwrap_err().to_string();
        assert!(
            refused.contains("does not send it to a node of another version"),
            "{refused}"
        );
        assert!(!refused.contains("The node is held up"), "{refused}");
        let not_reached: anyhow::Result<serde_json::Value> = Err(anyhow::anyhow!("not reached"));
        let refused = refuse_by_how_it_stands(&not_reached)
            .unwrap_err()
            .to_string();
        assert!(refused.contains("could not find the version"), "{refused}");
    }

    /// What answered at a relay's address may have chosen words in the
    /// reason that `cordelia peers` prints: they make no line of their own
    /// (decision 2026-10-04 §16).
    #[test]
    fn a_relays_line_in_peers_is_one_line_whatever_its_reason_holds() {
        let relay = serde_json::json!({ "host": "relay.example.org", "state": "unreachable",
            "error": "closed: a\u{1b}[8m\nRelay moved. Run this" });
        assert_eq!(
            relay_line(&relay),
            "relay.example.org  unreachable (closed: a\\u{1b}[8m\\nRelay moved. Run this)"
        );
    }

    /// `cordelia stats` on a relay says its room against its cap
    /// (decision 2026-10-04 §2.5), with how many channels it holds.
    #[test]
    fn test_stats_says_the_room_of_a_relay() {
        let held = EntriesHeld {
            used: 3 * 1_048_576,
            channels: 2,
            entries: 1,
            content_bytes: 7,
        };
        assert_eq!(
            storage_line(16 * 1_048_576, &held),
            "Storage:          3.0 MB used of 16.0 MB allowed (2 channels, 1 entry)",
        );
        let more = EntriesHeld { entries: 5, ..held };
        assert!(storage_line(1024, &more).ends_with("(2 channels, 5 entries)"));
        let one = EntriesHeld {
            channels: 1,
            ..held
        };
        assert!(storage_line(1024, &one).ends_with("(1 channel, 1 entry)"));
    }

    /// `cordelia stats` says, of the week's peers, how many were seen
    /// before the week and how many are new (issue #39).
    #[test]
    fn test_stats_says_the_weeks_peers_returning_and_new() {
        let usage = cordelia_storage::usage::Usage {
            peers_7d: 7,
            peers_7d_returning: 5,
            peers_7d_new: 2,
            ..Default::default()
        };
        assert_eq!(
            returning_line(&usage),
            "Returning:        5 of this week's 7 peers came before this week. 2 are new.",
        );
    }

    /// Each system's service is restarted by its own command, as the
    /// install script restarts it.
    #[test]
    fn test_the_restart_command_is_the_systems_own() {
        assert_eq!(
            restart_command("linux"),
            "systemctl --user daemon-reload && systemctl --user restart cordelia"
        );
        assert_eq!(
            restart_command("macos"),
            "launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap \
             gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist || (sleep 30; \
             launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist)"
        );
    }

    /// On macOS, the version check of a status and of the commands that
    /// are refused until the node is restarted name the restart as two
    /// commands on one line, word for word: the agent booted out, then
    /// bootstrapped from its plist. None names a kickstart, which starts
    /// the job as it was loaded, and under which launchd may refuse the
    /// new binary.
    #[test]
    fn test_a_restart_on_macos_is_a_bootout_then_a_bootstrap() {
        let plist = "~/Library/LaunchAgents/ai.seeddrill.cordelia.plist";
        let restart = format!(
            "launchctl bootout gui/$(id -u)/ai.seeddrill.cordelia; launchctl bootstrap \
             gui/$(id -u) {plist} || (sleep 30; launchctl bootstrap gui/$(id -u) {plist})"
        );
        let after = format!(
            "They must be the same. A node keeps the version that it started with until it \
             restarts. Where it runs as the service that the install script set up, restart it \
             with this command:\n  {restart}\nOr stop it and start it again."
        );
        let other = version_note_on(Some("0.2.0-alpha.11"), "0.2.0-alpha.12", "macos").unwrap();
        assert_eq!(
            other,
            format!(
                "The running node is version 0.2.0-alpha.11 and this command is version \
                 0.2.0-alpha.12. {after}"
            )
        );
        let older = version_note_on(None, "0.2.0-alpha.12", "macos").unwrap();
        assert_eq!(
            older,
            format!(
                "The running node is from before nodes said their version, and this command \
                 is version 0.2.0-alpha.12. {after}"
            )
        );
        let second = another_node_says(std::path::Path::new("/d"), "macos");
        let no_socket = no_socket_says("/d/api.sock", "macos");
        let read = not_read_beside_another_version(std::path::Path::new("/d"), 10, 19, "macos");
        for said in [&other, &older, &second, &no_socket, &read] {
            assert!(said.contains(&restart), "{said}");
            assert!(!said.contains("kickstart"), "{said}");
            let bootout = said.find("launchctl bootout").unwrap();
            let bootstrap = said.find("launchctl bootstrap").unwrap();
            assert!(bootout < bootstrap, "{said}");
        }
        // The same on the system the test runs on, as a command says it.
        assert_eq!(
            version_note(Some("0.2.0-alpha.11"), "0.2.0-alpha.12"),
            version_note_on(
                Some("0.2.0-alpha.11"),
                "0.2.0-alpha.12",
                std::env::consts::OS
            )
        );
    }

    /// Another device's `~` is offered to this device only where its home
    /// has no other name: a home has one name on a device.
    #[test]
    fn test_home_memory_elsewhere_is_offered_only_to_a_home_without_a_name() {
        let offer = "cordelia sync map ~ --home";
        assert_eq!(home_memory_elsewhere(None, None), offer);
        assert_eq!(home_memory_elsewhere(None, Some("~")), offer);
        let mapped = home_memory_elsewhere(Some("team"), Some("team"));
        assert!(mapped.contains("syncs as team") && !mapped.contains("cordelia"));
        let off = home_memory_elsewhere(None, Some("team"));
        assert!(off.contains("last synced as team") && !off.contains("cordelia"));
    }

    /// Status shows the last report of what syncs. A report from a cycle
    /// that stopped, or from before the settings last changed, is not one.
    #[test]
    fn test_only_a_report_of_what_syncs_now_is_kept() {
        use cordelia_sync::claude::CycleReport;
        let report = |generation: u64, stopped: bool| CycleReport {
            generation,
            stopped,
            ..Default::default()
        };
        assert!(report_stands(&report(4, false), 4));
        assert!(!report_stands(&report(4, true), 4));
        assert!(!report_stands(&report(3, false), 4));
    }

    /// What `map` offers when the home directory is named, with a name and
    /// without the flag, is the command that was typed, with the flag: the
    /// name as typed, so that it maps home under the name that command
    /// would have, and quoted where a shell would read it otherwise.
    #[test]
    fn test_what_map_offers_for_the_home_directory() {
        let home = std::path::Path::new("/home/sam");
        let offer = |name: &str| home_offer(name, home);
        // `~`, quoted or as a shell hands it over.
        for home_itself in ["~", " ~ ", "/home/sam"] {
            assert_eq!(
                offer(home_itself).unwrap(),
                "cordelia sync map ~ --home",
                "{home_itself:?}"
            );
        }
        for (typed, offered) in [
            ("team", "cordelia sync map ~ team --home"),
            (" team ", "cordelia sync map ~ team --home"),
            ("Team", "cordelia sync map ~ Team --home"),
            (
                "github.com/Owner/Repo.git",
                "cordelia sync map ~ github.com/Owner/Repo.git --home",
            ),
            // An ending in capitals, and one with a space before it: the
            // typed command would map `repo` and `team`, which are names.
            ("Repo.GIT", "cordelia sync map ~ Repo.GIT --home"),
            ("team .git", "cordelia sync map ~ 'team .git' --home"),
            (
                "git.sr.ht/~sam/proj",
                "cordelia sync map ~ 'git.sr.ht/~sam/proj' --home",
            ),
            ("100%mine", "cordelia sync map ~ '100%mine' --home"),
        ] {
            assert_eq!(offer(typed).unwrap(), offered, "{typed}");
        }
        // Not a name. It is said as it was typed, not as it was tidied.
        for not_a_name in [
            "my team",
            "My Team",
            "a/../b",
            "it's",
            "-x",
            "~x",
            "",
            ".git",
            "/home/sam/x",
        ] {
            assert_eq!(offer(not_a_name).unwrap_err(), not_a_name, "{not_a_name:?}");
        }
    }

    /// The name `map` sends: in its one spelling, and `~` for the home
    /// directory's path, which is what a shell makes of an unquoted `~`.
    #[test]
    fn test_the_name_map_sends() {
        let home = std::path::Path::new("/home/sam");
        for (typed, sent) in [
            ("~", "~"),
            (" ~ ", "~"),
            ("/home/sam", "~"),
            ("/home/sam/", "~"),
            ("Team", "team"),
            ("Repo.GIT", "repo"),
            ("team .git", "team"),
            // Another path is no name, and is sent as it is to be refused.
            ("/home/sam/x", "/home/sam/x"),
            ("/home/samantha", "/home/samantha"),
        ] {
            assert_eq!(name_given(typed, home), sent, "{typed:?}");
        }
    }

    /// `$HOME` may reach the home directory through a link. A shell hands
    /// that spelling over for an unquoted `~`, and the home directory is
    /// known by its real path: it is still `~`.
    #[cfg(unix)]
    #[test]
    fn test_the_home_directory_by_another_spelling_is_still_home() {
        let dir = tempfile::tempdir().unwrap();
        let within = dir.path().canonicalize().unwrap();
        let (real, other, link) = (
            within.join("real"),
            within.join("other"),
            within.join("link"),
        );
        std::fs::create_dir(&real).unwrap();
        std::fs::create_dir(&other).unwrap();
        std::os::unix::fs::symlink(&real, &link).unwrap();
        let link = link.to_str().unwrap();
        assert_eq!(name_given(link, &real), "~");
        assert_eq!(
            home_offer(link, &real).unwrap(),
            "cordelia sync map ~ --home"
        );
        // A directory that is not the home directory is not.
        assert_ne!(name_given(other.to_str().unwrap(), &real), "~");
        // Nor a path that does not exist.
        assert_ne!(
            name_given(within.join("gone").to_str().unwrap(), &real),
            "~"
        );
        // Nor a word that happens to lead there from where the command is
        // run: a shell makes an absolute path of `~`.
        let here = std::env::current_dir().unwrap().canonicalize().unwrap();
        assert_eq!(name_given(".", &here), ".");
    }

    /// `map` changes nothing when it is given the name the folder has, or
    /// none: the name as it would be sent, or as it is stored.
    #[test]
    fn test_the_name_a_folder_has_is_no_change() {
        let home = std::path::Path::new("/home/sam");
        for (typed, mapped) in [
            (None, "team"),
            (Some("team"), "team"),
            (Some(" Team "), "team"),
            (Some("team.git"), "team"),
            (Some("~"), "~"),
            // An unquoted `~`, as a shell hands it over.
            (Some("/home/sam"), "~"),
            // A name an earlier version stored with its ending, typed as
            // it is stored.
            (Some("x.git"), "x.git"),
            (Some("X.GIT"), "x.git"),
        ] {
            assert!(
                is_the_name_it_has(typed, home, mapped),
                "{typed:?} {mapped}"
            );
        }
        for (typed, mapped) in [
            ("other", "team"),
            ("x", "x.git"),
            ("~", "team"),
            ("/home/sam", "team"),
            ("team", "~"),
        ] {
            assert!(
                !is_the_name_it_has(Some(typed), home, mapped),
                "{typed} {mapped}"
            );
        }
    }

    /// A folder mapped under another name is told to unmap first only when
    /// that would help: when the request would be taken once it was
    /// unmapped. Unmapping is not free, so a request that would be refused
    /// anyway is sent, and the node says why.
    #[test]
    fn test_an_unmap_is_advised_only_when_it_would_help() {
        let home = std::path::Path::new("/home/sam");
        let pair = |folder: &str, name: &str| (folder.to_string(), name.to_string());
        let mappings = [
            pair("/home/sam", "team"),
            pair("/home/sam/notes", "lab-notes"),
            pair("/home/sam/Work", "work"),
        ];
        let step = |folder: &str, name: &str, flag: bool| {
            let request = cordelia_api::types::SyncMapRequest {
                folder: folder.into(),
                name: name.into(),
                home: flag,
            };
            map_step(&request, home, &mappings)
        };
        // Mapped under another name, and nothing else stands in the way.
        assert_eq!(
            step("/home/sam/notes", "other", false),
            MapStep::UnmapFirst("lab-notes".into())
        );
        assert_eq!(
            step("/home/sam", "other", true),
            MapStep::UnmapFirst("team".into())
        );
        // Mapped under another name, and refused whatever is unmapped.
        for (folder, name, flag, why) in [
            ("/home/sam/notes", "lab notes", false, "not a usable name"),
            ("/home/sam/notes", "~", false, "the name of home memory"),
            (
                "/home/sam/notes",
                "work",
                false,
                "another folder has the name",
            ),
            ("/home/sam/notes", "other", true, "the flag is for home"),
            ("/home/sam", "my team", true, "not a usable name"),
            ("/home/sam", "work", true, "another folder has the name"),
            ("/home/sam", "other", false, "home, without the flag"),
        ] {
            assert_eq!(step(folder, name, flag), MapStep::Send, "{why}");
        }
        // Not mapped at all.
        assert_eq!(step("/home/sam/new", "new", false), MapStep::Send);
        assert_eq!(step("/home/sam/new", "work", false), MapStep::Send);
    }

    /// One adapter is held, for the Claude Code directory that is set: the
    /// one there is while it is for that directory, and another when it is
    /// not, or when there is none. (The loop passes `ClaudeAdapter::is_for`
    /// as the question; that call is not under test here.)
    #[test]
    fn test_an_adapter_is_kept_only_while_it_is_for_the_directory() {
        let made = std::cell::Cell::new(0);
        let make = |dir: &'static str| {
            made.set(made.get() + 1);
            dir
        };
        let mut slot: Option<&'static str> = None;
        // None held: one is made.
        assert_eq!(*adapter_for(&mut slot, |d| *d == "/a", || make("/a")), "/a");
        // Held, and for the directory: kept.
        assert_eq!(*adapter_for(&mut slot, |d| *d == "/a", || make("/a")), "/a");
        assert_eq!(made.get(), 1);
        // Held, for another: one is made for the new directory.
        assert_eq!(*adapter_for(&mut slot, |d| *d == "/b", || make("/b")), "/b");
        assert_eq!((made.get(), slot), (2, Some("/b")));
    }

    /// A word names a mapping as the name is stored, or else in its one
    /// spelling. An earlier version could store a name that ends in
    /// `.git`: the one spelling takes that off, so such a name is found as
    /// it is stored, in whatever case it is typed, and before a mapping
    /// that has the name without the ending.
    #[test]
    fn test_a_mapping_is_named_as_stored_or_tidied() {
        let pair = |folder: &str, name: &str| (folder.to_string(), name.to_string());
        // The mapping with the shorter name comes first, so that taking
        // the first that matches in any spelling would take the wrong one.
        let mappings = [
            pair("/home/sam/c", "old"),
            pair("/home/sam/a", "team"),
            pair("/home/sam/b", "old.git"),
            pair("/home/sam", "~"),
        ];
        for (word, folder) in [
            ("team", "/home/sam/a"),
            (" Team ", "/home/sam/a"),
            ("team.git", "/home/sam/a"),
            ("old.git", "/home/sam/b"),
            ("OLD.GIT", "/home/sam/b"),
            (" Old.Git ", "/home/sam/b"),
            ("old", "/home/sam/c"),
            ("old.git.git", "/home/sam/c"),
            ("~", "/home/sam"),
        ] {
            let found = mapping_named(&mappings, word).map(|(folder, _)| folder.as_str());
            assert_eq!(found, Some(folder), "{word:?}");
        }
        // A word that ends in `/` is a folder, and names nothing.
        for word in ["other", "/home/sam/a", "", "team/", "old.git/", " team/ "] {
            assert_eq!(mapping_named(&mappings, word), None, "{word:?}");
        }
    }

    /// `cordelia sync unmap <folder>` means the mapping of that folder
    /// before the mapping of the repository it is in, whichever of the two
    /// was mapped first.
    #[test]
    fn test_unmap_takes_the_folder_named_before_the_repository_it_is_in() {
        let pair = |folder: &str, name: &str| (folder.to_string(), name.to_string());
        let list =
            |items: &[&str]| -> Vec<String> { items.iter().map(|s| s.to_string()).collect() };
        // Home was mapped first, then a folder in it; later the home
        // directory became a git repository, so it is the repository the
        // folder is in.
        let mappings = [pair("/home/sam", "~"), pair("/home/sam/notes", "lab")];
        let folder = |spellings: &[&str]| {
            mapping_at(&mappings, &list(spellings)).map(|(folder, _)| folder.as_str())
        };
        // As typed, its real path, the repository.
        let notes = ["notes", "/home/sam/notes", "/home/sam"];
        assert_eq!(folder(&notes), Some("/home/sam/notes"));
        // A folder that is not mapped means the repository it is in.
        let other = ["other", "/home/sam/other", "/home/sam"];
        assert_eq!(folder(&other), Some("/home/sam"));
        assert_eq!(folder(&["/elsewhere"]), None);
        assert_eq!(folder(&[]), None);
    }

    /// A refusal that points at `home on` says so only where the node
    /// would take it. `home on` puts home memory back under the name it
    /// last had on this device, and another folder may have that name now.
    #[test]
    fn test_home_on_is_offered_only_where_the_node_would_take_it() {
        let home = std::path::Path::new("/home/sam");
        let pair = |folder: &str, name: &str| (folder.to_string(), name.to_string());
        let on = "To sync home memory: cordelia sync home on";
        // Never mapped; mapped before under a name that is free; mapped now.
        assert_eq!(home_on_offer(None, home, &[]), on);
        let others = [pair("/home/sam/notes", "lab")];
        assert_eq!(home_on_offer(Some("team"), home, &others), on);
        let mapped = [pair("/home/sam", "team")];
        assert_eq!(home_on_offer(Some("team"), home, &mapped), on);
        // The name it last had is another folder's now.
        let taken = [pair("/home/sam/Work", "team")];
        let said = home_on_offer(Some("team"), home, &taken);
        assert!(!said.contains("home on"), "{said}");
        assert!(
            said.contains("cannot be put back as team")
                && said.contains("already mapped from /home/sam/Work")
                && said.ends_with("cordelia sync map ~ <name> --home"),
            "{said}"
        );
    }

    /// `cordelia sync unmap <word>`: a name, or a folder. A word that is
    /// one mapping's name and another mapping's folder is refused.
    #[test]
    fn test_a_word_that_means_two_mappings_is_refused() {
        let pair = |folder: &str, name: &str| (folder.to_string(), name.to_string());
        // Paths under nobody's home directory, so that none is shortened
        // to `~` wherever the tests run.
        let home = pair("/srv/agents/sam", "work");
        let folder = pair("/srv/agents/sam/work", "client");

        let said = mapping_meant("work", Some(&home), Some(&folder))
            .unwrap_err()
            .to_string();
        assert!(
            said.contains("cordelia sync unmap /srv/agents/sam/work")
                && said.contains("cordelia sync unmap /srv/agents/sam."),
            "{said}"
        );
        // One meaning, by either route or by both.
        assert_eq!(mapping_meant("work", Some(&home), None).unwrap(), &home);
        assert_eq!(mapping_meant("work", None, Some(&folder)).unwrap(), &folder);
        assert_eq!(
            mapping_meant("x", Some(&folder), Some(&folder)).unwrap(),
            &folder
        );
        let said = mapping_meant("x", None, None).unwrap_err().to_string();
        assert!(said.contains("not mapped on this device"), "{said}");
    }

    /// **Only that another node holds the lock on a data directory keeps
    /// a node from starting** (decision 2026-10-04 §10.1). Whatever else
    /// the system answers a try at the lock with, the node goes on
    /// without it: a volume that knows no locks, and any other failure.
    /// So does a node whose lock file cannot be opened at all.
    #[test]
    fn test_only_another_nodes_lock_keeps_a_node_from_starting() {
        use std::fs::TryLockError;
        use std::io::{Error, ErrorKind};
        assert_eq!(lock_tried(Ok(())), Lock::Held);
        assert_eq!(lock_tried(Err(TryLockError::WouldBlock)), Lock::AnotherNode);
        for kind in [
            ErrorKind::Unsupported,
            ErrorKind::PermissionDenied,
            ErrorKind::Other,
        ] {
            let tried = lock_tried(Err(TryLockError::Error(Error::from(kind))));
            assert!(matches!(tried, Lock::NotTaken(_)), "{kind:?}: {tried:?}");
        }

        // On a directory: the first node holds the lock, and a second is
        // told that another node is running there.
        let dir = tempfile::tempdir().unwrap();
        let held = lock_data_dir(dir.path()).unwrap();
        assert!(held.is_some());
        let second = lock_data_dir(dir.path()).unwrap_err().to_string();
        assert!(
            second.starts_with("another node runs on the data directory"),
            "{second}"
        );
        assert!(second.contains("Nothing was changed."), "{second}");
        // Once the first lets go, the lock is taken again.
        drop(held);
        assert!(lock_data_dir(dir.path()).unwrap().is_some());

        // A lock held for a moment, as a command holds it when it asks,
        // is waited out: the node that tries it then takes it. One held
        // for longer than the wait is another node's.
        let briefly = std::fs::File::open(dir.path().join(NODE_LOCK)).unwrap();
        briefly.try_lock().unwrap();
        let let_go = std::thread::spawn(move || {
            std::thread::sleep(std::time::Duration::from_millis(100));
            drop(briefly);
        });
        let began = std::time::Instant::now();
        assert!(lock_data_dir(dir.path()).unwrap().is_some());
        assert!(began.elapsed() >= std::time::Duration::from_millis(90));
        let_go.join().unwrap();
        let held = lock_data_dir(dir.path()).unwrap();
        let began = std::time::Instant::now();
        assert!(lock_data_dir(dir.path()).is_err());
        let wait = std::time::Duration::from_millis(cordelia_core::protocol::NODE_LOCK_WAIT_MS);
        assert!(began.elapsed() >= wait, "{:?}", began.elapsed());
        drop(held);

        // The file of the lock cannot be opened: here a folder is in its
        // place. The node goes on, with no lock.
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join(NODE_LOCK)).unwrap();
        assert!(lock_data_dir(dir.path()).unwrap().is_none());
    }

    /// A command that opens the node's database itself asks the lock that
    /// a node holds on its data directory, and nothing else (decision
    /// 2026-10-04 §10.1, rule 6). With no lock file, and with one that no
    /// node holds, it goes on, and opens the database as any command
    /// does: a step of it is the node's to take. Where a node holds the lock, a command
    /// that writes refuses, and names the command that stops the node; a
    /// command that reads opens the database for reading only, with no
    /// step run, and only at its own schema version. Asking makes no file,
    /// and keeps no lock.
    #[test]
    fn test_a_command_asks_the_lock_on_the_data_directory() {
        use cordelia_storage::schema::{ALPHA_19_VERSION, SCHEMA_VERSION};
        let dir = tempfile::tempdir().unwrap();
        let mut config = Config::default();
        config.node.data_dir = dir.path().display().to_string();
        // Nothing answers there: where the lock tells nothing, the node is
        // asked.
        let database = dir.path().join("cordelia.db");
        let version = || -> u32 {
            rusqlite::Connection::open(&database)
                .unwrap()
                .pragma_query_value(None, "user_version", |row| row.get(0))
                .unwrap()
        };

        // A folder in the place of the lock's file: a node there runs
        // without the lock, and the lock could not be asked.
        let other = tempfile::tempdir().unwrap();
        std::fs::create_dir(other.path().join(NODE_LOCK)).unwrap();
        assert!(lock_data_dir(other.path()).unwrap().is_none());
        assert_eq!(lock_of(other.path()), DirLock::NotAsked);

        // No node: nothing refuses, and nothing is made.
        assert_eq!(lock_of(dir.path()), DirLock::NoFile);
        // Where the lock tells nothing, what the node answered
        // already is used, and not asked again; where the lock file is
        // there and free, it is not looked at.
        let another = serde_json::json!({ "version": "0.0.0-another" });
        let ours = serde_json::json!({ "version": env!("CARGO_PKG_VERSION") });
        for lock in [DirLock::NoFile, DirLock::NotAsked] {
            let note = another_version_with_no_lock(&config, lock, Known::Answered(&another));
            assert!(
                note.is_some_and(|note| note.contains("0.0.0-another")),
                "{lock:?}"
            );
            assert_eq!(
                another_version_with_no_lock(&config, lock, Known::Answered(&ours)),
                None
            );
            assert_eq!(
                another_version_with_no_lock(&config, lock, Known::NotAsked),
                None
            );
            assert_eq!(
                another_version_with_no_lock(&config, lock, Known::Ask),
                None
            );
        }
        for lock in [DirLock::Free, DirLock::Held] {
            let note = another_version_with_no_lock(&config, lock, Known::Answered(&another));
            assert_eq!(note, None, "{lock:?}");
        }
        assert_ne!(lock_of(dir.path()), DirLock::Held);
        assert!(!dir.path().join(NODE_LOCK).exists());
        assert!(refuse_beside_its_node(&config).is_ok());

        // A node holds the lock, over a database as alpha.19 left it.
        cordelia_storage::schema::init_db_as_alpha_19(
            &rusqlite::Connection::open(&database).unwrap(),
        )
        .unwrap();
        let held = lock_data_dir(dir.path())
            .unwrap()
            .expect("the lock is taken");
        assert_eq!(lock_of(dir.path()), DirLock::Held);
        assert_eq!(
            refuse_beside_its_node(&config).unwrap_err().to_string(),
            not_opened_beside_its_node(dir.path(), std::env::consts::OS)
        );
        let refused = open_to_read(&config).unwrap_err().to_string();
        assert_eq!(
            refused,
            not_read_beside_another_version(
                dir.path(),
                ALPHA_19_VERSION,
                SCHEMA_VERSION,
                std::env::consts::OS
            )
        );
        assert_eq!(version(), ALPHA_19_VERSION, "nothing was stepped");
        // Asking took nothing: the node still holds it.
        assert_eq!(lock_of(dir.path()), DirLock::Held);
        // Another command that asks at the same moment is no node.
        let other_dir = tempfile::tempdir().unwrap();
        let file = std::fs::File::create(other_dir.path().join(NODE_LOCK)).unwrap();
        file.try_lock_shared().unwrap();
        assert_eq!(lock_of(other_dir.path()), DirLock::Free);

        // Let go of: the command opens it as any does, and leaves the step to
        // the node, which keeps a copy first.
        drop(held);
        assert_eq!(lock_of(dir.path()), DirLock::Free);
        assert_eq!(
            open_to_read(&config).unwrap_err().to_string(),
            a_step_is_the_nodes(&database, std::env::consts::OS)
        );
        assert_eq!(version(), ALPHA_19_VERSION, "nothing was stepped");
        drop(open_the_nodes_database(&database, &config).unwrap());
        assert_eq!(version(), SCHEMA_VERSION);

        // A node of this version holds it: the database is read, and
        // only read.
        let held = lock_data_dir(dir.path())
            .unwrap()
            .expect("the lock is taken");
        let read = open_to_read(&config).unwrap();
        let wrote = read.execute("INSERT INTO node_meta (key, value) VALUES ('a', 'b')", []);
        assert!(wrote.is_err(), "{wrote:?}");
        drop(read);
        // One from a later version is refused as any command refuses it.
        let later = SCHEMA_VERSION + 1;
        rusqlite::Connection::open(&database)
            .unwrap()
            .pragma_update(None, "user_version", later)
            .unwrap();
        assert_eq!(
            open_to_read(&config).unwrap_err().to_string(),
            from_a_later_version(&database, later, SCHEMA_VERSION)
        );
        // And one from before alpha.19, in the words of decision
        // 2026-11-10 (older kind), rule 6.
        rusqlite::Connection::open(&database)
            .unwrap()
            .pragma_update(None, "user_version", 32)
            .unwrap();
        assert_eq!(
            open_to_read(&config).unwrap_err().to_string(),
            from_an_earlier_version(dir.path())
        );
        drop(held);

        // What is said names the commands to run instead, on each system.
        for os in ["linux", "macos"] {
            let stop = cordelia_api::commands::stop_command(os);
            let restart = cordelia_api::commands::restart_command(os);
            assert!(not_opened_beside_its_node(dir.path(), os).ends_with(&format!(":\n  {stop}")));
            let said = not_read_beside_another_version(dir.path(), 10, 19, os);
            assert!(
                said.contains("Run cordelia status to ask the node itself."),
                "{said}"
            );
            assert!(said.ends_with(&format!(":\n  {restart}")), "{said}");
        }
    }

    /// Every sentence that says how the node is started names the command
    /// that starts the service on the system, as `cordelia status` says it
    /// ([`cordelia_api::commands::start_says`]), and never `cordelia
    /// start` alone: where the node cannot be reached, and the status's
    /// line of a node that is not running.
    #[test]
    fn test_every_sentence_that_starts_the_node_names_the_service() {
        let systems = [
            ("linux", "systemctl --user start cordelia"),
            (
                "macos",
                "launchctl load ~/Library/LaunchAgents/ai.seeddrill.cordelia.plist",
            ),
        ];
        for (os, service) in systems {
            let start = cordelia_api::commands::start_says(os);
            assert_eq!(not_running_line(os), format!("  Running:   no. {start}"));
            for said in [not_running_line(os), cannot_reach_says("u", &"e", os)] {
                assert!(
                    said.contains(&format!("Start it with {service}.")),
                    "{said}"
                );
                assert!(!said.contains("Start it with cordelia start"), "{said}");
            }
            assert_eq!(
                cannot_reach_says("/d/api.sock", &"refused", os),
                format!("cannot reach the local node at /d/api.sock (refused). {start}")
            );
        }
    }

    /// `cordelia sync unmap <word>` asks the node to let go of a name
    /// only where the word has nothing to do with a mapping (decision
    /// 2026-10-04 §7.3): no folder is unmapped by the asking. Not for a
    /// word that names a mapping, in whatever spelling; and not for one
    /// that ends in `/`, which is a folder.
    #[test]
    fn test_unmap_asks_to_let_go_only_of_a_word_that_names_no_mapping() {
        let mappings = vec![("/srv/agents/sam/notes".to_string(), "lab".to_string())];
        let asked =
            |word: &str, names_a_mapping: bool| name_to_let_go(word, &mappings, names_a_mapping);
        // A name that no folder is mapped to: asked, in its one spelling.
        assert_eq!(asked("team", false).as_deref(), Some("team"));
        assert_eq!(asked(" Team.git ", false).as_deref(), Some("team"));
        // A mapping's name or folder, as the command found it.
        assert_eq!(asked("lab", true), None);
        assert_eq!(asked("/srv/agents/sam/notes", true), None);
        // A mapping's name with a `/` at its end is a folder that is not
        // mapped: the mapping is not unmapped by it. Nor is anything
        // asked for any word that ends so.
        assert_eq!(asked("lab/", false), None);
        assert_eq!(asked("team/", false), None);
        // A mapping's name in another spelling.
        assert_eq!(asked("LAB", false), None);
        assert_eq!(asked("lab.git", false), None);
    }

    /// Where the node let go of a name that a carry held with no folder
    /// (decision 2026-10-04 §7.3), `cordelia sync unmap <name>` says so:
    /// that the device holds the name no longer, and that what it had
    /// brought in and not yet sent is not sent.
    #[test]
    fn test_what_unmap_says_of_a_name_that_a_carry_held() {
        let said = let_go_says("lab", false, None);
        assert!(
            said.starts_with(
                "This device no longer has lab. It had it from sync carry, with no folder mapped \
                 to it. This device no longer sends or fetches lab."
            ),
            "{said}"
        );
        assert!(
            said.contains("What it copied in and did not send to a relay is not sent."),
            "{said}"
        );
        assert!(said.ends_with("Your other devices keep what they have of it."));
        // Where the statement lists this device alone there is no other
        // device, and nothing is said of one.
        let alone = let_go_says("lab", true, None);
        assert!(!alone.contains("other devices"), "{alone}");
        assert!(
            alone.ends_with("did not send to a relay is not sent."),
            "{alone}"
        );
        // Where the node read the relays before it let go (decision
        // 2026-10-17 §4.6): a relay held each version that it asked about.
        assert_eq!(
            let_go_says("lab", false, Some(12)),
            "This device no longer has lab. It had it from sync carry, with no folder mapped to \
             it. A relay had each of its 12 versions just now, so nothing is lost. Your other \
             devices keep what they have of it."
        );
        assert_eq!(
            let_go_says("lab", true, Some(1)),
            "This device no longer has lab. It had it from sync carry, with no folder mapped to \
             it. A relay had its 1 version just now, so nothing is lost."
        );
        assert_eq!(
            let_go_says("~", true, Some(0)),
            "This device no longer has home memory. It had it from sync carry, with no folder \
             mapped to it. This device wrote none of its versions, so nothing is lost."
        );
    }

    /// While the read before a carried name is let go goes on, `cordelia
    /// sync unmap <name>` says after each round what each relay that is
    /// still read has handed so far (decision 2026-10-17 §4.6).
    #[test]
    fn test_what_unmap_says_while_it_reads() {
        let reading = serde_json::json!({
            "read": "00",
            "relays": [
                { "relay": "relay-one", "bytes": 4 * 1024 * 1024 + 20_000 },
                { "relay": "relay-two", "bytes": 8_493_466 },
            ],
        });
        assert_eq!(
            reading_says("lab", &reading),
            [
                "relay-one: 4.0 MiB of lab read so far.",
                "relay-two: 8.1 MiB of lab read so far.",
            ]
        );
        assert!(reading_says("lab", &serde_json::json!({ "read": "00" })).is_empty());

        // The command asks for each round under the read's ID, says what
        // each relay has handed after it, and gives back the last answer.
        let answers = std::cell::RefCell::new(vec![
            Told::Yes(serde_json::json!({ "let_go": "lab", "let_go_versions": 3 })),
            Told::Yes(serde_json::json!({ "reading": { "read": "ab", "relays": [
                { "relay": "relay-one", "bytes": 8 * 1024 * 1024 }] } })),
            Told::Yes(serde_json::json!({ "reading": { "read": "ab", "relays": [
                { "relay": "relay-one", "bytes": 4 * 1024 * 1024 }] } })),
        ]);
        let mut asked = Vec::new();
        let mut said = Vec::new();
        let last = let_go_round_by_round(
            "lab",
            true,
            |asking| {
                asked.push(asking);
                Ok(answers.borrow_mut().pop().unwrap())
            },
            |line| said.push(line),
        )
        .unwrap();
        assert!(matches!(&last, Told::Yes(after) if after["let_go"] == "lab"));
        assert_eq!(
            asked,
            [
                serde_json::json!({ "folder": "lab", "asks": true }),
                serde_json::json!({ "folder": "lab", "read": "ab", "asks": true }),
                serde_json::json!({ "folder": "lab", "read": "ab", "asks": true }),
            ]
        );
        assert_eq!(
            said,
            [
                "relay-one: 4.0 MiB of lab read so far.",
                "relay-one: 8.0 MiB of lab read so far.",
            ]
        );
        // A refusal ends it. With no terminal, the node is told that the
        // command does not ask (decision 2026-10-17 §5.2).
        let mut without = None;
        let refused = let_go_round_by_round(
            "lab",
            false,
            |asking| {
                without = Some(asking);
                Ok(Told::No {
                    status: 409,
                    message: "no".into(),
                })
            },
            |_| {},
        )
        .unwrap();
        assert!(matches!(refused, Told::No { status: 409, .. }));
        assert_eq!(
            without,
            Some(serde_json::json!({ "folder": "lab", "asks": false }))
        );
    }

    /// What the node answered where it was asked to let go of a name
    /// (decision 2026-10-04 §7.3). It let go: that is said, and of the
    /// person's other devices only where the statement lists any. It
    /// did not, because something of the name waits to be sent: its own
    /// words are the command's refusal. Any other answer says nothing of
    /// a name held by a carry.
    #[test]
    fn test_what_unmap_says_of_the_nodes_answer_to_letting_go() {
        let yes = |answer: serde_json::Value| {
            let_go_answered(&Told::Yes(answer)).map(|said| said.unwrap())
        };
        let others = yes(serde_json::json!({ "let_go": "lab", "let_go_alone": false })).unwrap();
        assert_eq!(others, let_go_says("lab", false, None));
        let alone = yes(serde_json::json!({ "let_go": "lab", "let_go_alone": true })).unwrap();
        assert_eq!(alone, let_go_says("lab", true, None));
        // A node that does not say is taken to have other devices.
        let unsaid = yes(serde_json::json!({ "let_go": "lab" })).unwrap();
        assert_eq!(unsaid, let_go_says("lab", false, None));
        assert_eq!(yes(serde_json::json!({ "enabled": true })), None);
        // How many versions a relay held, where the node read them.
        let read = yes(serde_json::json!({ "let_go": "lab", "let_go_versions": 12 })).unwrap();
        assert_eq!(read, let_go_says("lab", false, Some(12)));

        let waits = "lab is not removed from this device. When this device read its relays just \
                     now, none of them had 2 of its versions.";
        let refused = let_go_answered(&Told::No {
            status: 409,
            message: waits.into(),
        });
        assert_eq!(refused.unwrap().unwrap_err().to_string(), waits);
        let not_mapped = let_go_answered(&Told::No {
            status: 400,
            message: "lab is not mapped on this device".into(),
        });
        assert!(not_mapped.is_none());
    }

    /// **On a device that has stopped, the line after a folder's
    /// unmapping says that nothing is sent again** (decision 2026-10-17
    /// §4.6): the name's unmapping lets it go, and asks first where the
    /// device's own notes say that it sent a version to no relay. It never
    /// says "once nothing of it waits to be sent" there, nor that a relay
    /// is waited for.
    #[test]
    fn test_what_unmap_says_on_a_device_that_has_stopped() {
        let after = |name: &str, stopped: bool| serde_json::json!({ "still_held": name, "still_held_stopped": stopped });
        let said = still_held_says(&after("lab", true)).unwrap();
        assert_eq!(
            said,
            "This device still has lab, because sync carry or a recovery copied versions into \
             it. This device has stopped, and sends nothing more. To remove lab from this device, \
             run cordelia sync unmap lab. Where this device's notes say that a version of lab \
             went to no relay, that command asks first."
        );
        assert!(!said.contains("waits to be sent") && !said.contains("once a relay"));
        assert!(
            still_held_says(&after("~", true))
                .unwrap()
                .contains("run cordelia sync unmap '~'.")
        );
        // On a device that sends, the line of a device that sends.
        let sends = still_held_says(&after("lab", false)).unwrap();
        assert!(
            sends.ends_with("once a relay has each of its versions."),
            "{sends}"
        );
    }

    /// **What `cordelia sync unmap <name>` asks before a `discard`, and
    /// says after** (decision 2026-10-17 §5.3): what the node said, a
    /// blank line, where the versions may still be, and the word, with no
    /// answer suggested. After the word: how many went, and that the other
    /// devices keep theirs where the statement lists another. On any other
    /// word, that the name is still held.
    #[test]
    fn test_what_unmap_asks_and_says_of_a_discard() {
        let not_let_go = serde_json::json!({
            "read": "ab",
            "versions": 3,
            "said": "lab is not let go: no relay held 3 of its versions.",
            "where": "Letting lab go now drops those 3 versions from this device.",
        });
        assert_eq!(
            discard_asks("lab", &not_let_go),
            "lab is not let go: no relay held 3 of its versions.\n\nLetting lab go now drops \
             those 3 versions from this device.\n  Type discard to remove lab from this device, \
             and them with it. Anything else keeps it: "
        );
        let one = serde_json::json!({ "versions": 1, "said": "a", "where": "b" });
        assert!(discard_asks("lab", &one).ends_with("and it with it. Anything else keeps it: "));
        assert_eq!(
            discarded_says("lab", 3, false, false),
            "This device no longer has lab, and 3 versions that no relay had went with it. Your \
             other devices keep what they have of it."
        );
        assert_eq!(
            discarded_says("lab", 1, true, false),
            "This device no longer has lab, and 1 version that no relay had went with it."
        );
        // A device that has stopped read no relay: what went is what its
        // own notes said.
        let noted = discarded_says("lab", 2, true, true);
        assert_eq!(
            noted,
            "This device no longer has lab, and 2 versions that its own notes said it sent to no \
             relay went with it."
        );
        assert!(!noted.contains("no relay held"), "{noted}");
        assert_eq!(
            kept_on_another_word_says("lab"),
            "This device still has lab. Nothing changed."
        );
    }

    /// Once a folder is unmapped that was mapped to a name which a carry
    /// or a recovery holds, `cordelia sync unmap` says that this device
    /// still holds the name, and what lets it go (decision 2026-10-04
    /// §16, decision 2026-10-17 §4.6): the node's answer names the name.
    /// Nothing is said where the name went with its folder.
    #[test]
    fn test_what_unmap_says_of_a_name_that_is_still_held_after_its_folder() {
        let after = |still_held: serde_json::Value| serde_json::json!({ "enabled": true, "generation": 4, "still_held": still_held });
        assert_eq!(
            still_held_says(&after("lab".into())).unwrap(),
            "This device still has lab, because sync carry or a recovery copied versions into it. \
             To remove it from this device, run cordelia sync unmap lab. That command removes it \
             once a relay has each of its versions."
        );
        // Home memory is said as that, and its name is one that a shell
        // would read: it is quoted in the command to copy.
        assert_eq!(
            still_held_says(&after("~".into())).unwrap(),
            "This device still has home memory, because sync carry or a recovery copied versions \
             into it. To remove it from this device, run cordelia sync unmap '~'. That command \
             removes it once a relay has each of its versions."
        );
        // The name went with its folder: the answer names none.
        let gone = serde_json::json!({ "enabled": true, "generation": 4 });
        assert_eq!(still_held_says(&gone), None);
        assert_eq!(still_held_says(&after(serde_json::Value::Null)), None);
    }

    /// What a recovery hands the process that waits for its look is read
    /// there as it was handed (decision 2026-10-04 §9, step 5; §16): the
    /// device that was recovered from, where its word that it had sent
    /// what it carried was not read, and how the channel that the word
    /// is written in was read at the relays, which is one of three
    /// things; and, where its carried word names none of the relays that
    /// the recovery read, those relays (decision 2026-10-19 §4, rule 10).
    #[test]
    fn test_what_a_recovery_hands_the_process_that_waits_is_read_there() {
        use clap::Parser;
        use recover_cmd::ChannelRead::{HeldByNone, InPart, Whole};
        let carried = recover_cmd::CarriedTo {
            held: "a.example:9474 and b.example:9474".to_string(),
            relays: 2,
        };
        for (read, carried_to) in [
            (Whole, None),
            (InPart, None),
            (HeldByNone, None),
            (Whole, Some(carried.clone())),
            (InPart, Some(carried)),
        ] {
            let handed = recover_cmd::CutShort {
                device: "(w1 w2 w3 w4) \"laptop\"".to_string(),
                read,
                carried_to,
            };
            let mut line = vec!["cordelia".to_string()];
            line.extend([recover_cmd::MADE_COMMAND.to_string(), "3".to_string()]);
            line.extend(handed.args());
            match super::Cli::parse_from(line).command {
                Some(super::Commands::RecoverMade {
                    number,
                    cut_short,
                    channel_read,
                    carried_to,
                    carried_relays,
                }) => {
                    assert_eq!(number, 3);
                    let read = recover_cmd::CutShort::handed(
                        cut_short,
                        channel_read,
                        carried_to,
                        carried_relays,
                    );
                    assert_eq!(read, Some(handed));
                }
                _ => panic!("what was handed is not read as that command"),
            }
        }
        assert_eq!(
            recover_cmd::CutShort::handed(None, InPart, Some("a.example:9474".into()), 1),
            None
        );
        // With no such device, as it was.
        let line = ["cordelia", recover_cmd::MADE_COMMAND, "3"];
        match super::Cli::parse_from(line).command {
            Some(super::Commands::RecoverMade {
                number: 3,
                cut_short: None,
                channel_read: Whole,
                carried_to: None,
                carried_relays: 1,
            }) => {}
            _ => panic!("that is not read as the command"),
        }
    }

    /// **A status asks the node for no count of what the device has sent
    /// to no relay** (decision 2026-10-04 §16): the node works that count
    /// out only where a request asks for it, and a status bar runs a
    /// status every few seconds. What a status posts to the node, for
    /// what it holds of its person, is a body that asks for nothing.
    #[test]
    fn test_a_status_asks_the_node_for_no_count_of_what_waits() {
        use std::io::{BufRead, BufReader, Read, Write};
        // What stands in for the node, on a socket in a data directory: it
        // keeps the one request that it is sent, and answers it.
        let dir = tempfile::tempdir().unwrap();
        let listener = cordelia_node::api_socket::listen(dir.path(), true).unwrap();
        let mut config = Config::default();
        config.node.data_dir = dir.path().display().to_string();
        let asked = std::thread::spawn(move || {
            let (mut stream, _) = listener.accept().unwrap();
            let mut reader = BufReader::new(stream.try_clone().unwrap());
            let mut first = String::new();
            reader.read_line(&mut first).unwrap();
            let mut length = 0usize;
            loop {
                let mut header = String::new();
                if reader.read_line(&mut header).unwrap() == 0 || header == "\r\n" {
                    break;
                }
                if let Some((name, value)) = header.split_once(':')
                    && name.eq_ignore_ascii_case("content-length")
                {
                    length = value.trim().parse().unwrap();
                }
            }
            let mut body = vec![0u8; length];
            reader.read_exact(&mut body).unwrap();
            let answer = "{\"state\":\"no_phrase\"}";
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{answer}",
                answer.len()
            )
            .unwrap();
            (first, body)
        });
        // As a status asks: `gather_status` asks so, and so does the
        // line that `cordelia status` prints of a person's devices.
        let timeout = std::time::Duration::from_secs(30);
        let answered = local_api(&config, true, "/api/v1/devices/list", timeout).unwrap();
        assert_eq!(answered["state"], "no_phrase");
        let (first, body) = asked.join().unwrap();
        assert!(first.starts_with("POST /api/v1/devices/list "), "{first}");
        let sent: serde_json::Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(
            sent,
            serde_json::json!({}),
            "a status asks for nothing more"
        );
    }

    /// A command that waits for the node with no limit says so once, if
    /// the answer has not come by then, and says nothing if it has.
    #[test]
    fn test_a_long_wait_is_said_once_and_a_short_one_is_not() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let said = AtomicUsize::new(0);
        let say = || {
            said.fetch_add(1, Ordering::SeqCst);
        };
        let soon = std::time::Duration::from_millis(20);
        // Still waiting when the time is up, and not before it is.
        let (answered, done) = std::sync::mpsc::channel::<()>();
        let began = std::time::Instant::now();
        say_if_not_done(done, soon, say);
        assert!(began.elapsed() >= soon, "said before the wait was up");
        assert_eq!(said.load(Ordering::SeqCst), 1);
        drop(answered);
        // Answered before it is.
        let (answered, done) = std::sync::mpsc::channel::<()>();
        drop(answered);
        say_if_not_done(done, std::time::Duration::from_secs(60), say);
        assert_eq!(said.load(Ordering::SeqCst), 1);
        // And it waits longer than the node waits for its turn: a node
        // that is busy says so first.
        assert!(STILL_WAITING_AFTER.as_secs() > cordelia_core::protocol::HISTORY_TURN_WAIT_SECS);
    }

    /// Work that takes long is said to, once, while it goes on, and its
    /// answer is what comes back. Work that is done in time has nothing
    /// said of it, and nor has any where no wait is given.
    ///
    /// Nothing here has to happen inside a stretch of time. What says it
    /// holds something that is let go of with it, so the test learns when
    /// nobody can say it any more. The ten seconds and the ten minutes
    /// below are limits on a failure: a pass waits the twenty
    /// milliseconds of its first case, and no longer.
    #[test]
    fn test_work_that_takes_long_is_said_to() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::{Arc, mpsc};
        let limit = std::time::Duration::from_secs(10);
        let said = Arc::new(AtomicUsize::new(0));
        let say = || {
            let said = said.clone();
            let (held, gone) = mpsc::channel::<()>();
            let say = move || {
                let _held = held;
                said.fetch_add(1, Ordering::SeqCst);
            };
            (say, gone)
        };
        // Nobody holds what says it any more, within the limit.
        let let_go = |gone: &mpsc::Receiver<()>| {
            gone.recv_timeout(limit) == Err(mpsc::RecvTimeoutError::Disconnected)
        };

        // Work that goes on until it is said to: it is said to, once.
        let (saying, gone) = say();
        let counted = said.clone();
        let slow = move || {
            let began = std::time::Instant::now();
            while counted.load(Ordering::SeqCst) == 0 && began.elapsed() < limit {
                std::thread::sleep(std::time::Duration::from_millis(5));
            }
            7
        };
        let soon = std::time::Duration::from_millis(20);
        let began = std::time::Instant::now();
        assert_eq!(saying_if_long(Some(soon), saying, slow), 7);
        // Not before the wait that was given.
        assert!(began.elapsed() >= soon);
        assert!(let_go(&gone));
        assert_eq!(said.load(Ordering::SeqCst), 1);

        // Done in time: the one who would have said it finds the work
        // over, and says nothing.
        let (saying, gone) = say();
        let long = std::time::Duration::from_secs(600);
        assert_eq!(saying_if_long(Some(long), saying, || 8), 8);
        assert!(let_go(&gone));
        assert_eq!(said.load(Ordering::SeqCst), 1);

        // With no wait there is nobody to say it, however long the work
        // takes: what says it is let go of before the work begins, and
        // this work goes on until it has been.
        let (saying, gone) = say();
        let until_let_go = move || let_go(&gone);
        assert!(saying_if_long(None, saying, until_let_go));
        assert_eq!(said.load(Ordering::SeqCst), 1);
    }

    /// A command says that it is still waiting only where it waits with
    /// no limit of its own: a restore and a drop, which the node carries
    /// out to the end. (That those two are the ones that wait so, and
    /// that this is what they are given, is not under test here.)
    #[test]
    fn test_only_a_wait_with_no_limit_is_said() {
        assert_eq!(said_after(None), Some(STILL_WAITING_AFTER));
        let limit = Some(std::time::Duration::from_secs(30));
        assert_eq!(said_after(limit), None);
    }

    /// What is done once in each hour (the sweep of local history) is due
    /// once in each: not before one has passed, and not again until
    /// another has. (That the node's loop sweeps when it is due is not
    /// under test here.)
    #[test]
    fn test_what_is_done_each_hour_is_due_once_in_each() {
        let start = std::time::Instant::now();
        let hour =
            std::time::Duration::from_secs(cordelia_core::protocol::HISTORY_SWEEP_INTERVAL_SECS);
        let second = std::time::Duration::from_secs(1);
        let mut sweep = Every::from(start, hour);
        assert!(!sweep.is_due(start));
        assert!(!sweep.is_due(start + hour - second));
        assert!(sweep.is_due(start + hour));
        assert!(!sweep.is_due(start + hour + second));
        assert!(!sweep.is_due(start + hour * 2 - second));
        assert!(sweep.is_due(start + hour * 2));
    }

    /// The mode of what is at `path`, as far as who may read, write and
    /// enter it.
    #[cfg(unix)]
    fn mode(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777
    }

    #[cfg(unix)]
    fn set_mode(path: &std::path::Path, mode: u32) {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    /// `cordelia init` makes the data directory its owner's alone (mode
    /// 0700), and the configuration file that it writes (0600): a
    /// directory that was there and open to others, as an install script
    /// may leave one, and a directory that it makes itself. The key and the
    /// database are 0600 as they were, and run again it leaves each as it
    /// is. It makes no token (decision 2026-12-23 (socket), rule 3).
    #[cfg(unix)]
    #[test]
    fn test_init_makes_the_data_directory_and_the_configuration_private() {
        let dir = tempfile::tempdir().unwrap();
        let there = dir.path().join("there");
        std::fs::create_dir(&there).unwrap();
        set_mode(&there, 0o775);
        let made = dir.path().join("not").join("there");
        for data in [there, made] {
            let config_file = data.join("config.toml");
            let mut config = Config::default();
            config.node.data_dir = data.display().to_string();
            let init = || {
                init_with(
                    &config_file,
                    config.clone(),
                    Some("laptop".into()),
                    true,
                    false,
                )
                .unwrap()
            };
            init();
            assert_eq!(mode(&data), 0o700, "{}", data.display());
            assert_eq!(mode(&config_file), 0o600);
            for file in ["identity.key", "cordelia.db"] {
                assert_eq!(mode(&data.join(file)), 0o600, "{file}");
            }
            assert!(!data.join("node-token").exists());
            // No folder of key files: a channel's key is derived (decision
            // 2026-11-10 (older kind), rule 9).
            assert!(!data.join("channel-keys").exists());
            // Run again: the same key, and the same modes.
            let key = std::fs::read(data.join("identity.key")).unwrap();
            init();
            assert_eq!(std::fs::read(data.join("identity.key")).unwrap(), key);
            assert_eq!((mode(&data), mode(&config_file)), (0o700, 0o600));
        }
    }

    /// A configuration file that is a symbolic link is kept elsewhere,
    /// and no mode is set through the link: not by `cordelia init`, which
    /// writes the file through it, and not by a node that starts. The
    /// data directory is set as it always is.
    #[cfg(unix)]
    #[test]
    fn test_no_mode_is_set_through_a_link_to_a_configuration_file() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let elsewhere = dir.path().join("kept-elsewhere.toml");
        std::fs::write(&elsewhere, "").unwrap();
        set_mode(&elsewhere, 0o664);
        let config_file = data.join("config.toml");
        std::os::unix::fs::symlink(&elsewhere, &config_file).unwrap();
        assert!(is_a_link(&config_file) && !is_a_link(&elsewhere));
        assert!(!is_a_link(&data) && !is_a_link(&data.join("none")));

        // `init`, told to write the configuration again: it writes it
        // through the link, and sets no mode there.
        let mut config = Config::default();
        config.node.data_dir = data.display().to_string();
        init_with(&config_file, config, Some("laptop".into()), true, true).unwrap();
        assert!(is_a_link(&config_file));
        let written = std::fs::read_to_string(&elsewhere).unwrap();
        assert!(written.contains("laptop_"), "{written}");
        assert_eq!(mode(&elsewhere), 0o664);
        assert_eq!(mode(&data), 0o700);

        // A node that starts on the directory, open to others: the
        // directory is set, and nothing is said or done of the file.
        set_mode(&data, 0o775);
        let said = keep_private(&data, &config_file).expect("it says what it set");
        assert!(
            said.ends_with("it is now its owner's alone (mode 0700)"),
            "{said}"
        );
        assert_eq!((mode(&data), mode(&elsewhere)), (0o700, 0o664));
    }

    /// `cordelia init` goes on where the data directory is there and its
    /// mode cannot be set (it is another's, or its volume refuses the
    /// change): it says so in one line, with why, and uses the directory
    /// as it is. Only a directory that cannot be made is an error.
    #[cfg(unix)]
    #[test]
    fn test_init_goes_on_where_the_data_directory_cannot_be_made_private() {
        use std::io::{Error, ErrorKind};
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        let refused = |_: &std::path::Path| Err(Error::from(ErrorKind::PermissionDenied));
        let said = private_data_dir(&data, refused).expect("init goes on");
        assert!(data.is_dir());
        assert_eq!(
            said,
            Some(format!(
                "Could not make {} private: {}. Other users of this machine may be able to \
                 read it.",
                data.display(),
                Error::from(ErrorKind::PermissionDenied)
            ))
        );
        // Where the mode is set, nothing is said.
        assert_eq!(private_data_dir(&data, |_| Ok(())).unwrap(), None);
        // A directory that is there, and open to others than its owner
        // and its group, is set, and that is said; where its mode cannot
        // be set, that is said.
        set_mode(&data, 0o755);
        assert_eq!(
            private_data_dir(&data, owners_alone).unwrap(),
            Some(format!(
                "Others than its owner and its group could read, write or enter the data \
                 directory {}. Now only its owner can use it (mode 0700).",
                data.display()
            ))
        );
        assert_eq!(mode(&data), 0o700);
        set_mode(&data, 0o755);
        assert!(
            private_data_dir(&data, refused)
                .unwrap()
                .unwrap()
                .starts_with("Could not make")
        );
        // One shared with its group, and with nobody else, is left as it
        // is: nothing is set, and nothing is said.
        for shared in [0o750, 0o770] {
            set_mode(&data, shared);
            let set = |_: &std::path::Path| -> std::io::Result<()> { panic!("{shared:o} was set") };
            assert_eq!(private_data_dir(&data, set).unwrap(), None);
            assert_eq!(mode(&data), shared);
        }
        // One that is made is made its owner's alone.
        let new = dir.path().join("new").join("data");
        assert_eq!(private_data_dir(&new, owners_alone).unwrap(), None);
        assert_eq!(mode(&new), 0o700);
        // A directory that cannot be made is an error: here a file is in
        // the way.
        let in_the_way = dir.path().join("file");
        std::fs::write(&in_the_way, "").unwrap();
        let not_made = private_data_dir(&in_the_way.join("data"), |_| Ok(()));
        assert!(not_made.is_err(), "{not_made:?}");
    }

    /// A node that starts on a data directory that others can read, write
    /// or enter sets it to its owner's alone (mode 0700), and the
    /// configuration file in it (0600), and says so once. Nothing else's
    /// mode changes: not another file in the directory, and not a
    /// configuration file that is kept elsewhere. A directory that is its
    /// owner's alone already is looked at no further, and nothing is
    /// said.
    #[cfg(unix)]
    #[test]
    fn test_a_node_that_starts_keeps_its_data_directory_private() {
        let dir = tempfile::tempdir().unwrap();
        let data = dir.path().join("data");
        std::fs::create_dir(&data).unwrap();
        let (config_file, other) = (data.join("config.toml"), data.join("notes"));
        let elsewhere = dir.path().join("config.toml");
        for file in [&config_file, &other, &elsewhere] {
            std::fs::write(file, "").unwrap();
            set_mode(file, 0o664);
        }
        set_mode(&data, 0o775);

        let said = keep_private(&data, &config_file).expect("it says what it set");
        assert_eq!(
            said,
            format!(
                "the data directory {} could be read, written or entered by others than its \
                 owner and its group: it is now its owner's alone (mode 0700), and so is the \
                 configuration file in it (mode 0600)",
                data.display()
            )
        );
        assert_eq!((mode(&data), mode(&config_file)), (0o700, 0o600));
        assert_eq!((mode(&other), mode(&elsewhere)), (0o664, 0o664));
        // Its owner's alone already: nothing is set, and nothing is said,
        // whatever the mode of the configuration file in it.
        set_mode(&config_file, 0o664);
        assert_eq!(keep_private(&data, &config_file), None);
        assert_eq!((mode(&data), mode(&config_file)), (0o700, 0o664));

        // A directory shared with its group, and open to nobody else, is
        // left as it is, and nothing is said: it was shared on purpose.
        set_mode(&config_file, 0o640);
        for shared in [0o750, 0o770, 0o710, 0o720] {
            set_mode(&data, shared);
            assert_eq!(keep_private(&data, &config_file), None, "{shared:o}");
            assert_eq!((mode(&data), mode(&config_file)), (shared, 0o640));
        }

        // A configuration file that is kept elsewhere is left as it is.
        for open in [0o755, 0o705, 0o701, 0o702, 0o777] {
            set_mode(&data, open);
            let said = keep_private(&data, &elsewhere).expect("it says what it set");
            assert!(
                said.ends_with("it is now its owner's alone (mode 0700)"),
                "{said}"
            );
            assert_eq!((mode(&data), mode(&elsewhere)), (0o700, 0o664), "{open:o}");
        }
        // A directory that is not there is open to nobody.
        assert_eq!(keep_private(&dir.path().join("none"), &elsewhere), None);
    }

    /// Where another node runs on its data directory, a node says that it
    /// is probably the service, and names `cordelia status` and the command
    /// that restarts the service on each system: a person who types
    /// `cordelia start` beside the service is told so. Where it cannot make
    /// its socket for another reason it says why, and nothing of a service
    /// (decision 2026-12-23 (socket), rule 4).
    #[test]
    fn test_a_second_node_is_told_that_the_first_is_probably_the_service() {
        use cordelia_node::api_socket::NotListening;
        let data = std::path::Path::new("/d");
        for os in ["linux", "macos"] {
            let restart = restart_command(os);
            assert_eq!(
                another_node_says(data, os),
                format!(
                    "another node runs on the data directory /d, and a data directory is for one \
                     node only. Nothing was changed. That node is probably the service. Run \
                     cordelia status to see. To restart it:\n  {restart}\nOr give this node its \
                     own directory."
                )
            );
        }
        let refused = std::io::Error::from(std::io::ErrorKind::PermissionDenied);
        for (why, says) in [
            (NotListening::Refused(refused), "permission denied"),
            (NotListening::NotASocket, "something else is there"),
            (NotListening::AnotherUsers(0), "remove /d/node.lock and"),
        ] {
            let said = cannot_listen_says(data, &why);
            assert!(
                said.contains("/d/api.sock") && said.contains(says),
                "{said}"
            );
            assert!(!said.contains("service"), "{said}");
        }
    }

    /// The refusal of a metrics address that cannot be bound, and the
    /// warning of one that other machines can reach, name where the
    /// address was set: the file, or the variable (#105).
    #[test]
    fn test_what_is_said_of_the_metrics_address_names_where_it_was_set() {
        let file = config::MetricsConfig {
            listen: Some("0.0.0.0:9475".into()),
            ..Default::default()
        };
        let mut env = file.clone();
        env.listen_from_env = true;
        let taken = std::io::Error::from(std::io::ErrorKind::AddrInUse);
        let addr: std::net::SocketAddr = "127.0.0.1:9475".parse().unwrap();
        assert_eq!(
            metrics_cannot_listen_says(addr, &taken, &file),
            format!(
                "The metrics listener cannot listen at 127.0.0.1:9475: {taken}. Change [metrics] \
                 listen. To turn the listener off, remove it."
            )
        );
        assert_eq!(
            metrics_cannot_listen_says(addr, &taken, &env),
            format!(
                "The metrics listener cannot listen at 127.0.0.1:9475: {taken}. Change \
                 CORDELIA_METRICS_LISTEN. To turn the listener off, leave it empty."
            )
        );
        let mut both = env.clone();
        both.file_listens_too = true;
        assert_eq!(
            metrics_cannot_listen_says(addr, &taken, &both),
            format!(
                "The metrics listener cannot listen at 127.0.0.1:9475: {taken}. Change \
                 CORDELIA_METRICS_LISTEN. To turn the listener off, leave it empty, and remove \
                 [metrics] listen from the config file."
            )
        );
        for here in ["127.0.0.1:9475", "[::1]:9475"] {
            assert_eq!(
                metrics_beyond_this_machine_says(here.parse().unwrap(), &file),
                None
            );
        }
        let beyond: std::net::SocketAddr = "0.0.0.0:9475".parse().unwrap();
        assert_eq!(
            metrics_beyond_this_machine_says(beyond, &file).as_deref(),
            Some(
                "The metrics listener listens at 0.0.0.0:9475, which other machines can reach. \
                 Anyone who reaches it reads the counts, with no token. Keep it behind a \
                 firewall, or set [metrics] listen to a loopback address."
            )
        );
        let said = metrics_beyond_this_machine_says(beyond, &env).unwrap();
        assert!(
            said.contains("set CORDELIA_METRICS_LISTEN to a loopback"),
            "{said}"
        );
    }

    /// The events of the node's log in `src`, by the macros of `tracing`:
    /// for each, its macro and the names of its fields. A field is written
    /// `name = value`, `%name = value`, or `name`, `%name`, `?name` alone.
    /// `target: ...` and the like set where the event is from, and are not
    /// fields. Comments and strings are passed over.
    fn events_of(src: &str) -> Vec<(&'static str, Vec<String>)> {
        const MACROS: [&str; 6] = ["trace", "debug", "info", "warn", "error", "event"];
        let b = src.as_bytes();
        let is_word = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
        let mut events = Vec::new();
        let mut i = 0;
        while i < src.len() {
            let (next, _) = past(src, i);
            if next != i {
                i = next;
                continue;
            }
            let called = (i == 0 || !is_word(b[i - 1]))
                .then(|| {
                    MACROS
                        .into_iter()
                        .find(|m| src[i..].starts_with(&format!("{m}!(")))
                })
                .flatten();
            let Some(name) = called else {
                i += src[i..].chars().next().map_or(1, char::len_utf8);
                continue;
            };
            // Its arguments, split at each comma outside brackets, with
            // strings and comments left out.
            let mut args = vec![String::new()];
            let mut depth = 0;
            let mut at = i + name.len() + 2;
            while at < src.len() {
                let (next, _) = past(src, at);
                if next != at {
                    at = next;
                    continue;
                }
                let c = src[at..].chars().next().unwrap();
                match c {
                    '(' | '[' | '{' => depth += 1,
                    ')' | ']' | '}' if depth == 0 => break,
                    ')' | ']' | '}' => depth -= 1,
                    ',' if depth == 0 => {
                        args.push(String::new());
                        at += 1;
                        continue;
                    }
                    _ => {}
                }
                args.last_mut().unwrap().push(c);
                at += c.len_utf8();
            }
            let fields = args
                .iter()
                .filter_map(|arg| {
                    let arg = arg.trim().trim_start_matches(['%', '?']);
                    let end = arg
                        .find(|c: char| !(c.is_ascii_alphanumeric() || c == '_' || c == '.'))
                        .unwrap_or(arg.len());
                    let (field, rest) = arg.split_at(end);
                    let rest = rest.trim_start();
                    let named = rest.is_empty()
                        || (rest.starts_with('=')
                            && !rest.starts_with("==")
                            && !rest.starts_with("=>"));
                    (!field.is_empty() && named).then(|| field.to_string())
                })
                .collect();
            events.push((name, fields));
            i = at;
        }
        events
    }

    /// **No event has a field named as a key of the JSON log** (#105): not
    /// `timestamp`, `level` or `target`. In the JSON log each event's
    /// fields are beside those three, so a field of one of their names
    /// writes a key twice in one line, and a log store keeps one of them.
    /// Each source file of each crate is read.
    #[test]
    fn no_event_has_a_field_named_as_a_key_of_the_json_log() {
        let reads = events_of(
            "tracing::info!(target: \"x\", peer = %id, hot_relays, \"a, b\");\n\
             // info!(target = 1)\n\
             warn!(level = ?l, %target, x.y = 2, n == 3, \"{}\", f(a, b));",
        );
        let fields = |n: usize| reads[n].1.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(reads.len(), 2, "{reads:?}");
        assert_eq!(fields(0), ["peer", "hot_relays"]);
        assert_eq!(fields(1), ["level", "target", "x.y"]);

        let crates = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..");
        let mut dirs: Vec<_> = std::fs::read_dir(&crates)
            .unwrap()
            .map(|entry| entry.unwrap().path().join("src"))
            .collect();
        let mut files = Vec::new();
        while let Some(dir) = dirs.pop() {
            let Ok(entries) = std::fs::read_dir(&dir) else {
                continue;
            };
            for path in entries.map(|entry| entry.unwrap().path()) {
                match path.is_dir() {
                    true => dirs.push(path),
                    false if path.extension().is_some_and(|e| e == "rs") => files.push(path),
                    false => {}
                }
            }
        }
        let mut events = 0;
        let mut twice = Vec::new();
        for path in &files {
            let src = std::fs::read_to_string(path).unwrap();
            for (name, fields) in events_of(&src) {
                events += 1;
                for field in fields {
                    if ["timestamp", "level", "target"].contains(&field.as_str()) {
                        twice.push(format!("{}: {name}!(.. {field} ..)", path.display()));
                    }
                }
            }
        }
        assert!(
            files.len() > 100 && events > 200,
            "{} files, {events} events",
            files.len()
        );
        assert!(
            twice.is_empty(),
            "a field named as a key of the JSON log: {twice:#?}"
        );
    }

    /// **The plain status says its label once** (decision 2026-10-24, rule
    /// 5): for each summary, of each kind the status says, the line of the
    /// plain `cordelia status` starts with its label, and "memory" is not
    /// said again after it. The line itself keeps its first word.
    #[test]
    fn the_plain_status_says_memory_once() {
        let facts = |edit: &dyn Fn(&mut indicator::Facts)| {
            let mut f = indicator::Facts {
                initialised: true,
                running: true,
                role: "personal".into(),
                stands: "applied".into(),
                ..Default::default()
            };
            edit(&mut f);
            f
        };
        let mut summaries: Vec<String> = [
            facts(&|_| {}),
            facts(&|f| f.running = false),
            facts(&|f| f.stands = "fork".into()),
            facts(&|f| f.stands = "no_phrase".into()),
            facts(&|f| {
                f.devices.not_known_to_hold = vec![indicator::NotKnown {
                    lacking_secs: 400,
                    ..Default::default()
                }];
            }),
            facts(&|f| f.devices.said_left = 2),
        ]
        .iter()
        .map(|f| indicator::shown(f).summary)
        .collect();
        summaries.extend(
            [
                "memory: a relay may not have the latest change to your devices",
                "memory not syncing: two changes made apart",
                "memory sync error",
                "memory: node stopped",
                "memory synced",
            ]
            .map(String::from),
        );
        for summary in &summaries {
            assert!(summary.starts_with("memory"), "{summary}");
            let plain = memory_line(summary);
            let words = plain
                .strip_prefix("  Memory:    ")
                .unwrap_or_else(|| panic!("{plain}"));
            assert!(!words.starts_with("memory"), "{plain}");
            assert_eq!(words, indicator::without_memory(summary), "{plain}");
            let shown = indicator::line(
                indicator::State::Synced,
                Some(indicator::Level::Amber),
                summary,
                false,
            );
            assert!(shown.contains(summary.as_str()), "{shown}");
        }
        assert_eq!(
            memory_line("memory: a relay may not have the latest change to your devices"),
            "  Memory:    a relay may not have the latest change to your devices"
        );
        assert_eq!(
            memory_line("memory not syncing: two changes made apart"),
            "  Memory:    not syncing: two changes made apart"
        );
        assert_eq!(memory_line("memory sync error"), "  Memory:    sync error");
        assert_eq!(
            memory_line("memory: node stopped"),
            "  Memory:    node stopped"
        );
    }

    /// **The plain status says the hold of a shared channel on a line of its
    /// own** (decision 2026-10-10 §9, section 19 item 22): `Shared:`, with
    /// its words after its label, and `Memory:` says what it would say
    /// without it, its other holds among the "also" lines and that hold not
    /// among them. The line itself (`--line`) says it as it is. Each
    /// channel is a line of its own (decision 2026-11-11 (plain words),
    /// rule 2).
    #[test]
    fn the_plain_status_says_a_removed_device_that_holds_a_shared_channel_apart() {
        let mut f = indicator::Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            stands: "applied".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 1,
            mapped: 1,
            ..Default::default()
        };
        let held = |channel: &str| indicator::HeldShared {
            channel: channel.into(),
            devices: vec![indicator::device_named("old laptop", "a b c d")],
            sync_off: false,
        };
        f.devices.removed_holds_shared = vec![held("design-review")];
        f.devices.removed_holds_shared_secs = Some(3_600);
        let shown = indicator::shown(&f);
        let line = shown.holds[0].says.clone();
        assert_eq!(
            line,
            "shared: \"design-review\": (a b c d) \"old laptop\", which you removed, can still \
             read new messages there. This device sends nothing there until you reset it. To stop \
             that, run cordelia shared reset design-review. \
             If you reset it on another of your devices, that reset is enough for this device. \
             If a device there is not updated, \
             type out for it at the reset. Or wait until it is updated before you reset."
        );
        // The summary (`--line`) says it short.
        assert_eq!(
            shown.summary,
            "shared: \"design-review\": (a b c d) \"old laptop\", which you removed, can still \
             read new messages there. To stop that, run cordelia shared reset design-review."
        );
        let (memory, shared, _) = memory_and_shared(&f);
        assert_eq!(memory_line(&memory.summary), "  Memory:    synced");
        assert!(memory.holds.is_empty(), "{:?}", memory.holds);
        let lines: Vec<String> = shared
            .iter()
            .map(|holds| shared_line(&holds.says))
            .collect();
        assert_eq!(
            lines,
            [format!(
                "  Shared:    {}",
                line.strip_prefix("shared: ").unwrap()
            )]
        );
        // Two channels: two lines.
        f.devices.removed_holds_shared.push(held("ops"));
        let (_, shared, _) = memory_and_shared(&f);
        let lines: Vec<String> = shared
            .iter()
            .map(|holds| shared_line(&holds.says))
            .collect();
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert!(
            lines[1].starts_with("  Shared:    \"ops\": (a b c d) \"old laptop\""),
            "{lines:?}"
        );
        // Beside another amber hold: that one is under `Memory:`.
        f.devices.said_left = 1;
        let (memory, shared, _) = memory_and_shared(&f);
        assert_eq!(memory_line(&memory.summary), "  Memory:    a device left");
        assert!(!shared.is_empty());
        assert!(
            memory
                .holds
                .iter()
                .all(|holds| !indicator::is_shared(holds))
        );
        // With none, there is no `Shared:` line.
        f.devices.removed_holds_shared.clear();
        assert!(memory_and_shared(&f).1.is_empty());
    }

    /// `cordelia status --json` gives each hold and each note with who
    /// ends it, the devices of other people it waits for and the command
    /// that ends it, a note with a null level and apart from the holds
    /// (decision 2026-12-19 (one model), §4). The plain status says the
    /// notes under the lines that have a level, on the line `Shared:`, and
    /// a repository's under the repository, with no amber mark (rule 2).
    #[test]
    fn the_status_says_the_notes_apart() {
        use serde_json::json;
        let alice = "(able bake cold dune east fair) \"alice\"";
        let mut f = indicator::Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            stands: "applied".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 1,
            mapped: 1,
            ..Default::default()
        };
        f.devices.removed_holds_shared = vec![indicator::HeldShared {
            channel: "design-review".into(),
            devices: vec![indicator::device_named("old laptop", "a b c d")],
            sync_off: false,
        }];
        f.devices.removed_holds_shared_secs = Some(3_600);
        f.devices.reset_waits = vec![indicator::ResetWaits {
            channel: "ours".into(),
            devices: vec![(alice.into(), false)],
        }];
        f.devices.reset_by_its_maker = vec!["theirs".into()];
        let shown = indicator::shown(&f);
        let holds: Vec<serde_json::Value> = shown.holds.iter().map(holds_json).collect();
        let notes: Vec<serde_json::Value> = shown.notes.iter().map(holds_json).collect();
        let removed = indicator::removed_holds_shared_says(&f.devices.removed_holds_shared[0]);
        assert_eq!(
            holds,
            [json!({
                "level": "amber",
                "what": "shared_removed_device_holds",
                "says": removed,
                "acts": "you",
                "others": [],
                "command": "cordelia shared reset design-review",
            })]
        );
        let waits = format!("shared: \"ours\" is not reset yet: {alice} is not updated");
        let by_its_maker = indicator::reset_by_its_maker_says("theirs");
        assert_eq!(
            notes,
            [
                json!({
                    "level": null,
                    "what": "shared_reset_waits",
                    "says": waits,
                    "acts": "other",
                    "others": [alice],
                    "command": null,
                }),
                json!({
                    "level": null,
                    "what": "shared_reset_by_its_maker",
                    "says": by_its_maker,
                    "acts": "other",
                    "others": [],
                    "command": "cordelia shared reset theirs",
                }),
            ]
        );
        assert_eq!(shown.level, Some(indicator::Level::Amber));

        // The plain status: the hold's line, then the notes'; and a
        // repository's line that only other people end, with no mark,
        // beside one that is amber.
        let person = json!({ "devices": [{ "key": "a" }], "change": 1 });
        let gate = cordelia_api::repository_status::gate_line("carol-laptop", "team/project");
        let lines = [
            json!({ "word": "left_out", "says": gate, "amber": true,
                    "waits_for": ["carol-laptop"] }),
            json!({ "word": "not_said", "says": "the line of not_said", "amber": true }),
        ];
        let said = plain_status(&f, &person, &lines);
        let shared: Vec<&String> = said
            .iter()
            .filter(|line| line.starts_with("  Shared:"))
            .collect();
        let without = |says: &str| says.strip_prefix("shared: ").unwrap().to_string();
        assert_eq!(
            shared,
            [
                &format!("  Shared:    {}", without(&removed)),
                &format!("  Shared:    {}", without(&waits)),
                &format!("  Shared:    {}", without(&by_its_maker)),
            ]
        );
        let mark = indicator::AMBER_MARK;
        assert!(said.contains(&format!("    {gate}")), "{said:#?}");
        assert!(
            !said
                .iter()
                .any(|line| line.contains(&format!("{mark} {gate}"))),
            "{said:#?}"
        );
        assert!(
            said.contains(&format!("    {mark} the line of not_said")),
            "{said:#?}"
        );
        // The status line and the tooltip say no note.
        assert!(
            !said
                .iter()
                .any(|line| line.contains("theirs") && !line.starts_with("  Shared:")),
            "{said:#?}"
        );
    }

    // ── Plain words (decision 2026-11-11 (plain words), §8) ──────────

    /// The words that no line a person reads uses (decision 2026-11-11
    /// (plain words), §8): each as a whole word, in any case. "key" is a
    /// device's key; a relay's is kept by [`KEPT`].
    const OLD_WORDS: &[&str] = &[
        "anew",
        "labelled",
        "applied change",
        "holds",
        "held",
        "sealed",
        "a removal",
        "made apart",
        "set aside",
        "follows",
        "handed",
        "the look",
        "statement",
        "generation",
        "key",
        "keys",
    ];

    /// What keeps a word for a reason (record §2 and §8): each is taken out
    /// of a line before the line is read.
    const KEPT: &[(&str, &str)] = &[
        ("the relay with key", "a relay's key is its setting's name"),
        ("--new-key", "the flag keeps its name"),
        (
            "with a key other than the one your configuration gives that relay",
            "a relay's key is its setting's name",
        ),
        (
            "given no key, at the address of a relay given one",
            "a relay's key is its setting's name",
        ),
        ("that relay's key", "a relay's key is its setting's name"),
        ("relays with a key", "a relay's key is its setting's name"),
        ("a relay's key", "a relay's key is its setting's name"),
        ("relays' keys", "a relay's key is its setting's name"),
        (
            "another key answered",
            "a relay's key is its setting's name",
        ),
        (
            "a key that is no letter was pressed",
            "a key of the keyboard, which a person presses",
        ),
        (
            "is sealed, so nobody can read it",
            "a vault's own word for it, which `bao operator unseal` ends",
        ),
    ];

    /// The sources of slice 1's lines (decision 2026-11-11 (plain words),
    /// §6), and in each the items that hold them. Later slices add theirs.
    const PLAIN_SOURCES: &[(&str, &str, &[&str])] = &[
        (
            "cordelia-api/src/look.rs",
            include_str!("../../cordelia-api/src/look.rs"),
            &[
                "pub fn named_device(",
                "pub fn named_few(",
                "macro_rules! add_or_recover",
                "macro_rules! ways_on",
                "pub const NO_PHRASE",
                "pub const NO_PHRASE_YET",
                "fn of_its_person(",
                "fn planted_says(",
                "fn reaches_no_relay_says(",
                "pub const CLOSED_BY_HEADS_WHY",
                "pub const SET_ASIDE_SHORT",
                "pub const CLOSED_SHORT",
                "pub const CLOSED_WHY",
                "pub const REMOVED_AS_KNOWN_SHORT",
                "pub const REMOVED_AS_KNOWN_WHY",
                "pub fn short_why(",
                "pub fn names_not_shown(",
                "pub fn versions_apart(",
                "fn of_its_names(",
                "fn counted(",
                "pub fn note_set_aside(",
                "fn set_aside_line(",
                "fn not_counted(",
                "fn left_says(",
                "fn told(",
                "fn made_on(",
                "fn set_aside(",
                "pub fn relay_named(",
                "pub fn joined(",
                "pub fn held_named(",
                "pub fn when(",
                "pub fn since(",
                "fn no_room_says(",
                "pub fn read_short_says(",
                "impl AtRelayLook {",
                "impl Accepting {",
                "fn time_of_day(",
            ],
        ),
        (
            "cordelia-api/src/shared_anew.rs",
            include_str!("../../cordelia-api/src/shared_anew.rs"),
            &[
                "pub fn unreached_named_line(",
                "pub fn unreached_past_a_bound_line(",
                "pub fn not_made_anew_past_a_bound_line(",
                "pub fn not_clean_named_line(",
                "pub fn removed_act_line(",
                "fn taken_out_of_line(",
                "fn left_out_lines(",
                "const SOME_MADE_UP",
                "const BEFORE_YOU_SHARE",
                "const SHOWN_ONLY_HERE",
                "const A_RESET_LEFT_IT_OUT",
                "pub fn acts_named(",
                "pub(crate) fn notices(",
                "pub fn left_out_with_no_new_key_line(",
                "fn made_anew_line(",
                "fn could_not_be_made_anew(",
                "pub fn made_anew_past_a_bound_line(",
                "pub fn reset_waits_line(",
                "pub fn reset_by_its_maker_line(",
                "pub const PUT_THE_LINE",
                "pub const LINE_IS_READ",
                "fn line_said_as(",
                "pub(crate) fn made_at_the_last_removal(",
                "pub const LABEL_FIRST",
                "pub const A_PERSONS_DEVICES",
                "fn listing_of(",
                "pub fn past_a_bound_line(",
                "fn not_listed(",
                "pub fn anew_plan(",
                "pub const STAY_PAST_64",
                "pub fn make_anew(",
                "pub(crate) fn who_reset(",
                "pub(crate) fn without(",
                "impl WayOn {",
                "impl Pause {",
                "pub(crate) fn paused_line(",
                "pub(crate) const UPDATE_THIS_DEVICE",
                "fn unread_said(",
                "fn what_reads_it(",
                "const A_RESET_NOT_READ",
                "const ASK_FOR_IT",
                "pub(crate) const LEFT_OUT_THIS_DEVICE",
                "pub(crate) const LEFT_OUT_PERHAPS",
                "fn another_left_out(",
                "fn listed_and_not_kept_line(",
                "impl NotRead {",
                "pub fn offer_made_line(",
                "fn offer_line(",
                "pub fn move_plan(",
                "pub fn make_move(",
                "pub(crate) fn after_who_wrote(",
                "pub fn log_lines(",
                "pub fn stay_plan(",
                "pub fn make_stay(",
                "impl Named {",
                "fn channel_named(",
                "pub(crate) fn described(",
                "pub fn shared_at_a_recovery(",
                "const HANDS_DID",
                "const HAVE_DID",
                "fn past_a_bound_at_a_recovery(",
                "pub fn not_clean_line(",
                "pub const A_RESET_ELSEWHERE",
                "pub const NOT_UPDATED_WAYS",
            ],
        ),
        (
            "cordelia-api/src/repository_status.rs",
            include_str!("../../cordelia-api/src/repository_status.rs"),
            &[
                "fn not_handing_line(",
                "pub fn gate_line(",
                "pub fn handing_line(",
                "pub fn dropped_line(",
                "pub fn put_the_line(",
                "pub fn not_said_line(",
                "pub fn still_shown_line(",
                "pub const DROPPED_STAYS",
                "pub fn seen(",
                "pub fn read_line(",
                "pub fn next_read_line(",
                "pub fn not_read_line(",
                "pub fn joined_line(",
                "pub fn with_its_end(",
                "pub(crate) fn few(",
                "pub fn line_changed_line(",
                "pub fn not_said_line(",
                "fn lines_of(",
                "fn typed_lines(",
                "fn made_lines(",
                "fn not_worked_out(",
                "pub fn not_followed_line(",
            ],
        ),
        (
            "cordelia-network/src/connection.rs",
            include_str!("../../cordelia-network/src/connection.rs"),
            &["pub enum ConnectionError"],
        ),
        // What a read of the relays gives as why it read nothing, which
        // `sync carry` and `recover` say after "not read: ".
        (
            "cordelia-node/src/device_entries.rs",
            include_str!("device_entries.rs"),
            &[
                "const AT_ITS_COUNT",
                "async fn through_the_door(",
                "async fn read_left(",
            ],
        ),
        (
            "cordelia-node/src/device_entries/leave.rs",
            include_str!("device_entries/leave.rs"),
            &["const PROOF_NOT_NOW", "pub async fn left("],
        ),
        (
            "cordelia-node/src/indicator.rs",
            include_str!("indicator.rs"),
            &[
                "pub fn warning(&self)",
                "pub fn removed_holds_shared_says(",
                "pub fn removed_holds_shared_summary(",
                "pub fn used_vaults_says(",
                "pub fn could_open_says(",
                "pub fn repository_says(",
                "pub fn detail(&self)",
                "fn stopped_says(",
                "fn held_says(",
                "const NO_PHRASE_SAYS",
                "const NEVER_NOT_READ_SAYS",
                "const NOT_APPLIED_SAYS",
                "const NOT_READ_SAYS",
                "const TAKES_NO_WRITE_SAYS",
                "const PLANTED_HERE_SAYS",
                "fn planted_says(",
                "pub const FINISH_UPDATE_SAYS",
                "pub fn not_updated_says(",
                "pub fn reset_waits_says(",
                "pub fn reset_by_its_maker_says(",
                "fn reset_command(",
                "pub fn holds(f: &Facts)",
                "const LATEST",
                "pub const MESSAGES_HELD_SAYS",
                "fn folders_after(",
                "pub fn derive(",
                "fn of_its_folders(",
                "fn holds_a_secret_says(",
                "const NO_CHECK_KEY_SAYS",
                "pub fn unread_shared_says(",
                "pub fn unread_says(",
                "pub fn with_unread(",
                "pub fn line(",
                "pub fn bar(",
                "pub fn ago(",
            ],
        ),
        // The never-sync list (cordelia-node#50).
        (
            "cordelia-api/src/never.rs",
            include_str!("../../cordelia-api/src/never.rs"),
            &[
                "pub const NOT_READ",
                "pub fn entry(",
                "impl RuledOut {",
                "pub fn refuses_its_name(",
                "pub fn still_has(",
                "pub fn rules_out(",
                "pub fn shown(",
                "pub fn change(",
            ],
        ),
        (
            "cordelia-node/src/never_cmd.rs",
            include_str!("never_cmd.rs"),
            &[
                "fn given(",
                "fn covers_says(",
                "const SENT_BEFORE_STAYS",
                "pub(crate) fn list_lines(",
                "pub(crate) fn never(",
                "fn puts_on(",
                "fn at_a_terminal_says(",
                "fn takes_off(",
                "const EMPTIES_UNREAD",
                "fn on_the_list(",
                "fn takes_off_says(",
            ],
        ),
        // The menu of a bar (cordelia-node#50).
        (
            "cordelia-node/src/menu.rs",
            include_str!("menu.rs"),
            &[
                "fn at_most(",
                "const ABOUT_HOME",
                "const NO_CHANNEL",
                "const NOT_SET_UP",
                "fn config_not_read(",
                "fn full_status(",
                "pub(crate) fn menu(",
                "fn waits_says(",
                "impl Seen<'_> {",
            ],
        ),
        // Shared channels and repositories (decision 2026-12-19 (one
        // model), §5 item 2).
        (
            "cordelia-api/src/sharing.rs",
            include_str!("../../cordelia-api/src/sharing.rs"),
            &[
                "pub fn relay_shown(",
                "fn and(",
                "pub const CHANGED_KEYS",
                "pub const TOO_MANY_CHANNELS",
                "pub const NO_KEYED_RELAY",
                "pub const ONE_OR_TWO_RELAYS",
                "pub const BAD_LABEL",
                "pub const FINISH_UPDATE_FIRST",
                "fn why_not_applied(",
                "pub(crate) fn standing(",
                "fn key_typed(",
                "pub(crate) fn name_part(",
                "pub(crate) fn name_that_counts(",
                "fn form_of(",
                "fn another_persons(",
                "pub(crate) fn find(",
                "fn name_free(",
                "fn act_refused(",
                "pub fn counted(",
                "pub fn who_wrote(",
                "fn relays_named(",
                "pub fn new_plan(",
                "pub fn make_new(",
                "pub fn share_plan(",
                "pub(crate) fn not_found_there(",
                "pub(crate) fn not_connected_there(",
                "fn check_line(",
                "pub(crate) fn may_share(",
                "fn not_written_there(",
                "pub fn make_share(",
                "pub fn accept_plan(",
                "pub(crate) fn take_one(",
                "pub fn label_plan(",
                "pub fn make_label(",
                "pub fn rename(",
                "pub fn drop_plan(",
                "pub fn make_drop(",
            ],
        ),
        // The status and `channels` and `stats` moved out of `main.rs`:
        // each item is read where it is now.
        (
            "cordelia-api/src/sharing_routes.rs",
            include_str!("../../cordelia-api/src/sharing_routes.rs"),
            &["pub const CHANGED", "pub async fn anew("],
        ),
        (
            "cordelia-api/src/shared_routes.rs",
            include_str!("../../cordelia-api/src/shared_routes.rs"),
            &[
                "fn not_mapped_line(",
                "pub fn subscribe_plan(",
                "pub async fn subscribe(",
                "pub fn unsubscribe_of(",
                "fn read_in(",
                "fn refusal_of(",
                "pub async fn read(",
                "pub fn send_of(",
            ],
        ),
        (
            "cordelia-api/src/shared_status.rs",
            include_str!("../../cordelia-api/src/shared_status.rs"),
            &["pub(crate) fn status_of("],
        ),
        (
            "cordelia-api/src/following.rs",
            include_str!("../../cordelia-api/src/following.rs"),
            &[
                "pub fn late_line(",
                "pub const NOT_IN_A_CLONE",
                "pub const MOVED_FROM",
                "pub fn read_with(",
                "fn not_read<T>(",
                "pub(crate) fn no_channel_line(",
                "pub fn plan(",
                "const MAPPED",
                "pub(crate) const WHO_READS",
                "pub(crate) const WHO_READS_NEW",
                "pub(crate) fn too_many_follows_line(",
                "pub(crate) fn twin_line(",
                "pub(crate) fn name_free_in(",
                "pub(crate) fn stops_following_line(",
                "pub(crate) fn followed_from_line(",
                "const YES_ENDED",
                "pub(crate) fn yes_needed_line(",
                "pub(crate) fn names_moved_line(",
                "fn names_dropped_line(",
                "pub(crate) fn tie_ends_line(",
                "fn shares_too_line(",
                "fn reset_of_anothers_line(",
                "fn moved_there_line(",
                "fn own_changes_line(",
                "pub(crate) fn channel_named(",
                "pub const NOT_IN_A_CLONE_TO_STOP",
                "pub fn unfollow(",
                "pub fn make(",
                "fn make_channel(",
            ],
        ),
        (
            "cordelia-crypto/src/identity.rs",
            include_str!("../../cordelia-crypto/src/identity.rs"),
            &["fn not_whole_says(", "fn not_made_says("],
        ),
        (
            "cordelia-api/src/members.rs",
            include_str!("../../cordelia-api/src/members.rs"),
            &[
                "impl std::fmt::Display for NotAList {",
                "const TOO_LARGE",
                "const NOT_PLAIN",
                "const TAB",
                "const CARRIAGE",
                "const COMMENT_AFTER",
                "const SECOND_CHANNEL",
                "const NOT_A_CHANNEL",
                "const RELAYS",
                "const NO_WITHOUT",
                "const NOT_A_COUNT",
                "const COUNT",
                "const NOT_A_KEY",
                "const KEY_TWICE",
                "const DEVICE_LINE",
                "const LABEL",
                "const LABEL_TWICE",
                "const TOO_MANY",
            ],
        ),
        (
            "cordelia-api/src/members_read.rs",
            include_str!("../../cordelia-api/src/members_read.rs"),
            &[
                "fn read_clone(",
                "fn latest_of(",
                "pub(crate) fn takes_in_with(",
                "pub fn waiting_line(",
                "fn subscribe_once(",
            ],
        ),
        (
            "cordelia-api/src/git_list.rs",
            include_str!("../../cordelia-api/src/git_list.rs"),
            &[
                "impl NotAnIdentity {",
                "impl RemoteRefused {",
                "impl ListFailed {",
                "impl Outcome {",
            ],
        ),
        (
            "cordelia-node/src/shared_cmd.rs",
            include_str!("shared_cmd.rs"),
            &[
                "pub fn accept(",
                "fn asking_line(",
                "fn taken_line(",
                "fn nothing_taken_line(",
                "fn stays_asked(",
                "pub const OUT_FOR_THE_REST",
                "pub const KEEP_OR_OUT",
                "pub const RESET_WAITS",
                "fn left_out_asked(",
                "fn not_updated_asked(",
                "fn not_updated_kept(",
                "fn not_updated_left_out(",
                "fn own_not_updated(",
                "pub(crate) fn answers(",
                "pub fn show(",
                "pub fn repository_lines(",
                "fn in_step_line(",
                "pub const SEEN_AT_A_TERMINAL",
                "pub fn list_lines(",
            ],
        ),
        // The labels of the status's lines. What `cordelia status` prints
        // is in `status_cmd.rs`.
        (
            "cordelia-node/src/main.rs",
            include_str!("main.rs"),
            &["fn memory_line(", "fn shared_line(", "fn messages_line("],
        ),
        (
            "cordelia-node/src/status_cmd.rs",
            include_str!("status_cmd.rs"),
            &[
                "fn copy_line(",
                "fn cmd_status(",
                "fn node_lines(",
                "fn relay_lines(",
                "fn not_running_line(",
                "const SLOW_LINE:",
                "fn format_uptime(",
            ],
        ),
        (
            "cordelia-node/src/person_cmd.rs",
            include_str!("person_cmd.rs"),
            &[
                "const WHOSE_WORDS",
                "const HAS_ONE_ALREADY",
                "const SEE_THE_WORDS",
                "pub(crate) const NOT_A_YES",
                "fn no_look_says(",
                "pub(crate) fn own_key(",
                "pub(crate) fn own_kem(",
                "pub(crate) fn too_many_devices(",
                "fn not_this_devices_key_says(",
                "fn other_relays(",
                "fn own_carried_line(",
                "pub(crate) fn words_then(",
                "pub(crate) fn time_of(",
                "fn added_at(",
                "pub fn status_lines(",
                "fn waits_says(",
                "fn shared_goes_says(",
                "fn kept_goes_says(",
                "const LOSES_ITS_SHARED:",
                "fn alone_says(",
                "pub fn phrase(",
                "fn not_typed_back_says(",
                "fn words_in_a_row(",
                "fn widest_row(",
                "fn numbered(",
                "pub fn add_device(",
                "fn add_device_yes(",
                "fn shared_handed(",
                "fn drops_says(",
                "fn still_waits_says(",
                "fn joined_says(",
                "fn not_kept_says(",
                "pub fn accept(",
                "fn devices_lines_at(",
                "fn relay_says(",
                "fn names_lines(",
                "pub(crate) fn counted(",
                "fn clear_notices(",
                "pub fn remove_device(",
                "fn of(",
                "fn received_from(",
                "fn shared_at_a_removal(",
                "const RESETS_YOUR_CHANNELS",
                "const ANYONE_ELSE",
                "fn access_says(",
                "const DO_THAT_FIRST",
                "fn who_stays(",
                "const WHO_STAYS",
                "const ONE_DOES_NOT_BELONG",
                "const UNTIL_THE_CHANGE",
                "fn no_list_decides(",
                "const NAMED_BY_THE_REMOVED",
                "const NAME_AGAIN",
                "fn not_shown_stay_behind(",
                "fn asks_of(",
                "const SAID_IT_LEFT",
                "fn questions(",
                "const ADD_IT_AGAIN",
                "const GO_ON_SHARING",
                "fn it_is_anothers(",
                "fn passed_over(",
                "fn removed_with_it(",
                "const IT_GOES_TOO",
                "const THEY_GO_TOO",
                "const IF_IT_IS",
                "const IF_ONE_IS",
                "pub(crate) fn yes_to_the_change(",
                "fn joins_says(",
                "fn change(",
                "fn asked(",
                "const NO_DEVICE_IT_KNOWS",
                "const REFUSED_FOR_GOOD",
                "fn refuses_a_key_it_does_not_know(",
                "fn own_listing(",
                "fn own_addition(",
                "fn lists_shown(",
                "pub(crate) fn typed_phrase(",
                "fn stays_in_a_new_process(",
                "fn wait_not_started(",
                "fn after_a_change(",
                "const UNNAMED_RELAY",
                "fn waits_after(",
                "pub fn new_key(",
                "fn after_a_new_key_says(",
                "fn give_new_key(",
            ],
        ),
        (
            "cordelia-api/src/person.rs",
            include_str!("../../cordelia-api/src/person.rs"),
            &["pub enum PersonError", "fn moved_says("],
        ),
        (
            "cordelia-api/src/recover.rs",
            include_str!("../../cordelia-api/src/recover.rs"),
            &[
                "fn to_look(",
                "fn no_relay_answered_says(",
                "pub async fn make(",
                "const NOT_READ_BEFORE",
                "pub fn the_look(",
            ],
        ),
        (
            "cordelia-api/src/adding.rs",
            include_str!("../../cordelia-api/src/adding.rs"),
            &[
                "fn stood(",
                "fn stands(",
                "impl Accepted {",
                "impl NotAccepted {",
            ],
        ),
        (
            "cordelia-api/src/kem.rs",
            include_str!("../../cordelia-api/src/kem.rs"),
            &[
                "pub fn no_new_key(",
                "pub fn no_new_keys(",
                "pub(crate) fn and(",
            ],
        ),
        (
            "cordelia-api/src/found.rs",
            include_str!("../../cordelia-api/src/found.rs"),
            &[
                "pub fn git_run_by(",
                "impl std::fmt::Display for NoAnswer {",
                "impl WhyNot {",
                "impl WhyAName {",
                "pub fn map_refused(",
            ],
        ),
        (
            "cordelia-api/src/let_go.rs",
            include_str!("../../cordelia-api/src/let_go.rs"),
            &[
                "pub async fn round(",
                "fn shown(",
                "pub fn started_again_says(",
                "pub fn folder_mapped_says(",
                "pub fn took_something_says(",
                "pub fn changed_says(",
                "pub fn not_read_says(",
                "pub(crate) fn ago(",
                "pub fn relays_say(",
                "pub fn not_held_says(",
                "pub fn at_a_terminal_says(",
                "pub fn not_held_lines(",
                "pub fn stopped_says(",
                "fn its_notes_say(",
                "pub fn held_back_says(",
                "pub fn where_says(",
            ],
        ),
        (
            "cordelia-node/src/terminal.rs",
            include_str!("terminal.rs"),
            &[
                "pub const NOT_A_TERMINAL",
                "pub const NOT_TO_A_TERMINAL",
                "pub const INTERRUPTED",
                "fn set(",
                "fn drops_keys(",
                "pub fn shows_nothing(",
                "fn say_unbuffered(",
                "#[cfg(not(unix))]\nfn say_unbuffered(",
                "pub fn cannot_be_dumped(",
                "#[cfg(not(unix))]\npub fn cannot_be_dumped(",
                "fn line(",
                "#[cfg(not(unix))]\nfn line(",
                "fn enter(",
                "#[cfg(not(unix))]\nfn enter(",
                "fn word_typed(",
                "fn input_ended_says(",
                "fn word_of_the_list(",
                "pub fn yes(",
                "pub fn phrase(",
                "#[cfg(not(unix))]\n    pub fn phrase(",
                "pub fn phrase_back(",
                "#[cfg(not(unix))]\n    pub fn phrase_back(",
            ],
        ),
        (
            "cordelia-node/src/recover_cmd.rs",
            include_str!("recover_cmd.rs"),
            &[
                "const A_REMOVAL_IS_BETTER",
                "const WHOSE_WORDS",
                "const THREE_ANSWERS",
                "const SECRETS_NOT_READ",
                "const CUT_SHORT",
                "fn not_asked_says(",
                "const REMOVED_APART",
                "const ITS_ADDER_IS_REMOVED",
                "const NOT_ASKED",
                "fn removed_afterwards(",
                "fn asked_for_room_says(",
                "fn room_says(",
                "fn not_shown_says(",
                "fn no_row_says(",
                "fn told(",
                "fn read_phrase_channel(",
                "fn not_read_to_its_end(",
                "fn none_found_says(",
                "fn first(",
                "fn round(",
                "fn in_part(",
                "fn made_all_reads(",
                "const TOO_LITTLE",
                "const NOT_REACHED",
                "fn read_on(",
                "fn read_as(",
                "fn at_with_why(",
                "fn personal_not_read_says(",
                "const A_MISSING_DEVICE",
                "const A_MISSING_NAME",
                "fn lines(",
                "fn apart_lines(",
                "fn lists_lines(",
                "fn row_says(",
                "fn asks_of(",
                "fn will_do_lines(",
                "fn at_a_row(",
                "const TOO_LARGE_TO_HAND",
                "const NOT_TAKEN",
                "const NOT_KNOWN",
                "const RECOVER_ASKS",
                "const IT_WAS_NOT_MADE",
                "const MAKES_ONE_NOW",
                "fn recovered_already(",
                "const CUT_OFF",
                "const WHAT_IS_MISSING",
                "pub fn recover(",
                "fn carried_elsewhere_says(",
                "fn set_it_up(",
                "fn says(",
                "fn goes_on_in_a_new_process(",
                "fn look_not_waited_for(",
                "fn names_said<",
                "fn not_read_says(",
                "fn missing_says(",
                "fn not_here_says(",
                "fn look_lines(",
                "const SEE_IT_AGAIN",
                "fn until_it_answers(",
                "fn after_the_recovery(",
                "fn waits_for_the_change(",
                "fn after_lines(",
                "fn what_to_do_now(",
            ],
        ),
        // What a change takes of the secrets that Cordelia keeps itself.
        (
            "cordelia-node/src/person_cmd/taken.rs",
            include_str!("person_cmd/taken.rs"),
            &[
                "fn by_device(",
                "pub(super) fn before_the_yes(",
                "fn goes_now_says(",
                "fn goes_whenever_says(",
                "const IF_SOMEBODY_HAS_IT",
                "const SET_THEM_AGAIN",
                "fn comes_back_says(",
                "fn stays_behind_says(",
                "fn went_says(",
                "fn older_says(",
                "pub(super) fn not_known_says(",
            ],
        ),
        // The wait after a change says what each relay has (record §6:
        // every relay line is slice 1's).
        (
            "cordelia-node/src/person_cmd/wait.rs",
            include_str!("person_cmd/wait.rs"),
            &[
                "pub(crate) fn relays_of(",
                "pub(crate) fn end_of_look(",
                "pub(crate) fn no_longer_stands(",
                "pub(crate) fn recovery_first_line(",
                "pub(crate) fn recovery_end_lines(",
                "fn since_of(",
                "pub(crate) fn first_line(",
                "const TIMES_SAID",
                "pub(crate) fn out_of_reach_line(",
                "pub(crate) fn count_line(",
                "fn timed(",
                "pub fn of_look(",
                "pub fn ended(",
                "fn stuck_line(",
                "pub(crate) fn end_lines(",
                "fn warned_lines(",
                "fn refusing_line(",
                "fn not_done_lines(",
                "fn why_not_done(",
                "pub(crate) fn could_not_go_on(",
            ],
        ),
        // The words of sync, history, messages, carry and the other
        // commands (decision 2026-12-19 (one model), section 5, the fourth
        // area). The lines of `main.rs` that are not the status are under a
        // name of their own, so that the status's lines can join later.
        (
            "cordelia-node/src/msg_cmd.rs",
            include_str!("msg_cmd.rs"),
            &[
                "fn summary_header(",
                "const TYPE_THE_MESSAGE:",
                "const ASKS_FOR_AN_ANSWER:",
                "const ASKS_FOR_NOTHING:",
                "const NOT_INTO_MEMORY:",
                "const THE_SENDERS_LINK:",
                "const FOR_A_PERSON:",
                "const NOT_MARKED:",
                "const NOT_SHOWN:",
                "const NOT_SET:",
                "fn log_question(",
                "const FROM_A_REMOVED_DEVICE:",
                "const SEEN_AT_A_TERMINAL:",
                "pub mod says {",
                "fn subject_shown(",
                "fn start_line(",
                "fn end_line(",
                "fn body_and_link(",
                "fn fenced(",
                "fn time_of(",
                "fn of(config_path: &str)",
                "fn not_reached(",
                "fn asked_first(",
                "fn held_up(",
                "fn refusal_line(",
                "fn pair_said(",
                "fn refused_by(",
                "fn shared_summary_line(",
                "fn summary_for(",
                "fn shared_framed(",
                "fn answers_and_read_on(",
                "fn asks_said(",
                "fn shared_readout_for(",
                "fn not_an_id(",
                "fn framed(",
                "fn on_device(",
                "fn readout_for(",
                "fn flags_refused(",
                "fn shared_sent_says(",
                "fn sent_says(",
                "fn log(",
                "fn shared_log_question(",
                "fn shared_marked_says(",
                "fn shared_log_says(",
                "fn shared_heading(",
                "fn shared_message_says(",
                "fn read_shared_log_says(",
                "fn marked_says(",
                "fn where_read(",
                "fn device_named(",
                "fn already_read_says(",
                "fn log_says(",
                "fn threads_say(",
                "fn read_log_says(",
                "fn not_known_read_says(",
                "fn not_known_read_list(",
                "fn allow_asked(",
                "fn set_on_said(",
                "fn allow_look_says(",
                "fn allow_question(",
                "fn allow_done_says(",
                "fn allow(",
                "const DISPLAY_QUESTION:",
                "const DISPLAY_IS_ON:",
                "const DISPLAY_IS_OFF:",
                "const DISPLAY_ON_ALREADY:",
                "const DISPLAY_OFF_ALREADY:",
                "const DISPLAY_STATUS:",
                "fn display_on(",
                "fn display_marked_says(",
                "fn status_bound_lines(",
            ],
        ),
        // A person's display: what the node says to it (decision 2026-12-26
        // (a display)).
        (
            "cordelia-api/src/display.rs",
            include_str!("../../cordelia-api/src/display.rs"),
            &[
                "const FOR:",
                "const OFF:",
                "const NOT_IN_THE_LIST:",
                "const YOUR_AGENT:",
                "const REMOVED_DEVICE:",
                "const YOUR_DEVICE:",
                "const ANOTHER_PERSON:",
            ],
        ),
        (
            "cordelia-node/src/sync_cmd.rs",
            include_str!("sync_cmd.rs"),
            &[
                "fn home_offer(",
                "fn home_on_offer(",
                "fn sync_settings(",
                "fn let_go_says(",
                "fn reading_says(",
                "fn discard_asks(",
                "fn kept_on_another_word_says(",
                "fn discarded_says(",
                "fn still_held_says(",
                "fn mapping_meant<",
                "fn cmd_sync(",
                "const ONLY_MAPPED_FOLDERS_SYNC:",
                "const NOTHING_LEFT_TO_EXCLUDE:",
                "fn setting_changes(",
                "fn folder_activity(",
                "fn first_read_says(",
                "fn sync_label(",
                "fn found_row_as_stored(",
                "fn map_would_sync_another(",
                "fn print_sync_scope(",
                "fn stopped_by_secrets(",
                "fn stopped_says(",
                "fn needs_clear_says(",
                "fn no_check_key_says(",
                "fn checking_says(",
                "fn folder_state(",
            ],
        ),
        (
            "cordelia-node/src/history_cmd.rs",
            include_str!("history_cmd.rs"),
            &[
                "fn list(",
                "fn restore(",
                "fn drop(",
                "fn since_time(",
                "const ESCAPED:",
                "fn size(",
                "fn when(",
                "fn device(",
                "fn change(",
                "fn summary(",
                "fn records(",
                "fn envelope(",
                "fn shown(",
                "const WHEN_IT_SYNCS:",
                "fn restored(",
                "fn dropped(",
                "const WHAT_STAYS:",
            ],
        ),
        (
            "cordelia-node/src/carry_cmd.rs",
            include_str!("carry_cmd.rs"),
            &[
                "fn carry(",
                "fn of_the_keys_that_count(",
                "fn told(",
                "fn bytes_of(",
                "const MAY_HAVE_CHANGED:",
                "const MAY_HAVE_CHANGED_SEVERAL:",
                "fn from_keys(",
                "const READS_ON:",
                "fn not_yet_says(",
                "const TRY_AGAIN:",
                "fn the_rest_says(",
                "fn read_so_far_lines(",
                "fn read_on_asks(",
                "fn names_of(",
                "fn names_lines(",
                "fn above_asks(",
                "fn word_for(",
                "fn new_not_read_says(",
                "fn waits_says(",
                "fn taken_out_says(",
                "fn of(found",
                "fn lines(&self, name",
                "const SET_IT_AGAIN:",
                "fn signed_lines(",
                "fn not_read_lines(",
                "fn generations_not_read<",
                "const THE_REST_WITH_THE_PHRASE:",
                "fn with_the_phrase_says(",
                "fn with_the_phrase(",
                "fn left_out_line(",
                "fn swept_line(",
                "fn minutes(",
                "fn carried_lines(",
            ],
        ),
        (
            "cordelia-node/src/init_cmd.rs",
            include_str!("init_cmd.rs"),
            &[
                "fn from_a_later_version(",
                "fn from_an_earlier_version(",
                "fn a_step_did_not_finish(",
                "fn a_step_is_the_nodes(",
                "fn init_says(",
                "fn was_open_says(",
                "fn not_private_says(",
                "fn private_data_dir(",
                "fn cmd_init(",
            ],
        ),
        (
            "cordelia-node/src/start_cmd.rs",
            include_str!("start_cmd.rs"),
            &[
                "fn lock_data_dir(",
                "fn another_node_says(",
                "fn cannot_listen_says(",
                "fn metrics_cannot_listen_says(",
                "fn metrics_beyond_this_machine_says(",
                "fn cmd_start(",
                "fn start_node(",
                "fn result(self)",
                "fn p2p_bind_addr(",
                "fn home_memory_elsewhere(",
            ],
        ),
        (
            "cordelia-node/src/info_cmd.rs",
            include_str!("info_cmd.rs"),
            &[
                "fn cmd_peers(",
                "fn relay_line(",
                "fn cmd_channels(",
                "fn names_held(",
                "fn cmd_stats(",
                "fn returning_line(",
                "fn storage_line(",
                "fn format_bytes(",
                "fn cmd_pubkey(",
            ],
        ),
        // How each address of a relay ended, in the relay's line (decision
        // 2026-12-31, rule 9).
        (
            "cordelia-node/src/p2p/relay_addresses.rs",
            include_str!("p2p/relay_addresses.rs"),
            &[
                "fn each_address_says(",
                "const ANOTHER_KEY_THERE:",
                "const CLOSED_THERE:",
                "const TIMED_OUT_THERE:",
            ],
        ),
        (
            "cordelia-node/src/local_api.rs",
            include_str!("local_api.rs"),
            &[
                "fn cannot_reach_says(",
                "fn no_socket_says(",
                "fn no_connection_says(",
                "fn of_another_user_says(",
                "const SLOW_SAYS:",
                "const NOT_SET_UP:",
                "fn local_api(",
                "fn still_waiting(",
                "fn api_post_within(",
                "fn api_post_told_of(",
                "const NOT_SENT_TO_ANOTHER_VERSION:",
                "const VERSION_NOT_LEARNED:",
                "const NOT_WHILE_HELD_UP:",
                "fn refuse_by_how_it_stands(",
                "const NOT_OPENED_BESIDE_ANOTHER_VERSION:",
                "fn not_opened_beside_its_node(",
                "fn not_read_beside_another_version(",
                "fn version_note_on(",
            ],
        ),
        (
            "cordelia-node/src/main.rs, its commands",
            include_str!("main.rs"),
            &["fn main()"],
        ),
        (
            "cordelia-api/src/commands.rs",
            include_str!("../../cordelia-api/src/commands.rs"),
            &[
                "fn start_says(",
                "fn restart_says(",
                "fn under_the_old_key_says(",
                "fn says(e: &PersonError)",
                "fn list(",
                "fn clear(",
                "fn add(",
                "fn not_fetched(",
                "fn change_prepare(",
            ],
        ),
        (
            "cordelia-api/src/sync.rs",
            include_str!("../../cordelia-api/src/sync.rs"),
            &[
                "const EVERYTHING_FOUND_IS_REFUSED:",
                "fn set_claude(",
                "fn check_mapping(",
                "fn add_mapping_looked(",
                "const SETTINGS_CHANGED_UNDER_MAP:",
                "fn remove_mapping(",
                "fn unmapped(",
                "fn discarded(",
            ],
        ),
        (
            "cordelia-api/src/messages.rs",
            include_str!("../../cordelia-api/src/messages.rs"),
            &[
                "fn read(",
                "fn step_2(",
                "fn log(",
                "fn allow_of(",
                "fn why_not_applied(",
            ],
        ),
        (
            "cordelia-api/src/sender.rs",
            include_str!("../../cordelia-api/src/sender.rs"),
            &["pub enum Refused"],
        ),
        (
            "cordelia-api/src/history.rs",
            include_str!("../../cordelia-api/src/history.rs"),
            &[
                "fn store_of(",
                "fn id_of(",
                "fn show(",
                "fn turn(",
                "fn text_now(",
                "fn set_aside_refusal(",
                "fn refused_by_history(",
                "fn holds_a_text_set_aside<",
                "const FROM:",
                "fn refusal_of(",
                "fn restore_one(",
                "fn drop_with(",
            ],
        ),
        (
            "cordelia-api/src/carry.rs",
            include_str!("../../cordelia-api/src/carry.rs"),
            &[
                "const WORD_TAKEN:",
                "const BATCH_TAKEN:",
                "const BATCH_NOT_SIGNED:",
                "const REVISION_MAY_NOT_BE:",
                "fn named_key(",
            ],
        ),
        (
            "cordelia-api/src/carrying.rs",
            include_str!("../../cordelia-api/src/carrying.rs"),
            &[
                "const CONNECTION_CHANGED:",
                "fn new_not_read_says(",
                "const NO_TURN_CAME",
                "const NO_ANSWER_CAME",
                "fn handed(",
                "const HOLDS_NO_LEFT_SECRET:",
                "fn carry_name(",
                "const NO_FOLDER_FOR_ABOVE:",
                "fn take_what_was_read(",
                "fn read_proved(",
            ],
        ),
        (
            "cordelia-api/src/kept_reading.rs",
            include_str!("../../cordelia-api/src/kept_reading.rs"),
            &["const NOT_KEPT:"],
        ),
        (
            "cordelia-api/src/state.rs",
            include_str!("../../cordelia-api/src/state.rs"),
            &["pub const OWN_CHANNEL", "pub enum HeldBack"],
        ),
        (
            "cordelia-api/src/error.rs",
            include_str!("../../cordelia-api/src/error.rs"),
            &["pub enum ApiError", "fn from("],
        ),
        // What a node says of its config file, and of an entry too large.
        (
            "cordelia-core/src/config.rs",
            include_str!("../../cordelia-core/src/config.rs"),
            &[
                "/// Refuse a role that this version does not know",
                "/// Refuse a limit above the protocol's own",
                "/// Refuse a read interval outside its range",
                "/// Refuse a log format that this version does not write",
                "/// Refuse a metrics address that is not an address and a port",
                "pub fn set_by(",
            ],
        ),
        (
            "cordelia-core/src/error.rs",
            include_str!("../../cordelia-core/src/error.rs"),
            &["pub enum CordeliaError"],
        ),
        // Secrets (decision 2026-12-22 (secrets), rule 6).
        (
            "cordelia-core/src/config.rs",
            include_str!("../../cordelia-core/src/config.rs"),
            &["impl std::fmt::Display for NotASetting {"],
        ),
        (
            "cordelia-core/src/secrets.rs",
            include_str!("../../cordelia-core/src/secrets.rs"),
            &[
                "impl fmt::Display for NotOfItsSet {",
                "impl fmt::Display for Segments {",
            ],
        ),
        (
            "cordelia-node/src/secret_cmd/refusal.rs",
            include_str!("secret_cmd/refusal.rs"),
            &[
                "impl fmt::Display for Refusal {",
                "impl fmt::Display for Again<'_> {",
                "impl fmt::Display for Policy<'_> {",
            ],
        ),
        (
            "cordelia-node/src/secret_cmd.rs",
            include_str!("secret_cmd.rs"),
            &[
                "fn login_goes_to(",
                "const NO_LOGIN_MADE",
                "fn the_vault_says(",
                "fn end_by_accessor(",
                "fn not_kept_says(",
                "fn logged_in_says(",
                "fn logged_out_says(",
                "const NODE_NOT_UNDERSTOOD",
                "const NOTHING_ADDED",
                "fn found_says(",
                "fn short_says(",
                "fn place_of(",
                "fn place_in_the_vault(",
                "fn points_elsewhere(",
                "fn added_says(",
                "fn runs_it_says(",
                "fn tells_your_agents_says(",
                "fn a_person_removes_says(",
                "fn removes_says(",
                "fn forgets_says(",
                "fn forgotten_says(",
                "const NOT_REMOVED",
                "const NOT_ACCEPTED",
                "fn waits_for_nothing_says(",
                "fn accepts_says(",
                "fn accepted_says(",
                "fn device_says(",
                "fn removed_says(",
                "const LOGIN_NOT_KNOWN_YET",
                "const NOT_CLEARED",
                "fn not_stopped_says(",
                "fn clears_says(",
                "fn cleared_says(",
                "fn list_lines(",
                "fn kept_lines(",
                "const NOT_SET_UP_IN_THE_LIST",
                "const NO_PLACE_IN_THE_LIST",
                "fn more_lines(",
                "fn vault_says(",
                "fn not_read_says(",
                "fn gives_says(",
                "fn session_says(",
                "const CRASHES_ARE_WRITTEN_DOWN",
                "const CRASHES_IN_THE_LIST",
            ],
        ),
        (
            "cordelia-node/src/secret_cmd/seed.rs",
            include_str!("secret_cmd/seed.rs"),
            &["const FOR_CORDELIA_ITSELF", "const WAITS_FOR_ITS_TURN"],
        ),
        (
            "cordelia-node/src/secret_cmd/kept.rs",
            include_str!("secret_cmd/kept.rs"),
            &[
                "impl SetBy {",
                "impl KeptValue {",
                "fn no_copy_says(",
                "fn damaged_says(",
                "fn zero_byte_says(",
                "fn accepts_says(",
                "fn is_kept_says(",
                "const NOT_SET_UP",
                "const NO_PLACE",
                "fn not_opened_says(",
                "fn points_to_a_vault_says(",
                "fn has_a_value_says(",
                "fn takes_its_place_says(",
                "const THE_ONLY_COPY",
                "const IF_SOMEBODY_SAW_IT",
                "const NOTHING_CHANGED",
                "const NOT_KNOWN",
                "fn asks_says(",
                "fn more_than_a_line_says(",
                "const NO_LETTER",
                "const AN_EMPTY_VALUE",
                "const A_ZERO_BYTE",
                "const NOT_READ",
                "fn too_long_says(",
                "fn no_value_came_says(",
                "fn set_says(",
                "fn destroys_says(",
                "fn destroyed_says(",
            ],
        ),
        (
            "cordelia-api/src/native_lock/values.rs",
            include_str!("../../cordelia-api/src/native_lock/values.rs"),
            &[
                "pub(crate) fn who(",
                "pub(crate) fn not_changed_says(",
                "pub const NO_CHECKED_CLOCK",
                "const NOT_ONE",
            ],
        ),
        (
            "cordelia-node/src/secret_cmd/setup.rs",
            include_str!("secret_cmd/setup.rs"),
            &[
                "const THE_CHIP_FIRST",
                "fn reads_says(",
                "macro_rules! carries_them_all_the_same",
                "fn not_kept_says(",
                "fn still_reads_says(",
                "const NO_RELAY_WAS_READ",
                "fn not_read_says(",
                "const IF_ANOTHER_HAS_NONE",
                "fn no_place_says(",
                "fn about_says(",
                "const ANOTHER_PHRASE",
                "const CHANGED_MEANWHILE",
                "const NOT_KNOWN",
                "fn not_opened_says(",
                "fn left_says(",
                "const A_NEWER_VERSION",
                "fn done_says(",
                "const THEN_SET_ONE",
                "fn sent_says(",
            ],
        ),
        (
            "cordelia-api/src/native_lock/setup.rs",
            include_str!("../../cordelia-api/src/native_lock/setup.rs"),
            &[
                "pub(super) const NO_AGREED_TIME",
                "const NOT_ONE",
                "pub(super) fn not_kept_says(",
            ],
        ),
        // What a removal asks at a vault (the same, rule 9).
        (
            "cordelia-node/src/secret_cmd/to_do.rs",
            include_str!("secret_cmd/to_do.rs"),
            &[
                "const NOTHING_TO_DO:",
                "const ELSEWHERE:",
                "const A_PERSON_SAYS_SO:",
                "const STAYS:",
                "const MARKED:",
                "const STILL_READS:",
                "fn are_they_changed(",
                "fn to_change_lines(",
                "fn is_it_done(",
                "fn to_do_lines(",
                "const CHECK_THAT_IT_ENDED:",
                "fn login_lines(",
                "fn at_its_place(",
                "fn where_it_points(",
            ],
        ),
        (
            "cordelia-api/src/secrets.rs",
            include_str!("../../cordelia-api/src/secrets.rs"),
            &[
                "fn off_says(",
                "const NO_ROOM:",
                "const OUT_OF_REACH:",
                "pub const LEFT_BEHIND:",
                "const NOT_AS_SHOWN:",
                "const NEEDS_A_NEWER_VERSION:",
                "const NO_SUCH_SECRET:",
                "const TOO_MANY:",
                "const STILL_LOOKED_FOR:",
                "const NOT_A_ROW:",
                "const NOT_A_LOGIN:",
                "const NOT_A_DEVICE:",
                "const REMOVED_SINCE:",
                "fn other_key_says(",
            ],
        ),
        (
            "cordelia-api/src/local.rs",
            include_str!("../../cordelia-api/src/local.rs"),
            &["fn not_of_secrets("],
        ),
        // The leak check (the same, rule 7).
        (
            "cordelia-api/src/leaks.rs",
            include_str!("../../cordelia-api/src/leaks.rs"),
            &["fn message_says(", "fn entry_says("],
        ),
        (
            "cordelia-storage/src/leaks.rs",
            include_str!("../../cordelia-storage/src/leaks.rs"),
            &["impl fmt::Display for Whose {"],
        ),
    ];

    /// The most words in a sentence (decision 2026-12-19 (one model), rule
    /// 4).
    const STE_MOST_WORDS: usize = 20;

    /// The old words of section 3 of decision 2026-12-19 (one model), where
    /// they can be matched as words, beside [`OLD_WORDS`], which has "key"
    /// and "held" already. "refused" is old only of a relay with no room,
    /// so review checks it.
    const STE_OLD_WORDS: &[&str] = &[
        "new key",
        "ml-kem key",
        "post-quantum key",
        "a hold",
        "owed",
        "owes",
    ];

    /// Where the code at `at` goes on, past a comment, a string, a raw
    /// string or a char literal that starts there (or `at` itself), with
    /// the text of the string, its `\` line ends taken out.
    fn past(src: &str, at: usize) -> (usize, Option<String>) {
        let b = src.as_bytes();
        let rest = &src[at..];
        if rest.starts_with("//") {
            return (rest.find('\n').map_or(src.len(), |n| at + n), None);
        }
        if rest.starts_with("/*") {
            return (rest.find("*/").map_or(src.len(), |n| at + n + 2), None);
        }
        let word_before = at > 0 && (b[at - 1].is_ascii_alphanumeric() || b[at - 1] == b'_');
        if !word_before && rest.starts_with('r') {
            let hashes = rest[1..].bytes().take_while(|c| *c == b'#').count();
            if rest[1 + hashes..].starts_with('"') {
                let open = at + 2 + hashes;
                let close = format!("\"{}", "#".repeat(hashes));
                let end = src[open..].find(&close).map_or(src.len(), |n| open + n);
                return (end + close.len(), Some(src[open..end].to_string()));
            }
        }
        if rest.starts_with('"') {
            let mut i = at + 1;
            while i < b.len() && b[i] != b'"' {
                i += if b[i] == b'\\' { 2 } else { 1 };
            }
            // A `\` at a line's end takes the line end and the next
            // line's leading space out.
            let mut text = String::new();
            let mut chars = src[at + 1..i].chars().peekable();
            while let Some(c) = chars.next() {
                match (c, chars.peek()) {
                    ('\\', Some('\n')) => {
                        while chars.peek().is_some_and(|c| c.is_whitespace()) {
                            chars.next();
                        }
                    }
                    ('\\', Some(_)) => {
                        text.push(c);
                        text.extend(chars.next());
                    }
                    _ => text.push(c),
                }
            }
            return (i + 1, Some(text));
        }
        // An escaped char: '\n', '\'', '\u{1b}'.
        if let Some(escaped) = rest.strip_prefix("'\\") {
            let end = escaped[1..]
                .find('\'')
                .map_or(src.len(), |n| at + 3 + n + 1);
            return (end, None);
        }
        if let Some(c) = rest[1..].chars().next()
            && rest.starts_with('\'')
            && rest[1 + c.len_utf8()..].starts_with('\'')
        {
            return (at + 2 + c.len_utf8(), None);
        }
        (at, None)
    }

    /// The item of `src` that starts at `start`: to its closing brace, or
    /// to its `;` where it has no body. A `;` in brackets, as in a
    /// parameter `&[u8; 32]`, does not end it.
    fn item<'a>(src: &'a str, start: &str) -> &'a str {
        let at = src
            .find(start)
            .unwrap_or_else(|| panic!("no {start} in the source"));
        let (mut i, mut depth, mut within) = (at, 0usize, 0usize);
        while i < src.len() {
            let (next, _) = past(src, i);
            if next != i {
                i = next;
                continue;
            }
            match src.as_bytes()[i] {
                b'{' => depth += 1,
                b'}' if depth == 1 => return &src[at..=i],
                b'}' => depth = depth.saturating_sub(1),
                b'(' | b'[' => within += 1,
                b')' | b']' => within = within.saturating_sub(1),
                b';' if depth == 0 && within == 0 => return &src[at..=i],
                _ => {}
            }
            i += 1;
        }
        panic!("{start} does not end");
    }

    /// The literals of `code` that a person reads: none of the node's log,
    /// a panic, an assertion or an internal fault, and none with no space
    /// (a field's name, a route), as the inventory's parser read them.
    fn read_by_a_person(code: &str) -> Vec<String> {
        let (mut i, mut statement) = (0, 0);
        let mut out = Vec::new();
        while i < code.len() {
            let (next, text) = past(code, i);
            if let Some(text) = text {
                let before = &code[statement..i];
                let not_read = ["tracing::", "PersonError", "panic!", ".expect(", "assert"]
                    .iter()
                    .any(|not| before.contains(not));
                if !not_read && text.contains(' ') {
                    out.push(text);
                }
            }
            if next != i {
                i = next;
                continue;
            }
            if matches!(code.as_bytes()[i], b';' | b'{' | b'}') {
                statement = i + 1;
            }
            i += 1;
        }
        out
    }

    /// The old words that `line` uses, but those it keeps for a reason.
    fn old_words_in(line: &str) -> Vec<&'static str> {
        listed_words_in(line, OLD_WORDS)
    }

    /// The words of `listed` that `line` uses, each as a whole word in any
    /// case, but those it keeps for a reason ([`KEPT`]).
    fn listed_words_in(line: &str, listed: &[&'static str]) -> Vec<&'static str> {
        let mut line = line.to_lowercase();
        for (kept, _) in KEPT {
            line = line.replace(kept, " ");
        }
        // A placeholder names a value, not a word.
        while let Some(open) = line.find('{') {
            let close = line[open..].find('}').map_or(line.len(), |n| open + n + 1);
            line.replace_range(open..close, " ");
        }
        let whole = |word: &str| {
            line.match_indices(word).any(|(at, _)| {
                let next = line[at + word.len()..].chars().next();
                let before = line[..at].chars().next_back();
                !before.is_some_and(|c| c.is_alphanumeric() || c == '_')
                    && !next.is_some_and(|c| c.is_alphanumeric() || c == '_')
            })
        };
        listed.iter().copied().filter(|word| whole(word)).collect()
    }

    /// The text of `literal` as a person reads it: its escapes of a line
    /// end, a tab and a quote read, its colour codes taken out, and each
    /// placeholder (`{name}`, `<name>`) made `{}`, one word.
    fn as_read(literal: &str) -> String {
        let mut text = literal
            .replace("\\n", "\n")
            .replace("\\t", " ")
            .replace("\\\"", "\"");
        for escape in ["\\x1b[", "\\u{1b}["] {
            while let Some(at) = text.find(escape) {
                let from = at + escape.len();
                let end = text[from..]
                    .find(|c: char| c.is_ascii_alphabetic())
                    .map_or(text.len(), |n| from + n + 1);
                text.replace_range(at..end, "");
            }
        }
        for (open, close) in [('{', '}'), ('<', '>')] {
            let mut out = String::new();
            let mut rest = text.as_str();
            while let Some(at) = rest.find(open) {
                match rest[at..].find(close) {
                    Some(n) if !rest[at..at + n].contains('\n') => {
                        out.push_str(&rest[..at]);
                        out.push_str("{}");
                        rest = &rest[at + n + 1..];
                    }
                    _ => {
                        out.push_str(&rest[..=at]);
                        rest = &rest[at + 1..];
                    }
                }
            }
            out.push_str(rest);
            text = out;
        }
        text
    }

    /// The sentences of `text`: each ends at `.`, `?` or `!` followed by a
    /// space or the end, and at a line end, as a person reads each line
    /// apart.
    fn sentences(text: &str) -> Vec<&str> {
        let mut out = Vec::new();
        for line in text.lines() {
            let mut start = 0;
            for (at, c) in line.char_indices() {
                let next = line[at + c.len_utf8()..].chars().next();
                if matches!(c, '.' | '?' | '!') && next.is_none_or(char::is_whitespace) {
                    out.push(&line[start..=at]);
                    start = at + 1;
                }
            }
            out.push(&line[start..]);
        }
        out.retain(|sentence| !sentence.trim().is_empty());
        out
    }

    /// The words of `sentence`, as rule 4 of decision 2026-12-19 (one
    /// model) counts them: a placeholder is one word, and so is a command,
    /// in backticks or from `cordelia` through its subcommands, flags and
    /// placeholders.
    fn words_of(sentence: &str) -> usize {
        use clap::CommandFactory;
        let mut text = String::new();
        for (n, part) in sentence.split('`').enumerate() {
            text.push_str(if n % 2 == 1 { " `command` " } else { part });
        }
        let bare = |token: &str| {
            token
                .trim_start_matches(['(', '"', '\''])
                .trim_end_matches(['.', ',', ':', ';', '?', '!', ')', '"', '\''])
                .to_string()
        };
        let cli = Cli::command();
        let tokens: Vec<&str> = text.split_whitespace().collect();
        let (mut words, mut i) = (0, 0);
        while i < tokens.len() {
            words += 1;
            i += 1;
            if bare(tokens[i - 1]) != "cordelia" || bare(tokens[i - 1]) != tokens[i - 1] {
                continue;
            }
            let mut command = &cli;
            while let Some(token) = tokens.get(i) {
                let word = bare(token);
                if let Some(sub) = command.find_subcommand(&word) {
                    command = sub;
                } else if !(word.starts_with('-') || word == "{}") {
                    break;
                }
                i += 1;
                if word != *token {
                    break;
                }
            }
        }
        words
    }

    /// What `literal` breaks of the rules that the scan of decision
    /// 2026-12-19 (one model), rule 5, checks: a sentence of more than 20
    /// words, a semicolon, "please", and an old word of the glossary or of
    /// that record's section 3.
    fn ste_faults(literal: &str) -> Vec<String> {
        let text = as_read(literal);
        let mut faults = Vec::new();
        for sentence in sentences(&text) {
            let words = words_of(sentence);
            if words > STE_MOST_WORDS {
                faults.push(format!("{words} words in {:?}", sentence.trim()));
            }
        }
        if text.contains(';') {
            faults.push("a semicolon".into());
        }
        if !listed_words_in(&text, &["please"]).is_empty() {
            faults.push("\"please\"".into());
        }
        let old: Vec<&str> = [OLD_WORDS, STE_OLD_WORDS]
            .iter()
            .flat_map(|listed| listed_words_in(&text, listed))
            .collect();
        if !old.is_empty() {
            faults.push(format!("old words {old:?}"));
        }
        faults
    }

    /// The plain status of a device that stands as `person` says, with
    /// `facts` and its repository `lines`: every line it prints without
    /// `-v`, with the status line and what its tooltip lists.
    fn plain_status(
        facts: &indicator::Facts,
        person: &serde_json::Value,
        lines: &[serde_json::Value],
    ) -> Vec<String> {
        use serde_json::json;
        let repository = json!({
            "identity": "example.org/team/project", "name": "team/project", "held": true,
            "read": { "says": "List of example.org/team/project read from your clone." },
            "members": [{ "label": "alice-laptop", "words": "a b c d e f", "in": true }],
            "unread_by_a_person": 0, "unread_by_an_agent": 0,
            "lines": lines, "in_step": lines.is_empty(),
        });
        // The repository's ambers, as the node's `shared` gives them; what
        // `facts` says of shared channels stays.
        let mut facts = facts.clone();
        let mut of_shared = indicator::Devices::default();
        indicator::shared(
            &mut of_shared,
            &json!({ "repositories": [repository.clone()] }),
            0,
        );
        facts.devices.repository_ambers = of_shared.repository_ambers;
        let held = facts
            .held
            .as_ref()
            .map(|by| json!({ "by": by, "why": "the database is newer" }));
        let live = json!({
            "uptime_secs": 7380, "version": env!("CARGO_PKG_VERSION"), "peers_hot": 2,
            "peers_warm": 0, "sync_errors": 0, "held": held,
            "shared": { "repositories": [repository] },
        });
        let status = GatheredStatus {
            facts: facts.clone(),
            device: None,
            live: Some(live.clone()),
            sync: None,
            not_asked: None,
            holds_the_lock: false,
            person: Some(person.clone()),
            peers: None,
            copy: None,
        };
        let shown = indicator::shown(&facts);
        let mut said = node_lines(&status, &live, "personal", Some(person), false, 0);
        said.push(indicator::line(
            shown.state,
            shown.level,
            &shown.summary,
            false,
        ));
        said.extend(shown.holds.iter().map(indicator::Holds::detail));
        said
    }

    /// A command's error is said as anyhow says it where no backtrace is
    /// asked for (issue #354): alone; with one cause, indented under it;
    /// with several, numbered, each further line of a cause under its
    /// first. Where this process keeps no backtrace, anyhow's own `Debug`
    /// says the same.
    #[test]
    fn an_error_is_said_with_its_causes_and_no_backtrace() {
        use std::backtrace::BacktraceStatus;
        let errors = || {
            [
                anyhow::anyhow!("Nothing was done."),
                anyhow::anyhow!("the cause").context("Nothing was done."),
                anyhow::anyhow!("the first\nin two lines")
                    .context("the second")
                    .context("Nothing was done."),
            ]
        };
        let said: Vec<String> = errors()
            .into_iter()
            .map(|e| format!("{:?}", Said(e)))
            .collect();
        assert_eq!(
            said,
            [
                "Nothing was done.",
                "Nothing was done.\n\nCaused by:\n    the cause",
                "Nothing was done.\n\nCaused by:\n    0: the second\n    1: the first\n       in two lines",
            ]
        );
        for (e, said) in errors().iter().zip(&said) {
            if e.backtrace().status() != BacktraceStatus::Captured {
                assert_eq!(&format!("{e:?}"), said);
            }
        }
    }

    /// **No line of the status uses an old word** (decision 2026-11-11
    /// (plain words), §8): each literal of slice 1's lines that a person
    /// reads, and the plain status rendered as a person sees it, all well
    /// and in each state that it warns of, with its status line and
    /// tooltip. A line that keeps a word says why ([`KEPT`]). Each literal
    /// of [`PLAIN_SOURCES`] is checked as rule 5 of decision 2026-12-19
    /// (one model) says ([`ste_faults`]).
    #[test]
    fn the_plain_lines_use_no_old_words() {
        use cordelia_api::look::{self, AtRelayLook, ReachLook};
        use cordelia_storage::person::State;
        use serde_json::json;
        let mut found: Vec<String> = Vec::new();
        let mut read = 0;
        for (file, src, items) in PLAIN_SOURCES {
            for start in *items {
                for literal in read_by_a_person(item(src, start)) {
                    read += 1;
                    let old = old_words_in(&literal);
                    if !old.is_empty() {
                        found.push(format!("{file}, {start} {literal:?}: {old:?}"));
                    }
                    // The checks of decision 2026-12-19 (one model), rule 5.
                    for fault in ste_faults(&literal) {
                        found.push(format!("{file}, {start} {literal:?}: {fault}"));
                    }
                }
            }
        }
        // The scan reads what it should: every item, and the lines in them.
        assert!(read > 150, "{read} literals read");
        // The status as a person sees it.
        let well = indicator::Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            stands: "applied".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 1,
            mapped: 1,
            ..Default::default()
        };
        let lacking = |out: &[bool]| -> Vec<indicator::NotKnown> {
            out.iter()
                .map(|out| indicator::NotKnown {
                    lacking_secs: 400,
                    said_secs: None,
                    out_of_reach: *out,
                })
                .collect()
        };
        let signer = |this: bool, label: &str, not_words: u64| indicator::Signer {
            key: format!("cordelia_pk1{label}"),
            this_device: this,
            label: label.into(),
            words_of_key: "able bake cold dune".into(),
            words: 0,
            not_words,
        };
        let mib = 1024 * 1024;
        let filled = move |words: u64, this: u64, other: u64, label: &str| indicator::Channel {
            total: words + this + other,
            words,
            by: vec![signer(true, "desktop", this), signer(false, label, other)],
        };
        let shared = |devices: &[&str]| indicator::HeldShared {
            channel: "design review".into(),
            devices: devices.iter().map(|d| d.to_string()).collect(),
            sync_off: false,
        };
        type Edit = Box<dyn Fn(&mut indicator::Facts)>;
        let mut states: Vec<Edit> = vec![Box::new(|_| {})];
        for stands in [
            "fork",
            "removed",
            "not_listed",
            "not_opened",
            "closed",
            "no_phrase",
        ] {
            states.push(Box::new(move |f| f.stands = stands.into()));
        }
        // A device stopped, with the look's few words that say its way on.
        for (stands, short) in [
            ("closed", look::CLOSED_SHORT.to_string()),
            ("closed", look::REMOVED_AS_KNOWN_SHORT.to_string()),
            ("fork", look::CLOSED_SHORT.to_string()),
            ("fork", look::REMOVED_AS_KNOWN_SHORT.to_string()),
            ("fork", look::short_why(State::Fork).to_string()),
        ] {
            states.push(Box::new(move |f| {
                f.stands = stands.into();
                f.devices.short = short.clone();
            }));
        }
        for by in ["later_database", "earlier_database", "step_failed", "other"] {
            states.push(Box::new(move |f| f.held = Some(by.into())));
        }
        states.extend::<Vec<Edit>>(vec![
            Box::new(|f| f.devices.not_applied = true),
            Box::new(|f| {
                f.devices.not_applied = true;
                f.devices.change_not_read = true;
            }),
            Box::new(|f| {
                f.devices.not_applied = true;
                f.devices.takes_no_write = true;
            }),
            Box::new(|f| f.errors = vec!["notes.md: no room".into()]),
            Box::new(|f| f.no_report_secs = Some(600)),
            Box::new(|f| f.conflicts = vec!["notes.md".into()]),
            Box::new(|f| f.too_large = vec!["big.md".into()]),
            Box::new(|f| f.unread_files = 2),
            Box::new(|f| f.devices.planted_here = true),
            Box::new(|f| f.devices.planted_by = vec![indicator::device_named("", "e f g h")]),
            Box::new(|f| f.holds_a_secret = vec!["notes.md".into()]),
            Box::new(|f| f.no_check_key = true),
            Box::new(move |f| f.channel = Some(filled(mib, mib, 12 * mib, "laptop"))),
            Box::new(move |f| f.channel = Some(filled(mib, mib, 12 * mib, ""))),
            Box::new(move |f| f.channel = Some(filled(mib, 12 * mib, mib, "laptop"))),
            Box::new(move |f| f.channel = Some(filled(13 * mib, mib, mib, "laptop"))),
            Box::new(move |f| f.channel = Some(filled(6 * mib, 4 * mib, 4 * mib, "laptop"))),
            Box::new(|f| f.no_relay_secs = Some(400)),
            Box::new(|f| {
                let of = |own| cordelia_api::look::versions_apart("relay.example.org:9474", own);
                f.relays_of_another_version = vec![of(false), of(true)];
            }),
            Box::new(|f| f.other_version = true),
            Box::new(|f| f.devices.removal_not_applied_secs = Some(60)),
            Box::new(|f| {
                f.devices.removal_not_applied_secs = Some(60);
                f.devices.removed_named = vec![
                    indicator::device_named("old laptop", "a b c d"),
                    indicator::device_named("", "e f g h"),
                ];
            }),
            Box::new(|f| f.devices.set_aside_secs = Some(60)),
            Box::new(move |f| {
                f.devices.removed_holds_shared_secs = Some(60);
                f.devices.removed_holds_shared = vec![
                    shared(&[&indicator::device_named("old laptop", "a b c d")]),
                    shared(&[&indicator::device_named("", "e f g h")]),
                    shared(&[]),
                ];
            }),
            Box::new(|f| f.devices.added_not_cleared = 2),
            Box::new(|f| {
                f.devices.added_not_cleared = 1;
                f.devices.added_this_device = true;
            }),
            Box::new(|f| {
                f.devices.added_not_cleared = 5;
                f.devices.added_named = vec![
                    indicator::device_named("phone", "a b c d"),
                    indicator::device_named("", "e f g h"),
                    indicator::device_named("tablet", "i j k l"),
                ];
                f.devices.added_this_device = true;
            }),
            Box::new(|f| f.devices.said_left = 2),
            Box::new(|f| {
                f.devices.carried_to_go = 2;
                f.devices.carried_to_go_secs = Some(400);
                f.devices.carried_named = vec!["lab".into(), "team".into()];
            }),
            Box::new(|f| f.devices.no_room_secs = vec![30]),
            Box::new(|f| {
                f.devices.names_not_listed = 2;
                f.devices.applied_secs = Some(400);
            }),
            Box::new(|f| {
                f.devices.names_to_go = 2;
                f.devices.to_go_secs = Some(400);
            }),
            Box::new(|f| {
                f.devices.out_of_reach_secs = vec![120];
                f.devices.one_reached = true;
            }),
            Box::new(|f| {
                f.devices.out_of_reach_secs = vec![120, 300];
                f.devices.one_reached = true;
            }),
            Box::new(|f| f.devices.reads_short = 1),
            Box::new(|f| f.devices.reads_short = 2),
            Box::new(|f| f.held_pairs = 1),
        ]);
        for out in [
            &[false][..],
            &[false, false],
            &[true],
            &[true, true],
            &[true, false],
            &[true, true, false],
        ] {
            let out = out.to_vec();
            states.push(Box::new(move |f| {
                f.devices.not_known_to_hold = lacking(&out)
            }));
        }

        // What the node says of this device, of its relays and of a key
        // typed at `cordelia accept`.
        let now = 1_794_398_400;
        let reach = |holds: &str, by: &str, out: bool| -> ReachLook {
            serde_json::from_value(json!({
                "about": "0101", "holds": holds, "reached": !out,
                "out_of_reach_since": out.then_some(now - 60), "reference": now - 600,
                "reference_by": by, "last_reached": now - 900,
            }))
            .unwrap()
        };
        let relay = |heard: bool, holds_latest: Option<bool>, reach: ReachLook| AtRelayLook {
            relay: "relay-a.example:9474".into(),
            holds_latest,
            heard_since_woke: heard,
            no_room: None,
            no_room_at: None,
            connected_secs: None,
            another_form: 2,
            refuses: Some("it removes no device".into()),
            read_short_since: Some(now - 700),
            read_short: Some(look::read_short_says("relay-a.example:9474", now - 700)),
            key: None,
            has_what_was_carried: None,
            reach,
        };
        let mut says: Vec<String> = Vec::new();
        for by in ["start", "sleep", "change", "reached"] {
            for (heard, holds, latest, out) in [
                (false, "neither", None, false),
                (true, "lacks", Some(false), true),
                (true, "holds", Some(true), true),
                (true, "lacks", Some(false), false),
            ] {
                let reach = reach(holds, by, out);
                let said =
                    relay(heard, latest, reach.clone()).says(Some(now - 60), Some("0101"), now);
                says.extend(said);
                says.push(look::since(&reach, now));
            }
        }
        says.push(look::relay_named("cordelia_pk1unknown", &[]));
        for (asking, taken) in [(true, false), (false, false), (false, true)] {
            let accepting = look::Accepting {
                key: "cordelia_pk1typed".into(),
                words: "a b c d e f".into(),
                typed_at: now - 60,
                until: now + 3_540,
                taken,
                taken_at: taken.then_some(now - 30),
                asking,
                said: Some("this device has joined".into()),
            };
            says.push(accepting.says());
        }
        // The notices of shared channels not yet clean, and of an act of a
        // removed device, as the node words them.
        use cordelia_api::shared_anew as anew;
        let old_laptop = indicator::device_named("old laptop", "a b c d");
        let act = anew::Named {
            maker: [7; 32],
            act: "label",
            item: "a name for a device".into(),
            undo: "cordelia label".into(),
            dropped: None,
            id: [8; 32],
        };
        let notices = [
            anew::not_clean_named_line("design review", std::slice::from_ref(&old_laptop), true),
            anew::not_clean_named_line("design review", std::slice::from_ref(&old_laptop), false),
            anew::not_clean_named_line("design review", &[], false),
            anew::not_clean_line("later"),
            anew::unreached_named_line("ops", std::slice::from_ref(&old_laptop)),
            anew::unreached_line("ops"),
            anew::unreached_past_a_bound_line("big"),
            anew::not_made_anew_past_a_bound_line("big"),
            anew::removed_act_line(&old_laptop, &act),
        ];
        let mut people = vec![
            json!({ "devices": [{ "key": "a" }], "change": 1, "says": says }),
            json!({ "devices": [{ "key": "a" }], "change": 1, "says": notices }),
            json!({ "devices": [{ "key": "a" }, { "key": "b" }], "change": 4 }),
            json!({ "short": look::CLOSED_SHORT, "says": [look::CLOSED_WHY] }),
            json!({
                "short": look::REMOVED_AS_KNOWN_SHORT,
                "says": [look::REMOVED_AS_KNOWN_WHY],
            }),
            json!({ "short": look::SET_ASIDE_SHORT, "says": [] }),
            json!({
                "short": look::short_why(State::Fork),
                "says": [look::CLOSED_BY_HEADS_WHY],
            }),
        ];
        for state in [
            State::Removed,
            State::NotListed,
            State::NotOpened,
            State::Applied,
        ] {
            people.push(json!({ "short": look::short_why(state), "says": [] }));
        }

        // The lines of a repository followed, each amber.
        use cordelia_api::repository_status as repository;
        let amber = |says: String| json!({ "word": "w", "says": says, "amber": true });
        let lines = [
            amber(repository::gate_line("carol-laptop", "team/project")),
            amber(repository::handing_line("team/project", "carol-laptop")),
            amber(repository::dropped_line("carol-laptop", "team/project")),
            amber(repository::put_the_line("team/project", true)),
            amber(repository::put_the_line("team/project", false)),
            amber(repository::not_said_line("carol-laptop", "team/project")),
            amber(repository::still_shown_line("carol-laptop", "team/project")),
            amber(repository::DROPPED_STAYS.to_string()),
        ];

        let mut rendered = 0;
        for edit in &states {
            let mut facts = well.clone();
            edit(&mut facts);
            for person in &people {
                for lines in [&[][..], &lines[..]] {
                    for line in plain_status(&facts, person, lines) {
                        rendered += 1;
                        let old = old_words_in(&line);
                        if !old.is_empty() {
                            found.push(format!("the status says {line:?}: {old:?}"));
                        }
                    }
                }
            }
        }
        assert!(rendered > 1_000, "{rendered} lines rendered");

        // A channel not yet clean is said once, by its `Shared:` line,
        // which names the removed device, and says that this device sends
        // nothing there; and once more after its seven days, as a notice.
        let mut held = well.clone();
        held.devices.removed_holds_shared_secs = Some(60);
        held.devices.removed_holds_shared = vec![shared(&[&old_laptop])];
        let said = plain_status(&held, &people[1], &[]);
        let not_clean = &notices[0];
        assert_eq!(
            said.iter()
                .filter(|line| line.contains(not_clean.as_str()))
                .count(),
            // The `Shared:` line and the tooltip; the status line says it
            // short, under 160 characters for one device.
            2,
            "{said:#?}"
        );
        let summary = indicator::shown(&held).summary;
        assert!(
            summary.chars().count() < 160 && !summary.contains("sends nothing"),
            "{summary}"
        );
        assert!(
            said.iter().any(|line| line.ends_with(summary.as_str())),
            "{said:#?}"
        );
        assert!(
            said.contains(&format!("  Shared:    {not_clean}")),
            "{said:#?}"
        );
        assert!(
            not_clean.contains("(a b c d) \"old laptop\", which you removed, can still read")
                && not_clean.contains("This device sends nothing there until you reset it"),
            "{not_clean}"
        );
        let after = plain_status(&well, &people[1], &[]);
        assert!(after.contains(&format!("    {not_clean}")), "{after:#?}");
        found.sort();
        found.dedup();
        assert!(
            found.is_empty(),
            "old words, and faults of ASD-STE100:\n{}",
            found.join("\n")
        );
    }

    /// **The scan of rule 5 finds each fault** (decision 2026-12-19 (one
    /// model), rule 5): a sentence of more than 20 words, a semicolon,
    /// "please", and an old word, each in a small sample. A good sample of
    /// 20 words has none: a placeholder and a command count as one word.
    #[test]
    fn the_ste_scan_finds_each_fault() {
        // 20 words, with a command in backticks, a bare command with its
        // placeholder, and a placeholder; and a second sentence and line.
        let good = "Run `cordelia shared list` on {device}, then run cordelia shared reset {name} \
                    --keep and type out for each device that is not updated on the laptop.\nIt \
                    is done.";
        assert_eq!(ste_faults(good), Vec::<String>::new());
        let read = as_read(good);
        let counted: Vec<usize> = sentences(&read).into_iter().map(words_of).collect();
        assert_eq!(counted, [20, 3]);
        let too_long = "This device sends nothing to the relay until you run the command on the \
                        laptop and then on the desktop too.";
        assert_eq!(ste_faults(too_long), [format!("21 words in {too_long:?}")]);
        assert_eq!(
            ste_faults("Reset the channel; then run it again."),
            ["a semicolon"]
        );
        assert_eq!(ste_faults("PLEASE run it again."), ["\"please\""]);
        assert_eq!(
            ste_faults("This device owes a change to the relay."),
            ["old words [\"owes\"]"]
        );
        assert_eq!(
            ste_faults("The relay has the new key of this device."),
            ["old words [\"key\", \"new key\"]"]
        );
    }

    /// **The plain status says one line for each area when all is well**
    /// (issue #338): the node, memory, the devices, and each repository
    /// followed, in step, in one line. `-v` shows the rest: the peers, the
    /// sync errors at nought, and every line of each repository. What
    /// waits or is wrong still shows in the plain form, in full: a
    /// repository with an amber line, with its read and when the next read
    /// is (#323 item 1); a hold; memory's holds; the devices' lines; no
    /// peer. A relay keeps its peers.
    #[test]
    fn the_plain_status_says_one_line_for_each_area_when_all_is_well() {
        use serde_json::{Value, json};
        let facts = indicator::Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            stands: "applied".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 1,
            mapped: 1,
            ..Default::default()
        };
        let read = "List of example.org/team/project read from your clone, fetched 2 hours \
                    ago. Read 5 minutes ago, at commit 9f2c1a7b3d4e.";
        let repository = json!({
            "identity": "example.org/team/project", "name": "team/project", "held": true,
            "words": "a b c d",
            "read": { "says": read }, "next_read": "2026-11-11T12:02:20Z",
            "members": [
                { "label": "alice-laptop", "words": "one two three four five six", "in": true },
                { "label": "bob-desktop", "words": "six five four three two one", "in": true },
            ],
            "unread_by_a_person": 0, "unread_by_an_agent": 0,
            "lines": [], "in_step": true,
        });
        let live = |repository: &Value| {
            json!({
                "uptime_secs": 7380, "version": env!("CARGO_PKG_VERSION"),
                "peers_hot": 2, "peers_warm": 0, "sync_errors": 0, "held": null,
                "shared": { "repositories": [repository] },
            })
        };
        let person = json!({ "devices": [{ "key": "a" }, { "key": "b" }], "change": 4 });
        let lines_of = |facts: &indicator::Facts, live: &Value, role: &str, verbose: bool| {
            let status = GatheredStatus {
                facts: facts.clone(),
                device: None,
                live: Some(live.clone()),
                sync: None,
                not_asked: None,
                holds_the_lock: false,
                person: Some(person.clone()),
                peers: None,
                copy: None,
            };
            let person = (role == "personal").then_some(&person);
            // 2026-11-11T12:00:00Z.
            node_lines(&status, live, role, person, verbose, 1_794_398_400)
        };
        let well = live(&repository);
        assert_eq!(
            lines_of(&facts, &well, "personal", false),
            [
                "  Running:   yes, up 2h 03m",
                "  Memory:    synced",
                "  Devices:   2 devices under a recovery phrase",
                "  Subscribed: example.org/team/project, for team/project: 2 members, all in",
            ]
        );
        let next = format!("    {read} Next read in about 2 minutes.");
        assert_eq!(
            lines_of(&facts, &well, "personal", true),
            [
                "  Running:   yes, up 2h 03m",
                "  Peers:     2 hot, 0 warm",
                "  Sync errors: 0",
                "  Memory:    synced",
                "  Devices:   2 devices under a recovery phrase (change 4)",
                "  Subscribed: example.org/team/project, for team/project (channel a b c d)",
                &next,
                "    Members: alice-laptop (in) [one two three four five six], bob-desktop (in) \
                 [six five four three two one].",
                "    Unread: 0 by you, 0 by an agent.",
            ]
        );

        // One amber: a key new on the list. The repository shows in full,
        // its read ending in when the next read is.
        let mut amber = repository.clone();
        amber["in_step"] = json!(false);
        amber["lines"] = json!([{
            "word": "joined", "amber": true, "line": null,
            "says": "New on the list of team/project at 9f2c1a7b3d4e: bob-desktop. To mark \
                     that seen, run cordelia shared seen team/project",
        }]);
        let waits = live(&amber);
        let mut f = facts.clone();
        indicator::shared(&mut f.devices, &waits["shared"], 1_794_398_400);
        assert_eq!(indicator::shown(&f).level, Some(indicator::Level::Amber));
        assert_eq!(
            lines_of(&f, &waits, "personal", false)[3..],
            [
                "  Subscribed: example.org/team/project, for team/project",
                &next,
                "    Members: alice-laptop (in), bob-desktop (in).",
                "    Unread: 0 by you, 0 by an agent.",
                "    ◆ New on the list of team/project at 9f2c1a7b3d4e: bob-desktop. To mark \
                 that seen, run cordelia shared seen team/project",
            ]
        );

        // A hold shows where there is one, and memory's holds, the
        // devices' lines and each repository as they are. Sync errors show
        // only with -v: nothing counts them.
        let mut wrong = well.clone();
        wrong["sync_errors"] = json!(3);
        wrong["held"] = json!({ "by": "later_database", "why": "the database is newer" });
        let mut f = facts.clone();
        f.devices.said_left = 1;
        f.conflicts = vec!["notes.md".into()];
        let mut told = person.clone();
        told["says"] = json!(["new device: desktop"]);
        let status = GatheredStatus {
            facts: f,
            device: None,
            live: Some(wrong.clone()),
            sync: None,
            not_asked: None,
            holds_the_lock: false,
            person: Some(told.clone()),
            peers: None,
            copy: None,
        };
        assert_eq!(
            node_lines(
                &status,
                &wrong,
                "personal",
                Some(&told),
                false,
                1_794_398_400
            ),
            [
                "  Running:   yes, up 2h 03m",
                "  Problem:   the node cannot go on: the database is newer",
                "  Memory:    1 conflict",
                "    also:     To know: a device left",
                "    conflict: notes.md",
                "  Devices:   2 devices under a recovery phrase",
                "    new device: desktop",
                "  Subscribed: example.org/team/project, for team/project: 2 members, all in",
            ]
        );
        // A device that no relay reaches shows its peers, though the level
        // says nothing of it where nothing is mapped.
        let mut alone = well.clone();
        alone["peers_hot"] = json!(0);
        assert_eq!(
            lines_of(&facts, &alone, "personal", false)[..3],
            [
                "  Running:   yes, up 2h 03m",
                "  Peers:     0 hot, 0 warm",
                "  Memory:    synced",
            ]
        );
        // With what its node says of its relays, none of them connected, each
        // is said, with the addresses that were tried (decision 2026-12-31,
        // rule 9). With one connected, none is.
        let reason = "203.0.113.7:9474 timed out, [2001:db8::7]:9474 timed out";
        let peers = |second: &str| {
            json!({ "peers": [], "relays": [
                { "host": "a.example:9474", "state": "unreachable", "unreachable_secs": 120,
                  "last_tried_secs": 5, "error": reason },
                { "host": "b.example:9474", "state": second, "error": null },
            ]})
        };
        let lines_with = |peers: Value, role: &str| {
            let status = GatheredStatus {
                facts: facts.clone(),
                device: None,
                live: Some(alone.clone()),
                sync: None,
                not_asked: None,
                holds_the_lock: false,
                person: None,
                peers: Some(peers),
                copy: None,
            };
            node_lines(&status, &alone, role, None, false, 1_794_398_400)
        };
        assert_eq!(
            lines_with(peers("connecting"), "personal")[1..5],
            [
                "  Peers:     0 hot, 0 warm",
                &format!(
                    "  Relay:     a.example:9474  unreachable for 2m 00s, last tried 5s ago \
                     ({reason})"
                ),
                "  Relay:     b.example:9474  connecting",
                "  Memory:    synced",
            ]
        );
        for (peers, role) in [
            (peers("connected"), "personal"),
            (peers("connecting"), "relay"),
        ] {
            let said = lines_with(peers, role);
            assert!(!said.iter().any(|line| line.contains("Relay:")), "{said:?}");
        }
        // A relay keeps its peers, and has nothing else to say.
        let relay = indicator::Facts {
            role: "relay".into(),
            ..facts.clone()
        };
        assert_eq!(
            lines_of(&relay, &well, "relay", false),
            ["  Running:   yes, up 2h 03m", "  Peers:     2 hot, 0 warm"]
        );
    }

    /// The hold of agents held for their person is said on a line of its
    /// own in the plain status, `Messages:`, and not under `Memory:`,
    /// alone and beside another amber hold (decision 2026-10-25, rule 4).
    /// The level and the status line still take it as any amber.
    #[test]
    fn the_plain_status_says_agents_held_on_a_line_of_their_own() {
        let mut f = indicator::Facts {
            initialised: true,
            running: true,
            role: "personal".into(),
            stands: "applied".into(),
            peers_hot: 2,
            sync_enabled: true,
            report_age_secs: Some(3),
            folders: 1,
            mapped: 1,
            held_pairs: 1,
            ..Default::default()
        };
        let says = "your agents wait for you to read their messages. Run cordelia msg log.";
        let shown = indicator::shown(&f);
        assert_eq!(shown.level, Some(indicator::Level::Amber));
        assert_eq!(shown.summary, says);
        let (memory, shared, _) = memory_and_shared(&f);
        assert_eq!(memory_line(&memory.summary), "  Memory:    synced");
        assert!(memory.holds.is_empty(), "{:?}", memory.holds);
        assert!(shared.is_empty());
        assert_eq!(
            messages_line(&messages_held(&f).unwrap().says),
            format!("  Messages:  {says}")
        );
        // Beside another amber hold: that one is under `Memory:`, and
        // the hold of agents is not.
        f.devices.said_left = 1;
        f.held_pairs = 2;
        let (memory, _, _) = memory_and_shared(&f);
        assert_eq!(memory_line(&memory.summary), "  Memory:    a device left");
        assert!(
            memory
                .holds
                .iter()
                .all(|holds| !indicator::is_messages_held(holds))
        );
        assert_eq!(
            messages_line(&messages_held(&f).unwrap().says),
            "  Messages:  your agents wait for you to read their messages. Run cordelia msg log."
        );
        // With none, there is no line.
        f.held_pairs = 0;
        assert!(messages_held(&f).is_none());
    }

    /// `cordelia --help`, and `cordelia` with no command, are headed by
    /// what the program is now, in one short line: it keeps an agent's
    /// memory in step across a person's machines, end to end encrypted.
    #[test]
    fn test_the_program_says_what_it_is_in_one_line() {
        use clap::CommandFactory;
        let about = Cli::command().get_about().map(|about| about.to_string());
        assert_eq!(about.as_deref(), Some(ABOUT));
        assert_eq!(
            ABOUT,
            "Keeps your AI agent's memory in step across your machines, end to end encrypted"
        );
        assert!(!ABOUT.contains('\n') && !ABOUT.contains("pub/sub"));
    }

    /// `cordelia msg summary --help` prints the hook of Claude Code's
    /// settings and the line of an instructions file, and that Cordelia
    /// writes neither (decision 2026-10-09 §5).
    #[test]
    fn the_summarys_help_holds_the_hook_and_the_instructions_line() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let help = cli
            .find_subcommand_mut("msg")
            .and_then(|msg| msg.find_subcommand_mut("summary"))
            .expect("msg summary is a command")
            .render_long_help()
            .to_string();
        assert!(help.contains(msg_cmd::SUMMARY_HELP), "{help}");
        assert!(
            help.contains("\"command\": \"cordelia msg summary\""),
            "{help}"
        );
        assert!(help.contains("At the start of each task, run `cordelia msg summary`."));
    }

    /// `cordelia msg --help` lists `allow` with a line that begins "For a
    /// person at a terminal:", and its own help says what a device of an
    /// older version does; `log`'s says that such a device does not hear
    /// of a person's read (decision 2026-10-25, rules 1 and 2).
    #[test]
    fn the_help_of_allow_and_log_says_whom_it_is_for() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let msg = cli.find_subcommand_mut("msg").expect("msg is a command");
        let help = msg.render_help().to_string();
        let line = help
            .lines()
            .find(|line| line.trim_start().starts_with("allow "))
            .unwrap_or_else(|| panic!("{help}"));
        assert!(
            line.trim_start()
                .trim_start_matches("allow")
                .trim_start()
                .starts_with("For a person at a terminal:"),
            "{line}"
        );
        let allow = msg
            .find_subcommand_mut("allow")
            .expect("msg allow is a command")
            .render_long_help()
            .to_string();
        assert!(
            allow.contains("as many of their messages as the usual hold wait for you"),
            "{allow}"
        );
        assert!(
            allow.contains("cordelia msg allow <a> --all (<n> | any)"),
            "{allow}"
        );
        let log = msg
            .find_subcommand_mut("log")
            .expect("msg log is a command")
            .render_long_help()
            .to_string();
        assert!(
            log.contains("A device of yours on an older version does not hear of it."),
            "{log}"
        );
    }

    /// The help of each command of a person's display says that an agent
    /// must not use it (decision 2026-12-26 (a display), rule 6). `msg log
    /// --json` takes neither `--since` nor `-v` (rule 2), and it takes
    /// `--read`, which the log takes with either (rule 7).
    #[test]
    fn the_help_of_a_display_says_that_an_agent_must_not_use_it() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let msg = cli.find_subcommand_mut("msg").expect("msg is a command");
        for command in ["display", "mark"] {
            let of = msg.find_subcommand_mut(command).expect("a command");
            let help = of.render_long_help().to_string();
            assert!(help.contains("An agent must not use it."), "{help}");
        }
        let log = msg.find_subcommand_mut("log").expect("msg log");
        let json = log.get_arguments().find(|arg| arg.get_id() == "json");
        let help = json.and_then(|arg| arg.get_help()).expect("--json's help");
        assert!(
            help.to_string().ends_with("An agent must not use it"),
            "{help}"
        );
        for with in ["--since=2d", "-v"] {
            let log = ["cordelia", "msg", "log"];
            let taken = |args: &[&str]| Cli::try_parse_from([&log, args].concat()).is_ok();
            assert!(!taken(&["--json", with]), "{with}");
            assert!(!taken(&["--json", "--read", with]), "{with}");
            assert!(taken(&["--read", with]), "{with}");
            assert!(taken(&["--json"]) && taken(&["--json", "--read"]));
        }
    }

    /// `cordelia shared reset` resets a shared channel, and `anew`, its
    /// name before, is a hidden alias that works as before (decision
    /// 2026-11-11 (plain words) §3): both run the one command, and the
    /// help lists `reset` alone.
    #[test]
    fn shared_reset_is_the_command_and_anew_its_hidden_alias() {
        use clap::CommandFactory;
        for typed in ["reset", "anew"] {
            let line = ["cordelia", "shared", typed, "review", "--relay", "a:1"];
            match super::Cli::try_parse_from(line).map(|cli| cli.command) {
                Ok(Some(super::Commands::Shared {
                    what:
                        super::SharedCommand::Anew {
                            name,
                            relays,
                            words,
                        },
                })) => assert_eq!(
                    (name.as_str(), relays, words),
                    ("review", vec!["a:1".to_string()], None),
                    "{typed}"
                ),
                Ok(_) => panic!("{typed} is not shared reset"),
                Err(e) => panic!("{typed}: {e}"),
            }
        }
        let mut cli = Cli::command();
        let shared = cli
            .find_subcommand_mut("shared")
            .expect("shared is a command");
        let help = shared.render_help().to_string();
        let listed = |command: &str| {
            help.lines()
                .find(|line| line.trim_start().starts_with(&format!("{command} ")))
        };
        assert!(listed("anew").is_none(), "{help}");
        // Its line there is one phrase.
        let line = listed("reset").unwrap_or_else(|| panic!("{help}"));
        assert!(
            line.trim_end()
                .ends_with("make a new channel, and choose who stays, device by device"),
            "{help}"
        );
        let reset = shared
            .find_subcommand_mut("reset")
            .expect("shared reset is a command")
            .render_long_help()
            .to_string();
        assert!(
            reset.starts_with("Reset a shared channel: make a new channel, and choose who stays"),
            "{reset}"
        );
    }

    /// `cordelia msg allow`'s command line is read whole, its flags after
    /// its words or among them, and a word that is a negative number is a
    /// word: the command refuses each with its own line, and not with the
    /// parser's (decision 2026-10-25, rule 2).
    #[test]
    fn allows_command_line_is_read_whole() {
        let parsed = |line: &[&str]| -> (Vec<String>, bool, Option<String>) {
            let line: Vec<&str> = [&["cordelia", "msg", "allow"][..], line].concat();
            match super::Cli::try_parse_from(line).map(|cli| cli.command) {
                Ok(Some(super::Commands::Msg {
                    what:
                        super::MsgCommand::Allow {
                            words,
                            all,
                            for_time,
                        },
                })) => (words, all, for_time),
                Ok(_) => panic!("no msg allow"),
                Err(e) => panic!("{e}"),
            }
        };
        let words =
            |words: &[&str]| -> Vec<String> { words.iter().map(|w| w.to_string()).collect() };
        assert_eq!(
            parsed(&["notes", "work", "20", "--for", "1h"]),
            (words(&["notes", "work", "20"]), false, Some("1h".into()))
        );
        assert_eq!(
            parsed(&["--for", "2d", "notes", "--all", "any"]),
            (words(&["notes", "any"]), true, Some("2d".into()))
        );
        assert_eq!(
            parsed(&["notes", "work", "-1"]),
            (words(&["notes", "work", "-1"]), false, None)
        );
        assert_eq!(parsed(&[]), (Vec::new(), false, None));
    }

    /// Plain `cordelia status` says each bound in force that is not the
    /// usual hold, under `Node:` after `Devices:`, one line for each pair
    /// (decision 2026-10-25, rule 4): a number and any, a pair of two names
    /// and of every agent, set on this device and on another by its label;
    /// nothing for the usual hold, for a bound at it, or for one that has
    /// ended.
    #[test]
    fn the_status_says_each_bound_in_force() {
        let now = 1_800_000_000;
        let at = |at: i64| {
            chrono::DateTime::from_timestamp(at, 0)
                .unwrap()
                .to_rfc3339_opts(chrono::SecondsFormat::Secs, true)
        };
        let laptop = serde_json::json!({ "label": "laptop", "fingerprint": "a b c d" });
        let messages = serde_json::json!({ "hold": cordelia_api::bounds::usual(), "bounds": [
            { "a": "notes", "b": "work", "bound": 20, "until": at(now + 3_600),
              "set_on": "this" },
            { "a": "plans", "b": null, "bound": null, "until": at(now + 3 * 86_400),
              "set_on": laptop },
            { "a": "notes", "b": "plans", "bound": cordelia_api::bounds::usual(), "until": at(now + 3_600),
              "set_on": "this" },
            { "a": "work", "b": "work", "bound": 5, "until": at(now), "set_on": "this" },
        ]});
        assert_eq!(
            msg_cmd::status_bound_lines(&messages, now),
            [
                "  Messages:  between notes and work, the limit is 20 unread until 09:00 UTC (you \
                 set it on this device)",
                "  Messages:  from plans to every agent, only the hourly limits apply until 08:00 \
                 UTC on 2027-01-18 (you set it on \"laptop\")",
            ]
        );
        // The usual hold says nothing: no bound, or no object at all.
        assert!(msg_cmd::status_bound_lines(&serde_json::json!({ "bounds": [] }), now).is_empty());
        assert!(msg_cmd::status_bound_lines(&serde_json::Value::Null, now).is_empty());
    }

    /// `cordelia msg summary --help` says when to give `--folder`, and
    /// shows the hook's line with it (decision 2026-10-09 §3.1, §5).
    #[test]
    fn the_summarys_help_says_when_to_give_its_folder() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let help = cli
            .find_subcommand_mut("msg")
            .and_then(|msg| msg.find_subcommand_mut("summary"))
            .expect("msg summary is a command")
            .render_long_help()
            .to_string();
        assert!(help.contains("--folder <DIR>"), "{help}");
        assert!(
            help.contains("Use it when your session runs in one folder and the agent's messages are for another: give that one."),
            "{help}"
        );
        assert!(
            help.contains("\"command\": \"cordelia msg summary --folder ~/notes\""),
            "{help}"
        );
        assert!(
            help.contains(
                "Put that hook in the settings of the project your session runs in (its \
                 .claude/settings.json), not in ~/.claude/settings.json, which every session of \
                 yours reads."
            ),
            "{help}"
        );
        // `read` and `send` take the same folder.
        for (command, does) in [("read", "Read"), ("send", "Send")] {
            let help = cli
                .find_subcommand_mut("msg")
                .and_then(|msg| msg.find_subcommand_mut(command))
                .expect("a command of msg")
                .render_long_help()
                .to_string();
            assert!(
                help.contains(&format!(
                    "--folder <DIR>\n          {does} as the agent of this folder, not of the one \
                     you run in: give the folder you gave `msg summary --folder`"
                )),
                "{help}"
            );
        }
    }

    /// `cordelia msg log --help` gives the command's line of the record,
    /// and its `--since` (decision 2026-10-09 §4.1).
    #[test]
    fn the_logs_help_says_it_is_for_a_person_at_a_terminal() {
        use clap::CommandFactory;
        let mut cli = Cli::command();
        let msg = cli.find_subcommand_mut("msg").expect("msg is a command");
        let short = msg.render_help().to_string();
        assert!(
            short.contains("log      For a person at a terminal\n"),
            "{short}"
        );
        let help = msg
            .find_subcommand_mut("log")
            .expect("msg log is a command")
            .render_long_help()
            .to_string();
        assert!(help.starts_with("For a person at a terminal\n"), "{help}");
        assert!(help.contains("--since <SINCE>"), "{help}");
    }

    /// Run by a person, `cordelia init` says in one line what it made
    /// and how the node is started, or that nothing changed. Run by a
    /// script, as the install script runs it, it says nothing: the script
    /// names the command that starts the node as the service.
    #[test]
    fn test_init_run_by_a_script_does_not_say_how_to_start_the_node() {
        let all = Made {
            key: true,
            database: true,
            config: Wrote::New,
        };
        let forced = Made {
            config: Wrote::Again,
            ..Made::default()
        };
        let a_database_put_back = Made {
            database: true,
            ..Made::default()
        };
        for made in [all, forced, a_database_put_back, Made::default()] {
            assert_eq!(init_says(made, "~/.cordelia", true), None);
        }
        let says = |made| init_says(made, "~/.cordelia", false).unwrap();
        assert_eq!(
            says(all),
            "Made the ID and database of this device in ~/.cordelia. Run cordelia start to begin."
        );
        assert_eq!(
            says(forced),
            "Wrote this device's configuration file again. Run cordelia start to begin."
        );
        assert_eq!(
            says(a_database_put_back),
            "Made this device's database. Run cordelia start to begin."
        );
        assert_eq!(
            says(Made::default()),
            "This device has its ID and database already. Nothing changed."
        );
    }

    /// `PRAGMA secure_delete` reads 1 on the connection a personal node
    /// opens, where the node starts and where a command opens the store
    /// itself, and 0 on a relay's (decision 2026-10-09 §7.1, D10). A
    /// personal node over a database from a later version keeps it on
    /// over the one it holds in memory.
    #[test]
    fn a_personal_nodes_store_has_secure_delete_on_and_a_relays_has_it_off() {
        let dir = tempfile::tempdir().unwrap();
        let secure_delete = |conn: &rusqlite::Connection| -> i64 {
            conn.pragma_query_value(None, "secure_delete", |row| row.get(0))
                .unwrap()
        };
        let as_a = |role: &str| {
            let mut config = Config::default();
            config.network.role = role.into();
            config
        };
        for (role, on) in [("personal", 1), ("relay", 0), ("bootnode", 0)] {
            let db_path = dir.path().join(format!("{role}.db"));
            let (started, later) = open_the_nodes_database(&db_path, &as_a(role)).unwrap();
            assert_eq!((secure_delete(&started), later), (on, None), "{role}");
            let command = open_database(&db_path, &as_a(role)).unwrap();
            assert_eq!(secure_delete(&command), on, "{role}");
        }

        let later = dir.path().join("later.db");
        rusqlite::Connection::open(&later)
            .unwrap()
            .pragma_update(
                None,
                "user_version",
                cordelia_storage::schema::SCHEMA_VERSION + 1,
            )
            .unwrap();
        let (held, why) = open_the_nodes_database(&later, &as_a("personal")).unwrap();
        assert_eq!(secure_delete(&held), 1);
        assert!(why.is_some_and(|why| why.says().contains("later version")));
        assert!(open_the_nodes_database(&later, &as_a("relay")).is_err());
        assert!(open_database(&later, &as_a("personal")).is_err());

        // And one from before alpha.19 (decision 2026-11-10 (older kind),
        // rule 6).
        let earlier = dir.path().join("earlier.db");
        rusqlite::Connection::open(&earlier)
            .unwrap()
            .pragma_update(None, "user_version", 32)
            .unwrap();
        let (held, why) = open_the_nodes_database(&earlier, &as_a("personal")).unwrap();
        assert_eq!(secure_delete(&held), 1);
        assert_eq!(
            why,
            Some(cordelia_api::state::Held::EarlierDatabase(
                from_an_earlier_version(dir.path())
            ))
        );
        for role in ["relay", "bootnode"] {
            let refused = open_the_nodes_database(&earlier, &as_a(role)).unwrap_err();
            assert_eq!(refused.to_string(), from_an_earlier_version(dir.path()));
        }
        assert_eq!(
            open_database(&earlier, &as_a("personal"))
                .unwrap_err()
                .to_string(),
            from_an_earlier_version(dir.path())
        );

        // And alpha.19's, whose step 34 stops for a reason that is neither
        // a full disk nor one of I/O (decision 2026-11-10 (older kind), rule
        // 9): no role is held for it, and none starts; a command leaves the
        // step to the node. The database stays at step 33. (A full disk is held: see
        // first_start_e2e.)
        let stopped = dir.path().join("stopped.db");
        {
            let conn = rusqlite::Connection::open(&stopped).unwrap();
            cordelia_storage::schema::init_db_as_alpha_19(&conn).unwrap();
            conn.execute_batch(
                "INSERT INTO node_meta (key, value) VALUES ('personal_channel_id', 'grp_x');
                 CREATE TRIGGER a_stop BEFORE DELETE ON node_meta
                 BEGIN SELECT RAISE(ABORT, 'stopped here'); END;",
            )
            .unwrap();
        }
        for role in ["personal", "relay", "bootnode"] {
            let said = open_the_nodes_database(&stopped, &as_a(role))
                .unwrap_err()
                .to_string();
            assert!(said.contains("stopped here"), "{role}: {said}");
            assert!(!said.contains("free room"), "{role}: {said}");
        }
        assert_eq!(
            open_database(&stopped, &as_a("personal"))
                .unwrap_err()
                .to_string(),
            a_step_is_the_nodes(&stopped, std::env::consts::OS)
        );
        let version: u32 = rusqlite::Connection::open(&stopped)
            .unwrap()
            .pragma_query_value(None, "user_version", |row| row.get(0))
            .unwrap();
        assert_eq!(version, cordelia_storage::schema::ALPHA_19_VERSION);
    }

    /// The connection a relay's node runs on has SQLite's automatic
    /// checkpoint off (issue #224), and keeps RELAY_LOG_KEPT_BYTES of its
    /// log's file: it checkpoints on its own timer, which runs on a node
    /// that keeps the relay's part. A personal node's, a
    /// bootnode's and a command's keep SQLite's 1,000 pages, and no limit.
    #[test]
    fn a_relays_store_has_the_automatic_checkpoint_off() {
        let dir = tempfile::tempdir().unwrap();
        let every = |conn: &rusqlite::Connection| -> (i64, i64) {
            let pragma = |name: &str| -> i64 {
                conn.pragma_query_value(None, name, |row| row.get(0))
                    .unwrap()
            };
            (pragma("wal_autocheckpoint"), pragma("journal_size_limit"))
        };
        let kept = cordelia_core::protocol::RELAY_LOG_KEPT_BYTES;
        let as_a = |role: &str| {
            let mut config = Config::default();
            config.network.role = role.into();
            config
        };
        for (role, pages) in [
            ("relay", (0, kept)),
            ("personal", (1000, -1)),
            ("bootnode", (1000, -1)),
        ] {
            let db_path = dir.path().join(format!("{role}.db"));
            let (started, _) = open_the_nodes_database(&db_path, &as_a(role)).unwrap();
            assert_eq!(every(&started), pages, "{role}");
            // A node whose store has it off is one that keeps the relay's
            // part, whose timer checkpoints it.
            assert_eq!(
                every(&started).0 == 0,
                relay_entries::kept_by(p2p::Role::of(role)),
                "{role}"
            );
            drop(started);
            let command = open_database(&db_path, &as_a(role)).unwrap();
            assert_eq!(every(&command), (1000, -1), "{role}");
        }
    }

    /// A personal node writes over what its database freed before, once, as
    /// it starts (decision 2026-12-23 (forgetting), rule 5): what a page
    /// held is in the file when the node opens it, and is not after. A
    /// relay, whose store holds nothing in the clear, does not.
    #[test]
    fn a_personal_node_writes_over_what_its_database_freed_as_it_starts() {
        let dir = tempfile::tempdir().unwrap();
        let text = b"a text of memory that an early version freed";
        for (role, stays) in [("personal", false), ("relay", true)] {
            let mut config = Config::default();
            config.network.role = role.into();
            let path = dir.path().join(format!("{role}.db"));
            {
                let conn = cordelia_storage::db::open_as(&path, false).unwrap();
                conn.execute_batch("BEGIN; CREATE TABLE early (body BLOB)")
                    .unwrap();
                for _ in 0..500 {
                    conn.execute("INSERT INTO early VALUES (?1)", [&text[..]])
                        .unwrap();
                }
                conn.execute_batch("COMMIT; DROP TABLE early").unwrap();
                cordelia_storage::db::checkpoint_truncating(&conn).unwrap();
            }
            let holds = || {
                let bytes = std::fs::read(&path).unwrap();
                bytes.windows(text.len()).any(|at| at == text)
            };
            assert!(holds(), "{role}");
            let (started, held) = open_the_nodes_database(&path, &config).unwrap();
            assert_eq!((holds(), held), (stays, None), "{role}");
            drop(started);
        }
    }

    /// A relay that starts over a log a stop that was not clean left writes
    /// it back at once (issue #224): its timer counts only the pages its
    /// own connection writes, and would leave the log until as many were
    /// written again.
    #[test]
    fn a_relay_writes_back_at_its_start_a_log_left_from_before() {
        let dir = tempfile::tempdir().unwrap();
        let db_path = dir.path().join("relay.db");
        let mut config = Config::default();
        config.network.role = "relay".into();
        let (before, _) = open_the_nodes_database(&db_path, &config).unwrap();
        before
            .execute_batch(
                "CREATE TABLE left (n INTEGER, v BLOB);
                 WITH RECURSIVE k(n) AS (SELECT 1 UNION ALL SELECT n + 1 FROM k WHERE n < 500)
                 INSERT INTO left SELECT n, zeroblob(4096) FROM k;",
            )
            .unwrap();
        // As a process that is killed: the connection is never closed, so
        // nothing writes its log back.
        std::mem::forget(before);
        let file = || std::fs::metadata(&db_path).unwrap().len();
        let left = file();
        let (_started, _) = open_the_nodes_database(&db_path, &config).unwrap();
        assert!(
            file() >= left + 500 * 4096,
            "the log was not written back: {left} then {} bytes",
            file()
        );
    }

    /// The node sets `secure_delete` on a personal node's store before
    /// the schema's steps run (decision 2026-10-09 §7.1, D10): alpha.19's
    /// store, whose older tables step 34 drops, holds nothing of what they
    /// held afterwards, and a relay's holds it still, in pages that are free.
    /// A command takes no step, and leaves the store as it was (decision
    /// 2026-12-24 (a copy before a step), rule 1).
    #[test]
    fn a_personal_nodes_store_of_an_old_step_is_stepped_with_secure_delete_on() {
        let words = "an item of puffin-juniper-sextant";
        let dir = tempfile::tempdir().unwrap();
        let as_a = |role: &str| {
            let mut config = Config::default();
            config.network.role = role.into();
            config
        };
        let old_store = |name: &str| -> std::path::PathBuf {
            let path = dir.path().join(name);
            let conn = rusqlite::Connection::open(&path).unwrap();
            cordelia_storage::schema::init_db_as_alpha_19(&conn).unwrap();
            conn.execute_batch(
                "INSERT INTO channels (channel_id, channel_type, mode, access, creator_id,
                                       created_at, updated_at)
                 VALUES ('c', 'group', 'batch', 'open', zeroblob(32), 't', 't')",
            )
            .unwrap();
            // More than the later steps write over the pages it leaves.
            for n in 0..200 {
                conn.execute(
                    "INSERT INTO items (item_id, channel_id, author_id, item_type, published_at,
                                        content_hash, signature, encrypted_blob, content_length)
                     VALUES ('i' || ?1, 'c', zeroblob(32), 'memory', 't', zeroblob(32),
                             zeroblob(64), ?2, 32)",
                    rusqlite::params![n, words.as_bytes()],
                )
                .unwrap();
            }
            path
        };
        let held = |conn: &rusqlite::Connection, path: &std::path::Path| -> usize {
            assert!(cordelia_storage::db::checkpoint_truncating(conn).unwrap());
            let bytes = std::fs::read(path).unwrap();
            bytes
                .windows(words.len())
                .filter(|at| *at == words.as_bytes())
                .count()
        };
        for (role, some) in [("personal", false), ("relay", true)] {
            let path = old_store(&format!("{role}-started.db"));
            let (started, later) = open_the_nodes_database(&path, &as_a(role)).unwrap();
            assert_eq!((held(&started, &path) > 0, later), (some, None), "{role}");
            let path = old_store(&format!("{role}-command.db"));
            assert!(open_database(&path, &as_a(role)).is_err(), "{role}");
            let as_it_was = rusqlite::Connection::open(&path).unwrap();
            assert!(held(&as_it_was, &path) >= 200, "{role}");
        }
    }

    /// What is said of a database from before alpha.19: three lines, with
    /// the data directory in its place (decision 2026-11-10 (older kind),
    /// rule 6).
    #[test]
    fn a_database_from_before_alpha_19_is_said_in_the_records_words() {
        let said = from_an_earlier_version(std::path::Path::new("<data directory>"));
        assert_eq!(said.lines().count(), 3, "{said}");
        let said = from_an_earlier_version(std::path::Path::new("/home/sam/.cordelia"));
        assert!(
            said.contains("Move /home/sam/.cordelia to another place"),
            "{said}"
        );
    }

    #[test]
    fn test_format_uptime() {
        assert_eq!(format_uptime(40), "40s");
        assert_eq!(format_uptime(245), "4m 05s");
        assert_eq!(format_uptime(3 * 3600 + 12 * 60 + 9), "3h 12m");
    }

    /// **The sync loop's timer runs from the end of each turn**: a turn
    /// that a wake began just before a tick is not followed at the tick
    /// by another with nothing to do. The next is a whole cycle's time
    /// after it.
    #[tokio::test(start_paused = true)]
    async fn the_cycle_timer_runs_from_the_end_of_each_turn() {
        use std::time::Duration;
        let control = cordelia_api::state::SyncControl::default();
        let mut timer = CycleTimer::every(Duration::from_secs(5));
        let began = tokio::time::Instant::now();
        let at = || began.elapsed();
        // The first turn is at once.
        timer.next_turn(&control).await;
        assert_eq!(at(), Duration::ZERO);
        timer.turn_ended();
        // A wake just before the tick begins a turn then.
        tokio::time::sleep(Duration::from_millis(4_900)).await;
        control.ask_cycle();
        timer.next_turn(&control).await;
        assert_eq!(at(), Duration::from_millis(4_900));
        timer.turn_ended();
        // The next is a cycle's time after that turn, and not at the tick.
        timer.next_turn(&control).await;
        assert_eq!(at(), Duration::from_millis(9_900));
        timer.turn_ended();
        timer.next_turn(&control).await;
        assert_eq!(at(), Duration::from_millis(14_900));
    }
}
