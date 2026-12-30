//! What a row of the menu may do (cordelia-node#50, section 4 and point 4
//! of its definition): one table of the commands that a menu may run, open
//! in a terminal or copy, with what each asks for first. A row that would
//! do anything else gets no act ([`Do`] is made here and nowhere else).

use serde::Serialize;

use cordelia_api::sync::valid_sync_name;

use crate::shell_word;

/// How a bar carries a command out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum By {
    /// It runs it, with no terminal and no input: a command that needs a
    /// person's yes at one refuses.
    Run,
    /// It opens a terminal that runs it.
    Terminal,
    /// It copies it, for a person to put what is missing in and run.
    Copy,
}

/// One word of a command in the table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Word {
    /// This word.
    Is(&'static str),
    /// A folder, by its whole path. It starts with `/`, so it is never an
    /// option.
    Folder,
    /// A name that a folder syncs under. None starts with `-`.
    Name,
    /// What a person puts in: `<name>`. Only in a command that is copied.
    Gap(&'static str),
}

use Word::{Folder, Gap, Is, Name};

/// One act: a command, how it is carried out, and whether the bar asks
/// the person first.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Act {
    pub(crate) by: By,
    pub(crate) asks_first: bool,
    pub(crate) command: &'static [Word],
}

const fn act(by: By, asks_first: bool, command: &'static [Word]) -> Act {
    Act {
        by,
        asks_first,
        command,
    }
}

/// Every command that a menu may name.
///
/// **To run,** `sync` alone, and of it only what maps, unmaps, or turns
/// sync on or off here. That a command asks nothing is not enough to be
/// here: `msg mark` asks nothing. **In a terminal,** only commands that
/// show something, and `msg log`, where a person reads. **No command that asks for the recovery
/// phrase or adds a device is run or opened in a terminal:** nobody should
/// learn to type twelve words into a window that a click opened.
pub(crate) const ACTS: &[Act] = &[
    act(By::Run, false, &[Is("sync"), Is("claude")]),
    act(By::Run, false, &[Is("sync"), Is("off")]),
    act(By::Run, true, &[Is("sync"), Is("home"), Is("on")]),
    act(By::Run, true, &[Is("sync"), Is("home"), Is("off")]),
    act(By::Run, true, &[Is("sync"), Is("map"), Folder]),
    act(By::Run, true, &[Is("sync"), Is("map"), Folder, Name]),
    act(By::Run, true, &[Is("sync"), Is("unmap"), Folder]),
    act(By::Terminal, false, &[Is("msg"), Is("log")]),
    act(By::Terminal, false, &[Is("status")]),
    act(By::Terminal, false, &[Is("sync"), Is("status")]),
    act(By::Terminal, false, &[Is("devices")]),
    act(By::Terminal, false, &[Is("peers")]),
    act(By::Terminal, false, &[Is("shared"), Is("list")]),
    act(By::Copy, false, &[Is("phrase")]),
    act(By::Copy, false, &[Is("accept"), Gap("<device ID>")]),
    act(By::Copy, false, &[Is("recover")]),
    act(
        By::Copy,
        false,
        &[
            Is("add-device"),
            Gap("<device ID>"),
            Is("--name"),
            Gap("<name>"),
        ],
    ),
    act(By::Copy, false, &[Is("devices"), Is("--clear")]),
    act(
        By::Copy,
        false,
        &[Is("sync"), Is("map"), Folder, Gap("<name>")],
    ),
    act(
        By::Copy,
        false,
        &[Is("sync"), Is("map"), Gap("<folder>"), Name],
    ),
];

/// Whether `text` is shown as it is: a path or a name of which a part
/// cannot be seen, or reads as a space and is none, is in no act, for a
/// person would say yes to another.
fn is_shown_whole(text: &str) -> bool {
    let no_space = |c: char| c.is_whitespace() && c != ' ';
    cordelia_api::messages::cleaned(text) == text && !text.contains(no_space)
}

impl Word {
    fn takes(&self, word: &str) -> bool {
        match self {
            Is(this) | Gap(this) => word == *this,
            Folder => word.starts_with('/') && is_shown_whole(word),
            Name => word != "~" && valid_sync_name(word),
        }
    }
}

/// The act of the table that carries `command` out by `by`, if it has one.
pub(crate) fn act_of<S: AsRef<str>>(by: By, command: &[S]) -> Option<&'static Act> {
    ACTS.iter().find(|act| {
        act.by == by
            && act.command.len() == command.len()
            && act
                .command
                .iter()
                .zip(command)
                .all(|(word, given)| word.takes(given.as_ref()))
    })
}

/// What a bar asks before a `run`, with Cancel as the default.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct Ask {
    pub(crate) question: String,
    pub(crate) detail: String,
    /// The button that goes on.
    pub(crate) yes: String,
}

/// What a click does: the `do` of a row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
#[serde(untagged)]
pub(crate) enum Do {
    Run {
        run: Vec<String>,
        #[serde(skip_serializing_if = "Option::is_none")]
        ask: Option<Ask>,
    },
    Terminal {
        terminal: Vec<String>,
    },
    Copy {
        copy: String,
    },
    Open {
        open: String,
    },
    Start {
        start: bool,
    },
    Messages {
        messages: bool,
    },
}

fn owned(command: &[&str]) -> Vec<String> {
    command.iter().map(|word| word.to_string()).collect()
}

impl Do {
    /// Run `command`, where the table has it and asks nothing first.
    pub(crate) fn run(command: &[&str]) -> Option<Self> {
        act_of(By::Run, command).filter(|act| !act.asks_first)?;
        Some(Self::Run {
            run: owned(command),
            ask: None,
        })
    }

    /// Run `command` after a yes to `ask`, where the table has it so.
    pub(crate) fn run_after(command: &[&str], ask: Ask) -> Option<Self> {
        act_of(By::Run, command).filter(|act| act.asks_first)?;
        Some(Self::Run {
            run: owned(command),
            ask: Some(ask),
        })
    }

    /// Open a terminal that runs `command`, where the table has it.
    pub(crate) fn terminal(command: &[&str]) -> Option<Self> {
        act_of(By::Terminal, command)?;
        Some(Self::Terminal {
            terminal: owned(command),
        })
    }

    /// Copy `cordelia` with `command`, where the table has it: each folder
    /// and name quoted for a shell, and each gap as it is.
    pub(crate) fn copy(command: &[&str]) -> Option<Self> {
        let act = act_of(By::Copy, command)?;
        let words = act
            .command
            .iter()
            .zip(command)
            .map(|(word, given)| match word {
                Is(_) | Gap(_) => given.to_string(),
                Folder | Name => shell_word(given),
            });
        let command: Vec<String> = words.collect();
        Some(Self::Copy {
            copy: format!("cordelia {}", command.join(" ")),
        })
    }

    /// Copy this device's own key.
    pub(crate) fn copy_key(key: &str) -> Option<Self> {
        let is_one = key.starts_with("cordelia_pk1")
            && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_');
        is_one.then(|| Self::Copy { copy: key.into() })
    }

    /// Open the conflict copy at `path` in the text editor, where it is one
    /// by its name, directly in a memory folder of Claude Code's. Whoever
    /// asks has seen that the folder is one that is mapped.
    pub(crate) fn open_conflict(path: &str) -> Option<Self> {
        let at = std::path::Path::new(path);
        let name = at.file_name()?.to_str()?;
        let is_one = at.is_absolute()
            && at.parent().is_some_and(|folder| folder.ends_with("memory"))
            && !at.components().any(|part| part.as_os_str() == "..")
            && cordelia_sync::names::is_conflict_name(name)
            && cordelia_sync::names::is_safe_file_name(name)
            && is_shown_whole(path);
        is_one.then(|| Self::Open { open: path.into() })
    }
}
