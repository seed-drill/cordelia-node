//! The one way out for what a command prints (decision 2026-10-04 §16).
//!
//! **In this binary `print!`, `println!`, `eprint!` and `eprintln!` are
//! the macros below.** Each shows as escapes what could act on a terminal,
//! line ends and tabs left as they are ([`for_a_terminal`]). So a place
//! that prints need not know which part of its text another device or
//! another person chose, and a new one is safe as it is written.
//!
//! A line end in a name would still make a line of its own: a name that
//! may hold one (a memory file's) goes through [`printable`] as well.
//!
//! What must reach the output as it is goes by [`as_it_is`]. Clippy refuses
//! `std::io::stdout` and `std::io::stderr` anywhere else (`clippy.toml`):
//! that catches a slip, and not every way there is to a terminal.

use std::fmt;
use std::io::{self, IsTerminal, Write};

#[cfg(doc)]
use crate::history_cmd::printable;
use crate::history_cmd::{for_a_terminal, json_for_a_terminal};

macro_rules! print {
    ($($said:tt)*) => {
        ::std::print!("{}", $crate::out::shown(::std::format_args!($($said)*)))
    };
}

macro_rules! println {
    () => { ::std::println!() };
    ($($said:tt)*) => {
        ::std::println!("{}", $crate::out::shown(::std::format_args!($($said)*)))
    };
}

#[allow(unused_macros)]
macro_rules! eprint {
    ($($said:tt)*) => {
        ::std::eprint!("{}", $crate::out::shown(::std::format_args!($($said)*)))
    };
}

macro_rules! eprintln {
    () => { ::std::eprintln!() };
    ($($said:tt)*) => {
        ::std::eprintln!("{}", $crate::out::shown(::std::format_args!($($said)*)))
    };
}

/// What was said, as the macros above print it.
pub fn shown(said: fmt::Arguments<'_>) -> String {
    for_a_terminal(&said.to_string())
}

/// `value` as `--json` prints it: every string in it is what it is, with
/// what could act on a terminal written as JSON escapes it.
pub fn json(value: &impl serde::Serialize) -> serde_json::Result<String> {
    Ok(json_for_a_terminal(&serde_json::to_string_pretty(value)?))
}

/// Write `text` on standard output as the macros do, all of it at once.
/// They panic where the output is closed; this says so.
pub fn say(text: &str) -> io::Result<()> {
    as_it_is(&for_a_terminal(text))
}

/// [`say`], on standard error.
#[allow(clippy::disallowed_methods)]
pub fn say_error(text: &str) -> io::Result<()> {
    let mut err = io::stderr().lock();
    err.write_all(for_a_terminal(text).as_bytes())?;
    err.flush()
}

/// Write `text` on standard output with nothing in it escaped: for the
/// command's own colour and screens, and for a kept text that goes to a
/// file or a pipe. Every name in it has been through [`printable`].
#[allow(clippy::disallowed_methods)]
pub fn as_it_is(text: &str) -> io::Result<()> {
    let mut out = io::stdout().lock();
    out.write_all(text.as_bytes())?;
    out.flush()
}

/// Write out what was said so far.
pub fn flush() -> io::Result<()> {
    as_it_is("")
}

/// Write `bytes` on standard output, after what was said so far, with nothing in them
/// escaped and **through no buffer of the program's own, which nothing overwrites:** for
/// what is secret. It is in no memory here but the caller's.
#[cfg(unix)]
pub fn straight(bytes: &[u8]) -> io::Result<()> {
    flush()?;
    let mut left = bytes;
    while !left.is_empty() {
        match rustix::io::write(rustix::stdio::stdout(), left) {
            Ok(written) => left = &left[written..],
            Err(rustix::io::Errno::INTR) => continue,
            Err(e) => return Err(e.into()),
        }
    }
    Ok(())
}

/// Whether what is printed goes to a terminal.
#[allow(clippy::disallowed_methods)]
pub fn is_a_terminal() -> bool {
    io::stdout().is_terminal()
}

#[cfg(test)]
mod tests {
    /// The macros of this binary are the ones that escape, for the text
    /// they are given and for what is put in it, and leave line ends.
    #[test]
    fn what_is_printed_is_escaped_whoever_chose_it() {
        let name = "a\u{1b}[8m\u{9b}2K\u{7}.md";
        assert_eq!(
            super::shown(format_args!("conflict: {name}\n\tand \u{1b}]52;c;x")),
            "conflict: a\\u{1b}[8m\\u{9b}2K\\u{7}.md\n\tand \\u{1b}]52;c;x"
        );
    }

    /// JSON says what it said, and holds nothing that acts on a terminal,
    /// though the JSON of a control character past ASCII is itself.
    #[test]
    fn json_keeps_each_string_and_escapes_what_acts_on_a_terminal() {
        let name = "a\u{1b}[8m\u{9b}2K\u{7f}\n\u{202e}\u{200d}\u{e0041}\u{e9} \u{2709}\u{fe0f}.md";
        let value = serde_json::json!({ name: [name, 1, null] });
        let said = super::json(&value).unwrap();
        assert_eq!(
            serde_json::from_str::<serde_json::Value>(&said).unwrap(),
            value
        );
        assert_eq!(super::shown(format_args!("{said}")), said);
        assert!(said.contains(
            "\"a\\u001b[8m\\u009b2K\\u007f\\n\\u202e\\u200d\\udb40\\udc41\u{e9} \u{2709}\u{fe0f}.md\""
        ));
    }
}
