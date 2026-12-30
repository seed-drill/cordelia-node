//! The leak check: whether a text holds a value of the person's secrets
//! (decision 2026-12-22 (secrets), rule 7).
//!
//! Pure functions, with no file, no database and no clock. **Whoever checks
//! has no value.** It has a [`Row`] of each, which the run makes that has the
//! value: how long it is, 16 bits of a keyed hash of its last 8 bytes, and
//! one slow hash of all of it.
//!
//! **The search** ([`Check::look`]) takes the 16 bits at each byte of a text.
//! Where they are those of a row, it takes the slow hash of as many bytes
//! before that place as the row's value has. By chance that is one byte in
//! 65,536 for each row. A text gets `SECRET_CHECK_SLOW_MAX` slow hashes and
//! no more: one that needs more is refused as if it held a value, since
//! nobody knows that it does not.
//!
//! **The last 8 bytes, and not the first:** many values begin alike, with
//! what their maker puts there (`https://`, `sk-proj-`), and few end alike.
//! So a page of links is not refused where one secret is a link.
//!
//! **What it looks in** is the text, and what each run of base64, of hex, of
//! URL encoding and of a JSON string's escapes in it says. One encoding is
//! undone, and not one inside another, but for base64 and hex in a JSON
//! string: there a tool's line ends are escapes too, as is PHP's `/`.
//!
//! **Every run of white space is one space** ([`spaced`]), in a value and in
//! what is looked in. So a private key is found that is indented, that has
//! other line ends or blank lines, or that a shell printed on one line; and a
//! passphrase that is wrapped at a space. Base64 and hex are read on over a
//! line end, with the white space around it, as the cleaning of a run's output
//! does (rule 5): a tool wraps them. They are not read on over a plain space:
//! ordinary words would be read as base64.
//!
//! A value that was changed in any other way is not found: cut, reversed, or
//! in another encoding. Nor is one line of a value of several lines: there is
//! one row for a value, so that nobody can guess it in pieces.
//!
//! **What a row gives to whoever has it with the key** is a way to test a
//! guess, and nothing to compute a value from. A guess whose last 8 bytes
//! are wrong costs one fast hash, and not the slow one. So the slow hash
//! protects a value whose last 8 bytes are known (a password before
//! `@db.example/main`). Of any other, the 16 bits pass one guess in 65,536
//! on to the slow hash, and what protects the value is how many it could be.

use std::num::NonZeroU32;
use std::ops::ControlFlow;

use cordelia_core::protocol::{SECRET_CHECK_SLOW_MAX, SECRET_CLEAN_MIN_BYTES, SECRET_ROW_ROUNDS};
use ring::{hmac, pbkdf2};
use zeroize::Zeroizing;

/// How many of a value's last bytes the 16 bits are taken of: all of the
/// shortest value that has a row.
const LAST: usize = SECRET_CLEAN_MIN_BYTES;

const ROUNDS: NonZeroU32 = NonZeroU32::new(SECRET_ROW_ROUNDS).unwrap();

/// The check's key: 32 random bytes of this device's own. It stands beside
/// the rows, so it is a salt, and keeps them from being those of any other
/// device.
pub struct CheckKey(Zeroizing<[u8; 32]>);

impl CheckKey {
    pub fn of(bytes: [u8; 32]) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// What tells this key from another, and says nothing more of it: rows
    /// that were made with another key find nothing.
    pub fn id(&self) -> [u8; 32] {
        let id = hmac::sign(&self.fast(), b"cordelia leak check key");
        id.as_ref().try_into().expect("32 bytes")
    }

    fn fast(&self) -> hmac::Key {
        hmac::Key::new(hmac::HMAC_SHA256, &*self.0)
    }

    fn slow_hash(&self, bytes: &[u8]) -> [u8; 32] {
        let mut hash = [0; 32];
        pbkdf2::derive(
            pbkdf2::PBKDF2_HMAC_SHA256,
            ROUNDS,
            &*self.0,
            bytes,
            &mut hash,
        );
        hash
    }
}

/// The first 16 bits of the keyed hash of `last`.
fn bits_of(key: &hmac::Key, last: &[u8]) -> u16 {
    let hash = hmac::sign(key, last);
    u16::from_be_bytes([hash.as_ref()[0], hash.as_ref()[1]])
}

/// What the check keeps of one value.
#[derive(Clone, PartialEq, Eq)]
pub struct Row {
    /// How many bytes the value has, as it is looked for.
    pub length: u32,
    /// 16 bits of its last 8 bytes.
    pub last: u16,
    /// The slow hash of all of it.
    pub hash: [u8; 32],
}

/// A row in a test's words or a log says nothing of its value.
impl std::fmt::Debug for Row {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Row")
    }
}

impl Row {
    /// The row of `value`, less the space at both its ends. `None` for a
    /// value of fewer than `SECRET_CLEAN_MIN_BYTES` bytes: ordinary text
    /// would hold it.
    pub fn of(key: &CheckKey, value: &[u8]) -> Option<Self> {
        let value = Zeroizing::new(spaced(value.trim_ascii(), b' '));
        let last = value.last_chunk::<LAST>()?;
        Some(Self {
            length: u32::try_from(value.len()).ok()?,
            last: bits_of(&key.fast(), last),
            hash: key.slow_hash(&value),
        })
    }
}

/// What a look at a text found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Found {
    Nothing,
    /// The value of the row at this place in the rows given.
    Value(usize),
    /// The text needs more slow hashes than one gets. The row at this place
    /// took the most of them.
    TooMuch(usize),
}

/// The rows that a text is checked against.
pub struct Check<'a> {
    key: &'a CheckKey,
    fast: hmac::Key,
    rows: &'a [Row],
    /// The places of the rows, in the order of their 16 bits and then of
    /// their length.
    order: Vec<usize>,
    /// One bit for each value that 16 bits can have: whether a row has it.
    has: Vec<u64>,
    /// The length of the shortest value.
    shortest: usize,
}

impl<'a> Check<'a> {
    pub fn of(key: &'a CheckKey, rows: &'a [Row]) -> Self {
        let mut order: Vec<usize> = (0..rows.len()).collect();
        order.sort_by_key(|at| (rows[*at].last, rows[*at].length));
        let mut has = vec![0; 1 << 10];
        for row in rows {
            has[usize::from(row.last >> 6)] |= 1 << (row.last & 63);
        }
        let shortest = rows.iter().map(|row| row.length as usize).min();
        Self {
            key,
            fast: key.fast(),
            rows,
            order,
            has,
            shortest: shortest.unwrap_or(usize::MAX).max(LAST),
        }
    }

    /// Look in each of `texts`: all the text that one entry holds.
    pub fn look(&self, texts: &[&[u8]]) -> Found {
        self.looks(texts).0
    }

    /// What was found, and what it took.
    fn looks(&self, texts: &[&[u8]]) -> (Found, Took) {
        let mut look = Look {
            check: self,
            took: Took::default(),
            of_each: vec![0; self.rows.len()],
        };
        if !self.rows.is_empty() {
            for text in texts {
                if let ControlFlow::Break(found) = look.in_text(text) {
                    return (found, look.took);
                }
            }
        }
        (Found::Nothing, look.took)
    }
}

/// What a look took: a test bounds it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Took {
    fast: usize,
    slow: usize,
}

/// One look, at all the texts of an entry.
struct Look<'a> {
    check: &'a Check<'a>,
    took: Took,
    /// The slow hashes that were taken for each row.
    of_each: Vec<usize>,
}

type Goes = ControlFlow<Found>;

impl Look<'_> {
    fn in_text(&mut self, text: &[u8]) -> Goes {
        self.at_each_byte(text)?;
        self.in_runs(text)?;
        for run in text.split(|byte| !byte.is_ascii_graphic()) {
            if run.contains(&b'%') {
                self.at_each_byte(&from_url(run, b'+'))?;
            }
            // A form writes a space so, and a value can have one.
            if run.contains(&b'+') {
                self.at_each_byte(&from_url(run, b' '))?;
            }
        }
        for line in text.split(|byte| is_line_end(*byte)) {
            if line.contains(&b'\\') {
                let line = from_json(line);
                self.at_each_byte(&line)?;
                self.in_runs(&line)?;
            }
        }
        Goes::Continue(())
    }

    /// Look in what each run of base64 and of hex in `text` says.
    fn in_runs(&mut self, text: &[u8]) -> Goes {
        let text = spaced(text, b'\n');
        let shortest = self.check.shortest;
        // Four characters say three bytes, from any of four on.
        runs(&text, in_base64, (shortest * 4).div_ceil(3), |run| {
            (0..4).try_for_each(|from| self.at_each_byte(&from_base64(&run[from..])))
        })?;
        runs(&text, in_hex, shortest * 2, |run| {
            (0..2).try_for_each(|from| self.at_each_byte(&from_hex(&run[from..])))
        })
    }

    /// Whether a value ends at any byte of `text`, with each run of white
    /// space as one space.
    fn at_each_byte(&mut self, text: &[u8]) -> Goes {
        let text = spaced(text, b' ');
        for to in self.check.shortest..=text.len() {
            let bits = bits_of(&self.check.fast, &text[to - LAST..to]);
            self.took.fast += 1;
            if self.check.has[usize::from(bits >> 6)] >> (bits & 63) & 1 == 1 {
                self.slowly(&text[..to], bits)?;
            }
        }
        Goes::Continue(())
    }

    /// Whether `text` ends in a value whose row has `bits`. Rows of one
    /// length take one hash between them.
    fn slowly(&mut self, text: &[u8], bits: u16) -> Goes {
        let Check {
            key, rows, order, ..
        } = self.check;
        let from = order.partition_point(|at| rows[*at].last < bits);
        let mut hashed = None;
        for at in &order[from..] {
            let row = &rows[*at];
            let length = row.length as usize;
            if row.last != bits || length > text.len() {
                break;
            }
            let hash = match hashed {
                Some((of, hash)) if of == length => hash,
                _ => {
                    if self.took.slow == SECRET_CHECK_SLOW_MAX {
                        return Goes::Break(Found::TooMuch(self.took_the_most()));
                    }
                    self.took.slow += 1;
                    key.slow_hash(&text[text.len() - length..])
                }
            };
            hashed = Some((length, hash));
            self.of_each[*at] += 1;
            if hash == row.hash {
                return Goes::Break(Found::Value(*at));
            }
        }
        Goes::Continue(())
    }

    /// The row that the most slow hashes were taken for, and the first of
    /// several.
    fn took_the_most(&self) -> usize {
        let most = self.of_each.iter().max();
        let at = self.of_each.iter().position(|took| Some(took) == most);
        at.unwrap_or_default()
    }
}

fn is_line_end(byte: u8) -> bool {
    matches!(byte, b'\n' | b'\r')
}

/// `text` with one byte in the place of each run of white space: `line_end`
/// where the run has a line end in it, and a space where it has none.
///
/// **With a space for both, a value is the same bytes however its white space
/// was changed.** A value less the space at both its ends begins and ends with
/// a byte that is no space: so what this makes of a text that holds it holds
/// what this makes of the value.
fn spaced(text: &[u8], line_end: u8) -> Vec<u8> {
    let mut out = Vec::with_capacity(text.len());
    let mut rest = text;
    while let Some(byte) = rest.first() {
        let space = rest.iter().take_while(|b| b.is_ascii_whitespace()).count();
        let (this, after) = rest.split_at(space.max(1));
        out.push(match space {
            0 => *byte,
            _ if this.iter().any(|b| is_line_end(*b)) => line_end,
            _ => b' ',
        });
        rest = after;
    }
    out
}

/// Each run in `text` of the characters that `is_in` takes, of at least
/// `shortest` of them. A line end between two of them is passed over.
fn runs(
    text: &[u8],
    is_in: fn(u8) -> bool,
    shortest: usize,
    mut each: impl FnMut(&[u8]) -> Goes,
) -> Goes {
    let mut run = Vec::new();
    for byte in text {
        if is_in(*byte) {
            run.push(*byte);
        } else if *byte != b'\n' {
            if run.len() >= shortest {
                each(&run)?;
            }
            run.clear();
        }
    }
    match run.len() >= shortest {
        true => each(&run),
        false => Goes::Continue(()),
    }
}

/// The six bits that a character of base64 says, in either alphabet.
fn six_bits(character: u8) -> Option<u8> {
    Some(match character {
        b'A'..=b'Z' => character - b'A',
        b'a'..=b'z' => character - b'a' + 26,
        b'0'..=b'9' => character - b'0' + 52,
        b'+' | b'-' => 62,
        b'/' | b'_' => 63,
        _ => return None,
    })
}

fn in_base64(character: u8) -> bool {
    six_bits(character).is_some()
}

/// What `run` says, less the bits at its end that make no whole byte.
fn from_base64(run: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(run.len() * 3 / 4);
    let (mut held, mut bits) = (0u32, 0);
    for six in run.iter().filter_map(|character| six_bits(*character)) {
        held = held << 6 | u32::from(six);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((held >> bits) as u8);
        }
    }
    bytes
}

fn four_bits(digit: u8) -> Option<u8> {
    char::from(digit).to_digit(16).map(|bits| bits as u8)
}

fn in_hex(digit: u8) -> bool {
    digit.is_ascii_hexdigit()
}

fn from_hex(run: &[u8]) -> Vec<u8> {
    run.chunks(2).filter_map(byte_of).collect()
}

/// The byte that two digits of hex say.
fn byte_of(two: &[u8]) -> Option<u8> {
    match two {
        [high, low] => Some(four_bits(*high)? << 4 | four_bits(*low)?),
        _ => None,
    }
}

/// `run` with each `%` and two digits as the byte that they say, and each
/// `+` as `plus`.
fn from_url(run: &[u8], plus: u8) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(run.len());
    let mut at = 0;
    while at < run.len() {
        let said = match run[at] {
            b'%' => run.get(at + 1..at + 3).and_then(byte_of),
            _ => None,
        };
        match (said, run[at]) {
            (Some(byte), _) => bytes.push(byte),
            (None, b'+') => bytes.push(plus),
            (None, byte) => bytes.push(byte),
        }
        at += if said.is_some() { 3 } else { 1 };
    }
    bytes
}

/// `line` with each escape of a JSON string as what it says. What is none
/// stays as it is.
fn from_json(line: &[u8]) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(line.len());
    let mut rest = line;
    while let Some((byte, after)) = rest.split_first() {
        let short = match (byte, after.first()) {
            (b'\\', Some(b'n')) => Some(b'\n'),
            (b'\\', Some(b'r')) => Some(b'\r'),
            (b'\\', Some(b't')) => Some(b'\t'),
            (b'\\', Some(b'b')) => Some(8),
            (b'\\', Some(b'f')) => Some(12),
            (b'\\', Some(same @ (b'"' | b'\\' | b'/'))) => Some(*same),
            _ => None,
        };
        if let Some(short) = short {
            bytes.push(short);
            rest = &after[1..];
        } else if let Some((said, long)) = by_number(rest) {
            bytes.extend_from_slice(said.encode_utf8(&mut [0; 4]).as_bytes());
            rest = &rest[long..];
        } else {
            bytes.push(*byte);
            rest = after;
        }
    }
    bytes
}

/// The character that `\u` and four digits say at the start of `text`, or
/// two of them for one past the first 65,536, and how long that is.
fn by_number(text: &[u8]) -> Option<(char, usize)> {
    let unit = |from: usize| {
        let digits = text.get(from..from + 6)?.strip_prefix(b"\\u")?;
        let (high, low) = (byte_of(&digits[..2])?, byte_of(&digits[2..])?);
        Some(u16::from_be_bytes([high, low]))
    };
    let first = unit(0)?;
    if let Some(said) = char::from_u32(first.into()) {
        return Some((said, 6));
    }
    let both = [first, unit(6)?];
    let said = char::decode_utf16(both).next()?.ok()?;
    Some((said, 12))
}

#[cfg(test)]
mod tests;
