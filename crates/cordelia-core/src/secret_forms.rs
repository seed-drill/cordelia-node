//! A secret's value in each form that a program commonly writes it in
//! (decision 2026-12-22 (secrets), rules 5 and 7): what a run takes out of a
//! program's output, and what the leak check looks for in a text.
//!
//! The value itself, its base64 (standard and URL-safe, with and without
//! padding, and inside a longer text in each of the three alignments), its
//! hex, its URL encoding, what a JSON string writes for it, and each line of a
//! value of several lines. Nothing here knows who looks, or in what.
//!
//! **Base64 and hex are found over the line ends of a tool that wraps them**
//! ([`LineEnds`]): `base64` does so at 76 characters, `openssl base64` at 64
//! and `xxd -p` at 60. So they are where a JSON string has such a text.
//!
//! Each form is a copy of the value, so each is in memory that is taken once
//! and overwritten when it is dropped.

use std::collections::VecDeque;

use zeroize::Zeroizing;

use crate::protocol::{SECRET_CLEAN_LINE_MIN_BYTES, SECRET_CLEAN_MIN_BYTES};

/// The value `value` in each form that no tool wraps. **A value of fewer than
/// [`SECRET_CLEAN_MIN_BYTES`] has no form,** here and in [`wrapped`]: it would be
/// found in ordinary text, and one of a byte or two is nothing at all in the
/// base64 of a longer text.
pub fn plain(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    if value.len() < SECRET_CLEAN_MIN_BYTES {
        return Vec::new();
    }
    let mut forms = vec![Zeroizing::new(value.to_vec())];
    for plain in PLAIN_IN_A_URL {
        for digits in [UPPER, LOWER] {
            for space in [&b"%20"[..], b"+"] {
                forms.push(url_encoded(value, plain, digits, space));
            }
        }
    }
    // Text alone is in a JSON string, and a value is text.
    if let Ok(text) = std::str::from_utf8(value) {
        for escapes in 0..8 {
            for digits in [UPPER, LOWER] {
                let escapes = InJson {
                    slash: escapes & 1 != 0,
                    html: escapes & 2 != 0,
                    past_ascii: escapes & 4 != 0,
                    digits,
                };
                forms.push(escapes.of(text));
            }
        }
    }
    forms.extend(lines(value));
    forms
}

/// The base64 and the hex of `value`, which a tool may wrap. A value that is
/// too short has none, as in [`plain`].
pub fn wrapped(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    if value.len() < SECRET_CLEAN_MIN_BYTES {
        return Vec::new();
    }
    let mut forms = vec![hex(value, LOWER), hex(value, UPPER)];
    for alphabet in [STANDARD, URL_SAFE] {
        let whole = base64(value, alphabet);
        let mut padded = Zeroizing::new(Vec::with_capacity(whole.len() + 2));
        padded.extend_from_slice(&whole);
        padded.resize(whole.len().next_multiple_of(4), b'=');
        forms.push(padded);
        forms.push(whole);
        for before in 0..3 {
            forms.push(base64_within(value, alphabet, before));
        }
    }
    forms
}

/// Each line of a value of several lines, less the space around it: at least
/// [`SECRET_CLEAN_LINE_MIN_BYTES`] long, since a shorter one can be ordinary
/// text. All of them together are no longer than the value.
pub fn lines(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    if !value.contains(&b'\n') {
        return Vec::new();
    }
    value
        .split(|byte| *byte == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|line| line.len() >= SECRET_CLEAN_LINE_MIN_BYTES)
        .map(|line| Zeroizing::new(line.to_vec()))
        .collect()
}

/// What a program that writes JSON escapes in a string, beside what each has
/// to: `"`, `\` and the control characters.
struct InJson {
    /// `/` as `\/`: PHP.
    slash: bool,
    /// `<`, `>`, `&` and two line separators, for a page: Go.
    html: bool,
    /// All that is not ASCII: Python.
    past_ascii: bool,
    /// Java and .NET write an escape's digits in capitals.
    digits: &'static [u8; 16],
}

impl InJson {
    /// What a JSON string has between its quotes for `text`.
    fn of(&self, text: &str) -> Zeroizing<Vec<u8>> {
        // The longest escape is of a character of one byte.
        let mut json = Zeroizing::new(Vec::with_capacity(text.len() * 6));
        for c in text.chars() {
            let short = match c {
                '"' => Some(b'"'),
                '\\' => Some(b'\\'),
                '/' if self.slash => Some(b'/'),
                '\n' => Some(b'n'),
                '\r' => Some(b'r'),
                '\t' => Some(b't'),
                '\u{8}' => Some(b'b'),
                '\u{c}' => Some(b'f'),
                _ => None,
            };
            let by_number = c < ' '
                || self.html && matches!(c, '<' | '>' | '&' | '\u{2028}' | '\u{2029}')
                || self.past_ascii && !c.is_ascii();
            if let Some(short) = short {
                json.extend_from_slice(&[b'\\', short]);
            } else if by_number {
                for unit in c.encode_utf16(&mut [0; 2]) {
                    json.extend_from_slice(b"\\u");
                    for shift in [12, 8, 4, 0] {
                        json.push(self.digits[usize::from(*unit >> shift & 15)]);
                    }
                }
            } else {
                json.extend_from_slice(c.encode_utf8(&mut [0; 4]).as_bytes());
            }
        }
        json
    }
}

fn hex(value: &[u8], digits: &[u8; 16]) -> Zeroizing<Vec<u8>> {
    let mut hex = Zeroizing::new(Vec::with_capacity(value.len() * 2));
    for byte in value {
        hex.push(digits[usize::from(byte >> 4)]);
        hex.push(digits[usize::from(byte & 15)]);
    }
    hex
}

pub const LOWER: &[u8; 16] = b"0123456789abcdef";
pub const UPPER: &[u8; 16] = b"0123456789ABCDEF";

pub const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
pub const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// The base64 of `value`, without padding.
fn base64(value: &[u8], alphabet: &[u8; 64]) -> Zeroizing<Vec<u8>> {
    let mut text = Zeroizing::new(Vec::with_capacity(value.len().div_ceil(3) * 4));
    for three in value.chunks(3) {
        let byte = |at: usize| u32::from(three.get(at).copied().unwrap_or(0));
        let bits = byte(0) << 16 | byte(1) << 8 | byte(2);
        for at in 0..=three.len() {
            text.push(alphabet[(bits >> (18 - 6 * at)) as usize & 63]);
        }
    }
    text
}

/// The part of the base64 of a longer text that `value` alone decides,
/// where it stands in that text after `before` bytes, counted from the last
/// whole three: the commonest is `user:token` in a header. The character at
/// either end that a neighbour decides too is not in it: it says at most
/// four bits of the value.
fn base64_within(value: &[u8], alphabet: &[u8; 64], before: usize) -> Zeroizing<Vec<u8>> {
    let mut longer = Zeroizing::new(Vec::with_capacity(before + value.len()));
    longer.resize(before, 0);
    longer.extend_from_slice(value);
    let text = base64(&longer, alphabet);
    let from = (before * 8).div_ceil(6);
    let to = longer.len() * 8 / 6;
    Zeroizing::new(text[from..to].to_vec())
}

/// The marks that each of the common ways to encode for a URL leaves as they
/// are, beside letters and digits. Each byte that is not plain is written as
/// `%` and two digits of hex.
const PLAIN_IN_A_URL: [&[u8]; 8] = [
    // RFC 3986: curl, Go's queries, and most libraries.
    b"-._~",
    // Python's `quote`.
    b"-._~/",
    // JavaScript's `encodeURIComponent`.
    b"-._~!*'()",
    // JavaScript's `encodeURI`.
    b"-._~!*'();/?:@&=+$,#",
    // Go's paths.
    b"-._~$&+=:@",
    // A form in a browser, and Java.
    b"-._*",
    // PHP's `urlencode`.
    b"-._",
    // Every mark encoded.
    b"",
];

fn url_encoded(value: &[u8], plain: &[u8], digits: &[u8; 16], space: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut text = Zeroizing::new(Vec::with_capacity(value.len() * 3));
    for byte in value {
        if byte.is_ascii_alphanumeric() || plain.contains(byte) {
            text.push(*byte);
        } else if *byte == b' ' {
            text.extend_from_slice(space);
        } else {
            text.push(b'%');
            text.push(digits[usize::from(byte >> 4)]);
            text.push(digits[usize::from(byte & 15)]);
        }
    }
    text
}

/// The most bytes that are passed over before one character of a form: an
/// escaped `\r\n`, and the backslash of an escaped `/`.
pub const PASSED_OVER_MAX: usize = 5;

/// How the line ends that a tool put in its base64 or hex stand in a text.
/// A form is looked for in each of the two ways, apart: what is a line end in
/// the one is two characters in the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Written {
    /// As the tool wrote them: `\n`, `\r` or `\r\n`.
    AsTheyAre,
    /// As a JSON string writes them, each byte as a backslash and a letter.
    /// PHP writes `/` as `\/` there, so that is read as the character it is.
    /// JSON inside a JSON string, whose backslashes are escaped again, is not
    /// read so.
    InAJsonString,
}

/// What a byte of a text is to a form that is looked for over line ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Byte {
    /// The next character, to compare with the form's next.
    Taken,
    /// Part of a line end, or of an escape: the form stands where it stood.
    PassedOver,
    /// The next character, and nothing that the text ended in before it goes
    /// on: a backslash stood between that was no part of a line end.
    TakenApart,
}

/// How much of a line end the text ends in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LineEnd {
    None,
    /// `\r`, which `\n` can go on.
    HasReturn,
    Whole,
}

/// A text less the line ends that a tool put in its base64 or hex, taken a
/// byte at a time: what the forms that wrap are looked for in, and where what
/// is found there stands in the text itself.
///
/// One line end is passed over between two characters: `\n`, `\r` or `\r\n`.
/// A second after it is a blank line, which no tool writes in the middle, and
/// is read as any other character: so it ends whatever had begun, and a form
/// never stands in more than `1 + PASSED_OVER_MAX` times its own length.
pub struct LineEnds {
    written: Written,
    /// How many bytes were not passed over.
    taken: u64,
    /// The line end that the text ends in, as far as it was passed over.
    line_end: LineEnd,
    /// Whether the text ends in a backslash that begins an escape.
    backslash: bool,
    /// Where bytes were passed over: after how many that were taken, and how
    /// many in all by then. Those before the oldest that matters are gone.
    over: VecDeque<(u64, u64)>,
    /// How many were passed over before the first of `over`.
    over_before: u64,
}

impl LineEnds {
    pub fn of(written: Written) -> Self {
        Self {
            written,
            taken: 0,
            line_end: LineEnd::None,
            backslash: false,
            over: VecDeque::new(),
            over_before: 0,
        }
    }

    /// Whether the text ends in a line end that was passed over, and so in a
    /// line that a reader can wait for. An escaped one ends no line.
    pub fn ends_a_line(&self) -> bool {
        self.written == Written::AsTheyAre && self.line_end != LineEnd::None
    }

    /// How many bytes that were passed over are remembered: for a test that
    /// there is a bound.
    pub fn remembered(&self) -> usize {
        self.over.len()
    }

    /// What `byte`, the next of the text, is.
    pub fn takes(&mut self, byte: u8) -> Byte {
        let is = match self.written {
            Written::AsTheyAre => match self.goes_on(byte) {
                true => Byte::PassedOver,
                false => Byte::Taken,
            },
            Written::InAJsonString => self.of_an_escape(byte),
        };
        if is == Byte::PassedOver {
            let all = self.over.back().map_or(self.over_before, |(_, all)| *all);
            self.over.push_back((self.taken, all + 1));
        } else {
            self.line_end = LineEnd::None;
            self.taken += 1;
        }
        is
    }

    /// Whether `byte` begins a line end, or goes on with the one that the
    /// text ends in.
    fn goes_on(&mut self, byte: u8) -> bool {
        self.line_end = match (self.line_end, byte) {
            (LineEnd::None, b'\r') => LineEnd::HasReturn,
            (LineEnd::None | LineEnd::HasReturn, b'\n') => LineEnd::Whole,
            _ => return false,
        };
        true
    }

    fn of_an_escape(&mut self, byte: u8) -> Byte {
        if !self.backslash {
            self.backslash = byte == b'\\';
            return match self.backslash {
                true => Byte::PassedOver,
                false => Byte::Taken,
            };
        }
        self.backslash = false;
        let stands_for = match byte {
            b'n' => b'\n',
            b'r' => b'\r',
            b'/' => return Byte::Taken,
            _ => return Byte::TakenApart,
        };
        match self.goes_on(stands_for) {
            true => Byte::PassedOver,
            false => Byte::TakenApart,
        }
    }

    /// The place in all of the text of the first of the last `back` bytes that
    /// were taken.
    pub fn place_of(&self, back: usize) -> u64 {
        let taken = self.taken - back as u64;
        let before = self.over.partition_point(|(after, _)| *after <= taken);
        let over = match before {
            0 => self.over_before,
            n => self.over[n - 1].1,
        };
        taken + over
    }

    /// Forget where bytes were passed over before the last `most` taken.
    pub fn forgets(&mut self, most: usize) {
        while let Some((after, all)) = self.over.front()
            && after + (most as u64) < self.taken
        {
            self.over_before = *all;
            self.over.pop_front();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::base64::Engine;
    use ::base64::engine::general_purpose as engines;

    /// The encodings are those that other programs make: base64 as the crate
    /// of that name makes it, and the rest as it was seen of the program
    /// that each stands for.
    #[test]
    fn each_encoding_is_the_one_that_other_programs_make() {
        for long in 0..40u8 {
            let value: Vec<u8> = (0..long).map(|n| n.wrapping_mul(37) ^ 0xa5).collect();
            assert_eq!(
                base64(&value, STANDARD).as_slice(),
                engines::STANDARD_NO_PAD.encode(&value).as_bytes()
            );
            assert_eq!(
                base64(&value, URL_SAFE).as_slice(),
                engines::URL_SAFE_NO_PAD.encode(&value).as_bytes()
            );
            assert_eq!(
                hex(&value, b"0123456789abcdef").as_slice(),
                hex::encode(&value).as_bytes()
            );
        }
        let text = "a b/c+d=e&f~g*h(i)'j!k:l@m$n,o;p?q#r%s-t.u_v\u{e9}\n";
        let encoded = |plain: usize, space: &[u8]| {
            let upper = b"0123456789ABCDEF";
            let text = url_encoded(text.as_bytes(), PLAIN_IN_A_URL[plain], upper, space);
            String::from_utf8(text.to_vec()).unwrap()
        };
        for (plain, space, theirs) in [
            // `urllib.parse.quote(text, safe='')`, and the default.
            (
                0,
                "%20",
                "a%20b%2Fc%2Bd%3De%26f~g%2Ah%28i%29%27j%21k%3Al%40m%24n%2Co%3Bp%3Fq%23r%25s-t.u_v%C3%A9%0A",
            ),
            (
                1,
                "%20",
                "a%20b/c%2Bd%3De%26f~g%2Ah%28i%29%27j%21k%3Al%40m%24n%2Co%3Bp%3Fq%23r%25s-t.u_v%C3%A9%0A",
            ),
            // `encodeURIComponent(text)`, `encodeURI(text)`.
            (
                2,
                "%20",
                "a%20b%2Fc%2Bd%3De%26f~g*h(i)'j!k%3Al%40m%24n%2Co%3Bp%3Fq%23r%25s-t.u_v%C3%A9%0A",
            ),
            (
                3,
                "%20",
                "a%20b/c+d=e&f~g*h(i)'j!k:l@m$n,o;p?q#r%25s-t.u_v%C3%A9%0A",
            ),
            // `new URLSearchParams({a: text})`.
            (
                5,
                "+",
                "a+b%2Fc%2Bd%3De%26f%7Eg*h%28i%29%27j%21k%3Al%40m%24n%2Co%3Bp%3Fq%23r%25s-t.u_v%C3%A9%0A",
            ),
        ] {
            assert_eq!(encoded(plain, space.as_bytes()), theirs);
        }
    }

    /// What each function gives is what it says: base64 and hex, which wrap,
    /// apart from the forms that do not; and the lines of a value of several
    /// lines, from 16 bytes on.
    #[test]
    fn the_forms_that_wrap_are_apart_from_those_that_do_not() {
        let has = |forms: &[Zeroizing<Vec<u8>>], form: &[u8]| {
            forms.iter().any(|one| one.as_slice() == form)
        };
        let value = b"a line of the value /1\nshort\n  and another line of it\n";
        let (plain, wrapped) = (plain(value), wrapped(value));
        for form in [
            &value[..],
            b"a line of the value /1",
            b"and another line of it",
            b"a line of the value \\/1\\nshort\\n  and another line of it\\n",
            b"a+line+of+the+value+%2F1%0Ashort%0A++and+another+line+of+it%0A",
        ] {
            assert!(has(&plain, form), "{}", String::from_utf8_lossy(form));
            assert!(!has(&wrapped, form));
        }
        assert!(!has(&plain, b"short"));
        for form in [
            engines::STANDARD.encode(value),
            engines::URL_SAFE_NO_PAD.encode(value),
            hex::encode(value),
            hex::encode_upper(value),
        ] {
            assert!(has(&wrapped, form.as_bytes()), "{form}");
            assert!(!has(&plain, form.as_bytes()));
        }
        assert!(lines(b"one line that is long enough").is_empty());
    }

    /// A value that is too short to be looked for has no form at all, and no
    /// form is ever empty: an empty one would be found everywhere.
    #[test]
    fn a_short_value_has_no_form() {
        for long in 0..SECRET_CLEAN_MIN_BYTES {
            let value = vec![b'a'; long];
            assert!(plain(&value).is_empty() && wrapped(&value).is_empty());
        }
        let value = [b'a'; SECRET_CLEAN_MIN_BYTES];
        for forms in [plain(&value), wrapped(&value)] {
            assert!(!forms.is_empty());
            assert!(
                forms
                    .iter()
                    .all(|form| form.len() >= SECRET_CLEAN_MIN_BYTES)
            );
        }
    }

    /// What each byte of `text` is: `.` for one that is taken, `|` for one
    /// that is taken apart from what stood before it, and `_` for one that is
    /// passed over.
    fn read(written: Written, text: &str) -> String {
        let mut ends = LineEnds::of(written);
        text.bytes()
            .map(|byte| match ends.takes(byte) {
                Byte::Taken => '.',
                Byte::TakenApart => '|',
                Byte::PassedOver => '_',
            })
            .collect()
    }

    /// One line end is passed over between two characters, `\n`, `\r` or
    /// `\r\n`, and no second one straight after it.
    #[test]
    fn one_line_end_is_passed_over_between_two_characters() {
        for (text, is) in [
            ("ab\ncd", ".._.."),
            ("ab\r\ncd\re", "..__.._."),
            ("ab\n\ncd", ".._..."),
            ("ab\n\rc", ".._.."),
            ("ab\r\rc", ".._.."),
            ("ab\\ncd", "......"),
        ] {
            assert_eq!(read(Written::AsTheyAre, text), is, "{text:?}");
        }
    }

    /// **In a JSON string a line end is two characters or four, and is passed
    /// over as a real one is,** one between two characters. `\/` is `/`. Any
    /// other escape, a real line end and an escaped backslash are none.
    #[test]
    fn a_line_end_is_passed_over_as_a_json_string_writes_it() {
        for (text, is) in [
            (r"ab\ncd", "..__.."),
            (r"ab\r\ncd\re", "..____..__."),
            (r"ab\n\ncd", "..___|.."),
            (r"ab\n\rc", "..___|."),
            (r"ab\r\rc", "..___|."),
            (r"ab\/cd\n\/e", ".._...___.."),
            (r#"ab\"cd"#, ".._|.."),
            (r"ab\u000acd", ".._|......"),
            // JSON in a JSON string: the backslash is one itself.
            (r"ab\\ncd", ".._|..."),
            ("ab\ncd", "....."),
        ] {
            assert_eq!(read(Written::InAJsonString, text), is, "{text:?}");
        }
    }

    /// The place of what was taken is its place in the text, with all that
    /// was passed over, also once what is older was forgotten.
    #[test]
    fn places_stay_those_of_the_text() {
        for (written, text) in [
            (Written::AsTheyAre, "abc\ndef\r\nghi\njkl"),
            (Written::InAJsonString, r"abc\ndef\r\ng\/i\njkl\"),
        ] {
            for forget in [None, Some(4), Some(6)] {
                let mut ends = LineEnds::of(written);
                let mut taken = Vec::new();
                for (place, byte) in text.bytes().enumerate() {
                    if ends.takes(byte) != Byte::PassedOver {
                        taken.push(place as u64);
                    }
                    if let Some(most) = forget {
                        ends.forgets(most);
                    }
                    let most = forget.unwrap_or(taken.len()).min(taken.len());
                    for back in 1..=most {
                        let place_of = taken[taken.len() - back];
                        assert_eq!(ends.place_of(back), place_of, "{place} {back}");
                    }
                }
            }
        }
    }
}
