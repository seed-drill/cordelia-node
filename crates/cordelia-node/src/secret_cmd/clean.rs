//! The cleaning of a program's output (decision 2026-12-22 (secrets), rule
//! 5): each value that a run gave it, and each form of one, is taken out,
//! and a mark that names the secret is written in its place.
//!
//! **The forms** ([`Forms::of`]) are the value itself, its base64 (standard
//! and URL-safe, with and without padding, and inside a longer text in each
//! of the three alignments), its hex, its URL encoding, and what a JSON
//! string writes for it, each less one line end at the value's end. And a
//! value of several lines is looked for line by line too, as it is: so a
//! private key is found that a program indents, or prints one line of.
//!
//! A value that was changed in any other way is not found: cut, reversed, or
//! in another encoding. Nor is a line of it that is cut in two, or that is
//! in base64 or hex by itself, or that is shorter than 16 bytes.
//!
//! **The search** ([`Cleaner`]) goes through the output a byte at a time, and
//! knows for each form how much of it the output now ends in (the Knuth,
//! Morris and Pratt search). So it does not matter where one read ends and
//! the next begins. And what is held back at the end of a read is the
//! longest ending that could begin a form, and nothing more.
//!
//! **A byte that is in any form found is not written,** also where two of
//! them overlap: were the first alone taken out, the rest of the second
//! would be left to read.

use std::sync::Arc;

use cordelia_core::protocol::SECRET_CLEAN_LINE_MIN_BYTES;
use cordelia_core::secrets::SecretName;
use zeroize::{Zeroize, Zeroizing};

use super::answer::SecretValue;

/// One form of one secret's value.
struct Form {
    /// Whose it is: its place in [`Forms::marks`].
    of: usize,
    bytes: Zeroizing<Vec<u8>>,
    /// For each length of a beginning of `bytes`, less one, the longest
    /// shorter beginning that it ends in. It says something of the value, so
    /// it is overwritten too.
    back: Zeroizing<Vec<u32>>,
}

impl Form {
    fn of(of: usize, bytes: Zeroizing<Vec<u8>>) -> Self {
        let mut back = Zeroizing::new(vec![0u32; bytes.len()]);
        let mut long = 0;
        for at in 1..bytes.len() {
            while long > 0 && bytes[long] != bytes[at] {
                long = back[long - 1] as usize;
            }
            if bytes[long] == bytes[at] {
                long += 1;
            }
            back[at] = long as u32;
        }
        Self { of, bytes, back }
    }

    /// How much of this form the output ends in after `byte`, where it ended
    /// in `long` bytes of it before, and not in all of it.
    fn after(&self, mut long: usize, byte: u8) -> usize {
        while long > 0 && self.bytes[long] != byte {
            long = self.back[long - 1] as usize;
        }
        long + usize::from(self.bytes[long] == byte)
    }
}

/// Every form of the values that a run gives its program. Overwritten when
/// the last that uses it is dropped.
pub struct Forms {
    forms: Vec<Form>,
    /// The forms that begin with each byte.
    begin: Vec<Vec<usize>>,
    /// What is written in the place of each secret.
    marks: Vec<Vec<u8>>,
    longest: usize,
}

impl Forms {
    /// The forms of `values`. A value that is too short to be looked for
    /// has none ([`SecretValue::is_short`]).
    pub fn of(values: &[(&SecretName, &SecretValue)]) -> Self {
        let mut all = Self {
            forms: Vec::new(),
            begin: vec![Vec::new(); 256],
            marks: Vec::new(),
            longest: 0,
        };
        for (name, value) in values {
            let of = all.marks.len();
            all.marks.push(format!("[secret {name}]").into_bytes());
            if value.is_short() {
                continue;
            }
            let mut forms = forms_of(value.less_a_line_end());
            // Many are the same: a value of letters and digits is its own
            // URL encoding.
            forms.sort_by(|one, other| one.as_slice().cmp(other));
            forms.dedup();
            for bytes in forms {
                all.longest = all.longest.max(bytes.len());
                all.begin[usize::from(bytes[0])].push(all.forms.len());
                all.forms.push(Form::of(of, bytes));
            }
        }
        all
    }
}

/// The value `value` in each form that is looked for.
fn forms_of(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
    let mut forms = vec![
        Zeroizing::new(value.to_vec()),
        hex(value, LOWER),
        hex(value, UPPER),
    ];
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
    forms.extend(lines_of(value));
    forms
}

/// Each line of a value of several lines, less the space around it: at least
/// [`SECRET_CLEAN_LINE_MIN_BYTES`] long, since a shorter one can be ordinary
/// text. All of them together are no longer than the value.
fn lines_of(value: &[u8]) -> Vec<Zeroizing<Vec<u8>>> {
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

const LOWER: &[u8; 16] = b"0123456789abcdef";
const UPPER: &[u8; 16] = b"0123456789ABCDEF";

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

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

/// One form that was found in the output, by its places in all of it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    from: u64,
    to: u64,
    /// Whose it is.
    of: usize,
}

/// One output of a program, as it is cleaned.
pub struct Cleaner {
    forms: Arc<Forms>,
    /// The forms that the output ends in some of now.
    begun: Vec<usize>,
    /// How much of each form it ends in, for every form.
    long: Vec<usize>,
    /// What has been read and not yet written: the memory is taken once, so
    /// that it leaves no copy where it was as it grows.
    waits: Zeroizing<Vec<u8>>,
    /// The place of the first byte of `waits` in all of the output.
    at: u64,
    /// What was found, and not all of it passed yet.
    found: Vec<Found>,
    /// Up to where a mark has been written for what was found, and for
    /// which secrets.
    marked_to: u64,
    marked: Vec<usize>,
}

/// The most that is taken in at once.
pub const READ: usize = 64 * 1024;

impl Cleaner {
    pub fn of(forms: Arc<Forms>) -> Self {
        let most = forms.longest + READ;
        let long = vec![0; forms.forms.len()];
        Self {
            forms,
            begun: Vec::new(),
            long,
            waits: Zeroizing::new(Vec::with_capacity(most)),
            at: 0,
            found: Vec::new(),
            marked_to: 0,
            marked: Vec::new(),
        }
    }

    /// Take in what was read, and put what can be written now at the end of
    /// `out`: all but the longest ending that could begin a form.
    pub fn takes(&mut self, read: &[u8], out: &mut Vec<u8>) {
        for read in read.chunks(READ) {
            let mut place = self.at + self.waits.len() as u64;
            self.waits.extend_from_slice(read);
            for byte in read {
                place += 1;
                self.takes_one(*byte, place);
            }
            let begun = self.begun.iter().map(|form| self.long[*form]).max();
            self.writes(self.waits.len() - begun.unwrap_or(0), out);
        }
    }

    /// The output has ended: put what was held back at the end of `out`.
    pub fn ends(&mut self, out: &mut Vec<u8>) {
        for form in self.begun.drain(..) {
            self.long[form] = 0;
        }
        self.writes(self.waits.len(), out);
    }

    /// One byte more, the last before `place`.
    fn takes_one(&mut self, byte: u8, place: u64) {
        let forms = &self.forms;
        // First those that had begun, and then those that begin here.
        let had = self.begun.len();
        for form in &forms.begin[usize::from(byte)] {
            if self.long[*form] == 0 {
                self.begun.push(*form);
            }
        }
        let mut go_on = 0;
        for at in 0..self.begun.len() {
            let which = self.begun[at];
            let form = &forms.forms[which];
            let mut long = match at < had {
                true => form.after(self.long[which], byte),
                false => 1,
            };
            if long == form.bytes.len() {
                self.found.push(Found {
                    from: place - long as u64,
                    to: place,
                    of: form.of,
                });
                // What it ends in could begin the form again.
                long = form.back[long - 1] as usize;
            }
            self.long[which] = long;
            if long > 0 {
                self.begun[go_on] = which;
                go_on += 1;
            }
        }
        self.begun.truncate(go_on);
    }

    /// Write the first `settled` bytes of what waits, less what was found in
    /// them: no form that is still to be found can begin there.
    fn writes(&mut self, settled: usize, out: &mut Vec<u8>) {
        let end = self.at + settled as u64;
        // Up to where all is written, or left out.
        let mut done = self.at.max(self.marked_to);
        self.found.sort_unstable();
        let passed = self.found.partition_point(|found| found.from < end);
        for found in self.found.drain(..passed) {
            if found.from >= self.marked_to {
                // Apart from what was found before it: a mark of its own.
                self.marked.clear();
                let plain = (done - self.at) as usize..(found.from - self.at) as usize;
                out.extend_from_slice(&self.waits[plain]);
            }
            if !self.marked.contains(&found.of) {
                self.marked.push(found.of);
                out.extend_from_slice(&self.forms.marks[found.of]);
            }
            self.marked_to = self.marked_to.max(found.to);
            done = self.marked_to;
        }
        if done < end {
            let plain = (done - self.at) as usize..settled;
            out.extend_from_slice(&self.waits[plain]);
        }
        // What is written goes from what waits, and is overwritten there.
        let left = self.waits.len() - settled;
        self.waits.copy_within(settled.., 0);
        self.waits[left..].zeroize();
        self.waits.truncate(left);
        self.at = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ::base64::Engine;
    use ::base64::engine::general_purpose as engines;

    fn forms(values: &[(&str, &[u8])]) -> Arc<Forms> {
        let values: Vec<(SecretName, SecretValue)> = values
            .iter()
            .map(|(name, value)| (SecretName::of(name).unwrap(), SecretValue::invented(value)))
            .collect();
        let values: Vec<(&SecretName, &SecretValue)> = values.iter().map(|(n, v)| (n, v)).collect();
        Arc::new(Forms::of(&values))
    }

    /// `text` as it is cleaned, read in the pieces that `pieces` gives.
    fn cleaned<'a>(forms: &Arc<Forms>, pieces: impl IntoIterator<Item = &'a [u8]>) -> Vec<u8> {
        let mut cleaner = Cleaner::of(Arc::clone(forms));
        let mut out = Vec::new();
        for piece in pieces {
            cleaner.takes(piece, &mut out);
        }
        cleaner.ends(&mut out);
        out
    }

    fn once(forms: &Arc<Forms>, text: &[u8]) -> String {
        String::from_utf8_lossy(&cleaned(forms, [text])).into_owned()
    }

    /// What the cleaning is to write, worked out the long way: every place
    /// of every form is looked at, and each byte that is in none is written.
    fn worked_out(forms: &Forms, text: &[u8]) -> Vec<u8> {
        let mut found: Vec<(usize, usize, usize)> = Vec::new();
        for form in &forms.forms {
            for from in 0..text.len() {
                if text[from..].starts_with(&form.bytes) {
                    found.push((from, from + form.bytes.len(), form.of));
                }
            }
        }
        found.sort_unstable();
        let mut out = Vec::new();
        let (mut covered_to, mut marked) = (0, Vec::new());
        let mut found = found.into_iter().peekable();
        for at in 0..=text.len() {
            while let Some((from, to, of)) = found.next_if(|(from, _, _)| *from == at) {
                if from >= covered_to {
                    marked.clear();
                }
                if !marked.contains(&of) {
                    marked.push(of);
                    out.extend_from_slice(&forms.marks[of]);
                }
                covered_to = covered_to.max(to);
            }
            if at >= covered_to && at < text.len() {
                out.push(text[at]);
            }
        }
        out
    }

    /// The longest ending of `text` that begins a form and is not all of it.
    fn could_begin(forms: &Forms, text: &[u8]) -> usize {
        (0..=text.len())
            .find(|from| {
                let ending = &text[*from..];
                ending.is_empty()
                    || forms.forms.iter().any(|form| {
                        form.bytes.len() > ending.len() && form.bytes.starts_with(ending)
                    })
            })
            .map_or(0, |from| text.len() - from)
    }

    /// Numbers that look random, and are the same for one seed (xorshift).
    struct Numbers(u64);

    impl Numbers {
        fn below(&mut self, most: usize) -> usize {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            (self.0 >> 8) as usize % most
        }
    }

    const VALUE: &[u8] = b"inv/ented+value~0001=";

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

    /// Each form of a value is taken out, and its secret named in its place:
    /// the value, its base64, hex and URL encoding, whatever stands around
    /// it (S2).
    #[test]
    fn each_form_of_a_value_is_taken_out_and_its_secret_named() {
        let forms = forms(&[("github", VALUE)]);
        let mark = "[secret github]";
        let text = |bytes: &[u8]| String::from_utf8(bytes.to_vec()).unwrap();
        let mut all = vec![
            text(VALUE),
            hex::encode(VALUE),
            hex::encode_upper(VALUE),
            engines::STANDARD.encode(VALUE),
            engines::STANDARD_NO_PAD.encode(VALUE),
            engines::URL_SAFE.encode(VALUE),
            engines::URL_SAFE_NO_PAD.encode(VALUE),
            // curl, Python, JavaScript twice, Go's path, a form, PHP.
            "inv%2Fented%2Bvalue~0001%3D".into(),
            "inv%2fented%2bvalue~0001%3d".into(),
            "inv/ented%2Bvalue~0001%3D".into(),
            "inv%2Fented+value~0001=".into(),
            "inv%2Fented%2Bvalue%7E0001%3D".into(),
        ];
        all.sort();
        for form in &all {
            for (before, after) in [("", ""), ("token=", "\n"), ("100%", "%41"), ("i", "in")] {
                assert_eq!(
                    once(&forms, format!("{before}{form}{after}").as_bytes()),
                    format!("{before}{mark}{after}"),
                    "{form}"
                );
            }
            // Twice, one straight after the other.
            assert_eq!(
                once(&forms, format!("{form} {form}").as_bytes()),
                format!("{mark} {mark}")
            );
        }
        assert_eq!(
            once(&forms, &[VALUE, VALUE].concat()),
            format!("{mark}{mark}")
        );
        // What is no form is written as it is.
        for plain in [
            "inv/ented",
            "=1000~eulav+detne/vni",
            "INV/ENTED+VALUE~0001=",
        ] {
            assert_eq!(once(&forms, plain.as_bytes()), plain);
        }
    }

    /// A value is found as a JSON string writes it, by each of the programs
    /// that write one differently: with `\/`, with what a page must not have
    /// escaped, with all that is not ASCII escaped, and with the digits of an
    /// escape in either case (rule 5).
    #[test]
    fn a_value_is_found_as_a_json_string_writes_it() {
        let value =
            "line one of it\nof <it> & \"more\"\t/\\ \u{1}\u{1b} caf\u{e9} \u{1f600}\u{2028}";
        let forms = forms(&[("key", value.as_bytes())]);
        let mark = "[secret key]";
        let serde = serde_json::to_string(value).unwrap();
        let theirs = [
            serde.as_str(),
            // Go: `json.Marshal`.
            r#""line one of it\nof \u003cit\u003e \u0026 \"more\"\t/\\ \u0001\u001b café 😀\u2028""#,
            // Python: `json.dumps`.
            r#""line one of it\nof <it> & \"more\"\t/\\ \u0001\u001b caf\u00e9 \ud83d\ude00\u2028""#,
            // PHP: `json_encode`.
            r#""line one of it\nof <it> & \"more\"\t\/\\ \u0001\u001b caf\u00e9 \ud83d\ude00\u2028""#,
            // Java's Jackson, told to write ASCII alone.
            r#""line one of it\nof <it> & \"more\"\t/\\ \u0001\u001B caf\u00E9 \uD83D\uDE00\u2028""#,
        ];
        for json in theirs {
            let read: String = serde_json::from_str(json).unwrap();
            assert_eq!(read, value, "{json}");
            assert_eq!(
                once(&forms, json.as_bytes()),
                format!("\"{mark}\""),
                "{json}"
            );
            let within = format!("{{\"key\":{json},\"n\":1}}");
            assert_eq!(
                once(&forms, within.as_bytes()),
                format!("{{\"key\":\"{mark}\",\"n\":1}}")
            );
        }
        // Every control character, and a value with none of any of it: its
        // JSON is itself.
        for byte in 0u8..0x20 {
            let value = format!("a value{}and more", char::from(byte));
            let json = serde_json::to_string(&value).unwrap();
            let forms = self::forms(&[("key", value.as_bytes())]);
            assert_eq!(
                once(&forms, json.as_bytes()),
                format!("\"{mark}\""),
                "{byte}"
            );
        }
        assert_eq!(
            super::forms_of(b"abcdefgh12").len(),
            super::forms_of(b"abcdefgh34").len()
        );
    }

    /// **A value of several lines is looked for line by line,** each line of
    /// 16 bytes or more: a key that is indented, that has other line ends,
    /// or one line of it is found (rule 5). What is stated as not found is
    /// not: a line cut in two, one in base64 by itself, and a shorter one.
    #[test]
    fn a_value_of_several_lines_is_found_line_by_line() {
        let key = "-----BEGIN INVENTED KEY-----\nSW52ZW50ZWQgbGluZSBvbmUgb2YgaXQ\n  \
                   indented: line two of it\nfifteen-bytes-x\nsixteen-bytes-xx\n-----END \
                   INVENTED KEY-----\n";
        let forms = forms(&[("deploy", key.as_bytes())]);
        let mark = "[secret deploy]";
        assert_eq!(once(&forms, key.as_bytes()), format!("{mark}\n"));
        let each = format!("{mark}\n{mark}\n  {mark}\nfifteen-bytes-x\n{mark}\n{mark}\n");
        // One line at a time, indented, and with other line ends.
        let indent = |text: &str, by: &str| -> String {
            text.lines().map(|line| format!("{by}{line}\n")).collect()
        };
        assert_eq!(
            once(&forms, indent(key, "\t| ").as_bytes()),
            indent(&each, "\t| ")
        );
        let crlf = key.replace('\n', "\r\n");
        assert_eq!(once(&forms, crlf.as_bytes()), each.replace('\n', "\r\n"));
        assert_eq!(
            once(&forms, b"found SW52ZW50ZWQgbGluZSBvbmUgb2YgaXQ in it"),
            format!("found {mark} in it")
        );
        // Less the space before it, in a text that indents it otherwise.
        assert_eq!(once(&forms, b"indented: line two of it"), mark);
        let base64 = engines::STANDARD.encode("SW52ZW50ZWQgbGluZSBvbmUgb2YgaXQ");
        for not_found in [
            "SW52ZW50ZWQgbGluZSBv\nbmUgb2YgaXQ",
            "fifteen-bytes-x",
            &base64,
        ] {
            assert_eq!(once(&forms, not_found.as_bytes()), not_found);
        }
        // A value of one line has no line but itself.
        assert!(lines_of(b"one line that is long enough").is_empty());
        assert_eq!(SECRET_CLEAN_LINE_MIN_BYTES, 16);
    }

    /// **A value inside a longer text is found in the base64 of all of it,**
    /// in each of the three alignments (S2): `user:token` in a header is the
    /// commonest. What is left on either side of the mark is what stood
    /// there, and at most one character that the value decides a part of.
    #[test]
    fn a_value_inside_a_longer_text_is_found_in_its_base64() {
        let mark = "[secret github]";
        for value in [
            VALUE,
            b"12345678",
            b"123456789",
            b"1234567890",
            &[0xffu8; 11][..],
        ] {
            let forms = forms(&[("github", value)]);
            for (before, after) in (0..7).flat_map(|b| (0..7).map(move |a| (b, a))) {
                let text = [&vec![b'u'; before], value, &vec![b'Z'; after]].concat();
                for encoded in [
                    engines::STANDARD.encode(&text),
                    engines::STANDARD_NO_PAD.encode(&text),
                    engines::URL_SAFE.encode(&text),
                    engines::URL_SAFE_NO_PAD.encode(&text),
                ] {
                    let written = once(&forms, encoded.as_bytes());
                    let (left, right) = written
                        .split_once(mark)
                        .unwrap_or_else(|| panic!("{before} {after}: {written}"));
                    assert!(!right.contains(mark), "{written}");
                    assert!(encoded.starts_with(left) && encoded.ends_with(right));
                    // The characters that the value alone decides are gone.
                    let from = (before * 8).div_ceil(6);
                    let to = (before + value.len()) * 8 / 6;
                    assert!(left.len() <= from, "{before} {after}: {written}");
                    assert!(
                        encoded.len() - right.len() >= to,
                        "{before} {after}: {written}"
                    );
                }
            }
        }
        let forms = forms(&[("github", b"invented-value-0001")]);
        let header = format!(
            "Authorization: Basic {}",
            engines::STANDARD.encode("user:invented-value-0001")
        );
        // `dXNlcjp` is `user:`, and two bits of the value.
        assert_eq!(
            once(&forms, header.as_bytes()),
            format!("Authorization: Basic dXNlcjp{mark}")
        );
    }

    /// **A form that is split between reads is found, wherever it is split**
    /// (S2): at every byte, in every two places, and a byte at a time.
    #[test]
    fn a_form_is_found_wherever_the_reads_split_it() {
        let forms = forms(&[("github", VALUE), ("db", b"another-value\n")]);
        for form in &forms.forms {
            let text = [b"before ", form.bytes.as_slice(), b" after"].concat();
            let whole = cleaned(&forms, [&text[..]]);
            assert_eq!(whole, worked_out(&forms, &text));
            assert!(String::from_utf8_lossy(&whole).contains("[secret "));
            for at in 0..=text.len() {
                assert_eq!(cleaned(&forms, [&text[..at], &text[at..]]), whole, "{at}");
            }
            assert_eq!(cleaned(&forms, text.chunks(1)), whole);
        }
        let text = [b"a ", VALUE, b" b"].concat();
        let whole = cleaned(&forms, [&text[..]]);
        for one in 0..=text.len() {
            for two in one..=text.len() {
                let pieces = [&text[..one], &text[one..two], &text[two..]];
                assert_eq!(cleaned(&forms, pieces), whole, "{one} {two}");
            }
        }
    }

    /// Texts at random, made of parts of the forms so that they begin, break
    /// off, overlap and repeat, read in pieces at random: what is written is
    /// what the long way works out. **And at the end of each read what is
    /// held back is the longest ending that could begin a form, and nothing
    /// more** (rule 5).
    #[test]
    fn whatever_is_read_the_cleaning_is_what_the_long_way_works_out() {
        let sets: [&[(&str, &[u8])]; 6] = [
            &[("github", VALUE)],
            // Ones that overlap themselves and each other.
            &[
                ("one", b"abababab"),
                ("two", b"babababa"),
                ("three", b"abababababc"),
            ],
            &[("inner", b"password"), ("outer", b"my password is long")],
            &[("same", b"twice-the-same"), ("other", b"twice-the-same\n")],
            &[
                ("zeros", b"00000000"),
                ("hex", b"0a0a0a0a0a"),
                ("pct", b"%25%2525%"),
            ],
            &[(
                "lines",
                b"aaaaaaaaaaaaaaaaab\n aaaaaaaaaaaaaaaaaa\r\nab/\"aaaaaaaaaaaaaa\n",
            )],
        ];
        let mut numbers = Numbers(0x2026_1224);
        for set in sets {
            let forms = forms(set);
            for round in 0..1_500 {
                let mut text = Vec::new();
                for _ in 0..numbers.below(6) {
                    let form = &forms.forms[numbers.below(forms.forms.len())].bytes;
                    match numbers.below(5) {
                        0 => text.extend_from_slice(form),
                        1 => text.extend_from_slice(&form[..numbers.below(form.len())]),
                        2 => text.extend_from_slice(&form[numbers.below(form.len())..]),
                        3 => text.push(b"ab0%2 pA="[numbers.below(9)]),
                        _ => text.push(numbers.below(256) as u8),
                    }
                }
                let mut cleaner = Cleaner::of(Arc::clone(&forms));
                let mut out = Vec::new();
                let mut read = 0;
                while read < text.len() {
                    let next = (read + 1 + numbers.below(12)).min(text.len());
                    cleaner.takes(&text[read..next], &mut out);
                    read = next;
                    let held = could_begin(&forms, &text[..read]);
                    assert_eq!(
                        cleaner.waits.as_slice(),
                        &text[read - held..read],
                        "{round}"
                    );
                }
                cleaner.ends(&mut out);
                assert!(cleaner.waits.is_empty());
                assert_eq!(
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&worked_out(&forms, &text)),
                    "{round}: {}",
                    String::from_utf8_lossy(&text)
                );
            }
        }
    }

    /// Where two forms overlap, no byte of either is written, and each is
    /// named: the end of the longer is not left to read.
    #[test]
    fn no_byte_of_a_form_is_left_where_two_overlap() {
        let forms = forms(&[("inner", b"password"), ("outer", b"my password is long")]);
        assert_eq!(
            once(&forms, b"so my password is long, yes"),
            "so [secret outer][secret inner], yes"
        );
        assert_eq!(
            once(&forms, b"my password is short"),
            "my [secret inner] is short"
        );
        let forms = self::forms(&[("one", b"abcdefgh1234"), ("two", b"1234ijklmnop")]);
        assert_eq!(
            once(&forms, b"<abcdefgh1234ijklmnop>"),
            "<[secret one][secret two]>"
        );
        // A value over itself.
        let forms = self::forms(&[("one", b"abab-abab")]);
        assert_eq!(once(&forms, b"<abab-abab-abab>"), "<[secret one]>");
    }

    /// A value of fewer than 8 bytes is not looked for, without its line
    /// end: it would hide ordinary output (rule 5). A line end at a value's
    /// end is left where it is.
    #[test]
    fn a_short_value_is_not_looked_for() {
        let forms = forms(&[
            ("pin", b"1234567"),
            ("line", b"abcdefg\n"),
            ("db", b"12345678\n"),
        ]);
        assert_eq!(
            once(&forms, b"1234567 abcdefg\n12345678\n12345678"),
            "1234567 abcdefg\n[secret db]\n[secret db]"
        );
        assert!(forms.forms.iter().all(|form| form.bytes.len() >= 8));
        let none = self::forms(&[("pin", b"1234567")]);
        let mut cleaner = Cleaner::of(none);
        let mut out = Vec::new();
        cleaner.takes(b"1234567", &mut out);
        assert_eq!(out, b"1234567", "nothing is held back");
    }

    /// The longest value is taken, with its forms, and is found over many
    /// reads; and what waits never moves in memory.
    #[test]
    fn the_longest_value_is_found_over_many_reads() {
        let mut numbers = Numbers(7);
        let value: Vec<u8> = (0..65_536)
            .map(|_| b"abcXYZ019+/=\n -"[numbers.below(15)])
            .chain(*b"x")
            .skip(1)
            .collect();
        let forms = forms(&[("kube", &value)]);
        let bytes: usize = forms.forms.iter().map(|form| form.bytes.len()).sum();
        // What `parameter-rationale.md` says of the memory it takes.
        assert!(bytes * 5 < 250 * value.len(), "{}", bytes * 5 / value.len());
        for form in [value.clone(), engines::STANDARD.encode(&value).into_bytes()] {
            let text = [b"a", &form[..], b"b"].concat();
            let mut cleaner = Cleaner::of(Arc::clone(&forms));
            let was = cleaner.waits.as_ptr();
            let mut out = Vec::new();
            for piece in text.chunks(4_000) {
                cleaner.takes(piece, &mut out);
            }
            cleaner.takes(&vec![b'.'; READ * 2 + 1], &mut out);
            assert_eq!(cleaner.waits.as_ptr(), was);
            assert!(out.starts_with(b"a[secret kube]b..."));
            assert_eq!(out.len(), "a[secret kube]b".len() + READ * 2 + 1);
        }
    }

    /// The longest value with the most lines that are looked for, all of
    /// which begin alike, is cleaned as any other: the lines take no more
    /// memory together than the value, so their number has no bound of its
    /// own. An output that has none of it passes in reasonable time.
    #[test]
    fn a_value_of_many_lines_is_looked_for_whole() {
        let value: String = (0..3_855).map(|n| format!("export A{n:07}=\n")).collect();
        assert!(value.len() <= 65_536, "{}", value.len());
        let lines = lines_of(value.trim_end().as_bytes());
        assert_eq!(lines.len(), 3_855);
        assert!(lines.iter().map(|line| line.len()).sum::<usize>() < value.len());
        let forms = forms(&[("env", value.as_bytes())]);
        let mark = "[secret env]";
        assert_eq!(once(&forms, value.as_bytes()), format!("{mark}\n"));
        assert_eq!(once(&forms, b"> export A0003854=\n"), format!("> {mark}\n"));
        let ordinary = "every even line here ends in e\n".repeat(3_000);
        let began = std::time::Instant::now();
        assert_eq!(once(&forms, ordinary.as_bytes()), ordinary);
        let took = began.elapsed();
        assert!(took < std::time::Duration::from_secs(20), "{took:?}");
        eprintln!("{} bytes took {took:?}", ordinary.len());
    }
}
