//! The cleaning of a program's output (decision 2026-12-22 (secrets), rule
//! 5): each value that a run gave it, and each form of one, is taken out,
//! and a mark that names the secret is written in its place.
//!
//! **The forms** ([`Forms::of`]) are the value itself, its base64 (standard
//! and URL-safe, with and without padding, and inside a longer text in each
//! of the three alignments), its hex, its URL encoding, and what a JSON
//! string writes for it, each less the space at both ends of the value. And
//! a value of several lines is looked for line by line too, as it is: so a
//! private key is found that a program indents, or prints one line of.
//!
//! **Base64 and hex are found over the line ends of a tool that wraps them**
//! ([`LineEnds`]): `base64` does so at 76 characters, `openssl base64` at 64
//! and `xxd -p` at 60. So they are inside a JSON string, which writes a line
//! end as an escape.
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

use cordelia_core::protocol::SECRET_CLEAN_WRAP_HELD_MIN_BYTES;
use cordelia_core::secret_forms::{Byte, LineEnds, PASSED_OVER_MAX, Written, plain, wrapped};
use cordelia_core::secrets::SecretName;
use zeroize::{Zeroize, Zeroizing};

use super::answer::SecretValue;

/// One form of one secret's value.
struct Form {
    /// Whose it is: its place in [`Forms::marks`].
    of: usize,
    /// Whether it is base64 or hex, which a tool wraps: then it is looked
    /// for over line ends, in each of [`WAYS`]. None has a line end or a
    /// backslash of its own.
    wraps: bool,
    bytes: Zeroizing<Vec<u8>>,
    /// For each length of a beginning of `bytes`, less one, the longest
    /// shorter beginning that it ends in. It says something of the value, so
    /// it is overwritten too.
    back: Zeroizing<Vec<u32>>,
}

/// The ways that a form which wraps is looked for. One that does not is
/// looked for in the first alone, and passes nothing over.
const WAYS: [Written; 2] = [Written::AsTheyAre, Written::InAJsonString];

impl Form {
    fn of(of: usize, wraps: bool, bytes: Zeroizing<Vec<u8>>) -> Self {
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
        Self {
            of,
            wraps,
            bytes,
            back,
        }
    }

    /// How many of [`WAYS`] it is looked for in, from the first on.
    fn ways(&self) -> usize {
        if self.wraps { WAYS.len() } else { 1 }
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
    /// The most of the output that a form can stand in, line ends and all.
    longest: usize,
}

impl Forms {
    /// The forms of `values`. A value that is too short to be looked for has
    /// none ([`plain`]).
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
            let value = value.less_the_space_around();
            for (wraps, mut forms) in [(false, plain(value)), (true, wrapped(value))] {
                // Many are the same: a value of letters and digits is its
                // own URL encoding.
                forms.sort_by(|one, other| one.as_slice().cmp(other));
                forms.dedup();
                for bytes in forms {
                    let over = if wraps {
                        PASSED_OVER_MAX * bytes.len()
                    } else {
                        0
                    };
                    all.longest = all.longest.max(bytes.len() + over);
                    all.begin[usize::from(bytes[0])].push(all.forms.len());
                    all.forms.push(Form::of(of, wraps, bytes));
                }
            }
        }
        all
    }
}

/// A stretch of the output that is all forms of one secret, by its places in
/// all of the output.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
struct Found {
    from: u64,
    /// Whose it is.
    of: usize,
    to: u64,
}

/// A form that the output ends in some of.
#[derive(Clone, Copy)]
struct Begun {
    form: usize,
    /// Which of [`WAYS`] it is read in.
    way: usize,
    /// How much of it.
    long: usize,
}

/// One output of a program, as it is cleaned.
pub struct Cleaner {
    forms: Arc<Forms>,
    /// The forms that the output ends in some of now, and for every form
    /// whether it is one of them, in each way.
    begun: Vec<Begun>,
    is_begun: Vec<[bool; WAYS.len()]>,
    line_ends: [LineEnds; WAYS.len()],
    /// What has been read and not yet written is the first `waiting` bytes of
    /// this; the rest is zeros. The memory is taken once, so that it leaves
    /// no copy where it was as it grows.
    waits: Zeroizing<Vec<u8>>,
    waiting: usize,
    /// The place of the first byte of `waits` in all of the output.
    at: u64,
    /// What was found of each secret, and is not written yet. Two that
    /// overlap are kept as one, so all of them together are never more than
    /// what waits has room for, however many forms end at each byte.
    found: Vec<Vec<Found>>,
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
        let is_begun = vec![[false; WAYS.len()]; forms.forms.len()];
        let found = vec![Vec::new(); forms.marks.len()];
        Self {
            forms,
            begun: Vec::new(),
            is_begun,
            line_ends: WAYS.map(LineEnds::of),
            waits: Zeroizing::new(vec![0; most]),
            waiting: 0,
            at: 0,
            found,
            marked_to: 0,
            marked: Vec::new(),
        }
    }

    /// Take in what was read, and put what can be written now at the end of
    /// `out`: all but the longest ending that could begin a form.
    pub fn takes(&mut self, read: &[u8], out: &mut Vec<u8>) {
        for read in read.chunks(READ) {
            let mut place = self.at + self.waiting as u64;
            self.waits[self.waiting..self.waiting + read.len()].copy_from_slice(read);
            self.waiting += read.len();
            for byte in read {
                place += 1;
                self.takes_one(*byte, place);
            }
            self.writes(self.held_from(place), out);
            for line_ends in &mut self.line_ends {
                line_ends.forgets(self.forms.longest);
            }
        }
    }

    /// The output has ended: put what was held back at the end of `out`.
    pub fn ends(&mut self, out: &mut Vec<u8>) {
        self.begun.clear();
        self.is_begun.fill([false; WAYS.len()]);
        self.writes(self.at + self.waiting as u64, out);
    }

    /// Where the longest ending of the output that could begin a form begins,
    /// before `place`, which is the end of it.
    fn held_from(&self, place: u64) -> u64 {
        self.begun
            .iter()
            .filter_map(|Begun { form, way, long }| {
                let (line_ends, long) = (&self.line_ends[*way], *long);
                if !self.forms.forms[*form].wraps {
                    Some(place - long as u64)
                } else if line_ends.ends_a_line() && long < SECRET_CLEAN_WRAP_HELD_MIN_BYTES {
                    // A few characters at a line's end are written, and the
                    // search goes on from them.
                    None
                } else {
                    Some(line_ends.place_of(long))
                }
            })
            .min()
            // Some of it may be written already, at a line's end.
            .map_or(place, |from| from.max(self.at))
    }

    /// One byte more, the last before `place`.
    fn takes_one(&mut self, byte: u8, place: u64) {
        let is = self.line_ends.each_mut().map(|ends| ends.takes(byte));
        let forms = Arc::clone(&self.forms);
        for which in &forms.begin[usize::from(byte)] {
            let wraps = forms.forms[*which].wraps;
            for (way, is) in is.iter().enumerate().take(forms.forms[*which].ways()) {
                let is_begun = &mut self.is_begun[*which][way];
                if !*is_begun && !(wraps && *is == Byte::PassedOver) {
                    *is_begun = true;
                    self.begun.push(Begun {
                        form: *which,
                        way,
                        long: 0,
                    });
                }
            }
        }
        let mut go_on = 0;
        for at in 0..self.begun.len() {
            let mut one = self.begun[at];
            let form = &forms.forms[one.form];
            one.long = match is[one.way] {
                _ if !form.wraps => form.after(one.long, byte),
                // Neither more of the form nor the end of it.
                Byte::PassedOver => one.long,
                Byte::Taken => form.after(one.long, byte),
                Byte::TakenApart => form.after(0, byte),
            };
            if one.long == form.bytes.len() {
                let from = match form.wraps {
                    true => self.line_ends[one.way].place_of(one.long),
                    false => place - one.long as u64,
                };
                self.finds(form.of, from, place);
                // What it ends in could begin the form again.
                one.long = form.back[one.long - 1] as usize;
            }
            if one.long > 0 {
                self.begun[go_on] = one;
                go_on += 1;
            } else {
                self.is_begun[one.form][one.way] = false;
            }
        }
        self.begun.truncate(go_on);
    }

    /// The output from `from` to `to`, its end, is a form of the secret `of`.
    fn finds(&mut self, of: usize, mut from: u64, to: u64) {
        let found = &mut self.found[of];
        while let Some(last) = found.last()
            && last.to > from
        {
            from = from.min(last.from);
            found.pop();
        }
        found.push(Found { from, of, to });
    }

    /// Write what waits before the place `end`, less what was found in it: no
    /// form that is still to be found can begin there.
    fn writes(&mut self, end: u64, out: &mut Vec<u8>) {
        // Up to where all is written, or left out.
        let mut done = self.at.max(self.marked_to);
        let mut passed = Vec::new();
        for found in &mut self.found {
            let before = found.partition_point(|found| found.from < end);
            passed.extend(found.drain(..before));
        }
        passed.sort_unstable();
        for found in passed {
            if found.from >= self.marked_to {
                // Apart from what was found before it: a mark of its own.
                self.marked.clear();
                // The beginning of it may be written already.
                let from = found.from.max(done);
                let plain = (done - self.at) as usize..(from - self.at) as usize;
                out.extend_from_slice(&self.waits[plain]);
            }
            if !self.marked.contains(&found.of) {
                self.marked.push(found.of);
                out.extend_from_slice(&self.forms.marks[found.of]);
            }
            self.marked_to = self.marked_to.max(found.to);
            done = self.marked_to;
        }
        let settled = (end - self.at) as usize;
        if done < end {
            let plain = (done - self.at) as usize..settled;
            out.extend_from_slice(&self.waits[plain]);
        }
        // What is written goes from what waits, and is overwritten there.
        self.waits.copy_within(settled..self.waiting, 0);
        self.waits[self.waiting - settled..self.waiting].zeroize();
        self.waiting -= settled;
        self.at = end;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use base64::Engine;
    use base64::engine::general_purpose as engines;
    use cordelia_core::protocol::SECRET_CLEAN_LINE_MIN_BYTES;
    use cordelia_core::secret_forms::lines;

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

    /// How much of the text at `at` is one line end, or the beginning of one
    /// where the text ends in it, as each way writes it.
    fn line_end(way: usize, text: &[u8], at: usize) -> usize {
        let each: [[&[u8]; 3]; 2] = [[b"\r\n", b"\n", b"\r"], [br"\r\n", br"\n", br"\r"]];
        let left = &text[at..];
        let is_one = |end: &&[u8]| left.starts_with(end) || end.starts_with(left);
        let one = each[way].into_iter().find(is_one);
        one.map_or(0, |end| end.len().min(left.len()))
    }

    /// Which bytes of `text` are of a line end that JSON escapes, with a run of
    /// them read as one line end, then one that is none, and so on.
    fn escaped_line_ends(text: &[u8]) -> Vec<bool> {
        let mut are = vec![false; text.len()];
        let (mut at, mut after_one) = (0, false);
        while at < text.len() {
            let long = if after_one { 0 } else { line_end(1, text, at) };
            are[at..at + long].fill(true);
            after_one = long > 0;
            at += match text[at] {
                _ if after_one => long,
                b'\\' => 2,
                _ => 1,
            };
        }
        are
    }

    /// How much of `form` stands in `text` from `from` on, read in the way
    /// `way`, and where that ends: all of it, or as much as there is text for.
    /// `None` where the text there is another. `line_ends` is what
    /// [`escaped_line_ends`] says of the text.
    fn stands(
        form: &Form,
        way: usize,
        (text, line_ends): (&[u8], &[bool]),
        from: usize,
    ) -> Option<(usize, usize)> {
        let json = WAYS[way] == Written::InAJsonString;
        if form.wraps && json && line_ends[from] {
            return None;
        }
        let (mut long, mut at) = (0, from);
        while at < text.len() && long < form.bytes.len() {
            if form.wraps && long > 0 {
                at += line_end(way, text, at);
                let slash = text[at..].starts_with(br"\/") || text[at..] == *br"\";
                at += usize::from(json && slash);
                if at == text.len() {
                    break;
                }
            }
            if text[at] != form.bytes[long] {
                return None;
            }
            (long, at) = (long + 1, at + 1);
        }
        (long > 0).then_some((long, at))
    }

    /// Every form, in each way that it is looked for.
    fn each_way(forms: &Forms) -> impl Iterator<Item = (&Form, usize)> {
        let ways = |form| (0..Form::ways(form)).map(move |way| (form, way));
        forms.forms.iter().flat_map(ways)
    }

    /// Where the longest ending of `text` begins that a form could begin
    /// with, but for the first three characters of a wrapped one at a line's
    /// end.
    fn could_begin(forms: &Forms, text: &[u8]) -> usize {
        let at_a_line_end = is_at_a_line_end(text);
        let line_ends = escaped_line_ends(text);
        (0..text.len())
            .find(|from| {
                each_way(forms).any(|(form, way)| {
                    let few = form.wraps && way == 0 && at_a_line_end;
                    stands(form, way, (text, &line_ends), *from).is_some_and(|(long, to)| {
                        to == text.len() && long < form.bytes.len() && !(few && long < 4)
                    })
                })
            })
            .unwrap_or(text.len())
    }

    /// Whether `text` ends in the first line end of a run of them, after which
    /// a form that had begun can go on.
    fn is_at_a_line_end(text: &[u8]) -> bool {
        let ends = |end: &[u8]| {
            let before = text.strip_suffix(end);
            before.is_some_and(|before| !matches!(before.last(), Some(b'\n' | b'\r')))
        };
        ends(b"\n") || ends(b"\r") || ends(b"\r\n")
    }

    /// What the cleaning is to write of `text`, read up to each of `reads` in
    /// turn, worked out the long way: every place of every form is looked at,
    /// and each byte that is in none is written, or that was written before
    /// the rest of the form was read.
    fn worked_out(forms: &Forms, text: &[u8], reads: &[usize]) -> Vec<u8> {
        let line_ends = escaped_line_ends(text);
        let mut found: Vec<(usize, usize, usize)> = Vec::new();
        for (form, way) in each_way(forms) {
            for from in 0..text.len() {
                if let Some((long, to)) = stands(form, way, (text, &line_ends), from)
                    && long == form.bytes.len()
                {
                    found.push((from, form.of, to));
                }
            }
        }
        found.sort_unstable();
        let mut out = Vec::new();
        let (mut done, mut covered_to, mut marked) = (0, 0, Vec::new());
        // After each read, up to where nothing more can begin, or what is
        // written already; and then all.
        let settled = reads.iter().scan(0, |written, read| {
            *written = could_begin(forms, &text[..*read]).max(*written);
            Some((*read, *written))
        });
        for (read, end) in settled.chain([(text.len(), text.len())]) {
            let known = |(from, _, to): &(usize, usize, usize)| *to <= read && *from < end;
            for (from, of, to) in found.iter().copied().filter(known) {
                if from >= covered_to {
                    out.extend_from_slice(&text[done..from.max(done)]);
                    marked.clear();
                }
                if !marked.contains(&of) {
                    marked.push(of);
                    out.extend_from_slice(&forms.marks[of]);
                }
                covered_to = covered_to.max(to);
                done = done.max(covered_to);
            }
            found.retain(|one| !known(one));
            out.extend_from_slice(&text[done..end.max(done)]);
            done = done.max(end);
        }
        out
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
        assert_eq!(plain(b"abcdefgh12").len(), plain(b"abcdefgh34").len());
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
        assert!(lines(b"one line that is long enough").is_empty());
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
            assert_eq!(whole, worked_out(&forms, &text, &[text.len()]));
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

    /// `text` in lines of `width`, as a tool wraps it.
    fn by_a_tool(text: &str, width: usize, line_end: &str) -> String {
        text.as_bytes()
            .chunks(width)
            .map(|line| String::from_utf8(line.to_vec()).unwrap() + line_end)
            .collect()
    }

    /// **Base64 and hex are found over the line ends of a tool that wraps
    /// them** (rule 5; S2): `base64` at 76, `openssl base64` at 64, `xxd -p` at
    /// 60, and at any other width, of a long value, of a key file, and of a
    /// value inside a longer text. Nothing of it is left but the last line
    /// end, wherever the reads split it, or at most three characters where a
    /// read ends at a line's end.
    #[test]
    fn base64_and_hex_are_found_as_a_tool_wraps_them() {
        let long = "invented-value-of-more-than-one-line-of-base64-0123456789-abcdefgh";
        let key: String = (0..12)
            .map(|n| format!("invented line {n:02} of a file that is a secret\n"))
            .collect();
        let mark = "[secret github]";
        for value in [long, &key] {
            let forms = forms(&[("github", value.as_bytes())]);
            let header = format!("user:{value}");
            for (encoded, left) in [
                (engines::STANDARD.encode(value), ""),
                (engines::URL_SAFE_NO_PAD.encode(value), ""),
                (hex::encode(value), ""),
                (hex::encode_upper(value), ""),
                (engines::STANDARD.encode(&header), "dXNlcjp"),
            ] {
                for (width, line_end) in [
                    (76, "\n"),
                    (64, "\n"),
                    (60, "\n"),
                    (60, "\r\n"),
                    (64, "\r"),
                    (20, "\n"),
                    (3, "\r\n"),
                    (1, "\n"),
                ] {
                    let text = by_a_tool(&encoded, width, line_end);
                    let whole = once(&forms, text.as_bytes());
                    // What stands before the value, and after it the line end
                    // of the file, where the value has one of its own.
                    let rest = whole.strip_prefix(&by_a_tool(left, width, line_end)[..left.len()]);
                    let said = whole.replace(['\n', '\r'], "");
                    assert!(rest.is_some() || said.starts_with(left), "{whole}");
                    let after = said.strip_prefix(left).unwrap().strip_prefix(mark);
                    let after = after.unwrap_or_else(|| panic!("{width}: {whole}"));
                    assert!(after.len() <= 4, "{width}: {whole}");
                    if width < 60 {
                        continue;
                    }
                    for at in 0..=text.len() {
                        let split =
                            cleaned(&forms, [&text.as_bytes()[..at], &text.as_bytes()[at..]]);
                        let split = String::from_utf8(split).unwrap();
                        let more = split.len() - whole.len();
                        let at_a_line_end = text[..at].ends_with(['\n', '\r']);
                        assert!(more == 0 || at_a_line_end && more <= 5, "{at}: {split}");
                    }
                }
            }
        }
    }

    /// **Wrapped base64 and hex are found inside a JSON string too** (rule 5),
    /// where a line end is an escape: as Python's `encodebytes` makes one, with
    /// `\r\n`, and with PHP's `\/`. Wherever the reads split it, nothing of it
    /// is left. JSON inside JSON is stated as not found, and is not.
    #[test]
    fn a_wrapped_form_is_found_inside_a_json_string() {
        let value =
            "a-token/with~more>than?one line of base64, so that a tool wraps it: 0123456789";
        let forms = forms(&[("github", value.as_bytes())]);
        let mark = "[secret github]";
        let encoded = [
            engines::STANDARD.encode(value),
            engines::URL_SAFE.encode(value),
            hex::encode(value),
        ];
        for encoded in &encoded {
            for (width, line_end) in [(76, "\n"), (60, "\r\n"), (64, "\r"), (7, "\n"), (1, "\r\n")]
            {
                let wrapped = by_a_tool(encoded, width, line_end);
                let json = serde_json::json!({ "content": wrapped }).to_string();
                let end = serde_json::to_string(line_end).unwrap().replace('"', "");
                let php = json.replace('/', r"\/");
                for json in [json, php] {
                    let left = format!(r#"{{"content":"{mark}{end}"}}"#);
                    assert_eq!(once(&forms, json.as_bytes()), left, "{json}");
                    let (json, step) = (json.as_bytes(), if width == 1 { 7 } else { 1 });
                    for at in (0..=json.len()).step_by(step) {
                        let split = cleaned(&forms, [&json[..at], &json[at..]]);
                        assert_eq!(String::from_utf8_lossy(&split), left, "{at}");
                    }
                }
            }
            // On one line, with the `/` escaped.
            let php = format!("\"{}\"", encoded.replace('/', r"\/"));
            assert_eq!(once(&forms, php.as_bytes()), format!("\"{mark}\""));
        }
        let json = serde_json::to_string(&by_a_tool(&encoded[0], 76, "\n")).unwrap();
        let twice = serde_json::to_string(&json).unwrap();
        assert_eq!(once(&forms, twice.as_bytes()), twice);
        // A backslash before a form that begins with an `n` hides nothing.
        let forms = self::forms(&[("one", b"\x9einvented-value")]);
        let begins_so = engines::STANDARD.encode(b"\x9einvented-value");
        assert!(begins_so.starts_with('n'), "{begins_so}");
        let path = format!(r"C:\{begins_so}");
        assert_eq!(once(&forms, path.as_bytes()), r"C:\[secret one]");
    }

    /// **However many forms end at each byte, what is kept of them is small:**
    /// a value of hundreds of lines, each the beginning of the next, in an
    /// output that is made of them. What overlaps is one stretch.
    #[test]
    fn what_was_found_takes_little_memory_however_much_ends_at_each_byte() {
        let value: Vec<String> = (17..350).map(|long| "-".repeat(long)).collect();
        let value = value.join("\n");
        assert!(value.len() < 65_536, "{}", value.len());
        let forms = forms(&[("one", value.as_bytes()), ("two", &[b'-'; 9])]);
        assert!(forms.forms.len() > 330);
        let mut cleaner = Cleaner::of(Arc::clone(&forms));
        for place in 1..=READ as u64 {
            cleaner.takes_one(b'-', place);
        }
        let of = |of, found: &[Found]| {
            let all = Found {
                from: 0,
                of,
                to: READ as u64,
            };
            assert_eq!(found, [all]);
        };
        of(0, &cleaner.found[0]);
        of(1, &cleaner.found[1]);
        assert_eq!(
            once(&forms, &vec![b'-'; READ * 2]),
            "[secret one][secret two]"
        );
    }

    /// What is stated as not found is not: a base64 with a blank line in it or
    /// with a line end of `\r\r\n`, and one that was wrapped and then indented
    /// (rule 5).
    #[test]
    fn a_blank_line_or_an_indent_ends_a_wrapped_form() {
        let forms = forms(&[("github", b"invented-value-0001")]);
        let encoded = engines::STANDARD.encode("invented-value-0001");
        let (one, two) = encoded.split_at(12);
        for text in [
            format!("{one}\n\n{two}"),
            format!("{one}\r\r\n{two}"),
            format!("  {one}\n  {two}"),
        ] {
            assert_eq!(once(&forms, text.as_bytes()), text);
        }
        assert_eq!(
            once(&forms, format!("{one}\n{two}").as_bytes()),
            "[secret github]"
        );
        // So a program that writes blank lines for ever makes a run hold
        // back none of them.
        let mut cleaner = Cleaner::of(Arc::clone(&forms));
        let mut out = Vec::new();
        cleaner.takes(one.as_bytes(), &mut out);
        assert_eq!(cleaner.waiting, one.len());
        cleaner.takes(&vec![b'\n'; READ * 3], &mut out);
        assert_eq!((cleaner.waiting, out.len()), (0, one.len() + READ * 3));
        assert!(cleaner.line_ends[0].remembered() <= READ + 1);
    }

    /// **An ordinary line is shown whole as soon as it is written,** though
    /// its last characters are ones that a wrapped form begins with: a
    /// program that says where it listens and then waits is not misread. Four
    /// such characters or more are held back, until what follows shows what
    /// they are.
    #[test]
    fn a_line_that_ends_as_a_wrapped_form_begins_is_shown_at_once() {
        // Its hex begins with `306530`, and its base64 with `MGUw`.
        let forms = forms(&[
            ("a", b"0e0-invented"),
            ("b", b"pinvented-value"),
            ("c", b"another-one"),
        ]);
        let shown = |text: &str| {
            let mut cleaner = Cleaner::of(Arc::clone(&forms));
            let mut out = Vec::new();
            cleaner.takes(text.as_bytes(), &mut out);
            String::from_utf8(out).unwrap()
        };
        for line in [
            "Listening on port 8083\n",
            "Listening on port 8030\r\n",
            "Listening on port 1306\n",
            "Ready: MGU\n",
        ] {
            assert_eq!(shown(line), line);
        }
        assert_eq!(shown("Listening on port 3065\n"), "Listening on port ");
        // With no line end it is a prompt, or half a line: it waits.
        assert_eq!(shown("Listening on port 8083"), "Listening on port 808");
        // What was written is not taken back, and the rest of the form is
        // taken out all the same.
        let encoded = hex::encode("0e0-invented");
        let pieces = [
            format!("x{}\n", &encoded[..3]),
            format!("{}\n", &encoded[3..]),
        ];
        let written = cleaned(&forms, pieces.iter().map(String::as_bytes));
        assert_eq!(String::from_utf8_lossy(&written), "x306\n[secret a]\n");
        let pieces = [
            format!("x{}\n", &encoded[..4]),
            format!("{}\n", &encoded[4..]),
        ];
        let written = cleaned(&forms, pieces.iter().map(String::as_bytes));
        assert_eq!(String::from_utf8_lossy(&written), "x[secret a]\n");
    }

    /// What waits is overwritten as it goes: no byte of the output is left in
    /// the memory after what still waits, a value among them, and nothing is
    /// once the output has ended.
    #[test]
    fn what_no_longer_waits_is_overwritten() {
        let forms = forms(&[("github", VALUE)]);
        let mut cleaner = Cleaner::of(Arc::clone(&forms));
        let mut out = Vec::new();
        let text = [b"before ", VALUE, b" after, and inv/ent"].concat();
        for piece in text.chunks(9) {
            cleaner.takes(piece, &mut out);
            let left = &cleaner.waits[cleaner.waiting..];
            assert!(left.iter().all(|byte| *byte == 0), "{}", cleaner.waiting);
        }
        assert_eq!(&cleaner.waits[..cleaner.waiting], b"inv/ent");
        cleaner.ends(&mut out);
        assert!(cleaner.waits.iter().all(|byte| *byte == 0));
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
                    // As it is, or as a tool wraps it, at some width.
                    let width = [form.len(), 1 + numbers.below(6)][numbers.below(2)];
                    let line_ends: [&[u8]; 9] = [
                        b"\n", b"\r\n", b"\r", b"\n\n", br"\n", br"\r\n", br"\r", br"\n\n", br"\\n",
                    ];
                    let line_end = line_ends[numbers.below(9)];
                    let form = &form.chunks(width).collect::<Vec<_>>().join(line_end);
                    match numbers.below(5) {
                        0 => text.extend_from_slice(form),
                        1 => text.extend_from_slice(&form[..numbers.below(form.len())]),
                        2 => text.extend_from_slice(&form[numbers.below(form.len())..]),
                        3 => text.push(b"ab0%2 pA=\n\r\\nr/"[numbers.below(15)]),
                        _ => text.push(numbers.below(256) as u8),
                    }
                }
                let mut cleaner = Cleaner::of(Arc::clone(&forms));
                let mut out = Vec::new();
                let (mut read, mut written, mut reads) = (0, 0, Vec::new());
                while read < text.len() {
                    let next = (read + 1 + numbers.below(12)).min(text.len());
                    cleaner.takes(&text[read..next], &mut out);
                    read = next;
                    reads.push(read);
                    written = could_begin(&forms, &text[..read]).max(written);
                    let waits = &cleaner.waits[..cleaner.waiting];
                    assert_eq!(waits, &text[written..read], "{round}");
                    for found in &cleaner.found {
                        let apart = |two: &[Found]| two[0].to <= two[1].from;
                        assert!(found.windows(2).all(apart), "{round}: {found:?}");
                    }
                }
                cleaner.ends(&mut out);
                assert_eq!(cleaner.waiting, 0);
                assert_eq!(
                    String::from_utf8_lossy(&out),
                    String::from_utf8_lossy(&worked_out(&forms, &text, &reads)),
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

    /// A value of fewer than 8 bytes is not looked for, without the space
    /// around it: it would hide ordinary output (rule 5). The space around a
    /// value is left where it is.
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
        // A program that trims what it is given prints the value so, and one
        // that encodes it all encodes the space too.
        let spaced = self::forms(&[("db", b"  a value within \n")]);
        for printed in ["a value within", "  a value within \n", "> a value within"] {
            let left = printed.replace("a value within", "[secret db]");
            assert_eq!(once(&spaced, printed.as_bytes()), left);
        }
        let encoded = engines::STANDARD.encode("  a value within \n");
        assert!(once(&spaced, encoded.as_bytes()).contains("[secret db]"));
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
        // One with every mark that a URL can leave as it is, so that no two of
        // those forms are the same, and then what each form writes the longest.
        for many in ["\u{e9}", "\u{2028}", "/<\u{e9}", "\u{1}", "\"/<"] {
            let value = format!(
                "-._~!*'();/?:@&=+$,#<> {}",
                many.repeat(60_000 / many.len())
            );
            let forms = self::forms(&[("kube", value.as_bytes())]);
            let bytes: usize = forms.forms.iter().map(|form| form.bytes.len()).sum();
            assert!(bytes * 5 < 750 * value.len(), "{many:?}");
        }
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

    /// **What waits has room for the longest form with the most line ends that
    /// a tool can put in it:** one character on each line, and each line end the
    /// four characters that a JSON string writes. It is found over many reads,
    /// of which nothing is written before its end.
    #[test]
    fn there_is_room_for_a_long_form_and_all_of_its_line_ends() {
        let value = "0123456789abcdef".repeat(1_500);
        let forms = forms(&[("kube", value.as_bytes())]);
        for line_end in ["\r\n", r"\r\n"] {
            let text = by_a_tool(&hex::encode(&value), 1, line_end);
            assert!(text.len() > READ * 2);
            assert_eq!(
                once(&forms, text.as_bytes()),
                format!("[secret kube]{line_end}")
            );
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
        let lines = lines(value.trim_end().as_bytes());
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
