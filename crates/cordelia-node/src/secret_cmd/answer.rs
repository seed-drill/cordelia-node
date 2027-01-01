//! A secret's value, and the reading of it out of what `bao` answers
//! (decision 2026-12-22 (secrets), rule 3).
//!
//! **Every copy of a value that this program makes is overwritten when it
//! is dropped, and no error here says what was read.** So the JSON is not
//! read into a tree of strings, which nothing overwrites. serde_json finds
//! where each value stands in the answer ([`RawValue`], a part of the
//! answer's own bytes), and the one text that is wanted is read out of
//! there by [`text_of`], into memory that is taken once and never moved.
//! And serde_json's own errors, which quote what they found, are dropped
//! where they are met.

use std::collections::BTreeMap;

use cordelia_core::protocol::{SECRET_CLEAN_MIN_BYTES, SECRET_VALUE_MAX_BYTES};
use cordelia_core::secrets::Reference;
use serde::Deserialize;
use serde_json::value::RawValue;
use zeroize::Zeroizing;

use super::refusal::Refusal;

/// A secret's value: bytes that are overwritten when it is dropped.
///
/// It has no `Debug`, no `Display`, no `Clone` and no `Serialize`: nothing
/// prints it or copies it by a slip. [`Self::bytes`] is the one way to it.
pub struct SecretValue(Zeroizing<Vec<u8>>);

impl SecretValue {
    /// A value that Cordelia keeps itself, or that a person sets: whoever calls this has
    /// bounded it.
    pub fn of(value: Zeroizing<Vec<u8>>) -> Self {
        Self(value)
    }

    /// The value, for the run's program and for the cleaning of its output.
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// How many bytes it has: what `secret add` says of it.
    pub fn len(&self) -> usize {
        self.0.len()
    }

    /// The value less the space at both its ends: what its forms are made
    /// from (rule 5). A program often trims what it is given before it prints
    /// it, and prints a line end after it. The program itself gets the value
    /// as it is.
    pub fn less_the_space_around(&self) -> &[u8] {
        self.bytes().trim_ascii()
    }

    /// Whether it ends in a line end, which a program gets with it.
    pub fn ends_in_a_line_end(&self) -> bool {
        matches!(self.0.last(), Some(b'\n' | b'\r'))
    }

    /// Whether it is too short to be looked for in a program's output (rule
    /// 5): `secret list` marks its name.
    pub fn is_short(&self) -> bool {
        self.less_the_space_around().len() < SECRET_CLEAN_MIN_BYTES
    }

    #[cfg(test)]
    pub fn invented(bytes: &[u8]) -> Self {
        Self(Zeroizing::new(bytes.to_vec()))
    }
}

/// Why an answer gave no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoValue {
    /// It is not the JSON that `bao kv get` answers.
    NotUnderstood,
    /// It has no `data.metadata`: the mount is not KV version 2.
    NotVersion2,
    /// Its `data.data` is null: the value was deleted at the vault.
    Deleted,
    /// So it is, and its `data.metadata.destroyed` is true: it is gone for
    /// good.
    Destroyed,
    NoSuchField,
    NotText,
    ZeroByte,
    TooLong,
}

impl NoValue {
    /// The refusal of a read of `at`.
    pub fn at(self, at: &Reference) -> Refusal {
        let at = at.clone();
        match self {
            Self::NotUnderstood | Self::NotVersion2 => Refusal::NotKvVersion2 { at, kind: None },
            Self::Deleted => Refusal::Deleted(at),
            Self::Destroyed => Refusal::Destroyed(at),
            Self::NoSuchField => Refusal::NoSuchField(at),
            Self::NotText => Refusal::NotText(at),
            Self::ZeroByte => Refusal::ZeroByte(at),
            Self::TooLong => Refusal::TooLong(at),
        }
    }
}

/// An answer of `bao -format=json`: its `data`, as it stands there.
#[derive(Deserialize)]
struct Answer<'a> {
    #[serde(borrow, default)]
    data: Option<&'a RawValue>,
}

/// The `data` of an answer of `bao kv get`, on a mount of KV version 2.
#[derive(Deserialize)]
struct OfVersion2<'a> {
    #[serde(borrow, default)]
    data: Option<&'a RawValue>,
    #[serde(borrow, default)]
    metadata: Option<&'a RawValue>,
}

/// What is read of `data.metadata`. A KV version 1 mount can have a field of
/// that name, and it is no such thing.
#[derive(Deserialize)]
struct Metadata {
    #[allow(dead_code)]
    version: u64,
    #[serde(default)]
    destroyed: bool,
}

/// The `data` of an answer, or that it is none.
fn data_of(answer: &[u8]) -> Result<&RawValue, NoValue> {
    // The error says what it found, so it goes no further.
    serde_json::from_slice::<Answer>(answer)
        .ok()
        .and_then(|answer| answer.data)
        .ok_or(NoValue::NotUnderstood)
}

/// The value of `field` in what `bao kv get -format=json` answered.
pub fn value_in(answer: &[u8], field: &str) -> Result<SecretValue, NoValue> {
    let data = data_of(answer)?.get();
    // Version 1 has the fields straight under `data`, whatever they are.
    let of: OfVersion2 = serde_json::from_str(data).map_err(|_| NoValue::NotUnderstood)?;
    let metadata = of
        .metadata
        .and_then(|metadata| serde_json::from_str::<Metadata>(metadata.get()).ok())
        .ok_or(NoValue::NotVersion2)?;
    let fields = of.data.ok_or(match metadata.destroyed {
        true => NoValue::Destroyed,
        false => NoValue::Deleted,
    })?;
    let fields = fields.get();
    let fields: BTreeMap<String, &RawValue> =
        serde_json::from_str(fields).map_err(|_| NoValue::NotUnderstood)?;
    let value = fields.get(field).ok_or(NoValue::NoSuchField)?.get();
    let value = text_of(value).ok_or(NoValue::NotText)?;
    if value.len() > SECRET_VALUE_MAX_BYTES {
        return Err(NoValue::TooLong);
    }
    if value.contains(&0) {
        return Err(NoValue::ZeroByte);
    }
    Ok(SecretValue(value))
}

/// The text that the JSON string `raw` writes, in memory that is taken once
/// and overwritten when it is dropped. `None` where `raw` is no string.
///
/// serde_json has checked `raw`, and this checks it again: whatever it is
/// given, it reads a string or nothing.
fn text_of(raw: &str) -> Option<Zeroizing<Vec<u8>>> {
    let inside = raw.as_bytes().strip_prefix(b"\"")?.strip_suffix(b"\"")?;
    // No escape is shorter than what it stands for, so this never grows.
    let mut text = Zeroizing::new(Vec::with_capacity(inside.len()));
    let mut rest = inside;
    while let Some((byte, after)) = rest.split_first() {
        rest = after;
        match byte {
            b'"' => return None,
            b'\\' => {
                let (escape, after) = rest.split_first()?;
                rest = after;
                let plain = match escape {
                    b'"' | b'\\' | b'/' => *escape,
                    b'b' => 0x08,
                    b'f' => 0x0c,
                    b'n' => b'\n',
                    b'r' => b'\r',
                    b't' => b'\t',
                    b'u' => {
                        let mut utf8 = Zeroizing::new([0u8; 4]);
                        let c = char_of(&mut rest)?.encode_utf8(&mut *utf8).len();
                        text.extend_from_slice(&utf8[..c]);
                        continue;
                    }
                    _ => return None,
                };
                text.push(plain);
            }
            plain => text.push(*plain),
        }
    }
    Some(text)
}

/// The character that `\u` and what follows it in `rest` write: four digits
/// of hex, or two such escapes for one past U+FFFF.
fn char_of(rest: &mut &[u8]) -> Option<char> {
    let first = four_digits(rest)?;
    if !(0xd800..=0xdbff).contains(&first) {
        return char::from_u32(first);
    }
    *rest = rest.strip_prefix(b"\\u")?;
    let second = four_digits(rest)?;
    if !(0xdc00..=0xdfff).contains(&second) {
        return None;
    }
    char::from_u32(0x10000 + ((first - 0xd800) << 10) + (second - 0xdc00))
}

/// The number that the next four digits of hex in `rest` write.
fn four_digits(rest: &mut &[u8]) -> Option<u32> {
    let (digits, after) = rest.split_at_checked(4)?;
    *rest = after;
    digits.iter().try_fold(0, |n, digit| {
        Some(n * 16 + char::from(*digit).to_digit(16)?)
    })
}

/// What `bao token lookup -format=json` says of a token (rule 2). The
/// answer has the token itself too, as `id`: it is passed over where it
/// stands, and is not read into anything.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
pub struct Looked {
    #[serde(rename = "type")]
    pub kind: String,
    pub policies: Vec<String>,
    pub accessor: String,
    pub orphan: bool,
    /// How many seconds are left of its life.
    pub ttl: u64,
    /// The most seconds that it can live, renewed or not. 0 is no such
    /// bound of its own.
    #[serde(default)]
    pub explicit_max_ttl: u64,
    /// There for a periodic token alone, which never ends if it is renewed.
    #[serde(default)]
    pub period: Option<u64>,
}

/// What a mount of a vault is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Mount {
    KvVersion2,
    KvVersion1,
    /// Another of the kinds that are known here.
    Other(&'static str),
    /// A kind that is not known here.
    NotKnown,
}

/// The kinds of mount that OpenBao has, beside KV. A person reads the word of
/// this list, and never the vault's own: nothing that a vault writes is
/// passed on.
const KINDS: [&str; 12] = [
    "cubbyhole",
    "database",
    "identity",
    "kubernetes",
    "ldap",
    "openldap",
    "pki",
    "rabbitmq",
    "ssh",
    "system",
    "totp",
    "transit",
];

/// What an answer of `bao read -format=json sys/internal/ui/mounts/<mount>`
/// says that the mount is.
pub fn mount_in(answer: &[u8]) -> Option<Mount> {
    #[derive(Deserialize)]
    struct Of {
        #[serde(rename = "type")]
        kind: String,
        #[serde(default)]
        options: Option<BTreeMap<String, String>>,
    }
    let of: Of = serde_json::from_str(data_of(answer).ok()?.get()).ok()?;
    if of.kind != "kv" {
        let known = KINDS.iter().find(|kind| **kind == of.kind);
        return Some(known.map_or(Mount::NotKnown, |kind| Mount::Other(kind)));
    }
    let version = of
        .options
        .as_ref()
        .and_then(|options| options.get("version"));
    match version.map(String::as_str) {
        Some("2") => Some(Mount::KvVersion2),
        _ => Some(Mount::KvVersion1),
    }
}

/// What an answer of `bao token lookup -format=json` says.
pub fn looked_up(answer: &[u8]) -> Option<Looked> {
    serde_json::from_str(data_of(answer).ok()?.get()).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// What bao 2.7.4 answered for a value of KV version 2, with `fields`
    /// in the place of its fields.
    fn version_2(fields: &str) -> String {
        format!(
            r#"{{
  "request_id": "ddaf8c23-a26c-3cf5-d0cc-5ea086f4b917",
  "lease_id": "",
  "lease_duration": 0,
  "renewable": false,
  "data": {{
    "data": {fields},
    "metadata": {{
      "created_time": "2026-12-24T17:42:24.000030073Z",
      "custom_metadata": null,
      "deletion_time": "",
      "destroyed": false,
      "version": 1
    }}
  }},
  "warnings": null
}}"#
        )
    }

    fn read(fields: &str, field: &str) -> Result<Vec<u8>, NoValue> {
        value_in(version_2(fields).as_bytes(), field).map(|value| value.bytes().to_vec())
    }

    /// The field that is asked for is read, and each other answer of `bao`
    /// is told apart: a value that was deleted, a mount of version 1, a
    /// field that is not there, and one that is no text (rule 3).
    #[test]
    fn a_field_is_read_and_each_other_answer_is_told_apart() {
        let fields = r#"{"port": "5432", "token": "invented-value-0001", "n": 5, "b": true,
            "nul": null, "o": {"token": "inner"}, "empty": "", "z": "a\u0000b"}"#;
        assert_eq!(read(fields, "token").unwrap(), b"invented-value-0001");
        assert_eq!(read(fields, "port").unwrap(), b"5432");
        assert_eq!(read(fields, "empty").unwrap(), b"");
        assert_eq!(read(fields, "Token"), Err(NoValue::NoSuchField));
        assert_eq!(read("{}", "token"), Err(NoValue::NoSuchField));
        for no_text in ["n", "b", "nul", "o"] {
            assert_eq!(read(fields, no_text), Err(NoValue::NotText), "{no_text}");
        }
        assert_eq!(read(fields, "z"), Err(NoValue::ZeroByte));
        assert_eq!(read("null", "token"), Err(NoValue::Deleted));
        let destroyed = version_2("null").replace("\"destroyed\": false", "\"destroyed\": true");
        assert_eq!(
            value_in(destroyed.as_bytes(), "token").err(),
            Some(NoValue::Destroyed)
        );

        // KV version 1, its fields straight under `data`: whatever they are
        // named, and whatever they hold.
        for version_1 in [
            r#"{"data": {"a": "b"}}"#,
            r#"{"data": {"data": "b", "metadata": "c"}}"#,
            r#"{"data": {"data": {"token": "b"}, "metadata": "c"}}"#,
            r#"{"data": {"data": {"token": "b"}, "metadata": {"a": 1}}}"#,
            r#"{"data": {"data": {"token": "b"}}}"#,
            r#"{"data": {}}"#,
        ] {
            assert_eq!(
                value_in(version_1.as_bytes(), "token").err(),
                Some(NoValue::NotVersion2),
                "{version_1}"
            );
        }
        for not_an_answer in [
            "",
            "{",
            "null",
            "[]",
            "5",
            r#"{"data": null}"#,
            r#"{"data": 5}"#,
            r#"{"errors": []}"#,
            "Error making API request.",
            r#"{"data": {"data": [], "metadata": {"version": 1}}}"#,
        ] {
            assert_eq!(
                value_in(not_an_answer.as_bytes(), "token").err(),
                Some(NoValue::NotUnderstood),
                "{not_an_answer}"
            );
        }
        assert_eq!(
            value_in(b"\xff\xfe", "token").err(),
            Some(NoValue::NotUnderstood)
        );
    }

    /// A value of 65,536 bytes is taken, and one byte more is not (rule 3).
    #[test]
    fn a_value_has_65536_bytes_at_most() {
        let of = |n: usize| read(&format!(r#"{{"token": "{}"}}"#, "a".repeat(n)), "token");
        assert_eq!(of(65_536).unwrap().len(), 65_536);
        assert_eq!(of(65_537), Err(NoValue::TooLong));
    }

    /// The text of a JSON string is read as serde_json reads it: every
    /// escape, each byte below U+0080 as Go writes it, characters past
    /// U+FFFF, and strings at random. What is no string is not read.
    #[test]
    fn a_json_string_is_read_as_serde_json_reads_it() {
        let agrees = |raw: &str| {
            let theirs: Option<String> = serde_json::from_str(raw).ok();
            let ours = text_of(raw).map(|text| String::from_utf8(text.to_vec()).unwrap());
            assert_eq!(ours, theirs, "{raw}");
        };
        for raw in [
            r#""""#,
            r#""a\"\\\/\b\f\n\r\tb""#,
            r#""a\"\\\n\u003cé\u003e\u2028""#,
            r#""\ud83d\ude00 and 😀""#,
            r#""\uD83D\uDE00""#,
            r#""\u0041\u00e9\uffff""#,
            // Halves of a pair, a pair the wrong way round, and escapes cut
            // short: none is text.
            r#""\ud83d""#,
            r#""\ud83dx""#,
            r#""\ud83d\n""#,
            r#""\ud83dA""#,
            r#""\ude00\ud83d""#,
            r#""\u12""#,
            r#""\u12g4""#,
            r#""\x41""#,
        ] {
            agrees(raw);
        }
        for no_string in [
            "", "\"", "5", "a", "'a'", "\"a", "a\"", "\"\\\"", "\"a\"b\"",
        ] {
            assert!(text_of(no_string).is_none(), "{no_string}");
        }
        // Each byte, escaped as a program may write it.
        for byte in 0u8..0x80 {
            let c = char::from(byte);
            agrees(&format!("\"\\u{byte:04x}\""));
            agrees(&serde_json::to_string(&format!("a{c}b")).unwrap());
        }
        let mut state = 0x2026_1224_u64;
        for _ in 0..20_000 {
            let mut text = String::new();
            for _ in 0..12 {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                let any = match state % 4 {
                    0 => (state >> 8) as u32 % 0x20,
                    1 => (state >> 8) as u32 % 0x80,
                    2 => (state >> 8) as u32 % 0x1_0000,
                    _ => (state >> 8) as u32 % 0x11_0000,
                };
                text.extend(char::from_u32(any));
            }
            let raw = serde_json::to_string(&text).unwrap();
            agrees(&raw);
            assert_eq!(text_of(&raw).unwrap().as_slice(), text.as_bytes());
        }
    }

    /// What a value is read into never moved: it is taken at its most, so
    /// that no copy of the value is left where the memory was before.
    #[test]
    fn the_memory_of_a_value_never_moves_as_it_grows() {
        for raw in [
            "\"abcdefgh\"".to_string(),
            format!("\"{}\"", "\\u0041".repeat(1000)),
            format!("\"{}\"", "\\ud83d\\ude00".repeat(1000)),
            format!("\"{}\"", "é".repeat(1000)),
        ] {
            let text = text_of(&raw).unwrap();
            assert!(text.len() <= raw.len() - 2);
            assert_eq!(text.capacity(), raw.len() - 2);
        }
    }

    /// The space at a value's ends is no part of what is looked for, and a
    /// value of fewer than 8 bytes without it is a short one (rule 5). The
    /// value itself keeps it.
    #[test]
    fn the_space_around_a_value_is_no_part_of_what_is_looked_for() {
        let of = |bytes: &[u8]| {
            let value = SecretValue::invented(bytes);
            assert_eq!(value.bytes(), bytes);
            (value.less_the_space_around().to_vec(), value.is_short())
        };
        for around in [
            &b"12345678"[..],
            b"12345678\n",
            b"12345678\r\n",
            b"12345678 \n\n",
            b"  12345678",
            b"\t 12345678\r",
        ] {
            assert_eq!(of(around), (b"12345678".to_vec(), false), "{around:?}");
        }
        assert_eq!(of(b" 1234 5678 "), (b"1234 5678".to_vec(), false));
        assert_eq!(of(b"1234567\n"), (b"1234567".to_vec(), true));
        assert_eq!(of(b"  1234567  "), (b"1234567".to_vec(), true));
        assert_eq!(of(b" \n"), (b"".to_vec(), true));
        assert_eq!(of(b""), (b"".to_vec(), true));
    }

    /// What a mount is, as 2.7.4 says it of each kind; and nothing where the
    /// answer is another. A word that is not known here is not passed on.
    #[test]
    fn a_mount_says_what_it_is() {
        let of = |data: &str| mount_in(format!("{{\"data\": {data}}}").as_bytes());
        for (data, mount) in [
            (
                r#"{"type": "kv", "options": {"version": "2"}, "path": "secret/"}"#,
                Mount::KvVersion2,
            ),
            (
                r#"{"type": "kv", "options": {"version": "1"}}"#,
                Mount::KvVersion1,
            ),
            (r#"{"type": "kv", "options": null}"#, Mount::KvVersion1),
            (
                r#"{"type": "transit", "options": null}"#,
                Mount::Other("transit"),
            ),
            (r#"{"type": "cubbyhole"}"#, Mount::Other("cubbyhole")),
            (r#"{"type": "invented-value-0001"}"#, Mount::NotKnown),
            (r#"{"type": ""}"#, Mount::NotKnown),
        ] {
            assert_eq!(of(data), Some(mount), "{data}");
        }
        for not_one in ["null", "{}", r#"{"type": 5}"#] {
            assert_eq!(of(not_one), None, "{not_one}");
        }
    }

    /// What a lookup says is read, and the token in it is not (rule 2).
    #[test]
    fn a_lookup_is_read_without_its_token() {
        let answer = br#"{"request_id": "x", "data": {
            "accessor": "6YFGRzJWW2GbCiimOinppJC5", "creation_ttl": 3600,
            "expire_time": "2026-12-24T18:42:24.469379846Z", "explicit_max_ttl": 7200,
            "id": "s.InventedTokenInvented01", "meta": null, "num_uses": 0, "orphan": true,
            "policies": ["default", "reader"], "renewable": true, "ttl": 3599,
            "type": "service"}, "warnings": null}"#;
        let looked = looked_up(answer).unwrap();
        assert_eq!(
            looked,
            Looked {
                kind: "service".into(),
                policies: vec!["default".into(), "reader".into()],
                accessor: "6YFGRzJWW2GbCiimOinppJC5".into(),
                orphan: true,
                ttl: 3599,
                explicit_max_ttl: 7200,
                period: None,
            }
        );
        assert!(!format!("{looked:?}").contains("Invented"));
        let periodic = br#"{"data": {"accessor": "a", "orphan": false, "period": 3600,
            "policies": [], "ttl": 1, "type": "service"}}"#;
        assert_eq!(looked_up(periodic).unwrap().period, Some(3600));
        for lacking in [
            &b""[..],
            b"{}",
            br#"{"data": null}"#,
            br#"{"data": {"accessor": "a", "orphan": true, "policies": [], "ttl": 1}}"#,
            br#"{"data": {"orphan": true, "policies": [], "ttl": 1, "type": "service"}}"#,
        ] {
            assert_eq!(looked_up(lacking), None);
        }
    }
}
