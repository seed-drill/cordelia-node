//! The tests of the leak check. Every value here is invented.

use rand::rngs::StdRng;
use rand::{Rng, SeedableRng};

use super::*;

const TOKEN: &str = "ghx_1b9Zk3vQe7RtYw2MnP5sLd8Hf0JcAuXg4TiO";
const URL: &str = "postgres://app:p@ss w0rd+1/2%3@db.example/main?sslmode=require";
const WORDS: &str = "caf\u{e9} \"quoted\" <b>&\\ \u{1f511} end";
const KEY: &str = "-----BEGIN INVENTED KEY-----\n\
                   MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7VJTUt9Us8cKj\n\
                   MzEfYyjiWA4R4/M2bS1GB4t7NXp98C3SC6dVMvDuictGeurT8jNbvJZHtCSuYEvu\n\
                   \n\
                   NMoSfm76oqFvAp8Gy0iz5sxjZmSnXyCdPEovGhLa0VzMaQ8s+CLOyS56YyCFGeJZ\n\
                   -----END INVENTED KEY-----\n";

fn key() -> CheckKey {
    CheckKey::of([7; 32])
}

fn rows(values: &[&str]) -> Vec<Row> {
    values
        .iter()
        .map(|value| Row::of(&key(), value.as_bytes()).unwrap())
        .collect()
}

/// What a look at `text` finds of `values`.
fn finds(values: &[&str], text: &[u8]) -> Found {
    Check::of(&key(), &rows(values)).look(&[text])
}

const STANDARD: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const URL_SAFE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Base64 as RFC 4648 writes it, by whole numbers of bits.
fn base64(bytes: &[u8], alphabet: &[u8; 64], padded: bool) -> String {
    let bits: Vec<u8> = bytes
        .iter()
        .flat_map(|byte| (0..8).rev().map(move |at| byte >> at & 1))
        .collect();
    let mut text: String = bits
        .chunks(6)
        .map(|six| (0..6).fold(0, |n, at| n << 1 | six.get(at).unwrap_or(&0)))
        .map(|six: u8| char::from(alphabet[usize::from(six)]))
        .collect();
    while padded && !text.len().is_multiple_of(4) {
        text.push('=');
    }
    text
}

fn hex_of(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn url(text: &str, plain: &str, space: &str) -> String {
    text.bytes()
        .map(|byte| match char::from(byte) {
            ' ' => space.to_string(),
            c if c.is_ascii_alphanumeric() || plain.contains(c) => c.to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

/// What Python's `json.dumps` writes between the quotes.
fn json_in_ascii(text: &str) -> String {
    let json = serde_json::to_string(text).unwrap();
    json[1..json.len() - 1]
        .chars()
        .map(|c| match c.is_ascii() {
            true => c.to_string(),
            false => c
                .encode_utf16(&mut [0; 2])
                .iter()
                .map(|unit| format!("\\u{unit:04x}"))
                .collect(),
        })
        .collect()
}

/// `text` in lines of `wide`, each with `before` before it and `end` after.
fn wrapped(text: &str, wide: usize, before: &str, end: &str) -> String {
    text.as_bytes()
        .chunks(wide)
        .map(|line| format!("{before}{}{end}", std::str::from_utf8(line).unwrap()))
        .collect()
}

/// `value` in each form that the record says is found, each with what it is.
fn forms(value: &str) -> Vec<(String, String)> {
    let mut forms = vec![
        ("as it is".to_string(), value.to_string()),
        ("with Windows line ends".into(), value.replace('\n', "\r\n")),
        ("indented".into(), value.replace('\n', "\n\t    ")),
        ("with blank lines".into(), value.replace('\n', " \n\n")),
        ("on one line".into(), value.replace('\n', " ")),
        (
            "with a line end for each space".into(),
            value.replace(' ', "\n"),
        ),
        ("less the space around".into(), value.trim().into()),
        ("hex".into(), hex_of(value.as_bytes())),
        ("HEX".into(), hex_of(value.as_bytes()).to_uppercase()),
        (
            "xxd -p".into(),
            wrapped(&hex_of(value.as_bytes()), 60, "", "\n"),
        ),
        (
            "a digit, and hex".into(),
            format!("a{}", hex_of(value.as_bytes())),
        ),
        ("json".into(), serde_json::to_string(value).unwrap()),
        ("json in ascii".into(), json_in_ascii(value)),
        (
            "json of PHP".into(),
            json_in_ascii(value).replace('/', "\\/"),
        ),
        (
            "json of Go".into(),
            json_in_ascii(value)
                .replace('<', "\\u003c")
                .replace('&', "\\u0026"),
        ),
    ];
    for (plain, space) in [
        ("-._~", "%20"),
        ("-._~!*'()", "%20"),
        ("-._*", "+"),
        ("", "+"),
    ] {
        let encoded = url(value, plain, space);
        forms.push((
            format!("url, {plain}"),
            format!("https://a.example/?t={encoded}&u=1"),
        ));
        let lower = url(&value.to_lowercase(), plain, space).to_lowercase();
        if value.to_lowercase() == value {
            forms.push((format!("url in lower case, {plain}"), lower));
        }
    }
    // Each of the three places that a value can have in base64, with text
    // after it and with none, and the wrapping of `base64`, of `openssl
    // base64` on Windows, of a block that is indented, and an odd one.
    let ways = [
        ("", 76, "", "\n"),
        ("u", 64, "", "\r\n"),
        ("user:", 60, "    ", "\n"),
    ];
    for (before, wide, indent, end) in ways {
        for (after, alphabet, padded) in [
            ("", STANDARD, true),
            ("", URL_SAFE, false),
            ("@host/and/more", STANDARD, false),
            ("\n", URL_SAFE, true),
        ] {
            let whole = format!("{before}{value}{after}");
            let text = base64(whole.as_bytes(), alphabet, padded);
            let what = format!("base64 of {whole:?}");
            for wide in [wide, 19] {
                let lines = wrapped(&text, wide, indent, end);
                forms.push((format!("{what} in lines of {wide}"), lines));
            }
            // In a JSON string, as Python and as PHP write one.
            let lines = wrapped(&text, wide, "", end);
            let json = serde_json::to_string(&lines).unwrap();
            forms.push((format!("{what} in JSON, by PHP"), json.replace('/', "\\/")));
            forms.push((format!("{what} in JSON"), json));
            forms.push((what, text));
        }
    }
    let hex = serde_json::to_string(&wrapped(&hex_of(value.as_bytes()), 60, "", "\n"));
    forms.push(("xxd -p in JSON".into(), hex.unwrap()));
    forms
}

/// Rule 7: a value is found in a text in each form that the check undoes,
/// whatever stands beside it, and by the place of its own row.
#[test]
fn a_value_is_found_in_each_form() {
    let values = ["another-invented-value", TOKEN, URL, WORDS, KEY, "8 bytes!"];
    let rows = rows(&values);
    let key = key();
    let check = Check::of(&key, &rows);
    for (at, value) in values.iter().enumerate() {
        for (what, form) in forms(value) {
            for text in [
                format!("The value is:\n\n{form}\n\nand more of the text.\n"),
                format!("token={form}"),
            ] {
                let found = check.look(&[text.as_bytes()]);
                assert_eq!(found, Found::Value(at), "{what} in {text:?}");
            }
        }
    }
}

/// A word before base64 or hex can be read as more of it, on its line or at
/// the end of the line before: the value is found after a word of any length.
#[test]
fn a_value_is_found_after_a_word_that_could_be_more_of_it() {
    let (key, rows) = (key(), rows(&[TOKEN]));
    let check = Check::of(&key, &rows);
    let base64 = base64(format!("user:{TOKEN}").as_bytes(), STANDARD, true);
    let hex = hex_of(TOKEN.as_bytes());
    for word in ["", "a", "be", "add", "deed", "a/faded_-face"] {
        for (between, form) in [("", &base64), ("\n", &base64), ("", &hex), ("\n", &hex)] {
            let text = format!("see {word}{between}{form}");
            assert_eq!(check.look(&[text.as_bytes()]), Found::Value(0), "{text:?}");
        }
    }
}

/// **The check finds each form that the cleaning of a run's output finds**
/// (`secret_forms`, rule 5), but one line of a value of several, which has no
/// row. Two of the cleaning's forms of base64 are only that part of a longer
/// text's which the value alone decides: the longer text is what stands in a
/// memory file, and is found.
#[test]
fn each_form_that_a_run_cleans_is_found() {
    use cordelia_core::secret_forms::{lines, plain, wrapped as wrapped_forms};
    let values = [TOKEN, URL, WORDS, KEY.trim(), "8 bytes!"];
    let rows = rows(&values);
    let key = key();
    let check = Check::of(&key, &rows);
    for (at, value) in values.iter().enumerate() {
        let is_found = |form: &[u8]| check.look(&[form]) == Found::Value(at);
        let bytes = value.as_bytes();
        let lines = lines(bytes);
        let (mut found, mut within) = (0, 0);
        for form in plain(bytes) {
            let shown = String::from_utf8_lossy(&form).into_owned();
            // The cleaning tries each set of plain characters with each way to
            // write a space. No tool writes a space and a `+` both as `+`:
            // nobody could read that back.
            let is_no_tools = value.contains(' ')
                && value.contains('+')
                && !shown.contains(' ')
                && !shown.contains("%20")
                && !shown.contains("%2B")
                && !shown.contains("%2b");
            assert!(
                is_found(&form) || lines.contains(&form) || is_no_tools,
                "{shown}"
            );
            found += 1;
        }
        let longer: Vec<String> = (0..3)
            .flat_map(|before| {
                let text = format!("{}{value}, and more", &"abc"[..before]);
                [STANDARD, URL_SAFE].map(|alphabet| base64(text.as_bytes(), alphabet, true))
            })
            .collect();
        for form in wrapped_forms(bytes) {
            let shown = std::str::from_utf8(&form).unwrap();
            if !is_found(&form) {
                let whole = longer.iter().find(|text| text.contains(shown));
                assert!(is_found(whole.unwrap().as_bytes()), "{shown}");
                within += 1;
            }
        }
        assert!(found >= 48 && within <= 6, "{value:?}: {found}, {within}");
    }
}

/// A value of 8 bytes has a row, and one of 7 has none, whatever space is
/// around it. A value is looked for less that space.
#[test]
fn a_value_under_8_bytes_has_no_row() {
    let of = |value: &str| Row::of(&key(), value.as_bytes());
    assert!(of("").is_none());
    assert!(of("7 bytes").is_none());
    assert!(of("  7 bytes\r\n").is_none());
    assert_eq!(of("8 bytes!").unwrap().length, 8);
    assert_eq!(of("\n 8 bytes!\r\n"), of("8 bytes!"));
    assert_eq!(finds(&["\n 8 bytes!\n"], b"has 8 bytes!"), Found::Value(0));
}

/// What the record says is not found: so that nobody reads more into the
/// check than it does.
#[test]
fn what_the_check_does_not_find() {
    let line = KEY.lines().nth(1).unwrap();
    let twice = base64(
        base64(TOKEN.as_bytes(), STANDARD, true).as_bytes(),
        STANDARD,
        true,
    );
    let quoted = KEY.replace('\n', "\n> ");
    for text in [
        &TOKEN[..TOKEN.len() - 1],
        &TOKEN[1..],
        &TOKEN.to_lowercase(),
        &TOKEN.chars().rev().collect::<String>(),
        &format!("{} {}", &TOKEN[..20], &TOKEN[20..]),
        line,
        &twice,
        &quoted,
    ] {
        assert_eq!(
            finds(&[TOKEN, KEY], text.as_bytes()),
            Found::Nothing,
            "{text}"
        );
    }
}

/// Each text of an entry is looked in, and a value that would begin in one
/// and end in the next is in neither.
#[test]
fn each_text_is_looked_in_by_itself() {
    let (key, rows) = (key(), rows(&[TOKEN]));
    let check = Check::of(&key, &rows);
    let (one, two) = TOKEN.as_bytes().split_at(20);
    assert_eq!(
        check.look(&[b"notes.md", TOKEN.as_bytes()]),
        Found::Value(0)
    );
    assert_eq!(check.look(&[TOKEN.as_bytes(), b"text"]), Found::Value(0));
    assert_eq!(check.look(&[one, two]), Found::Nothing);
    assert_eq!(check.look(&[]), Found::Nothing);
}

/// With no row nothing is looked for, and it takes nothing.
#[test]
fn with_no_row_it_takes_nothing() {
    let key = key();
    let (found, took) = Check::of(&key, &[]).looks(&[TOKEN.as_bytes()]);
    assert_eq!((found, took), (Found::Nothing, Took::default()));
}

/// A row is of its device's key: under another key it is another row, and
/// finds nothing.
#[test]
fn a_row_is_of_its_own_key() {
    let other = CheckKey::of([8; 32]);
    let (ours, others) = (rows(&[TOKEN]), Row::of(&other, TOKEN.as_bytes()).unwrap());
    assert_ne!(ours[0].hash, others.hash);
    assert_eq!(
        Check::of(&other, &ours).look(&[TOKEN.as_bytes()]),
        Found::Nothing
    );
    assert_eq!(format!("{others:?}"), "Row");
}

/// The bytes of a row, so that a node reads the rows that an earlier version
/// of the run made. The two hashes are Python's `hmac` and `hashlib`.
#[test]
fn the_bytes_of_a_row() {
    let row = Row::of(&key(), b"an invented value of 32 bytes...").unwrap();
    assert_eq!(row.length, 32);
    assert_eq!(row.last, LAST_BITS);
    assert_eq!(hex_of(&row.hash), SLOW_HASH);
}
const LAST_BITS: u16 = 0x33f3;
const SLOW_HASH: &str = "148e7bbefad3f780142e35782aa6c4e3447567ee88608237919ea20409ce663c";

/// A value of `long` bytes that `random` chooses, of the bytes `of`.
fn invented(random: &mut StdRng, of: &[u8], long: usize) -> String {
    (0..long)
        .map(|_| char::from(of[random.gen_range(0..of.len())]))
        .collect()
}

/// A value anywhere in a text of random bytes of its own kind is found, in
/// base64, hex and as it is, and a text that does not hold it finds none.
#[test]
fn a_value_is_found_wherever_it_stands() {
    let mut random = StdRng::seed_from_u64(7);
    for turn in 0..160 {
        let of: &[u8] = [&b"ab"[..], b"aB3-/ \n", b"%+\\n2f ", STANDARD][turn % 4];
        let long = random.gen_range(8..90);
        let value = invented(&mut random, of, long);
        let Some(row) = Row::of(&key(), value.as_bytes()) else {
            continue;
        };
        let (before, after) = (random.gen_range(0..70), random.gen_range(0..70));
        let (before, after) = (
            invented(&mut random, of, before),
            invented(&mut random, of, after),
        );
        let text = format!("{before}{value}{after}");
        let wide = random.gen_range(4..80);
        let (key, rows) = (key(), [row]);
        let check = Check::of(&key, &rows);
        for form in [
            text.clone(),
            wrapped(&base64(text.as_bytes(), STANDARD, true), wide, "", "\n"),
            wrapped(&base64(text.as_bytes(), URL_SAFE, false), wide, " ", "\r\n"),
            wrapped(&hex_of(text.as_bytes()), wide, "", "\n"),
        ] {
            let found = check.look(&[form.as_bytes()]);
            // Two bytes alone can say one beginning again and again.
            let of_two = turn % 4 == 0 && found == Found::TooMuch(0);
            assert!(found == Found::Value(0) || of_two, "{value:?} in {form:?}");
        }
        let other = invented(&mut random, STANDARD, 2000);
        assert_eq!(check.look(&[other.as_bytes()]), Found::Nothing);
    }
}

/// A page of links is not refused where one secret is a link, nor a page of
/// tokens where one secret is a token of that maker: values that begin alike
/// cost nothing.
#[test]
fn what_begins_as_a_value_does_costs_nothing() {
    let mut random = StdRng::seed_from_u64(11);
    let of = b"ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789";
    let mut one = |first: &str| format!("{first}{}", invented(&mut random, of, 24));
    let firsts = [
        "https://hooks.example/services/",
        "sk-proj-",
        "github_pat_",
        "eyJhbGciOiJIUzI1NiJ9.",
    ];
    let values = firsts.map(&mut one);
    let values: Vec<&str> = values.iter().map(String::as_str).collect();
    let (key, rows) = (key(), rows(&values));
    let check = Check::of(&key, &rows);
    for first in firsts.into_iter().chain(["https://docs.example/page/"]) {
        let page: String = (0..1000).map(|_| format!("- {}\n", one(first))).collect();
        let (found, took) = check.looks(&[page.as_bytes()]);
        assert_eq!(found, Found::Nothing, "{first}");
        assert!(took.slow < 30, "{first}: {took:?}");
    }
}

/// What a row costs a text that says the end of its value again and again: a
/// slow hash each time, up to the most, and then the text is refused by the
/// name of that row.
#[test]
fn a_text_gets_so_many_slow_hashes_and_no_more() {
    let values = [TOKEN, "https://an-invented-user@errors.example.com"];
    let (key, rows) = (key(), rows(&values));
    let check = Check::of(&key, &rows);
    let links = |many: usize| -> String {
        let link = |n| format!("- a link to a page of https://{n:06}.example.com\n");
        (0..many).map(link).collect()
    };
    let (found, took) = check.looks(&[links(200).as_bytes()]);
    assert_eq!(found, Found::Nothing);
    assert!((200..210).contains(&took.slow), "{took:?}");

    let last = format!("{}{TOKEN}", links(1200));
    let (found, took) = check.looks(&[last.as_bytes()]);
    assert_eq!(found, Found::TooMuch(1));
    assert_eq!(took.slow, SECRET_CHECK_SLOW_MAX);
    // The name and the text of one entry have the one most between them.
    let (one, other) = (links(600), links(600));
    let (found, took) = check.looks(&[one.as_bytes(), other.as_bytes()]);
    assert_eq!(found, Found::TooMuch(1));
    assert_eq!(took.slow, SECRET_CHECK_SLOW_MAX);
}

/// Values of one length that end alike take one slow hash between them.
#[test]
fn values_of_one_length_take_one_hash() {
    let values = [
        "monday-at-example",
        "friday-at-example",
        "wednesday-at-example",
    ];
    let (key, rows) = (key(), rows(&values));
    let check = Check::of(&key, &rows);
    let (found, took) = check.looks(&[b"and somebody-else-at-example"]);
    assert_eq!((found, took.slow), (Found::Nothing, 2));
    // One that is longer than the text before its end takes none.
    let (found, took) = check.looks(&[b"or-one-at-example"]);
    assert_eq!((found, took.slow), (Found::Nothing, 1));
    for (at, value) in values.iter().enumerate() {
        assert_eq!(check.look(&[value.as_bytes()]), Found::Value(at));
    }
}

/// The fast hashes of a text have a bound of their own: at most twelve for
/// each byte, whatever the text is.
#[test]
fn a_text_takes_at_most_twelve_fast_hashes_a_byte() {
    let (key, rows) = (key(), rows(&["8 bytes!"]));
    let check = Check::of(&key, &rows);
    let mut random = StdRng::seed_from_u64(8);
    let long = 60 * 1024;
    let mut texts = vec!["0123abCD".repeat(long / 8), "%2".repeat(long / 2)];
    texts.push(format!("\\/{}", "0f".repeat(long / 2 - 1)));
    for of in [&b"0f"[..], b"0f+%", b"0f+%\\n", b"\\+%", STANDARD] {
        texts.push(invented(&mut random, of, long));
    }
    let mut most = 0;
    for text in texts {
        let (_, took) = check.looks(&[text.as_bytes()]);
        most = most.max(took.fast);
    }
    assert!(most <= 12 * long, "{most}");
}

/// `spaced` says the same as a slow reading of its rule: one space for each run
/// of white space, or one line end for a run that has one.
#[test]
fn each_run_of_white_space_is_one_space() {
    let mut random = StdRng::seed_from_u64(9);
    for _ in 0..3000 {
        let long = random.gen_range(0..40);
        let text = invented(&mut random, b"ab \t\r\n\n", long);
        let one_at_each_end = format!("|{text}|");
        let words: Vec<&str> = one_at_each_end.split_ascii_whitespace().collect();
        let made = spaced(one_at_each_end.as_bytes(), b' ');
        assert_eq!(String::from_utf8_lossy(&made), words.join(" "), "{text:?}");

        let mut slowly = text.replace('\r', "\n").replace('\t', " ");
        loop {
            let was = slowly.clone();
            for (space, one) in [(" \n", "\n"), ("\n ", "\n"), ("\n\n", "\n"), ("  ", " ")] {
                slowly = slowly.replace(space, one);
            }
            if slowly == was {
                break;
            }
        }
        let made = spaced(text.as_bytes(), b'\n');
        assert_eq!(String::from_utf8_lossy(&made), slowly, "{text:?}");
    }
}

/// **A value is found however its white space was changed** (rule 7): a space
/// that became a line end, a line end that became a space, and more of either,
/// as it is and in each encoding that is undone.
#[test]
fn a_value_is_found_however_its_white_space_was_changed() {
    let phrase = "correct horse battery staple invented";
    let on_one_line = KEY.split_ascii_whitespace().collect::<Vec<_>>().join(" ");
    let texts = [
        (
            0,
            "the phrase is correct horse battery\nstaple invented".into(),
        ),
        (
            0,
            "- it is correct horse\r\n  battery staple\r\n  invented\r\n".into(),
        ),
        (0, "correct  horse battery\tstaple   invented".into()),
        (1, format!("echo {on_one_line}")),
        (1, KEY.replace('\n', "  ")),
    ];
    let values = [phrase, KEY];
    for (at, text) in &texts {
        let encoded = [
            base64(text.as_bytes(), STANDARD, true),
            hex_of(text.as_bytes()),
            url(text, "-._~", "+"),
            serde_json::to_string(text).unwrap(),
        ];
        for form in encoded.iter().chain([text]) {
            assert_eq!(
                finds(&values, form.as_bytes()),
                Found::Value(*at),
                "{form:?}"
            );
        }
    }
    assert_eq!(
        finds(
            &["Server=db;  Password=in vented-9"],
            b"Server=db;\nPassword=in\n\tvented-9"
        ),
        Found::Value(0)
    );
}

/// Ordinary words take one fast hash for each byte and no more, on however long
/// a line: a space ends a run of base64 and of hex, and only a line end does
/// not. So base64 whose line ends became spaces is not found.
#[test]
fn words_are_not_read_as_base64() {
    let (key, rows) = (key(), rows(&["8 bytes!", TOKEN]));
    let check = Check::of(&key, &rows);
    let words = "and a dead cafe is added to each of these words ".repeat(1000);
    let (found, took) = check.looks(&[words.as_bytes()]);
    assert_eq!(found, Found::Nothing);
    assert!(took.fast <= words.len(), "{took:?}");
    let encoded = base64(TOKEN.as_bytes(), STANDARD, true);
    let (lines, spaces) = (
        wrapped(&encoded, 19, "", "\n"),
        wrapped(&encoded, 19, "", " "),
    );
    assert_eq!(check.look(&[lines.as_bytes()]), Found::Value(1));
    assert_eq!(check.look(&[spaces.as_bytes()]), Found::Nothing);
}

/// What a check takes, printed:
/// `cargo test --release -p cordelia-crypto leak::tests::a_measure -- --ignored --nocapture`.
#[test]
#[ignore = "a measurement, printed: run by hand in release"]
fn a_measure() {
    let mut random = StdRng::seed_from_u64(10);
    let long = 60 * 1024;
    let at_most = |mut text: String| {
        while text.len() > long {
            text.pop();
        }
        text
    };
    let prose = concat!(
        include_str!("../../../../docs/vision.md"),
        include_str!("../../../../docs/decisions/2026-12-22-secrets.md"),
        include_str!("../../../../docs/decisions/2026-10-04-a-persons-devices.md")
    );
    let code = concat!(include_str!("../leak.rs"), include_str!("../entry.rs"));
    let all64 = invented(&mut random, STANDARD, long);
    let link = |n: usize| format!("- https://docs.example.com/page/{n:06}/x.html\n");
    let host = |n: usize| format!("see https://{n:06}.example.com\n");
    let mut maker = StdRng::seed_from_u64(12);
    let token = |_| format!("sk-proj-{}\n", invented(&mut maker, &STANDARD[..62], 48));
    let texts = [
        ("prose", at_most(prose.into())),
        ("code", at_most(code.repeat(2))),
        ("a note of 4 KB", prose[..4096].into()),
        ("base64 in lines", at_most(wrapped(&all64, 76, "", "\n"))),
        (
            "hex, one line",
            invented(&mut random, b"0123456789abcdef", long),
        ),
        ("%, + and \\", invented(&mut random, b"0f+%\\n", long)),
        (
            "hex in a JSON string",
            format!(
                "\\n{}",
                invented(&mut random, b"0123456789abcdef", long - 2)
            ),
        ),
        ("words, one a line", at_most("a-word-of-it\n".repeat(long))),
        ("1,336 links", at_most((0..5000).map(link).collect())),
        (
            "tokens of one maker",
            at_most((0..2000).map(token).collect()),
        ),
        ("a value's end", at_most((0..5000).map(host).collect())),
    ];
    let tokens = |random: &mut StdRng, many: usize, first: &str, long: usize| -> Vec<Row> {
        let of = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
        (0..many)
            .map(|n| format!("{first}{}", invented(random, of, long + n % 5)))
            .map(|value| Row::of(&key(), value.as_bytes()).unwrap())
            .collect()
    };
    let mut twenty = tokens(&mut random, 16, "", 40);
    twenty.extend(rows(&[
        "8 bytes!",
        "https://an-invented-user@errors.example.com",
    ]));
    twenty.extend(tokens(&mut random, 1, "sk-proj-", 48));
    twenty.extend(tokens(
        &mut random,
        1,
        "https://hooks.example/services/",
        24,
    ));
    let sets = [
        ("1 row of 40", tokens(&mut random, 1, "", 40)),
        ("20 rows, two of them links", twenty),
        ("200 rows of 40", tokens(&mut random, 200, "", 40)),
        ("1024 rows of 8", tokens(&mut random, 1024, "", 8)),
    ];
    let began = std::time::Instant::now();
    for _ in 0..200 {
        std::hint::black_box(key().slow_hash(TOKEN.as_bytes()));
    }
    println!("one slow hash: {:?}", began.elapsed() / 200);
    let long_value = vec![b'a'; 64 * 1024];
    let began = std::time::Instant::now();
    std::hint::black_box(key().slow_hash(&long_value));
    println!("one slow hash of 64 KB: {:?}", began.elapsed());
    let (key, fast) = (key(), key().fast());
    let began = std::time::Instant::now();
    for at in 0..100_000 {
        std::hint::black_box(bits_of(
            &fast,
            &all64.as_bytes()[at % (long - LAST)..][..LAST],
        ));
    }
    println!("one fast hash: {:?}", began.elapsed() / 100_000);
    for (rows_are, rows) in &sets {
        let check = Check::of(&key, rows);
        for (text_is, text) in &texts {
            let began = std::time::Instant::now();
            let (found, took) = check.looks(&[b"notes.md", text.as_bytes()]);
            println!(
                "{rows_are:30} {text_is:20} {:6} bytes {:7.1} ms {:7} fast {:5} slow {found:?}",
                text.len(),
                began.elapsed().as_secs_f64() * 1000.0,
                took.fast,
                took.slow,
            );
        }
    }
}
