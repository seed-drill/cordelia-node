use super::*;

fn token() -> SecretName {
    SecretName::of("github-token").unwrap()
}

/// What is kept of `given`, from a pipe, or what is said.
fn from(given: &[u8]) -> Result<Vec<u8>, String> {
    let value = from_a_pipe(&token(), given).map_err(|why| why.to_string())?;
    Ok(value.bytes().to_vec())
}

/// **A value of one line from a pipe loses the line end behind it, as `$(...)` in a shell does,
/// and one of several lines is kept to the byte** (rule 5). `echo token | cordelia secret set`
/// would else keep a token that does not work, and nobody would see why.
#[test]
fn a_value_of_one_line_loses_its_line_end_and_one_of_several_is_kept_to_the_byte() {
    for (given, kept) in [
        (&b"token"[..], &b"token"[..]),
        (b"token\n", b"token"),
        (b"token\r\n", b"token"),
        (b"token\n\n\n", b"token"),
        (b"token\r", b"token\r"),
        (b" a b\t\n", b" a b\t"),
        ("pässwörd\n".as_bytes(), "pässwörd".as_bytes()),
        (b"\xff\xfe\n", b"\xff\xfe"),
        (b"-----BEGIN\nit\n-----END\n", b"-----BEGIN\nit\n-----END\n"),
        (b"one\r\ntwo\r\n", b"one\r\ntwo\r\n"),
        (b"\ntoken\n", b"\ntoken\n"),
    ] {
        assert_eq!(from(given).as_deref(), Ok(kept), "{given:?}");
    }
}

/// 1 to 4,096 bytes, without that line end. No program can be given a zero byte in a variable.
#[test]
fn an_empty_value_a_long_one_and_one_with_a_zero_byte_are_refused() {
    let long = |bytes: usize| vec![b'x'; bytes];
    let most = SECRET_NATIVE_VALUE_MAX_BYTES;
    for end in [&b""[..], b"\n", b"\r\n"] {
        let given = [&long(most)[..], end].concat();
        assert_eq!(from(&given).unwrap().len(), most);
    }
    let lines = |bytes: usize| [&b"x\n"[..], &long(bytes - 2)].concat();
    assert_eq!(from(&lines(most)).unwrap().len(), most);
    for given in [
        long(most + 1),
        [&long(most + 1)[..], b"\n"].concat(),
        lines(most + 1),
        lines(most + 2),
        long(100 * most),
    ] {
        let said = from(&given).unwrap_err();
        assert!(said.contains("too long"), "{said}");
    }
    for given in [&b"\n"[..], b"\r\n", b"\n\n"] {
        assert_eq!(from(given).unwrap_err(), AN_EMPTY_VALUE);
    }
    let said = from(b"").unwrap_err();
    assert!(said.contains("cordelia secret set github-token < <file>"));
    for given in [&b"to\0ken"[..], b"\0", b"token\0\n", b"a\nb\0\n"] {
        assert_eq!(from(given).unwrap_err(), A_ZERO_BYTE);
    }
}

/// Another device of the person's, as the node names it.
fn desktop() -> Value {
    json!({ "named": "(able bake) \"desktop\"", "label": "desktop" })
}

/// An answer of the node's, of a device that opens, with what `other` says.
fn answer(other: Value) -> Value {
    let mut all = json!({
        "stands": "opens", "value": null, "reference": null, "is_full": false, "date": 1_800_000_000,
        "looked_for": false, "sync": true,
        "opener": {
            "block": "AQI=", "phrase": "07".repeat(32),
            "openers": [
                { "name": "opener/phrase", "record": "AQ==" },
                { "name": "opener/a/1", "record": "Ag==", "device": null },
                { "name": "opener/b/1", "record": "Aw==", "device": desktop() },
            ],
        },
    });
    for (part, is) in other.as_object().unwrap() {
        all[part] = is.clone();
    }
    all
}

fn held(other: Value) -> Holds {
    Holds::read(&answer(other)).expect("it is read")
}

/// **How this device stands is said before anything is asked for** (rule 3), and each refusal
/// has a next step.
#[cfg(target_os = "linux")]
#[test]
fn a_device_that_signs_nothing_says_why_and_what_to_do() {
    let (opener, date) = (held(json!({})), 1_800_000_000);
    let signs = opener.signs().unwrap();
    assert_eq!(signs.1, date);
    assert_eq!(signs.0.devices, ["this device", "(able bake) \"desktop\""]);
    assert_eq!(signs.0.openers.len(), 3);
    let why = |other: Value| held(other).signs().err().unwrap().to_string();
    let not_set_up = why(json!({ "stands": "is_not_set_up", "opener": null }));
    assert!(not_set_up.contains("cordelia secret setup"), "{not_set_up}");
    let no_place = why(json!({ "stands": "has_no_place", "opener": null }));
    assert!(no_place.contains("cordelia devices"), "{no_place}");
    let no_time = why(json!({ "date": null }));
    assert!(
        no_time.starts_with(
            "No relay has checked the clock of this machine since it started or woke. Run \
             cordelia status."
        ),
        "{no_time}"
    );
    for broken in [
        json!({ "stands": "another" }),
        json!({ "opener": null }),
        json!({ "value": { "hash": "07" } }),
        json!({ "is_full": null }),
    ] {
        assert!(Holds::read(&answer(broken.clone())).is_none(), "{broken}");
    }
}

/// A Mac keeps none yet, and says so whatever the node says of it.
#[cfg(not(target_os = "linux"))]
#[test]
fn a_mac_signs_nothing_and_says_why() {
    for stands in [
        json!({}),
        json!({ "stands": "is_not_set_up", "opener": null }),
    ] {
        let why = held(stands).signs().err().unwrap().to_string();
        assert!(why.contains("keeps no secrets on a Mac yet"), "{why}");
        assert!(why.ends_with(NOTHING_CHANGED), "{why}");
    }
}

/// What a person reads before they end a value: its day, its device, and that it is the only
/// copy (rule 5). Of a name that is both, both things. And after a `set` the devices that have a
/// copy, how an agent uses it, and to keep it elsewhere too.
#[test]
fn a_person_is_told_that_it_is_the_only_copy() {
    let value = json!({
        "hash": "07".repeat(32), "date": 1_799_900_000, "set_by": desktop(), "newer": false,
    });
    let holds = held(json!({ "value": value }));
    let value = holds.value.as_ref().unwrap();
    let set = "set at 04:13 UTC on 2027-01-14 by (able bake) \"desktop\"";
    assert_eq!(value.set(1_800_000_000), set);
    let over = takes_its_place_says(&token(), value);
    assert!(over.contains(set) && over.contains("Nobody can get it back."));
    let parts = Parts {
        vault: "work".into(),
        mount: "secret".into(),
        path: "github".into(),
        field: "token".into(),
    };
    let gone = destroys_says(&token(), value, None);
    for says in [
        set,
        "Cordelia has the only copy. Nobody can get it back.",
        "If somebody saw the value, change it where it is from.",
    ] {
        assert!(gone.contains(says), "{gone}");
    }
    assert!(!gone.contains("vault"), "{gone}");
    let both = destroys_says(&token(), value, Some(Some(&parts)));
    assert!(both.contains(set) && both.contains("vault work, mount secret"));
    assert!(destroys_says(&token(), value, Some(None)).contains("vault"));
    assert!(!destroyed_says(&token(), None).contains("vault"));
    assert!(destroyed_says(&token(), Some(&parts)).contains("vault work"));

    let devices = [
        "this device".to_string(),
        "(able bake) \"desktop\"".to_string(),
    ];
    let says = set_says(&token(), &devices, false);
    for part in [
        "  this device\n  (able bake) \"desktop\"\n",
        "cordelia secret run --env <VAR>=github-token -- <program>",
        "Never allow cordelia secret run with any program.",
        "cordelia secret names --session",
    ] {
        assert!(says.contains(part), "{says}");
    }
    assert!(says.ends_with("Keep the value where you got it from, too."));
    assert!(!says.contains("too short"));
    assert!(set_says(&token(), &devices, true).contains("too short to hide"));
}

/// Only a chip that works, and does not open what this device keeps, sends a person to `setup`.
/// A busy one says so, and to run the command again.
#[test]
fn a_busy_chip_sends_nobody_to_setup() {
    for why in Refused::ALL {
        let says = not_opened_says(why);
        let to_setup = says.ends_with("cordelia secret setup");
        assert_eq!(to_setup, why == Refused::DoesNotOpen, "{says}");
    }
    let busy = not_opened_says(Refused::Busy);
    assert!(busy.starts_with("The chip is busy. Run the same command again."));
}
