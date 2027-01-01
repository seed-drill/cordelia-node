use super::*;

use cordelia_core::protocol::SECRET_KEEPER_TPM;
use cordelia_crypto::identity::NodeIdentity;
use cordelia_crypto::native_lock::{Whose, Word};

fn identity(n: u8) -> NodeIdentity {
    NodeIdentity::from_seed([n; 32]).unwrap()
}

/// What the node of device `n` says where the phrase and each device of `have` have an
/// opener, and the device 9 one that asks for a touch.
fn holds(n: u8, have: impl Iterator<Item = u8>) -> Holds {
    let phrase = identity(100);
    let of = |device: Whose, opener: &NodeIdentity, date: u64| {
        let word = Word::by(&phrase, date, device, &opener.public_key());
        let record = Opener::record(&word, &opener.signed_kem_key().unwrap()).unwrap();
        let name = word.entry_name(&phrase.public_key()).unwrap();
        json!({ "name": name, "record": BASE64.encode(record) })
    };
    let device = |n: u8, asks: u8| Whose::Device {
        key: identity(n).public_key(),
        keeper: SECRET_KEEPER_TPM,
        asks,
    };
    let mut openers = vec![of(Whose::ThePhrase, &identity(101), 1)];
    openers.push(of(device(9, 100), &identity(209), 2));
    for one in have {
        let mut opener = of(device(one, 1), &identity(200 + one), u64::from(one));
        if one != n {
            opener["device"] = format!("device {one}").into();
        }
        openers.push(opener);
    }
    let answer = json!({
        "device": hex::encode(identity(n).public_key()),
        "phrase": hex::encode(phrase.public_key()),
        "openers": openers, "count": 3, "sent_nowhere": 0,
    });
    Holds::read(&answer).unwrap()
}

/// **Eight devices that were set up apart: each of them is told of the seven others, and
/// makes nothing,** the first as the eighth (rule 3). They are counted from the records. A
/// list of whom a value is sealed to has seven, and leaves the one with the latest word out:
/// by that the eighth would go on, and end with no copy of anything. One that asks for a
/// touch takes no place, and nor does the phrase.
#[test]
fn seven_other_devices_leave_no_place_on_the_first_and_on_the_eighth() {
    for n in [1, 4, 8] {
        let others = holds(n, 1..=8).others().unwrap();
        assert_eq!(others.len(), SECRET_OPENERS_MAX - 1, "{n}");
        assert!(!others.contains(&format!("device {n}")));
        let says = no_place_says(&others);
        assert!(others.iter().all(|other| says.contains(other)), "{says}");
    }
    // One of seven takes its own place again, and an eighth that has none finds none.
    assert_eq!(holds(7, 1..=7).others().unwrap().len(), 6);
    assert_eq!(holds(8, 1..=7).others().unwrap().len(), 7);
    let none: [String; 0] = [];
    assert_eq!(holds(1, std::iter::empty()).others().unwrap(), none);

    // A record that the phrase did not sign is no answer of the node's.
    let mut other = holds(1, 1..=2);
    other.follows = identity(102).public_key();
    assert!(other.others().is_err());
}

/// One relay that was read to its end is enough, also one that has none of the channel. With
/// none, or no relay at all, nothing goes on. **Where one of them is connected, this device still
/// reads what it has,** as on a second laptop with much memory: a person is told that, and how
/// long it takes, and not to look at a status that says that all is well.
#[test]
fn one_relay_at_least_was_read_to_its_end() {
    let relays = |said: &[(&str, bool, bool)]| {
        let one = |(relay, connected, read): &(&str, bool, bool)| json!({ "relay": relay, "connected": connected, "read": read });
        not_read_to_the_end(&said.iter().map(one).collect::<Vec<_>>())
    };
    let none = || Err(NO_RELAY_WAS_READ.to_string());
    assert_eq!(relays(&[]), none());
    assert_eq!(relays(&[("a", false, false), ("b", false, false)]), none());
    let still = relays(&[("a", false, false), ("b", true, false)]).unwrap_err();
    for says in [
        "still reads your relays",
        "a minute for each 2 MB of memory",
        "Nothing was changed.",
        "again in a few minutes",
    ] {
        assert!(still.contains(says), "{says}: {still}");
    }
    assert_eq!(relays(&[("a", true, true)]), Ok(vec![]));
    for connected in [false, true] {
        let one = relays(&[("a", connected, false), ("b", true, true)]).unwrap();
        assert!(not_read_says(&one).contains("to the end: a."));
    }
}

/// Each refusal of the chip has a next step of its own. A machine that has no chip for this is
/// told what it still does.
#[test]
fn each_refusal_of_the_chip_says_what_to_do() {
    let again = "Run cordelia secret setup again.";
    for (why, says) in [
        (Refused::NotOnThisSystem, "This Mac still carries"),
        (Refused::NoService, "systemd 256 or later"),
        (Refused::NoService, "cordelia secret login"),
        (Refused::ChipNotUsed, "systemd-analyze has-tpm2"),
        (
            Refused::ChipNotUsed,
            "libtss2-esys-3.0.2-0t64 libtss2-rc0t64",
        ),
        (Refused::NoChip, "TPM, fTPM or PTT"),
        (Refused::NoChip, "This machine still carries your secrets"),
        (Refused::ChipNotUsed, "Then run the same command again."),
        (
            Refused::Busy,
            "The chip is busy. Run the same command again.",
        ),
        (Refused::Failed, "did not keep what opens"),
        (Refused::Failed, again),
        (Refused::Failed, "If it says so again, update Cordelia."),
    ] {
        assert!(not_kept_says(why).contains(says), "{why:?}: {says}");
    }
}

/// What it is about to do names each device that opens the secrets. And the end names each
/// secret that does not open here, with why, by the name that a person knows it by.
#[test]
fn what_it_does_and_what_it_did_is_said_by_name() {
    let others = ["(able bake) \"desktop\"".to_string()];
    let about = about_says(3, &others);
    for says in [
        "opens your 3 secrets",
        &others[0],
        "Remove a device that you lost first. To see your devices, run cordelia devices.",
        "On a virtual machine the chip is a program, and keeps less.",
        "type your recovery phrase",
    ] {
        assert!(about.contains(says), "{says}: {about}");
    }
    assert!(about_says(1, &[]).contains("your secret.\nNo other device opens them."));
    assert!(about_says(0, &[]).contains("You have none yet."));
    // No more are sealed again than there can be.
    assert!(about_says(128, &[]).contains("opens your 128 secrets"));
    assert!(about_says(200, &[]).contains("opens up to 128 of your 200 secrets"));

    let left = [
        ("value/github-token".to_string(), left_says("later")),
        ("value/a\u{1b}[2J".to_string(), left_says("newer")),
        (
            "value/db".to_string(),
            not_opened_says(NotOpened::DidNotOpen),
        ),
        ("value/his".to_string(), left_says("ahead")),
        ("value/shut".to_string(), left_says("out_of_reach")),
    ];
    let more = ["! There are 1664 more".to_string()];
    let done = done_says(2, &left, &more);
    assert!(
        done.contains("opens 2 secrets now.\nThese do not open here:\n  github-token: another")
    );
    assert!(done.contains("db: your recovery phrase does not open it"));
    assert!(done.ends_with("This device opens 128 secrets at most.\n! There are 1664 more"));
    assert!(done.contains("his: its date is more than a day after the clock"));
    assert!(done.contains("shut: ") && done.contains("a copy of the files of this device"));
    assert!(
        !done.contains('\u{1b}') && !done.contains("value/"),
        "{done:?}"
    );
    let none = done_says(0, &[], &[]);
    assert!(
        !none.contains("do not open") && !none.contains("at most"),
        "{none}"
    );
}
