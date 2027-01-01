use super::*;

use crate::secret_cmd::chip::tests::by;
use crate::secret_cmd::chip::tests::stand_in::{Does, OF_NONE, StandInChip, kind};

/// **An opener is made only where the chip gave its seed back,** over a connection of its own
/// (rule 2). Another seed is refused, and one that no chip kept is not opened at all. What is
/// told is public, and is of the seed that the chip has.
#[test]
fn a_seed_that_the_chip_does_not_give_back_makes_no_opener() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let Answer::Made { block, key, kem } = makes(&by(&stand_in)).unwrap() else {
        panic!("it answers something else");
    };
    assert_eq!(stand_in.connections(), 2);
    let seeds = stand_in.seeds();
    let seed: [u8; 32] = seeds[0][..].try_into().unwrap();
    let opener = NodeIdentity::from_seed(seed).unwrap();
    assert_eq!(key, hex::encode(opener.public_key()));
    assert_eq!(
        kem,
        hex::encode(opener.signed_kem_key().unwrap().to_bytes())
    );
    let block = BASE64.decode(block).unwrap();
    assert_eq!(*by(&stand_in).opens(&block).unwrap(), seed);
    // A new one each time.
    makes(&by(&stand_in)).unwrap();
    assert_ne!(stand_in.seeds()[0], stand_in.seeds()[1]);

    let stand_in = StandInChip::that(Does::GivesAnother);
    assert_eq!(makes(&by(&stand_in)), Err(Refused::Failed));
    assert_eq!(stand_in.connections(), 2);
    let stand_in = StandInChip::that(Does::Keeps(kind(OF_NONE[0].1)));
    assert_eq!(makes(&by(&stand_in)), Err(Refused::NoChip));
    assert_eq!(stand_in.connections(), 1);
}

/// A shell in the place of the short process, which runs `script` with `given` as its `$1`.
fn that_runs(script: &str, given: &str) -> Command {
    let mut shell = Command::new("/bin/sh");
    shell.args(["-c", script, "sh", given]);
    shell
}

/// **How the process ended is what is said** (rule 2): one that its alarm ended waited for a
/// chip that is busy, and any other end is a failure, whatever it wrote before. What it
/// answers is checked, and its environment is empty.
#[test]
fn how_the_short_process_ended_says_why_there_is_no_opener() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let answer = makes(&by(&stand_in)).unwrap();
    let made = serde_json::to_string(&answer).unwrap();
    let says = |script: &str, given: &str| made_by(that_runs(script, given));

    let opener = says("cat > /dev/null; printf %s \"$1\"", &made).unwrap();
    let seed: [u8; 32] = stand_in.seeds()[0][..].try_into().unwrap();
    let its = NodeIdentity::from_seed(seed).unwrap();
    assert_eq!(opener.key, its.public_key());
    assert_eq!(opener.kem, its.signed_kem_key().unwrap());
    assert_eq!(*by(&stand_in).opens(&opener.block).unwrap(), seed);

    // Each reason comes through as it is.
    for why in [
        Refused::NotOnThisSystem,
        Refused::NoService,
        Refused::ChipNotUsed,
        Refused::NoChip,
        Refused::Busy,
        Refused::Failed,
    ] {
        let given = serde_json::to_string(&Answer::Refused(why)).unwrap();
        assert_eq!(says("printf %s \"$1\"", &given), Err(why));
    }

    // It was asked to make one, with nothing in its environment.
    let here = "$HOME$USER$CARGO_MANIFEST_DIR";
    assert!(std::env::var_os("HOME").is_some() || std::env::var_os("USER").is_some());
    let script = format!("[ \"$(cat)\" = make ] && [ -z \"{here}\" ] && printf %s \"$1\"");
    assert!(says(&script, &made).is_ok());

    let printed = "printf %s \"$1\"; ";
    assert_eq!(
        says(&format!("{printed}kill -ALRM $$"), &made),
        Err(Refused::Busy)
    );
    let another = NodeIdentity::generate().unwrap().signed_kem_key().unwrap();
    let another = hex::encode(another.to_bytes());
    let of_another = made.replace(&hex::encode(opener.kem.to_bytes()), &another);
    assert_ne!(of_another, made);
    for (script, given) in [
        (&format!("{printed}kill -SEGV $$")[..], &made[..]),
        (&format!("{printed}exit 1"), &made),
        (printed, ""),
        (printed, "no JSON"),
        (printed, r#"{"made":{"block":"","key":"","kem":""}}"#),
        (printed, &of_another),
        ("while printf %1000s; do :; done", ""),
    ] {
        assert_eq!(says(script, given), Err(Refused::Failed), "{script}");
    }
    let not_there = Command::new("/no/such/program");
    assert_eq!(made_by(not_there), Err(Refused::Failed));
}
