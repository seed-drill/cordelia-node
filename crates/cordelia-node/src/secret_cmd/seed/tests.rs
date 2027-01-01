use super::*;

use cordelia_core::protocol::{SECRET_ASKS_NOTHING, SECRET_KEEPER_TPM, SECRET_PHRASE_OPENER_NAME};
use cordelia_crypto::native_lock::{Whose, Word};

use crate::secret_cmd::chip::tests::by;
use crate::secret_cmd::chip::tests::stand_in::{Does, OF_NONE, StandInChip, kind};

/// **An opener is made only where the chip gave its seed back,** over a connection of its own
/// (rule 2). Another seed is refused, and one that no chip kept is not opened at all. What is
/// told is public, and is of the seed that the chip has.
#[test]
fn a_seed_that_the_chip_does_not_give_back_makes_no_opener() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let made = makes(&by(&stand_in)).unwrap();
    assert_eq!(stand_in.connections(), 2);
    let seeds = stand_in.seeds();
    let seed: [u8; 32] = seeds[0][..].try_into().unwrap();
    let opener = NodeIdentity::from_seed(seed).unwrap();
    assert_eq!(made.key, opener.public_key());
    assert_eq!(made.kem, opener.signed_kem_key().unwrap());
    assert_eq!(*by(&stand_in).opens(&made.block).unwrap(), seed);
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

// ── `open` and `seal` ────────────────────────────────────────────────

const DEVICE: [u8; 32] = [5; 32];
const TOKEN: &str = "value/github-token";

fn phrase() -> NodeIdentity {
    NodeIdentity::from_seed([1; 32]).unwrap()
}

/// The opener that the phrase is.
fn of_the_phrase() -> NodeIdentity {
    NodeIdentity::from_seed([2; 32]).unwrap()
}

/// The name and the record of the opener whose key is `key`, `whose` it is by the phrase.
fn record_of(whose: Whose, key: [u8; 32], kem: &SignedKemKey) -> Named {
    let word = Word::by(&phrase(), 100, whose, &key);
    let name = word.entry_name(&phrase().public_key()).unwrap();
    (name, Opener::record(&word, kem).unwrap())
}

fn of_a_device(device: [u8; 32], key: [u8; 32], kem: &SignedKemKey) -> Named {
    let whose = Whose::Device {
        key: device,
        keeper: SECRET_KEEPER_TPM,
        asks: SECRET_ASKS_NOTHING,
    };
    record_of(whose, key, kem)
}

/// The openers of a person with this one device, whose chip is `chip`, and its block.
fn a_laptop(chip: &StandInChip) -> (Vec<u8>, Vec<Named>) {
    let made = makes(&by(chip)).unwrap();
    let recovery = of_the_phrase();
    let (key, kem) = (recovery.public_key(), recovery.signed_kem_key().unwrap());
    let openers = vec![
        record_of(Whose::ThePhrase, key, &kem),
        of_a_device(DEVICE, made.key, &made.kem),
    ];
    assert_eq!(openers[0].0, SECRET_PHRASE_OPENER_NAME);
    (made.block, openers)
}

fn seals(block: &[u8], openers: &[Named], value: Option<&[u8]>) -> Seals {
    Seals {
        block: block.to_vec(),
        phrase: phrase().public_key(),
        openers: openers.to_vec(),
        name: TOKEN.into(),
        date: 200,
        value: value.map(SecretValue::invented),
    }
}

fn opens(block: &[u8], records: &[Named]) -> Opens {
    Opens {
        block: block.to_vec(),
        phrase: phrase().public_key(),
        records: records.to_vec(),
    }
}

/// What came of each record, with the value as text.
fn told(all: &Opened) -> Vec<Result<&str, NotOpened>> {
    all.iter()
        .map(|one| match one {
            Ok(value) => Ok(std::str::from_utf8(value.bytes()).unwrap()),
            Err(why) => Err(*why),
        })
        .collect()
}

/// **A value is sealed to each opener, and signed by the one whose seed the chip has** (rule 2):
/// with the date that was given, as set by that one's device. So is a removal. What is opened
/// comes back in its order, each with its value or with why there is none, and what no word of
/// the phrase stands behind is not opened.
#[test]
fn a_value_is_signed_and_opened_with_the_seed_that_the_chip_has() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let (block, openers) = a_laptop(&stand_in);
    let chip = by(&stand_in);
    let key = phrase().public_key();
    let sealed = signs(&seals(&block, &openers, Some(b"an invented value")), &chip).unwrap();
    let value = Native::read(&key, TOKEN, &sealed).unwrap();
    assert_eq!((value.date(), *value.set_by()), (200, DEVICE));
    assert_eq!(value.sealed_to().count(), 2);
    let by_the_phrase = value.open(&of_the_phrase()).unwrap();
    assert_eq!(by_the_phrase.as_slice(), b"an invented value");
    let gone = signs(&seals(&block, &openers, None), &chip).unwrap();
    let removed = Native::read(&key, TOKEN, &gone).unwrap();
    assert!(removed.is_removed());
    assert_eq!((removed.date(), *removed.set_by()), (200, DEVICE));

    // One that another device set, to itself and the phrase alone.
    let other = StandInChip::that(Does::as_a_chip());
    let (others_block, its) = a_laptop(&other);
    let for_others = signs(
        &seals(&others_block, &its, Some(b"of another")),
        &by(&other),
    )
    .unwrap();
    let mut damaged = sealed.clone();
    *damaged.last_mut().unwrap() ^= 1;
    let under = |name: &str, record: &[u8]| (name.to_string(), record.to_vec());
    let asked = opens(
        &block,
        &[
            under(TOKEN, &sealed),
            under(TOKEN, &for_others),
            under(TOKEN, &damaged),
            under("value/another-name", &sealed),
            under(TOKEN, &gone),
            under(TOKEN, &sealed),
        ],
    );
    let opened = reads(&asked, &chip).unwrap();
    assert_eq!(
        told(&opened),
        [
            Ok("an invented value"),
            Err(NotOpened::NoCopy),
            Err(NotOpened::DidNotOpen),
            Err(NotOpened::DidNotOpen),
            Err(NotOpened::NoCopy),
            Ok("an invented value"),
        ]
    );
    // One question to the chip for all of them.
    let before = stand_in.connections();
    reads(&asked, &chip).unwrap();
    assert_eq!(stand_in.connections(), before + 1);
}

/// **Only where the chip works, and does not open what this device keeps, is that said**
/// (rule 2), since only then a person has to type twelve words. Where systemd has lost what it
/// needs for a chip, or the service is away, that is said as it is. And nothing is signed by an
/// opener that is not among those that were given, nor to one that the phrase did not sign.
#[test]
fn a_chip_that_does_not_open_it_is_told_from_one_that_is_not_there() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let (block, openers) = a_laptop(&stand_in);
    let asks = |chip: &Chip, block: &[u8]| {
        let signed = signs(&seals(block, &openers, Some(b"it")), chip).unwrap_err();
        let read = reads(&opens(block, &[]), chip).err().unwrap();
        assert_eq!(signed, read);
        signed
    };
    let cleared = StandInChip::that(Does::as_a_chip());
    assert_eq!(asks(&by(&cleared), &block), Refused::DoesNotOpen);
    assert_eq!(asks(&by(&stand_in), &block[..16]), Refused::DoesNotOpen);
    assert_eq!(asks(&by(&stand_in), b"no block"), Refused::DoesNotOpen);
    let host = kind(OF_NONE[0].1);
    let no_library = StandInChip::that(Does::Keeps(host));
    assert_eq!(asks(&by(&no_library), &block), Refused::NoChip);
    let has_one = Chip::stood_in(no_library.service(), "/dev/null".into());
    assert_eq!(asks(&has_one, &block), Refused::ChipNotUsed);
    let away = Chip::stood_in("/no/such/service".into(), "/dev/null".into());
    assert_eq!(asks(&away, &block), Refused::NoService);
    let says = StandInChip::that(Does::Says(b"{}\0".to_vec()));
    assert_eq!(asks(&by(&says), &block), Refused::Failed);

    let chip = by(&stand_in);
    let without = signs(&seals(&block, &openers[..1], Some(b"it")), &chip);
    assert_eq!(without, Err(Refused::DoesNotOpen));
    let planted = NodeIdentity::from_seed([9; 32]).unwrap();
    let mut by_nobody = of_a_device(
        [6; 32],
        planted.public_key(),
        &planted.signed_kem_key().unwrap(),
    );
    by_nobody.1[1] ^= 1;
    let with = [&openers[..], &[by_nobody]].concat();
    let signed = signs(&seals(&block, &with, Some(b"it")), &chip);
    assert_eq!(signed, Err(Refused::Failed));
    // The recovery phrase has a copy of each value (rule 3).
    let signed = signs(&seals(&block, &openers[1..], Some(b"it")), &chip);
    assert_eq!(signed, Err(Refused::Failed));
}

/// **A connection that the service cut is made again** (rule 2), for each of the three
/// questions: it takes 16 of one user at once, and a run is not to fail since others ran.
#[test]
fn a_chip_that_is_busy_is_asked_again() {
    let cut = |times| StandInChip::that(Does::ClosesFirst(times));
    let stand_in = cut(2);
    let began = std::time::Instant::now();
    assert!(makes(&by(&stand_in)).is_ok());
    assert_eq!(stand_in.connections(), 4);
    assert!(began.elapsed() >= 2 * Duration::from_millis(SECRET_CHIP_AGAIN_MS));

    let stand_in = StandInChip::that(Does::as_a_chip());
    let (block, openers) = a_laptop(&stand_in);
    let busy = cut(1);
    // It is another chip, and so it does not open the block: it was asked again all the same.
    let read = reads(&opens(&block, &[]), &by(&busy)).err();
    assert_eq!(read, Some(Refused::DoesNotOpen));
    assert_eq!(busy.connections(), 3);
    let busy = cut(1);
    let signed = signs(&seals(&block, &openers, None), &by(&busy));
    assert_eq!(signed, Err(Refused::DoesNotOpen));
    assert_eq!(busy.connections(), 3);
}

// ── The side that starts it ──────────────────────────────────────────

/// A shell in the place of the short process, which runs `script` with `given` in the file `$1`.
struct Shell {
    folder: tempfile::TempDir,
}

impl Shell {
    fn that_runs(&self, script: &str, given: &[u8]) -> Command {
        let file = self.folder.path().join("given");
        std::fs::write(&file, given).unwrap();
        let mut shell = Command::new("/bin/sh");
        shell.args(["-c", script, "sh", file.to_str().unwrap()]);
        shell
    }
}

/// **How the process ended is what is said** (rule 2): one that its alarm ended waited for a
/// chip that is busy, and any other end is a failure, whatever it wrote before. What it
/// answers is checked, and its environment is empty.
#[test]
fn how_the_short_process_ended_says_why_there_is_no_opener() {
    let stand_in = StandInChip::that(Does::as_a_chip());
    let made = makes(&by(&stand_in)).unwrap();
    let answer = form::made(&made);
    let shell = Shell {
        folder: tempfile::tempdir().unwrap(),
    };
    let says = |script: &str, given: &[u8]| made_by(shell.that_runs(script, given));

    assert_eq!(says("cat > /dev/null; cat \"$1\"", &answer), Ok(made));

    // Each reason comes through as it is.
    for why in Refused::ALL {
        assert_eq!(says("cat \"$1\"", &form::refused(why)), Err(why));
    }

    // It was asked to make one, with nothing in its environment.
    let here = "$HOME$USER$CARGO_MANIFEST_DIR";
    assert!(std::env::var_os("HOME").is_some() || std::env::var_os("USER").is_some());
    let script = format!("[ \"$(cat)\" = make ] && [ -z \"{here}\" ] && cat \"$1\"");
    assert!(says(&script, &answer).is_ok());

    let written = "/bin/cat \"$1\"; ";
    assert_eq!(
        says(&format!("{written}kill -ALRM $$"), &answer),
        Err(Refused::Busy)
    );
    let another = NodeIdentity::generate().unwrap().signed_kem_key().unwrap();
    let own = answer.len() - another.to_bytes().len();
    let of_another = [&answer[..own], &another.to_bytes()].concat();
    for (script, given) in [
        (&format!("{written}kill -SEGV $$")[..], &answer[..]),
        (&format!("{written}exit 1"), &answer),
        (written, b""),
        (written, b"no answer"),
        (written, &[0]),
        (written, &[99]),
        (written, &answer[..answer.len() - 1]),
        (written, &[&answer[..], b"1"].concat()),
        (written, &of_another),
        ("while printf %1000s; do :; done", b""),
    ] {
        assert_eq!(says(script, given), Err(Refused::Failed), "{script}");
    }
    let not_there = Command::new("/no/such/program");
    assert_eq!(made_by(not_there), Err(Refused::Failed));
}

/// What a run and a `set` ask goes in whole, and what comes back is read as what was asked for:
/// as many values as there were records, and one record. Each reason comes through.
#[test]
fn what_is_opened_and_what_is_signed_come_back() {
    let shell = Shell {
        folder: tempfile::tempdir().unwrap(),
    };
    let stand_in = StandInChip::that(Does::as_a_chip());
    let (block, openers) = a_laptop(&stand_in);
    let question = || seals(&block, &openers, Some(b"an invented value"));
    let record = signs(&question(), &by(&stand_in)).unwrap();
    // It gets the question to the byte.
    let file = shell.folder.path().join("question");
    let keeps = format!("cat > '{}'; cat \"$1\"", file.display());
    let process = shell.that_runs(&keeps, &form::sealed(&record));
    assert_eq!(sealed_by(process, question()), Ok(record.clone()));
    let came = std::fs::read(&file).unwrap();
    assert!(came == *Question::Seal(question()).written());

    let records = [
        (TOKEN.to_string(), record.clone()),
        (TOKEN.to_string(), b"none".to_vec()),
    ];
    let all = reads(&opens(&block, &records), &by(&stand_in)).unwrap();
    let answer = form::opened(&all);
    let asks = |count: usize, answer: &[u8]| {
        let process = shell.that_runs("cat > /dev/null; cat \"$1\"", answer);
        opened_by(process, opens(&block, &records[..count]))
    };
    let opened = asks(2, &answer).unwrap();
    assert_eq!(
        told(&opened),
        [Ok("an invented value"), Err(NotOpened::DidNotOpen)]
    );
    // An answer with another number of values is none.
    assert_eq!(asks(1, &answer).err(), Some(Refused::Failed));
    let busy = form::refused(Refused::Busy);
    assert_eq!(asks(2, &busy).err(), Some(Refused::Busy));
}
