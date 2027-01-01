use super::*;

use std::path::Path;

use serde_json::json;

/// The stand-in of the service, as the tests of whole processes have it too.
#[path = "../../../tests/common/chip.rs"]
pub mod stand_in;

use stand_in::{Does, OF_A_CHIP, OF_NONE, StandInChip, kind};

const SEED: [u8; 32] = *b"a seed of an opener, in a test..";

/// The chip that `stand_in` is, on a machine that has none.
pub fn by(stand_in: &StandInChip) -> Chip {
    let nothing = stand_in.service().with_file_name("no device");
    Chip::stood_in(stand_in.service(), nothing)
}

/// What the service says, as an answer with these parameters.
fn gives(parameters: serde_json::Value) -> Does {
    let answer = json!({ "parameters": parameters }).to_string();
    Does::Says([answer.as_bytes(), b"\0"].concat())
}

/// Why the chip that does `does` does not keep a seed.
fn not_kept(does: Does) -> Refused {
    by(&StandInChip::that(does)).keeps(&SEED).unwrap_err()
}

/// A block of a kind that is taken, for a stand-in that does not look at it.
fn block() -> Vec<u8> {
    [&kind(OF_A_CHIP[0].1)[..], b"a block"].concat()
}

/// Rule 2: the service keeps the seed with each of the four kinds of key that need the chip,
/// and gives it back over a connection of its own. **It is asked for this user, under our
/// name, and is not told which key to use:** a version that does not know the field refuses
/// the call.
#[test]
fn the_chip_keeps_a_seed_and_gives_it_back() {
    for (name, of) in OF_A_CHIP {
        let stand_in = StandInChip::that(Does::Keeps(kind(of)));
        let chip = by(&stand_in);
        let block = chip.keeps(&SEED).unwrap();
        assert_eq!(block[..16], kind(of), "{name}");
        assert_eq!(*chip.opens(&block).unwrap(), SEED, "{name}");
        assert_eq!(stand_in.connections(), 2, "{name}");
        let asked = |method: &str, field: &str, bytes: &[u8]| {
            json!({
                "method": format!("io.systemd.Credentials.{method}"),
                "parameters": {
                    "name": "cordelia-secrets",
                    field: BASE64.encode(bytes),
                    "scope": "user",
                },
            })
        };
        assert_eq!(
            stand_in.was_asked(2),
            [
                asked("Encrypt", "data", &SEED),
                asked("Decrypt", "blob", &block)
            ]
        );
    }
    assert_eq!(KEEPER, 1);
}

/// **A device never says that a chip keeps what a chip does not keep** (rule 2). The service
/// says nothing where it used the key on the disk, so every kind but the four is refused:
/// also one that needs the chip and opens for any user, and one that nobody knows. For the
/// key on the disk, whether the machine has a chip says which of two refusals it is. And no
/// such block is opened: the service is not asked.
#[test]
fn a_key_of_any_other_kind_is_refused() {
    let of_a_chip = OF_A_CHIP.map(|(_, of)| kind(of));
    let unknown = [("not known", [7; 16]), ("nothing", [0; 16])];
    let all = OF_NONE.map(|(name, of)| (name, kind(of)));
    for (name, of) in all.into_iter().chain(unknown) {
        assert!(!of_a_chip.contains(&of), "{name}");
        let (without, with) = match name {
            "HOST_SCOPED" => (Refused::NoChip, Refused::ChipNotUsed),
            _ => (Refused::Failed, Refused::Failed),
        };
        let stand_in = StandInChip::that(Does::Keeps(of));
        assert_eq!(by(&stand_in).keeps(&SEED), Err(without), "{name}");
        let has_one = Chip::stood_in(stand_in.service(), "/dev/null".into());
        assert_eq!(has_one.keeps(&SEED), Err(with), "{name}");
        let block = [&of[..], b"a block"].concat();
        assert_eq!(by(&stand_in).opens(&block), Err(Refused::Failed), "{name}");
        assert_eq!(stand_in.connections(), 2, "{name}");
    }
    // A block that is cut within its kind has none.
    let cut = &kind(OF_A_CHIP[0].1)[..15];
    let given = gives(json!({ "blob": BASE64.encode(cut) }));
    assert_eq!(not_kept(given), Refused::Failed);
    let stand_in = StandInChip::that(Does::as_a_chip());
    assert_eq!(by(&stand_in).opens(cut), Err(Refused::Failed));
    assert_eq!(stand_in.connections(), 0);
}

/// A machine whose systemd has no such service has no socket of it. **Where the socket is there
/// and nobody listens, the service was stopped:** that is a failure, and a person is not told
/// to get a systemd that they have.
#[test]
fn a_machine_with_no_service_is_said_as_that() {
    let folder = tempfile::tempdir().unwrap();
    let at = |service: &Path| Chip::stood_in(service.into(), "/dev/null".into());
    let service = folder.path().join("socket");
    assert_eq!(at(&service).keeps(&SEED), Err(Refused::NoService));
    assert_eq!(at(&service).opens(&block()), Err(Refused::NoService));
    drop(std::os::unix::net::UnixListener::bind(&service).unwrap());
    assert!(service.exists());
    assert_eq!(at(&service).keeps(&SEED), Err(Refused::Failed));
    assert_eq!(at(&service).opens(&block()), Err(Refused::Failed));
}

/// **A chip that is busy is said as that** (rule 2): the service takes 16 connections of one
/// user, and closes the next at once. So is one that it cuts later, at any place.
#[test]
fn a_connection_that_is_cut_says_that_the_chip_is_busy() {
    let whole = json!({ "parameters": { "blob": BASE64.encode(block()) } }).to_string();
    let cut_at = |long: usize| Does::Says(whole.as_bytes()[..long].to_vec());
    for does in [
        Does::Closes,
        Does::ClosesUnanswered,
        cut_at(1),
        cut_at(whole.len() - 1),
        cut_at(whole.len()),
    ] {
        assert_eq!(not_kept(does.clone()), Refused::Busy, "{does:?}");
        let stand_in = StandInChip::that(does.clone());
        assert_eq!(
            by(&stand_in).opens(&block()),
            Err(Refused::Busy),
            "{does:?}"
        );
    }
}

/// An error of the service's, in each form that was seen, and what nobody can read. **Nothing
/// is read past the most that a block can be.**
#[test]
fn an_error_or_what_cannot_be_read_keeps_nothing() {
    let says = |text: &str| Does::Says([text.as_bytes(), b"\0"].concat());
    let long = |bytes: usize| {
        let block = [block(), vec![7; bytes - block().len()]].concat();
        gives(json!({ "blob": BASE64.encode(block) }))
    };
    let most = SECRET_CHIP_BLOCK_MAX_BYTES;
    let stand_in = StandInChip::that(long(most));
    assert_eq!(by(&stand_in).keeps(&SEED).unwrap().len(), most);
    let taken = json!({ "blob": BASE64.encode(block()), "data": BASE64.encode(SEED) });
    for does in [
        says(r#"{"error":"io.systemd.Credentials.BadFormat"}"#),
        // systemd 262 has no parameters there, and 257 empty ones.
        says(r#"{"error":"io.systemd.Credentials.BadFormat","parameters":{}}"#),
        says(r#"{"error":"io.systemd.Credentials.BadFormat","parameters":null}"#),
        says(r#"{"error":"io.systemd.System","parameters":{"errno":131,"origin":"linux"}}"#),
        says(&json!({ "error": "one", "parameters": taken }).to_string()),
        says(""),
        says("{}"),
        says("no JSON"),
        Does::Says(vec![0xff, 0]),
        Does::Says(vec![b' '; ANSWER_MAX_BYTES + 1]),
        gives(json!({})),
        gives(json!({ "blob": "no base64", "data": "no base64" })),
        gives(json!({ "blob": 7, "data": 7 })),
    ] {
        assert_eq!(not_kept(does.clone()), Refused::Failed, "{does:?}");
        let stand_in = StandInChip::that(does.clone());
        assert_eq!(
            by(&stand_in).opens(&block()),
            Err(Refused::Failed),
            "{does:?}"
        );
    }
    for bytes in [most + 1, 2 * most] {
        assert_eq!(not_kept(long(bytes)), Refused::Failed, "{bytes}");
    }
    // What it opened is no seed.
    for bytes in [0, 31, 33] {
        let data = json!({ "data": BASE64.encode(vec![7; bytes]) });
        let stand_in = StandInChip::that(gives(data));
        assert_eq!(
            by(&stand_in).opens(&block()),
            Err(Refused::Failed),
            "{bytes}"
        );
    }
}
