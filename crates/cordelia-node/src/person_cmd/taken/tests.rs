use super::*;

const LAPTOP: [u8; 32] = [2; 32];
const TABLET: [u8; 32] = [3; 32];

fn named(key: &[u8; 32]) -> String {
    match *key {
        LAPTOP => "(a b c d) \"laptop\"".into(),
        TABLET => "(e f g h) \"tablet\"".into(),
        _ => "another".into(),
    }
}

fn of(name: &str, by: &[u8; 32], then: &str, stays_later: bool) -> Value {
    let by = encode_public_key(by).unwrap();
    json!({ "name": name, "by": by, "then": then, "stays_later": stays_later })
}

fn read(back: Vec<Value>, past: Vec<Value>) -> Taken {
    Taken::read(&json!({ "back": back, "past": past })).unwrap()
}

/// **What a person reads before the yes** (rule 4), to the letter: what goes with the device, what
/// to do where it is their own and where it is not, and what finds no place. Where nothing goes,
/// nothing is said.
#[test]
fn a_person_reads_what_a_change_takes_before_the_yes() {
    let before = |taken: &Taken| taken.before_the_yes(&named);
    assert!(before(&read(vec![], vec![])).is_empty());
    let one = of("github-token", &LAPTOP, "nothing", true);
    let two = of("npm-token", &LAPTOP, "older", true);
    assert_eq!(
        before(&read(vec![one.clone(), two], vec![])),
        [
            "These secrets came here from (a b c d) \"laptop\" in the last ten minutes: \
             github-token, npm-token (an older value comes back).\nIf you remove it now, this \
             device loses them.\nIf it is your own device, and you have it: answer no, and run \
             this again in ten minutes.\nIf somebody else has it: go on. Change each of these \
             secrets where it is from, and set it again."
        ]
    );
    let apart = of("db-url", &LAPTOP, "removed", false);
    let again = of("api", &TABLET, "again", true);
    let says = before(&read(vec![again, one, apart], vec![]));
    assert!(says[0].starts_with("These secrets came here from (a b c d)"));
    assert_eq!(
        says[1..],
        [
            "With this change, this device loses these secrets, which (a b c d) \"laptop\" set: \
             db-url (an older value comes back).\nIf it is your own device, and you have it, this \
             command then says how to get them back.\nIf somebody else has it: go on. Change each \
             of these secrets where it is from, and set it again.",
            "Somebody removed these secrets on (e f g h) \"tablet\" a short time ago: api.\nIf \
             you remove the device now, they come back. Then remove each of them again.",
        ]
    );

    let mut past: Vec<Value> = (0..32)
        .map(|n| of(&format!("a{n:02}"), &TABLET, "", false))
        .collect();
    past.insert(3, of("old", &LAPTOP, "", false));
    let first: Vec<String> = (0..20).map(|n| format!("a{n:02}")).collect();
    assert_eq!(
        before(&read(vec![], past)),
        [format!(
            "This device takes 128 secrets along to the new change. These stay behind:\n  set by \
             (e f g h) \"tablet\": {}, and 12 more\n  set by (a b c d) \"laptop\": old\nIf you \
             need one of them, set it again after the change.",
            first.join(", ")
        )]
    );
}

/// Once the change is made, the line that brings back what went, for each device, and until when.
/// Of one that has an older value now it brings nothing, so that is said.
#[test]
fn a_person_reads_how_to_get_back_what_went() {
    let back = vec![
        of("github-token", &LAPTOP, "nothing", true),
        of("npm-token", &TABLET, "nothing", false),
        of("db-url", &LAPTOP, "older", true),
        of("api", &LAPTOP, "again", true),
    ];
    let now = 1_798_761_600;
    let says = read(back, vec![]).once_it_is_made(&named, now);
    let line = |key: &[u8; 32]| {
        let words = naming_words(key);
        assert_eq!(words.split(' ').count(), 6);
        format!("\n  cordelia sync carry :secrets --from \"{words}\"")
    };
    assert_eq!(
        says[0],
        format!(
            "This device does not have these secrets now, which (a b c d) \"laptop\" set: \
             github-token.\nIf it is your own device, and nobody else had it, this brings them \
             back. It works until 1 April 2027, and asks for your recovery phrase:{}",
            line(&LAPTOP)
        )
    );
    assert!(says[1].contains("\"tablet\" set: npm-token.") && says[1].ends_with(&line(&TABLET)));
    assert_eq!(
        says[2..],
        ["These have an older value now, or none: db-url. Set each of them again."]
    );
    assert!(read(vec![], vec![]).once_it_is_made(&named, now).is_empty());
}

/// An answer that this command cannot read is none, and it says so. So is no answer.
#[test]
fn an_answer_that_cannot_be_read_is_not_taken_for_nothing() {
    let by = encode_public_key(&LAPTOP).unwrap();
    for said in [
        Value::Null,
        json!({}),
        json!({ "back": [] }),
        json!({ "back": [{ "name": "a", "by": by }], "past": [] }),
        json!({ "back": [of("a", &LAPTOP, "else", true)], "past": [] }),
        json!({ "back": [], "past": [{ "name": "Not/a-name", "by": by }] }),
    ] {
        assert!(Taken::read(&said).is_none(), "{said}");
    }
    let says = not_known_says("the disk is full.");
    assert!(says.contains("the disk is full.\nAfter the change, run cordelia secret list."));
}
