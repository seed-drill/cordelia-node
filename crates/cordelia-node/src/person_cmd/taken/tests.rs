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
             device loses them.\nIf nobody else has it: answer no, and run this again in ten \
             minutes.\nIf somebody else has it: go on. Change each of these secrets where it is \
             from, and set it again."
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
             db-url.\nIf nobody else has it, this command then says how to get them back.\nIf \
             somebody else has it: go on. Change each of these secrets where it is from, and set \
             it again.",
            "Somebody removed these secrets on (e f g h) \"tablet\" a short time ago: api.\nIf \
             you remove the device now, they come back. Then remove each of them again.",
        ]
    );

    let mut past: Vec<Value> = (0..32)
        .map(|n| of(&format!("a{n:02}"), &TABLET, "", false))
        .collect();
    past.insert(3, of("old", &LAPTOP, "", false));
    let all: Vec<String> = (0..32).map(|n| format!("a{n:02}")).collect();
    assert_eq!(
        before(&read(vec![], past)),
        [format!(
            "This device takes 128 secrets along to the new change. These stay behind:\n  set by \
             (e f g h) \"tablet\": {}\n  set by (a b c d) \"laptop\": old\nA \
             device that stays brings its own. Set the others again after the change, if you \
             need them.",
            all.join(", ")
        )]
    );
}

/// **No name is left out, however many a thief planted beside it** (rule 4): before the yes, after
/// the change, and where a recovery did not copy them in.
#[test]
fn every_name_is_shown() {
    let all: Vec<String> = (0..300).map(|n| format!("a{n:03}")).collect();
    let back = |then: &str| {
        let one = |name: &String| of(name, &LAPTOP, then, true);
        read(all.iter().map(one).collect(), vec![])
    };
    let gone = json!({ "secrets_left": all.iter().map(|name| json!({
        "name": name, "key": hex::encode(LAPTOP), "label": "laptop",
    })).collect::<Vec<_>>() });
    for says in [
        back("nothing").before_the_yes(&named),
        back("again").before_the_yes(&named),
        back("nothing").once_it_is_made(&named, 0),
        left_out_lines(&gone),
    ] {
        assert!(says.len() == 1 && says[0].contains(&all.join(", ")));
    }
    let older = back("older").once_it_is_made(&named, 0);
    assert!(older.len() == 1 && older[0].contains(&all.join(", ")));
}

/// Once the change is made, the line that brings back what went, for each device, and until when.
/// Of one that has an older value now it brings nothing, so that is said.
#[test]
fn a_person_reads_how_to_get_back_what_went() {
    let back = vec![
        of("github-token", &LAPTOP, "nothing", true),
        // The person had removed this name before: for them there is nothing.
        of("npm-token", &TABLET, "removed", false),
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
             github-token.\nIf nobody else had it, this brings them back. It works until 1 April \
             2027, and asks for your recovery phrase:{}",
            line(&LAPTOP)
        )
    );
    assert!(says[1].contains("\"tablet\" set: npm-token.") && says[1].ends_with(&line(&TABLET)));
    assert_eq!(
        says[2..],
        ["These secrets have an older value now: db-url. Set each of them again."]
    );
    assert!(read(vec![], vec![]).once_it_is_made(&named, now).is_empty());
}

/// Where the change brought no secret along, that is what is said, with the line that brings them,
/// and nothing of what would have gone. Where the node's answer was lost, what it said before the
/// yes stands.
#[test]
fn a_person_reads_that_no_secret_came_along() {
    let before = || Some(read(vec![of("a", &LAPTOP, "nothing", true)], vec![]));
    let says = |made: Value| after_the_change(&made, before(), &named, 1_798_761_600);
    let none = says(json!({ "change": 2, "secrets": null }));
    assert!(none.len() == 1 && none[0].contains("run cordelia sync carry :secrets."));
    assert!(none[0].contains("did not come along"), "{none:?}");
    let lost = says(json!({ "change": 2 }));
    assert!(lost.len() == 1 && lost[0].contains("\"laptop\" set: a."));
    let took = json!({ "change": 2, "secrets": { "back": [], "past": [] } });
    assert!(says(took).is_empty());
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
