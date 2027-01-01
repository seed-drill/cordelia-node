use super::*;

use std::cell::Cell;

/// A question of each kind, with parts of a few bytes.
fn short() -> [Question; 4] {
    let named = |n: u8| (format!("value/{n}"), vec![n; 9]);
    let seals = |value: Option<&[u8]>| {
        Question::Seal(Seals {
            block: b"a block".to_vec(),
            phrase: [7; 32],
            openers: vec![named(1), named(2)],
            name: "value/github-token".into(),
            date: 1_800_000_000,
            value: value.map(SecretValue::invented),
        })
    };
    [
        Question::Make,
        Question::Open(Opens {
            block: b"a block".to_vec(),
            phrase: [7; 32],
            records: vec![named(3), named(4), named(5)],
        }),
        seals(Some(b"an invented value")),
        seals(None),
    ]
}

/// It is read as it was written, and where it is cut at any byte, or a byte comes after it, it
/// is no question.
#[test]
fn a_question_is_read_whole_or_not_at_all() {
    for question in short() {
        let written = question.written();
        let read = Question::read(&written[..]).expect("it is one");
        assert!(read.written() == written);
        for long in 0..written.len() {
            assert!(Question::read(&written[..long]).is_none(), "cut at {long}");
        }
        let more = [&written[..], b"1"].concat();
        assert!(Question::read(&more[..]).is_none());
    }
    for word in [&b"mak"[..], b"made", b"MAKE", b"\0\0\0\0"] {
        assert!(Question::read(word).is_none());
    }
    // A removal is said, and is not a value of no bytes.
    let [_, _, sets, removes] = short();
    let value = |question: &Question| match Question::read(&question.written()[..]) {
        Some(Question::Seal(seals)) => seals.value.map(|value| value.len()),
        _ => panic!("it is another question"),
    };
    assert_eq!((value(&sets), value(&removes)), (Some(17), None));
}

/// What gives the bytes of `from`, and counts how many were taken.
struct Counted<'a> {
    from: &'a [u8],
    taken: &'a Cell<usize>,
}

impl Read for Counted<'_> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        let long = self.from.read(into)?;
        self.taken.set(self.taken.get() + long);
        Ok(long)
    }
}

/// Where each length stands in `written`, a question or an answer whose parts begin at `first`.
fn lengths_in(written: &[u8], first: usize) -> Vec<usize> {
    let (mut at, mut all) = (first, Vec::new());
    while at < written.len() {
        all.push(at);
        let length = written[at..at + 4].try_into().unwrap();
        at += 4 + u32::from_be_bytes(length) as usize;
    }
    all
}

/// **A length that lies is refused before anything is read for it:** each one in each question,
/// set to the most that there is, to a byte more than is there, and to one less.
#[test]
fn a_length_that_lies_is_refused() {
    for question in short() {
        let written = question.written();
        for at in lengths_in(&written, 4) {
            let was = u32::from_be_bytes(written[at..at + 4].try_into().unwrap());
            let with = |length: u32| {
                let mut lies = written.to_vec();
                lies[at..at + 4].copy_from_slice(&length.to_be_bytes());
                let taken = Cell::new(0);
                let read = Question::read(Counted {
                    from: &lies,
                    taken: &taken,
                });
                (read.is_none(), taken.get())
            };
            for most in [u32::MAX, 1 << 24] {
                assert_eq!(with(most), (true, at + 4), "the length at {at}");
            }
            assert!(with(was + 1).0, "one more at {at}");
            assert!(with(was.wrapping_sub(1)).0, "one less at {at}");
        }
    }
}

/// **Each bound is the one that the records have,** and a byte or a record more is refused.
#[test]
fn each_part_has_its_bound() {
    let reads = |question: &Question| Question::read(&question.written()[..]).is_some();
    let opens = |block: usize, count: usize, name: usize, record: usize| {
        reads(&Question::Open(Opens {
            block: vec![1; block],
            phrase: [7; 32],
            records: vec![("n".repeat(name), vec![1; record]); count],
        }))
    };
    assert!(opens(8_192, 128, 128, 9) && opens(8_192, 2, 9, 52_882));
    assert!(!opens(8_193, 1, 9, 9), "the block");
    assert!(!opens(9, 129, 9, 9), "the records");
    assert!(!opens(9, 1, 129, 9), "a name");
    assert!(!opens(9, 1, 9, 52_883), "a record");

    let seals = |block: usize, count: usize, record: usize, name: usize, value: usize| {
        reads(&Question::Seal(Seals {
            block: vec![1; block],
            phrase: [7; 32],
            openers: vec![("n".into(), vec![1; record]); count],
            name: "n".repeat(name),
            date: u64::MAX,
            value: Some(SecretValue::invented(&vec![1; value])),
        }))
    };
    assert!(seals(8_192, 8, 1_389, 128, 4_096));
    assert!(!seals(8_193, 8, 1_389, 9, 9), "the block");
    assert!(!seals(9, 9, 1_389, 9, 9), "the openers");
    assert!(!seals(9, 8, 1_390, 9, 9), "the record of one");
    assert!(!seals(9, 8, 9, 129, 9), "the name");
    assert!(!seals(9, 8, 9, 9, 4_097), "the value");

    // The longest name of an entry, and of a value's.
    let key = cordelia_crypto::bech32::encode_public_key(&[7; 32]).unwrap();
    assert!(format!("opener/{key}/255").len() <= NAME_MAX_BYTES);
    assert!("value/".len() + cordelia_core::protocol::SECRET_NAME_MAX_BYTES <= NAME_MAX_BYTES);
}

/// An answer is read whole or not at all, as a question is, and its bound is the longest that
/// each question can have.
#[test]
fn an_answer_is_read_whole_or_not_at_all() {
    let long = |bytes: usize| Ok(SecretValue::invented(&vec![7; bytes]));
    let all: Opened = vec![long(5), Err(NotOpened::NoCopy), long(1)];
    let answer = opened(&all);
    let read = |answer: &[u8], count: usize| {
        let parts = answered(answer).ok()?;
        let all = read_opened(parts, count)?;
        let long = all.iter().map(|one| match one {
            Ok(value) => Ok(value.len()),
            Err(why) => Err(*why),
        });
        Some(long.collect::<Vec<_>>())
    };
    let told = vec![Ok(5), Err(NotOpened::NoCopy), Ok(1)];
    assert_eq!(read(&answer, 3), Some(told));
    for cut in 0..answer.len() {
        assert_eq!(read(&answer[..cut], 3), None, "cut at {cut}");
    }
    assert_eq!(read(&answer, 2), None);
    assert_eq!(read(&answer, 4), None);
    for at in lengths_in(&answer, 1) {
        let mut lies = answer.to_vec();
        lies[at..at + 4].copy_from_slice(&u32::MAX.to_be_bytes());
        assert_eq!(read(&lies, 3), None, "the length at {at}");
    }
    for why in [
        NotOpened::NoCopy,
        NotOpened::DidNotOpen,
        NotOpened::OfALaterVersion,
    ] {
        assert_eq!(read(&opened(&vec![Err(why)]), 1), Some(vec![Err(why)]));
    }

    let record = |bytes: usize| {
        let answer = sealed(&vec![7; bytes]);
        answered(&answer)
            .ok()
            .and_then(read_sealed)
            .map(|it| it.len())
    };
    assert_eq!(record(14_098), Some(14_098));
    assert_eq!(record(14_099), None);

    let [_, opens, seals, _] = short();
    let most: Opened = (0..3).map(|_| long(4_096)).collect();
    assert_eq!(opens.answer_max_bytes(), opened(&most).len());
    assert_eq!(seals.answer_max_bytes(), sealed(&[7; 14_098]).len());
    for why in Refused::ALL {
        assert_eq!(answered(&refused(why)).err(), Some(why));
        let more = [&refused(why)[..], b"1"].concat();
        assert_eq!(answered(&more).err(), Some(Refused::Failed));
    }
    assert_eq!(answered(&[]).err(), Some(Refused::Failed));
}
