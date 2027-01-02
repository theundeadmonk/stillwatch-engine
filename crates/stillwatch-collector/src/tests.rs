//! Tests of the decisions with made-up answers, and of the Windows calls with
//! keys that every system has. The test that creates keys is ignored by default.

use std::cell::Cell;
use std::cmp::Ordering;
use std::ops::ControlFlow::{self, Break, Continue};

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_HANDLE, ERROR_KEY_DELETED,
    ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND,
};
use windows_sys::Win32::System::Registry::{REG_BINARY, REG_DWORD, REG_SZ};

use crate::sys::fixture::{Fixture, NO_READING, random_name};
use crate::sys::{Found, Key, READ_VALUES, compare_names, counted_name};
use crate::{
    KeyFailure, MAX_VALUE_SIZE, Outcome, Registration, Scope, Stop, VALUE_NAMES, Value, Values,
    View, read_subkeys, read_value, read_values, utf16, visit_all,
};

const VIEWS: [View; 2] = [View::Bits64, View::Bits32];

pub const COMPLETE: Outcome = Outcome {
    end: Ok(()),
    has_gaps: false,
};

pub fn stopped(stop: Stop) -> Outcome {
    Outcome {
        end: Err(stop),
        has_gaps: false,
    }
}

pub fn data(kind: u32, bytes: &[u8]) -> Value {
    Value::Data {
        kind,
        bytes: bytes.to_vec(),
    }
}

/// Only the first value can exist.
pub fn values(first: Value) -> Values {
    let mut first = Some(first);
    VALUE_NAMES.map(|_| first.take().unwrap_or(Value::Absent))
}

/// Visits these names with no changes. Each has one normal value.
fn visit_names(names: &[Vec<u16>], visit: impl FnMut(Registration) -> ControlFlow<()>) -> Outcome {
    visit_all(
        View::Bits64,
        || Ok(false),
        |index| Ok(names.get(index as usize).cloned()),
        |_| Ok(values(data(REG_SZ, b""))),
        visit,
    )
}

#[test]
fn values_are_exact_or_explicitly_missing() {
    let found = |kind, size| Ok(Found { kind, size });
    // The answers to the size query and to the read, if there is one.
    let cases = [
        ("absent", vec![Err(ERROR_FILE_NOT_FOUND)], Value::Absent),
        ("no data", vec![found(REG_SZ, 0)], data(REG_SZ, b"")),
        (
            "odd text without terminator",
            vec![found(REG_SZ, 3), found(REG_SZ, 3)],
            data(REG_SZ, &[0xAA; 3]),
        ),
        (
            "number with a wrong size and unknown type",
            vec![found(0xFFFF_0000, 5), found(0xFFFF_0000, 5)],
            data(0xFFFF_0000, &[0xAA; 5]),
        ),
        (
            "largest",
            vec![
                found(REG_BINARY, MAX_VALUE_SIZE),
                found(REG_BINARY, MAX_VALUE_SIZE),
            ],
            data(REG_BINARY, &vec![0xAA; MAX_VALUE_SIZE as usize]),
        ),
        (
            "oversized",
            vec![found(REG_SZ, u32::MAX)],
            Value::Oversized {
                kind: REG_SZ,
                size: u32::MAX,
            },
        ),
        (
            "just oversized",
            vec![found(REG_SZ, MAX_VALUE_SIZE + 1)],
            Value::Oversized {
                kind: REG_SZ,
                size: MAX_VALUE_SIZE + 1,
            },
        ),
        (
            "grew",
            vec![found(REG_SZ, 4), Err(ERROR_MORE_DATA)],
            Value::Changed,
        ),
        (
            "shrank",
            vec![found(REG_SZ, 4), found(REG_SZ, 2)],
            Value::Changed,
        ),
        (
            "new type",
            vec![found(REG_SZ, 4), found(REG_DWORD, 4)],
            Value::Changed,
        ),
        (
            "vanished",
            vec![found(REG_SZ, 4), Err(ERROR_FILE_NOT_FOUND)],
            Value::Changed,
        ),
        (
            "no size",
            vec![Err(ERROR_ACCESS_DENIED)],
            Value::Failed(ERROR_ACCESS_DENIED),
        ),
        (
            "no read",
            vec![found(REG_SZ, 4), Err(ERROR_ACCESS_DENIED)],
            Value::Failed(ERROR_ACCESS_DENIED),
        ),
    ];

    for (name, answers, expected) in cases {
        let mut answers = answers.into_iter();
        let value = read_value(|buffer| {
            buffer.fill(0xAA);
            answers.next().expect("no further query")
        });
        assert!(value == expected, "{name}");
        assert!(answers.next().is_none(), "{name}: too few queries");
    }
}

#[test]
fn a_bad_subkey_is_a_gap_and_hides_no_others() {
    let bad: [fn() -> Result<Values, KeyFailure>; 4] = [
        || Err(KeyFailure::AccessDenied),
        || {
            Ok(values(Value::Oversized {
                kind: REG_SZ,
                size: u32::MAX,
            }))
        },
        || Ok(values(Value::Changed)),
        || Ok(values(Value::Failed(ERROR_INVALID_HANDLE))),
    ];
    // Not valid Unicode, and the same as another once converted to text.
    let names = [vec![0xD800], vec![0xD801], utf16("last")];

    for read_bad in bad {
        let mut seen = Vec::new();
        let outcome = visit_all(
            View::Bits32,
            || Ok(false),
            |index| Ok(names.get(index as usize).cloned()),
            |name| {
                if name == names[1] {
                    read_bad()
                } else {
                    Ok(values(Value::Absent))
                }
            },
            |registration| {
                assert!(registration.scope == Scope::Machine(View::Bits32));
                seen.push((registration.key_name.clone(), registration.has_gaps()));
                Continue(())
            },
        );
        let expected = names.iter().cloned().zip([false, true, false]);
        assert!(seen.into_iter().eq(expected));
        assert_eq!(
            outcome,
            Outcome {
                end: Ok(()),
                has_gaps: true
            }
        );
        assert!(!outcome.is_complete());
    }
}

#[test]
fn every_subkey_is_visited_however_many_there_are() {
    let names: Vec<_> = (0..100_000).map(|n| utf16(&n.to_string())).collect();
    let mut expected = names.iter();
    let outcome = visit_names(&names, |registration| {
        assert!(expected.next() == Some(&registration.key_name));
        Continue(())
    });
    assert_eq!(outcome, COMPLETE);
    assert!(outcome.is_complete());
    assert!(expected.next().is_none());

    assert_eq!(visit_names(&[], |_| unreachable!()), COMPLETE);
}

#[test]
fn a_pass_stops_at_the_first_reason() {
    let names = [utf16("first"), utf16("second")];
    let count = Cell::new(0);
    let visit = |_| {
        count.set(count.get() + 1);
        Continue(())
    };

    assert_eq!(
        visit_names(&names, |registration| {
            let _ = visit(registration);
            Break(())
        }),
        stopped(Stop::Cancelled)
    );
    assert_eq!(count.replace(0), 1);

    // The check before each subkey and the one after the last. Each answer comes
    // only once that many subkeys were visited.
    for (answer, stop) in [
        (Ok(true), Stop::Changed),
        (Err(ERROR_INVALID_HANDLE), Stop::Watch(ERROR_INVALID_HANDLE)),
    ] {
        for visited in 0..=names.len() {
            let outcome = visit_all(
                View::Bits64,
                || {
                    if count.get() == visited {
                        answer
                    } else {
                        Ok(false)
                    }
                },
                |index| Ok(names.get(index as usize).cloned()),
                |_| Err(KeyFailure::Link),
                visit,
            );
            // What was missed before stays visible.
            let has_gaps = visited > 0;
            assert_eq!(
                outcome,
                Outcome {
                    end: Err(stop),
                    has_gaps
                }
            );
            assert_eq!(count.replace(0), visited);
        }
    }

    // A change right after the end was reported, such as in an empty list.
    let listed = Cell::new(false);
    let outcome = visit_all(
        View::Bits64,
        || Ok(listed.get()),
        |_| {
            listed.set(true);
            Ok(None)
        },
        |_| unreachable!(),
        visit,
    );
    assert_eq!(outcome, stopped(Stop::Changed));

    let outcome = visit_all(
        View::Bits64,
        || Ok(false),
        |index| match index {
            0 => Ok(Some(utf16("first"))),
            _ => Err(ERROR_MORE_DATA),
        },
        |_| Ok(values(Value::Absent)),
        visit,
    );
    assert_eq!(outcome, stopped(Stop::Enumeration(ERROR_MORE_DATA)));
    assert_eq!(count.get(), 1);
}

#[test]
fn unusable_names_are_never_looked_up() {
    // Windows would open an existing key for each of these.
    for name in ["", "SOFTWARE\0hidden", r"SOFTWARE\Microsoft"] {
        for view in VIEWS {
            let opened = Key::open(None, &utf16(name), view, READ_VALUES);
            assert_eq!(opened.err(), Some(KeyFailure::InvalidName), "{name:?}");
        }
    }

    let mut buffer = [u16::from(b'x'); 256];
    assert!(counted_name(&buffer, 255).is_none(), "no terminator");
    buffer[255] = 0;
    assert!(counted_name(&buffer, 255).is_some_and(|name| name == [u16::from(b'x'); 255]));
    for length in [254, 256, u32::MAX] {
        assert!(counted_name(&buffer, length).is_none(), "{length}");
    }
}

#[test]
fn names_are_compared_like_windows_looks_up_keys() {
    let high = |low: u16| vec![0xD801, low];
    for (first, second, expected) in [
        (utf16("Name"), utf16("nAME"), Ordering::Equal),
        (utf16("É\u{44f}"), utf16("é\u{42f}"), Ordering::Equal),
        (utf16("a"), utf16("B"), Ordering::Less),
        (utf16("a"), utf16("ab"), Ordering::Less),
        (utf16("É"), utf16("E"), Ordering::Greater),
        // No language has rules of its own, and nothing is normalized.
        (utf16("i"), utf16("İ"), Ordering::Less),
        (utf16("ß"), utf16("ss"), Ordering::Greater),
        (utf16("é"), utf16("e\u{301}"), Ordering::Greater),
        // Surrogates are only units. Each of these would be the same as lossy text.
        (vec![0xD800], vec![0xD800], Ordering::Equal),
        (vec![0xD800], vec![0xD801], Ordering::Less),
        (vec![0xD800], vec![0xFFFD], Ordering::Less),
        (high(0xDC00), high(0xDC28), Ordering::Less),
        // The length counts, not a NUL.
        (utf16("a\0b"), utf16("A\0B"), Ordering::Equal),
        (utf16("a\0b"), utf16("a\0c"), Ordering::Less),
        (utf16("a"), utf16("a\0"), Ordering::Less),
    ] {
        let name = format!("{first:x?} {second:x?}");
        assert_eq!(compare_names(&first, &second), Some(expected), "{name}");
        let reverse = compare_names(&second, &first);
        assert_eq!(reverse, Some(expected.reverse()), "{name}");
    }
}

/// The folder for programs is a fixed example of a value that differs.
#[test]
fn each_view_reads_its_own_keys() {
    let folder = |view, name| {
        let mut key = None;
        for ancestor in crate::ANCESTORS {
            let opened = Key::open(key.as_ref(), &utf16(ancestor), view, READ_VALUES);
            key = Some(opened.expect("open key"));
        }
        let key = key.expect("at least one ancestor");
        let value = read_value(|data| key.query(name, data));
        assert!(
            matches!(value, Value::Data { kind: REG_SZ, .. }),
            "{view:?}"
        );
        value
    };
    let native = folder(View::Bits64, "ProgramFilesDir");
    let other = folder(View::Bits32, "ProgramFilesDir");
    assert!(native != other);
    assert!(other == folder(View::Bits64, "ProgramFilesDir (x86)"));
}

/// `CurrentControlSet` is a link on every Windows system.
#[test]
fn links_are_refused_at_every_level() {
    let link = "CurrentControlSet";
    for view in VIEWS {
        let read =
            |ancestors: &[&str], leaf| read_subkeys(ancestors, leaf, view, |_| unreachable!());
        assert_eq!(
            read(&["SYSTEM", link], "Control"),
            stopped(Stop::Ancestor(KeyFailure::Link))
        );
        assert_eq!(
            read(&["SYSTEM"], link),
            stopped(Stop::Uninstall(KeyFailure::Link))
        );
        let system = Key::open(None, &utf16("SYSTEM"), view, READ_VALUES).expect("open SYSTEM");
        let child = read_values(&system, &utf16(link), view);
        assert_eq!(child.err(), Some(KeyFailure::Link));
    }
}

#[test]
fn a_missing_key_is_told_apart_from_a_missing_ancestor() {
    let missing = random_name();
    for view in VIEWS {
        let read = |ancestors: &[&str]| read_subkeys(ancestors, &missing, view, |_| unreachable!());
        assert_eq!(
            read(&["SOFTWARE"]),
            stopped(Stop::Uninstall(KeyFailure::Missing))
        );
        assert_eq!(
            read(&["SOFTWARE", &missing]),
            stopped(Stop::Ancestor(KeyFailure::Missing))
        );
    }
}

#[test]
fn a_deleted_key_is_told_apart_from_a_missing_one() {
    for (code, failure) in [
        (ERROR_FILE_NOT_FOUND, KeyFailure::Missing),
        (ERROR_PATH_NOT_FOUND, KeyFailure::Missing),
        (ERROR_KEY_DELETED, KeyFailure::Deleted),
        (ERROR_ACCESS_DENIED, KeyFailure::AccessDenied),
        (ERROR_MORE_DATA, KeyFailure::Windows(ERROR_MORE_DATA)),
    ] {
        assert_eq!(KeyFailure::from_code(code), failure);
    }
}

/// What a complete pass gave, without the time.
type Seen = Vec<(Vec<u16>, Result<Values, KeyFailure>)>;

fn read_all(fixture: &Fixture, view: View) -> (Seen, Outcome) {
    let mut seen = Vec::new();
    let outcome = fixture.read(|registration| {
        assert!(registration.scope == Scope::Machine(view));
        seen.push((registration.key_name, registration.values));
        Continue(())
    });
    seen.sort_by(|(a, _), (b, _)| a.cmp(b));
    (seen, outcome)
}

#[test]
#[ignore = "needs elevation and creates volatile keys in HKLM\\SOFTWARE"]
fn reads_real_keys_in_both_views() {
    let name = random_name();
    let shared = utf16("shared");
    // The longest name, which is not valid Unicode.
    let longest = [vec![0xD800], vec![u16::from(b'n'); 254]].concat();
    let oversized = vec![1; MAX_VALUE_SIZE as usize + 1];
    let largest = &oversized[1..];

    let mut native = Fixture::new(&name, View::Bits64);
    let missing = read_subkeys(&["SOFTWARE"], &name, View::Bits32, |_| unreachable!());
    assert_eq!(missing, stopped(Stop::Uninstall(KeyFailure::Missing)));
    let mut other = Fixture::new(&name, View::Bits32);
    assert_eq!(native.read(|_| unreachable!()), COMPLETE);
    assert_eq!(other.read(|_| unreachable!()), COMPLETE);

    // The same name with different values, and one that only this view has.
    native.add(&shared, None, &[("DisplayName", REG_SZ, b"6\x004\0\0\0")]);
    other.add(&shared, None, &[("DisplayName", REG_SZ, b"3\x002\0\0\0")]);
    other.add(
        &longest,
        None,
        &[
            ("DisplayName", REG_SZ, b""),
            ("Publisher", REG_SZ, b"odd"),
            ("DisplayVersion", REG_SZ, b"1\x002\0"),
            ("InstallLocation", REG_BINARY, largest),
            ("Version", REG_DWORD, b"\x01"),
            ("SystemComponent", REG_DWORD, b"\x01\0\0\0"),
            ("UninstallString", REG_SZ, b"never read"),
        ],
    );

    let (seen, outcome) = read_all(&native, View::Bits64);
    assert_eq!(outcome, COMPLETE);
    let expected = Ok(values(data(REG_SZ, b"6\x004\0\0\0")));
    assert!(seen == [(shared.clone(), expected)]);

    let shared_values = || Ok(values(data(REG_SZ, b"3\x002\0\0\0")));
    let longest_values = || {
        Ok([
            data(REG_SZ, b""),
            data(REG_SZ, b"odd"),
            data(REG_SZ, b"1\x002\0"),
            data(REG_BINARY, largest),
            data(REG_DWORD, b"\x01"),
            Value::Absent,
            Value::Absent,
            Value::Absent,
            data(REG_DWORD, b"\x01\0\0\0"),
        ])
    };
    // Reading changes nothing, so a second pass is the same.
    for _ in 0..2 {
        let (seen, outcome) = read_all(&other, View::Bits32);
        assert_eq!(outcome, COMPLETE);
        let expected = [
            (shared.clone(), shared_values()),
            (longest.clone(), longest_values()),
        ];
        assert!(seen == expected);
    }

    // Neither of these hides the others.
    let (denied, large) = (utf16("a denied"), utf16("b large"));
    other.add(&denied, Some(NO_READING), &[]);
    other.add(&large, None, &[("DisplayName", REG_SZ, &oversized)]);
    let (seen, outcome) = read_all(&other, View::Bits32);
    assert_eq!(
        outcome,
        Outcome {
            end: Ok(()),
            has_gaps: true
        }
    );
    let size = MAX_VALUE_SIZE + 1;
    let expected = [
        (denied, Err(KeyFailure::AccessDenied)),
        (large, Ok(values(Value::Oversized { kind: REG_SZ, size }))),
        (shared.clone(), shared_values()),
        (longest, longest_values()),
    ];
    assert!(seen == expected);
    let denied = read_subkeys(
        &["SOFTWARE", &name],
        "a denied",
        View::Bits32,
        |_| unreachable!(),
    );
    assert_eq!(denied, stopped(Stop::Uninstall(KeyFailure::AccessDenied)));

    // A change below the key, during a visit, ends the pass before the next one.
    let mut visits = 0;
    let outcome = other.read(|_| {
        visits += 1;
        other.set_value(&shared, "Version", REG_DWORD, b"\x02\0\0\0");
        Continue(())
    });
    assert_eq!((outcome.end, visits), (Err(Stop::Changed), 1));

    drop((native, other));
    for view in VIEWS {
        let gone = read_subkeys(&["SOFTWARE"], &name, view, |_| unreachable!());
        assert_eq!(gone, stopped(Stop::Uninstall(KeyFailure::Missing)));
    }
}
