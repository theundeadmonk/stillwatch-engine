//! Tests with made-up products and answers. None of them asks Windows Installer about
//! a product. One loads its library and releases it again.

use std::cell::{Cell, RefCell};
use std::ops::ControlFlow::{self, Break, Continue};
use std::panic::catch_unwind;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BAD_CONFIGURATION, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS,
    ERROR_SUCCESS, ERROR_UNKNOWN_PRODUCT, ERROR_UNKNOWN_PROPERTY,
};

use super::{
    Active, FIRST_BUFFER, MAX_UNITS, Outcome, Product, Property, Scope, State, Stop, read_products,
    read_property, visit_products,
};
use crate::sys::installer::{CODE_BUFFER, Installer, Listed, OWNER_BUFFER, UNSET};
use crate::{Sid, utf16};

const FIRST: &str = "{01234567-89ab-CDEF-0123-456789abcdef}";
const FIRST_IN_CAPITALS: &str = "{01234567-89AB-CDEF-0123-456789ABCDEF}";
const SECOND: &str = "{01234567-89AB-CDEF-0123-456789ABCDE0}";

const DONE: Outcome = Outcome {
    end: Ok(()),
    has_gaps: false,
};

/// The answers for `State`, `VersionString` and `Version`.
type Answers = [Result<&'static str, u32>; 3];

const INSTALLED: Answers = [Ok("5"), Ok("1.2.3"), Ok("16908291")];

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

/// Writes `text` and a NUL, as Windows does.
fn write(buffer: &mut [u16], text: &str) -> u32 {
    let text = utf16(text);
    buffer[..text.len()].copy_from_slice(&text);
    buffer[text.len()] = 0;
    text.len() as u32
}

fn listed(code: &str, context: i32, owner: &str) -> Listed {
    let mut listed = Listed {
        code: [UNSET; CODE_BUFFER],
        context,
        owner: [UNSET; OWNER_BUFFER],
        owner_length: 0,
    };
    write(&mut listed.code, code);
    listed.owner_length = write(&mut listed.owner, owner);
    listed
}

fn machine(code: &str) -> Listed {
    listed(code, 4, "")
}

/// Visits products of the machine until `product_at` fails, all with these answers.
fn visit_machine(
    product_at: impl Fn(u32) -> Result<Listed, u32>,
    answers: Answers,
    visit: impl FnMut(Product) -> ControlFlow<()>,
) -> Outcome {
    visit_products(
        &Scope::Machine,
        |_, _, index| product_at(index),
        |_, _, _, name, value| {
            let index = ["State", "VersionString", "Version"]
                .iter()
                .position(|&known| known == name);
            match answers[index.expect("known property")] {
                Ok(text) => (ERROR_SUCCESS, write(value, text)),
                Err(code) => (code, 0),
            }
        },
        visit,
    )
}

fn stopped(stop: Stop) -> Outcome {
    Outcome {
        end: Err(stop),
        has_gaps: false,
    }
}

#[test]
fn every_call_names_exactly_the_requested_product() {
    let (one, two) = (user(1), user(2));
    for (scope, context, sid) in [
        (Scope::Machine, 4, None),
        (Scope::UserManaged(one.clone()), 1, Some(&one)),
        (Scope::UserUnmanaged(one.clone()), 2, Some(&one)),
        // The same codes in another scope are other products.
        (Scope::UserUnmanaged(two.clone()), 2, Some(&two)),
    ] {
        let indexes = RefCell::new(Vec::new());
        let queries = RefCell::new(Vec::new());
        let mut codes = Vec::new();
        let outcome = visit_products(
            &scope,
            |asked, user, index| {
                assert!(asked == context && user == sid);
                indexes.borrow_mut().push(index);
                let code = [FIRST, SECOND].get(index as usize);
                let owner = sid.map_or("", Sid::as_str);
                code.map(|code| listed(code, context, owner))
                    .ok_or(ERROR_NO_MORE_ITEMS)
            },
            |asked, user, code, name, value| {
                assert!(asked == context && user == sid);
                queries.borrow_mut().push(format!("{code} {name}"));
                (ERROR_SUCCESS, write(value, "5"))
            },
            |product| {
                assert!(product.scope == scope);
                codes.push(product.code);
                Continue(())
            },
        );
        assert_eq!(outcome, DONE);
        assert_eq!(indexes.into_inner(), [0, 1, 2]);
        assert_eq!(codes, [FIRST, SECOND]);
        let expected = [FIRST, SECOND]
            .map(|code| ["State", "VersionString", "Version"].map(|name| format!("{code} {name}")));
        assert_eq!(queries.into_inner(), expected.concat());
    }
}

#[test]
fn incomplete_products_are_kept_as_they_are() {
    let unknown = Err(ERROR_UNKNOWN_PROPERTY);
    let cases: [(Answers, State, bool); 9] = [
        (INSTALLED, State::Installed, false),
        ([Ok("1"), unknown, Ok("1")], State::Advertised, true),
        ([Ok("1"), Ok("1"), Ok("1")], State::Advertised, false),
        ([Ok("5"), Ok("1"), unknown], State::Installed, true),
        ([Ok("5"), Ok(""), Ok("1")], State::Installed, true),
        ([Ok(""), Ok("1"), Ok("1")], State::Unknown, true),
        ([Ok("05"), Ok("1"), Ok("1")], State::Unknown, true),
        // A version does not show the state, even if that is the only failure.
        (
            [Err(ERROR_ACCESS_DENIED), Ok("1"), Ok("1")],
            State::Unknown,
            true,
        ),
        // It was removed after it was listed.
        ([Err(ERROR_UNKNOWN_PRODUCT); 3], State::Unknown, true),
    ];
    for (answers, state, has_gaps) in cases {
        let mut visited = 0;
        let outcome = visit_machine(
            |index| match index {
                0 => Ok(machine(FIRST)),
                1 => Ok(machine(SECOND)),
                _ => Err(ERROR_NO_MORE_ITEMS),
            },
            answers,
            |product| {
                visited += 1;
                assert_eq!(product.state(), state);
                let found = [product.raw_state, product.version_string, product.version];
                let expected = answers.map(|answer| match answer {
                    Ok(text) => Property::Text(utf16(text)),
                    Err(code) => Property::Failed(code),
                });
                assert!(found == expected);
                Continue(())
            },
        );
        assert_eq!((visited, outcome), (2, Outcome { has_gaps, ..DONE }));
    }
}

#[test]
fn a_gap_is_remembered_after_a_later_product_without_one() {
    let queries = Cell::new(0);
    let outcome = visit_products(
        &Scope::Machine,
        |_, _, index| match index {
            0 => Ok(machine(FIRST)),
            1 => Ok(machine(SECOND)),
            _ => Err(ERROR_NO_MORE_ITEMS),
        },
        |_, _, _, _, value| match queries.replace(queries.get() + 1) {
            1 => (ERROR_UNKNOWN_PROPERTY, 0),
            _ => (ERROR_SUCCESS, write(value, "5")),
        },
        |_| Continue(()),
    );
    assert!(outcome.has_gaps && outcome.end.is_ok());
    assert_eq!(queries.get(), 6);
}

#[test]
fn properties_are_exact_or_explicitly_missing() {
    const FIRST_UNITS: u32 = FIRST_BUFFER as u32;
    /// The buffer that is expected, the code, the length, and whether a NUL follows it.
    type Call = (u32, u32, u32, bool);
    let more = |buffer, length| (buffer, ERROR_MORE_DATA, length, false);
    let success = |buffer, length| (buffer, ERROR_SUCCESS, length, true);
    let text = |length: u32| Property::Text(vec![0xD800; length as usize]);

    let cases: Vec<(&str, Vec<Call>, Property)> = vec![
        ("empty", vec![success(FIRST_UNITS, 0)], text(0)),
        (
            "fits exactly",
            vec![success(FIRST_UNITS, FIRST_UNITS - 1)],
            text(FIRST_UNITS - 1),
        ),
        (
            "grows once",
            vec![more(FIRST_UNITS, FIRST_UNITS), success(FIRST_UNITS + 1, 64)],
            text(64),
        ),
        (
            "shorter at the second call",
            vec![more(FIRST_UNITS, 100), success(101, 3)],
            text(3),
        ),
        (
            "largest",
            vec![
                more(FIRST_UNITS, MAX_UNITS - 1),
                success(MAX_UNITS, MAX_UNITS - 1),
            ],
            text(MAX_UNITS - 1),
        ),
        (
            "too large",
            vec![more(FIRST_UNITS, MAX_UNITS)],
            Property::Oversized { units: MAX_UNITS },
        ),
        (
            "impossibly large",
            vec![more(FIRST_UNITS, u32::MAX)],
            Property::Oversized { units: u32::MAX },
        ),
        (
            "grows twice",
            vec![more(FIRST_UNITS, 100), more(101, 101)],
            Property::Changed,
        ),
        (
            "does not fit but should",
            vec![more(FIRST_UNITS, FIRST_UNITS - 1)],
            Property::Invalid,
        ),
        (
            "does not fit the size that was asked for",
            vec![more(FIRST_UNITS, 100), more(101, 100)],
            Property::Invalid,
        ),
        (
            "longer than the buffer",
            vec![(FIRST_UNITS, ERROR_SUCCESS, FIRST_UNITS, false)],
            Property::Invalid,
        ),
        (
            "no NUL",
            vec![(FIRST_UNITS, ERROR_SUCCESS, 3, false)],
            Property::Invalid,
        ),
        (
            "fails at the second call",
            vec![
                more(FIRST_UNITS, 100),
                (101, ERROR_UNKNOWN_PRODUCT, 0, false),
            ],
            Property::Failed(ERROR_UNKNOWN_PRODUCT),
        ),
    ];
    for (case, calls, expected) in cases {
        let mut calls = calls.into_iter();
        let found = read_property(|buffer| {
            let (size, code, length, has_nul) = calls.next().expect("expected call");
            assert_eq!(buffer.len(), size as usize, "{case}");
            assert!(buffer.iter().all(|&unit| unit == UNSET), "{case}");
            if has_nul {
                buffer[..length as usize].fill(0xD800);
                buffer[length as usize] = 0;
            }
            (code, length)
        });
        assert!(found == expected, "{case}");
        assert!(calls.next().is_none(), "{case}");
    }
}

#[test]
fn a_product_with_a_wrong_identity_ends_the_pass() {
    let one = user(1);
    let scope = Scope::UserUnmanaged(one.clone());
    let owner = one.as_str();
    let changed = |change: fn(&mut Listed)| {
        let mut listed = listed(SECOND, 2, owner);
        change(&mut listed);
        listed
    };
    let wrong = [
        ("another context", listed(SECOND, 1, owner)),
        ("another user", listed(SECOND, 2, user(2).as_str())),
        ("no user", listed(SECOND, 2, "")),
        ("longer user", listed(SECOND, 2, &format!("{owner}0"))),
        (
            "user without NUL",
            changed(|listed| listed.owner[listed.owner_length as usize] = UNSET),
        ),
        (
            "user longer than the buffer",
            changed(|listed| listed.owner_length = OWNER_BUFFER as u32),
        ),
        (
            "code without NUL",
            changed(|listed| listed.code[38] = UNSET),
        ),
        ("empty code", listed("", 2, owner)),
        ("code without braces", changed(|listed| listed.code[0] = 48)),
        ("wrong dash", changed(|listed| listed.code[9] = 48)),
        ("wrong digit", changed(|listed| listed.code[1] = 71)),
        // FULLWIDTH DIGIT ZERO
        ("wide digit", changed(|listed| listed.code[1] = 0xFF10)),
        ("surrogate", changed(|listed| listed.code[1] = 0xD800)),
    ];
    for (case, wrong) in wrong {
        let wrong = Cell::new(Some(wrong));
        let mut visited = 0;
        let outcome = visit_products(
            &scope,
            |_, _, index| match index {
                0 => Ok(listed(FIRST, 2, owner)),
                _ => Ok(wrong.take().expect("asked once")),
            },
            |_, _, code, _, value| {
                assert_eq!(code, FIRST, "{case}");
                (ERROR_SUCCESS, write(value, "5"))
            },
            |_| {
                visited += 1;
                Continue(())
            },
        );
        assert_eq!(outcome, stopped(Stop::InvalidProduct), "{case}");
        assert_eq!(visited, 1, "{case}");
    }
    // A product for all users must have no owner.
    let owned = visit_machine(
        |_| Ok(listed(FIRST, 4, "S-1-5-21-0-0-0-1")),
        INSTALLED,
        |_| unreachable!(),
    );
    assert_eq!(owned, stopped(Stop::InvalidProduct));
}

#[test]
fn a_pass_stops_at_the_first_failure_repeat_or_break() {
    let failed = |code| (Err(code), Stop::Enumeration(code));
    for (second, stop) in [
        failed(ERROR_ACCESS_DENIED),
        failed(ERROR_BAD_CONFIGURATION),
        failed(ERROR_UNKNOWN_PRODUCT),
        // The user does not fit, so it is another one.
        failed(ERROR_MORE_DATA),
        (Ok(FIRST), Stop::Repeated),
        (Ok(FIRST_IN_CAPITALS), Stop::Repeated),
    ] {
        let mut visited = 0;
        let outcome = visit_machine(
            |index| match index {
                0 => Ok(machine(FIRST)),
                1 => second.map(machine),
                _ => panic!("asked again"),
            },
            INSTALLED,
            |_| {
                visited += 1;
                Continue(())
            },
        );
        assert_eq!((visited, outcome), (1, stopped(stop)));
    }

    let denied = visit_machine(|_| Err(ERROR_ACCESS_DENIED), INSTALLED, |_| unreachable!());
    assert_eq!(denied, stopped(Stop::Enumeration(ERROR_ACCESS_DENIED)));

    let cancelled = visit_machine(
        |index| {
            assert_eq!(index, 0);
            Ok(machine(FIRST))
        },
        INSTALLED,
        |_| Break(()),
    );
    assert_eq!(cancelled, stopped(Stop::Cancelled));
}

#[test]
fn a_thread_is_in_one_pass_until_it_ends_or_panics() {
    let first = Active::enter().expect("no other pass");
    // A refused pass does not end the first.
    for _ in 0..2 {
        let nested = read_products(&Scope::Machine, |_| unreachable!());
        assert_eq!(nested, stopped(Stop::Nested));
    }
    drop(first);

    let panicked = catch_unwind(|| {
        let _active = Active::enter().expect("the first has ended");
        panic!("expected by this test");
    });
    assert!(panicked.is_err());
    assert!(Active::enter().is_some());
}

/// Nothing is asked about any product.
#[test]
fn the_library_of_windows_installer_has_both_functions() {
    for _ in 0..2 {
        assert_eq!(Installer::load().err(), None);
    }
}
