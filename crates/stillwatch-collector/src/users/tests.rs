//! Tests with made-up users and answers. None of them lists or opens a profile.

use std::cell::Cell;
use std::ops::ControlFlow::{Break, Continue};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED};
use windows_sys::Win32::System::Registry::REG_SZ;

use super::{open_list, read_user_registrations, visit_entries};
use crate::sys::fixture::random_name;
use crate::sys::{Key, READ_VALUES, Stamp};
use crate::tests::{COMPLETE, data, stopped, values};
use crate::{KeyFailure, Outcome, Registration, Scope, Sid, Stop, Values, View, utf16};

const FIRST: Stamp = Stamp {
    subkeys: 2,
    written: 1,
};

fn user(number: u32) -> Sid {
    Sid::parse(&utf16(&format!("S-1-5-21-0-0-0-{number}"))).expect("valid SID")
}

fn name(index: u32) -> Vec<u16> {
    utf16(&index.to_string())
}

/// The list of a made-up user. Each `Option` is one answer that differs from the
/// usual ones, and when it comes, counted from 0.
struct Fake {
    first: Stamp,
    open: Option<(u32, Stop)>,
    /// There are two for each time the list is opened.
    stamp: Option<(u32, Result<Stamp, u32>)>,
    name: Option<(u32, Result<Option<u32>, u32>)>,
    /// The entry that cannot be read.
    denied: Option<u32>,
}

const USUAL: Fake = Fake {
    first: FIRST,
    open: None,
    stamp: None,
    name: None,
    denied: None,
};

/// Stands for an open key.
struct Open<'a>(&'a Cell<bool>);

impl Drop for Open<'_> {
    fn drop(&mut self) {
        self.0.set(false);
    }
}

fn count(calls: &Cell<u32>) -> u32 {
    calls.replace(calls.get() + 1)
}

impl Fake {
    fn values(&self, index: u32) -> Result<Values, KeyFailure> {
        if self.denied == Some(index) {
            return Err(KeyFailure::AccessDenied);
        }
        Ok(values(data(REG_SZ, b"")))
    }

    /// Visits at most this many entries. Gives how many were visited, how often the
    /// list was opened and the outcome.
    fn read(&self, sid: &Sid, limit: u32) -> (u32, u32, Outcome) {
        let (is_open, opens, stamps) = (Cell::new(false), Cell::new(0), Cell::new(0));
        let mut visited = 0;
        let outcome = visit_entries(
            sid,
            || {
                let now = count(&opens);
                match self.open {
                    Some((at, stop)) if at == now => Err(stop),
                    _ => {
                        assert!(!is_open.replace(true), "opened twice");
                        Ok(Open(&is_open))
                    }
                }
            },
            |_| {
                let now = count(&stamps);
                match self.stamp {
                    Some((at, answer)) if at == now => answer,
                    _ => Ok(self.first),
                }
            },
            |_, index| match self.name {
                Some((at, answer)) if at == index => Ok(answer?.map(name)),
                _ => Ok((index < self.first.subkeys).then(|| name(index))),
            },
            |_, key_name| {
                let index = String::from_utf16_lossy(key_name);
                self.values(index.parse().expect("listed"))
            },
            |registration: Registration| {
                assert!(!is_open.get(), "open during a visit");
                assert!(registration.scope == Scope::User(sid.clone()));
                assert!(registration.key_name == name(visited));
                assert!(registration.values == self.values(visited));
                visited += 1;
                if visited == limit {
                    Break(())
                } else {
                    Continue(())
                }
            },
        );
        assert!(!is_open.get(), "left open");
        (visited, opens.get(), outcome)
    }

    fn read_all(&self) -> (u32, u32, Outcome) {
        self.read(&user(1), u32::MAX)
    }
}

/// What a pass gives that stops after some entries, if the first has a gap.
fn stopped_after(visited: u32, stop: Stop) -> Outcome {
    Outcome {
        end: Err(stop),
        has_gaps: visited > 0,
    }
}

#[test]
fn every_entry_is_given_with_its_user_while_nothing_is_open() {
    // `read` checks the user of each, so the same names stay apart.
    for sid in [user(1), user(2)] {
        for subkeys in [0, 1, 10_000] {
            let first = Stamp { subkeys, ..FIRST };
            let fake = Fake { first, ..USUAL };
            // The last time only looks for the end.
            let expected = (subkeys, subkeys + 1, COMPLETE);
            assert_eq!(fake.read(&sid, u32::MAX), expected);
        }
    }
    // Nothing is opened again after the caller asked to stop.
    assert_eq!(USUAL.read(&user(1), 1), (1, 1, stopped(Stop::Cancelled)));
}

#[test]
fn a_key_that_cannot_be_opened_keeps_its_level_unless_it_vanished() {
    for level in [Stop::Profile, Stop::Ancestor, Stop::Uninstall] {
        for failure in [
            KeyFailure::Missing,
            KeyFailure::Deleted,
            KeyFailure::AccessDenied,
            KeyFailure::Link,
            KeyFailure::Windows(ERROR_KEY_DELETED),
        ] {
            // The first time, between two entries and before the end.
            for at in 0..=FIRST.subkeys {
                let fake = Fake {
                    open: Some((at, level(failure))),
                    denied: Some(0),
                    ..USUAL
                };
                let stop = match failure {
                    KeyFailure::Missing if at > 0 => Stop::Changed,
                    failure => level(failure),
                };
                let expected = (at, at + 1, stopped_after(at, stop));
                assert_eq!(fake.read_all(), expected);
            }
        }
    }
}

#[test]
fn an_entry_is_given_only_if_the_list_stayed_the_same() {
    let changed = |subkeys, written| (Ok(Stamp { subkeys, written }), Stop::Changed);
    for (answer, stop) in [
        changed(3, 1),
        changed(1, 1),
        changed(2, 2),
        (Err(ERROR_KEY_DELETED), Stop::Enumeration(ERROR_KEY_DELETED)),
    ] {
        // Before and after each entry and the end.
        for at in 0..=5 {
            // The very first answer is what the others are compared with.
            if at == 0 && answer.is_ok() {
                continue;
            }
            let visited = at / 2;
            let fake = |denied| Fake {
                stamp: Some((at, answer)),
                denied: Some(denied),
                ..USUAL
            };
            let expected = (visited, visited + 1, stopped_after(visited, stop));
            assert_eq!(fake(0).read_all(), expected, "{at}");
            // A gap in the entry that is not given does not count.
            let expected = (visited, visited + 1, stopped(stop));
            assert_eq!(fake(visited).read_all(), expected, "{at}");
        }
    }
}

#[test]
fn names_have_to_match_the_first_count() {
    let denied = Err(ERROR_ACCESS_DENIED);
    let failed = Stop::Enumeration(ERROR_ACCESS_DENIED);
    for (at, answer, stop) in [
        (0, Ok(None), Stop::Changed),
        (1, Ok(None), Stop::Changed),
        // One more than there were. It is not read, and nothing after it is.
        (2, Ok(Some(2)), Stop::Changed),
        (0, denied, failed),
        (1, denied, failed),
        (2, denied, failed),
    ] {
        let fake = Fake {
            name: Some((at, answer)),
            denied: Some(0),
            ..USUAL
        };
        assert_eq!(fake.read_all(), (at, at + 1, stopped_after(at, stop)));
    }
}

#[test]
fn an_entry_that_cannot_be_read_hides_no_others() {
    for denied in 0..FIRST.subkeys {
        let fake = Fake {
            denied: Some(denied),
            ..USUAL
        };
        let (visited, _, outcome) = fake.read_all();
        assert_eq!(visited, FIRST.subkeys);
        assert_eq!((outcome.end, outcome.has_gaps), (Ok(()), true));
    }
}

/// Keys of the whole machine stand for those of a user.
#[test]
fn each_level_is_opened_and_named_on_its_own() {
    let open = |name| Key::open(None, &utf16(name), View::Bits64, READ_VALUES).expect("open key");
    let (software, system) = (open("SOFTWARE"), open("SYSTEM"));
    let missing = random_name();
    let missing = missing.as_str();
    let failure =
        |profile, ancestors: &[&str], leaf| open_list(&software, profile, ancestors, leaf).err();
    let gone = KeyFailure::Missing;
    assert_eq!(failure("Microsoft", &["Windows"], "CurrentVersion"), None);
    assert_eq!(
        failure(missing, &["Windows"], "CurrentVersion"),
        Some(Stop::Profile(gone))
    );
    assert_eq!(
        failure("Microsoft", &["Windows", missing], "CurrentVersion"),
        Some(Stop::Ancestor(gone))
    );
    assert_eq!(
        failure("Microsoft", &["Windows"], missing),
        Some(Stop::Uninstall(gone))
    );
    // This is a link on every Windows system.
    assert_eq!(
        open_list(&system, "CurrentControlSet", &[], "Control").err(),
        Some(Stop::Profile(KeyFailure::Link))
    );

    // No account has this SID.
    assert_eq!(
        read_user_registrations(&user(0), |_| unreachable!()),
        stopped(Stop::Profile(gone))
    );
}
