//! Tests with made-up users and answers. None of them lists or opens a profile.

use std::cell::Cell;
use std::hash::RandomState;
use std::ops::ControlFlow::{Break, Continue};

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED};
use windows_sys::Win32::System::Registry::REG_SZ;

use super::{CHUNK, hash_entries, open_list, read_user_registrations, visit_entries};
use crate::sys::fixture::random_name;
use crate::sys::{Key, LIST, READ_VALUES, Stamp};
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

/// Hashes made-up entries. `open` and `stamp` get how often they were called before.
/// Gives how often the list was opened, too.
fn hash(
    random: &RandomState,
    entries: &[(Vec<u16>, u64)],
    open: impl Fn(u32) -> Result<(), Stop>,
    stamp: impl Fn(u32) -> Result<Stamp, u32>,
    limit: u32,
) -> (u32, Result<u64, Stop>) {
    let (is_open, opens, stamps) = (Cell::new(false), Cell::new(0), Cell::new(0));
    let result = hash_entries(
        random,
        || {
            open(count(&opens))?;
            assert!(!is_open.replace(true), "opened twice");
            Ok(Open(&is_open))
        },
        |_| stamp(count(&stamps)),
        |_, index| Ok(entries.get(index as usize).cloned()),
        || {
            assert!(!is_open.get(), "open between two parts");
            if opens.get() < limit {
                Ok(())
            } else {
                Err(Stop::Cancelled)
            }
        },
    );
    assert!(!is_open.get(), "left open");
    (opens.get(), result)
}

fn entries(number: u32) -> Vec<(Vec<u16>, u64)> {
    (0..number).map(|index| (name(index), 1)).collect()
}

fn stamp_of(entries: &[(Vec<u16>, u64)]) -> Stamp {
    let subkeys = u32::try_from(entries.len()).expect("few entries");
    Stamp { subkeys, ..FIRST }
}

#[test]
fn a_fingerprint_covers_every_name_and_time() {
    let random = RandomState::new();
    let hash = |entries: &[_], stamp| {
        let (opens, result) = hash(&random, entries, |_| Ok(()), |_| Ok(stamp), u32::MAX);
        (opens, result.expect("nothing changed"))
    };
    for (number, opens) in [
        (0, 1),
        (1, 1),
        (CHUNK, 1),
        (CHUNK + 1, 2),
        (2 * CHUNK, 2),
        (10_000, 157),
    ] {
        let usual = entries(number);
        let stamp = stamp_of(&usual);
        let expected = (opens, hash(&usual, stamp).1);
        assert_eq!(hash(&usual, stamp), expected);
        assert_ne!(
            hash(
                &usual,
                Stamp {
                    written: 2,
                    ..stamp
                }
            ),
            expected
        );
        // The same change in any part, with a name of the same length.
        for index in [0, number / 2, number.saturating_sub(1)] {
            let Some((name, _)) = usual.get(index as usize) else {
                continue;
            };
            let mut renamed = name.clone();
            renamed[0] = 0xD800;
            for entry in [(name.clone(), 2), (renamed, 1)] {
                let mut other = usual.clone();
                other[index as usize] = entry;
                assert_ne!(hash(&other, stamp), expected, "{index} of {number}");
            }
        }
    }
    // Where a name ends counts as well.
    let [a, b] = [["ab", "c"], ["a", "bc"]].map(|names| names.map(|name| (utf16(name), 1)));
    assert_ne!(hash(&a, FIRST), hash(&b, FIRST));
}

#[test]
fn a_fingerprint_is_given_only_if_the_list_stayed_the_same() {
    let random = RandomState::new();
    let usual = entries(2 * CHUNK + 1);
    let stamp = stamp_of(&usual);
    let same = |_| Ok(stamp);

    for failure in [
        KeyFailure::Missing,
        KeyFailure::Deleted,
        KeyFailure::AccessDenied,
        KeyFailure::Link,
    ] {
        for at in 0..3 {
            let open = |now| {
                if now == at {
                    Err(Stop::Profile(failure))
                } else {
                    Ok(())
                }
            };
            let stop = match failure {
                KeyFailure::Missing if at > 0 => Stop::Changed,
                failure => Stop::Profile(failure),
            };
            let expected = (at + 1, Err(stop));
            assert_eq!(hash(&random, &usual, open, same, u32::MAX), expected);
        }
    }

    let code = ERROR_KEY_DELETED;
    for (answer, stop) in [
        (
            Ok(Stamp {
                written: 2,
                ..stamp
            }),
            Stop::Changed,
        ),
        (Err(code), Stop::Enumeration(code)),
    ] {
        // Before and after each part. The very first is what the others have to match.
        for at in 1..6 {
            let stamp = |now| if now == at { answer } else { Ok(stamp) };
            let expected = (at / 2 + 1, Err(stop));
            assert_eq!(hash(&random, &usual, |_| Ok(()), stamp, u32::MAX), expected);
        }
    }

    // One less or one more than there should be.
    for number in [2 * CHUNK, 2 * CHUNK + 2] {
        let result = hash(&random, &entries(number), |_| Ok(()), same, u32::MAX);
        assert_eq!(result, (3, Err(Stop::Changed)));
    }

    for limit in 0..3 {
        let result = hash(&random, &usual, |_| Ok(()), same, limit);
        assert_eq!(result, (limit, Err(Stop::Cancelled)));
    }
}

/// This key is the same until Windows restarts.
#[test]
fn a_listed_entry_has_the_time_of_its_own_key() {
    let open = |parent: Option<&Key>, name: &[u16]| {
        Key::open(parent, name, View::Bits64, LIST).expect("open key")
    };
    let hardware = open(None, &utf16("HARDWARE"));
    let list = open(Some(&hardware), &utf16("DESCRIPTION"));
    let (name, written) = list.subkey(0).expect("list key").expect("has a subkey");
    let stamp = open(Some(&list), &name).stamp().expect("check key");
    assert!(written != 0);
    assert_eq!(written, stamp.written);
}
