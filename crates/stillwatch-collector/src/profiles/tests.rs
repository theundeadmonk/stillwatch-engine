//! Tests with made-up names and answers. None of them lists or opens a profile.

use std::cell::Cell;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_KEY_DELETED};

use super::{ListFailure, Listing, Sid, Source, combine, list, list_names, probe};
use crate::sys::{self, Key, Stamp};
use crate::{KeyFailure, View, utf16};

fn sid(text: &str) -> Sid {
    Sid::parse(&utf16(text)).expect("valid SID")
}

fn user(number: u32) -> Sid {
    sid(&format!("S-1-5-21-1-2-3-{number}"))
}

fn stamp(subkeys: u32, written: u64) -> Result<Stamp, u32> {
    Ok(Stamp { subkeys, written })
}

/// Lists these users. The stamps are the answers before and after.
fn list_users(
    stamps: [Result<Stamp, u32>; 2],
    name_at: impl Fn(u32) -> Result<Option<u32>, u32>,
) -> (Vec<String>, Result<(), ListFailure>) {
    let next = Cell::new(0);
    let Listing { sids, end } = list_names(
        || stamps[next.replace(next.get() + 1)],
        |index| Ok(name_at(index)?.map(|number| utf16(user(number).as_str()))),
    );
    (sids.into_iter().map(|sid| sid.0).collect(), end)
}

fn users(numbers: impl IntoIterator<Item = u32>) -> Vec<String> {
    numbers.into_iter().map(|number| user(number).0).collect()
}

#[test]
fn only_exact_user_sids_are_accepted() {
    for name in ["S-1-5-21-0-10-4294967295-1001", "S-1-12-1-4294967295-0-1-2"] {
        assert_eq!(sid(name).as_str(), name);
    }
    for name in [
        "",
        ".DEFAULT",
        "S-1-5-18",
        "S-1-5-80-1-2-3-4-5",
        "S-1-5-21-1-2-3",
        "S-1-5-21-1-2-3-4-5",
        "S-1-5-21-1-2-3-",
        "S-1-5-21-1-2-3-4294967296",
        "S-1-5-21-1-2-3-04",
        "S-1-5-21-1-2-3-+4",
        "S-1-5-21-1-2-3- 4",
        "S-1-5-21-1-2-3-\u{0664}",
        "S-1-5-21-1-2-3-4\0",
        r"S-1-5-21-1-2-3-4\Software",
        "S-1-5-21-1-2-3-4_Classes",
        "S-1-5-21-1-2-3-4.bak",
        "s-1-5-21-1-2-3-4",
        "S-1-12-2-1-2-3-4",
    ] {
        assert!(Sid::parse(&utf16(name)).is_none(), "{name:?}");
    }
    let invalid = [utf16("S-1-5-21-1-2-3-4"), vec![0xD800]].concat();
    assert!(Sid::parse(&invalid).is_none());
}

#[test]
fn a_listing_is_bounded_and_reports_changes() {
    let all = |index| Ok((index < 40).then_some(index));
    let same = [stamp(40, 1), stamp(40, 1)];
    assert_eq!(list_users(same, all), (users(0..40), Ok(())));
    assert_eq!(
        list_users([stamp(0, 1), stamp(0, 1)], |_| Ok(None)),
        (users([]), Ok(()))
    );

    let changed = Err(ListFailure::Changed);
    for after in [stamp(41, 1), stamp(40, 2)] {
        assert_eq!(
            list_users([stamp(40, 1), after], all),
            (users(0..40), changed)
        );
    }
    // One ends early. The other never ends, and its extra name is kept.
    let early = [stamp(50, 1), stamp(50, 1)];
    assert_eq!(list_users(early, all), (users(0..40), changed));
    let endless = list_users([stamp(3, 1), stamp(3, 1)], |index| Ok(Some(index)));
    assert_eq!(endless, (users(0..4), changed));
}

#[test]
fn an_error_ends_a_listing_but_keeps_what_it_gave() {
    let good = stamp(2, 1);
    let both = |index| Ok((index < 2).then_some(index));
    let denied = Err(ERROR_ACCESS_DENIED);
    let failed = Err(ListFailure::Windows(ERROR_ACCESS_DENIED));
    assert_eq!(list_users([denied, good], both), (users([]), failed));
    assert_eq!(list_users([good, denied], both), (users(0..2), failed));

    let second_fails = |index| match index {
        0 => Ok(Some(0)),
        _ => Err(ERROR_KEY_DELETED),
    };
    assert_eq!(
        list_users([good, good], second_fails),
        (users([0]), Err(ListFailure::Windows(ERROR_KEY_DELETED)))
    );
}

#[test]
fn listings_are_combined_even_if_they_failed_or_repeat() {
    let listing = |numbers: &[u32], end| Listing {
        sids: numbers.iter().copied().map(user).collect(),
        end,
    };
    let answers = [
        Err(KeyFailure::Missing),
        Ok(()),
        Err(KeyFailure::Deleted),
        Err(KeyFailure::AccessDenied),
        Err(KeyFailure::Link),
    ];
    let probe = |sid: &Sid| {
        let index = (0..).zip(answers).find(|(number, _)| *sid == user(*number));
        index.expect("listed").1
    };

    let changed = Err(ListFailure::Changed);
    let deleted = Err(ListFailure::Windows(ERROR_KEY_DELETED));
    let denied = Err(ListFailure::Open(KeyFailure::AccessDenied));
    let sources = [
        Source::ProfileListOnly,
        Source::Both,
        Source::Both,
        Source::UsersOnly,
        Source::UsersOnly,
    ];
    // Each listing has names, how it ended and how that should be reported. Only a
    // name repeated within one is a change. The candidates are always the same.
    for ((names, end, profile_list), (user_names, users_end, users)) in [
        (
            (&[2, 0, 1][..], Ok(()), Ok(())),
            (&[1, 3, 2, 4][..], Ok(()), Ok(())),
        ),
        (
            (&[2, 0, 2, 1], Ok(()), changed),
            (&[1, 3, 2, 4], Ok(()), Ok(())),
        ),
        (
            (&[2, 0, 1], Ok(()), Ok(())),
            (&[1, 3, 1, 2, 4], Ok(()), changed),
        ),
        (
            (&[2, 0, 1], deleted, deleted),
            (&[1, 3, 3, 2, 4], Ok(()), changed),
        ),
        (
            (&[2, 0, 2, 1], deleted, deleted),
            (&[1, 3, 1, 2, 4], deleted, deleted),
        ),
    ] {
        let found = combine(listing(names, end), listing(user_names, users_end), probe);
        assert_eq!((found.profile_list, found.users), (profile_list, users));
        assert_eq!(found.candidates.len(), sources.len());
        for (number, candidate) in (0..).zip(&found.candidates) {
            assert!(candidate.sid == user(number), "{number}");
            assert_eq!(candidate.source, sources[number as usize], "{number}");
            assert_eq!(candidate.access, answers[number as usize], "{number}");
        }
    }

    for (profile_list, users, source) in [
        (
            listing(&[], denied),
            listing(&[1], Ok(())),
            Source::UsersOnly,
        ),
        (
            listing(&[1], Ok(())),
            listing(&[], denied),
            Source::ProfileListOnly,
        ),
    ] {
        let ends = (profile_list.end, users.end);
        let found = combine(profile_list, users, probe);
        assert_eq!((found.profile_list, found.users), ends);
        assert_eq!(found.candidates.len(), 1);
        assert_eq!(found.candidates[0].source, source);
    }
}

/// `HKLM\SYSTEM` stands for the real lists. It exists everywhere, and its direct
/// subkeys are not users and rarely change.
#[test]
fn real_keys_can_be_listed_and_probed() {
    let key = Key::open(None, &utf16("SYSTEM"), View::Bits64, sys::LIST).expect("open SYSTEM");
    let stamp = key.stamp().expect("stamp");
    assert!(stamp.subkeys > 0 && stamp.written > 0);
    let listing = list(&key);
    assert_eq!(listing.end, Ok(()));
    assert!(listing.sids.is_empty());

    // No account has this SID. `HKEY_USERS` stays usable after the first probe.
    let nobody = sid("S-1-5-21-0-0-0-0");
    for _ in 0..2 {
        assert_eq!(probe(&nobody), Err(KeyFailure::Missing));
    }
}
