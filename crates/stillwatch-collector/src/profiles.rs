//! Finds which user profiles a reader could try. See [`discover_profiles`].

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;

use crate::sys::{self, Key, Stamp};
use crate::{KeyFailure, View, open_ancestors, utf16};

#[cfg(test)]
mod tests;

const ANCESTORS: [&str; 4] = ["SOFTWARE", "Microsoft", "Windows NT", "CurrentVersion"];
const PROFILE_LIST: &str = "ProfileList";

/// What one call of [`discover_profiles`] found.
#[must_use]
pub struct Discovery {
    /// One for each SID that was listed anywhere, even if a listing below failed.
    pub candidates: Vec<Candidate>,
    /// How listing `ProfileList` ended.
    pub profile_list: Result<(), ListFailure>,
    /// How listing `HKEY_USERS` ended.
    pub users: Result<(), ListFailure>,
}

/// A profile that may exist. Not `Debug`, because it can be private.
#[derive(Clone)]
pub struct Candidate {
    pub sid: Sid,
    pub source: Source,
    /// Whether this process could open the user's key in `HKEY_USERS` just after
    /// both listings. This is only a hint and can be outdated at once, so always
    /// try [`read_user_registrations`](crate::read_user_registrations), whatever it
    /// says. No failure proves that the user has no software.
    pub access: Result<(), KeyFailure>,
}

/// Where a [`Candidate`] was listed. This says nothing about being signed in.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    ProfileListOnly,
    UsersOnly,
    Both,
}

/// Why a listing may be incomplete. What it gave before is kept.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ListFailure {
    /// The key, or one above it, could not be opened.
    Open(KeyFailure),
    /// The key did not stay the same: its number of subkeys or time of last write
    /// differed, its names did not match that number, or a SID was listed twice.
    Changed,
    /// Windows gave this error code, or its answer was unusable.
    Windows(u32),
}

/// The name of a key that has the exact form of a user's SID. Nothing checks that
/// the account exists. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Sid(String);

impl Sid {
    /// The SID in its usual form, which is also the name of its registry keys.
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Accepts only `S-1-5-21-` or `S-1-12-1-` and exactly four numbers, written
    /// as Windows does.
    pub(crate) fn parse(name: &[u16]) -> Option<Self> {
        let name = String::from_utf16(name).ok()?;
        let numbers = name
            .strip_prefix("S-1-5-21-")
            .or_else(|| name.strip_prefix("S-1-12-1-"))?;
        // Writing the number again rules out signs and leading zeros.
        let is_canonical = |part: &str| {
            part.parse::<u32>()
                .is_ok_and(|number| number.to_string() == part)
        };
        (numbers.split('-').count() == 4 && numbers.split('-').all(is_canonical))
            .then_some(Self(name))
    }
}

/// Lists the user profiles that Windows knows in `ProfileList` or has loaded in
/// `HKEY_USERS`, then briefly opens the key of each in `HKEY_USERS`.
///
/// It reads the names of keys, and the number of subkeys and time of last write of
/// both lists. For each key it opens, it also asks for the type and size of the
/// value that would make it a registry link. It never reads the data of any value,
/// so not what a profile contains or where it is. It loads no profile and keeps no
/// key open. Each call starts again and tries nothing twice.
///
/// # Limits
///
/// - This is not a list of all accounts. Accounts without a profile have no entry,
///   and entries can be stale.
/// - Only local, domain and Microsoft Entra users are recognized, by the form of
///   their SIDs. Anything else is skipped without notice, such as `.DEFAULT`,
///   SYSTEM and names that end in `_Classes` or `.bak`.
/// - The form does not show what an account is for. Service accounts whose SIDs
///   have the same form are included.
/// - A matching name does not prove who owns the key. Administrators can load any
///   file under such a name.
/// - Nothing here shows whether someone is signed in. Services and scheduled tasks
///   also load profiles.
/// - There is no snapshot, and the checks for changes can miss some. One profile can
///   replace another without changing the number of subkeys, and the time of last
///   write of `HKEY_USERS` may not change either. A profile that was not listed is
///   therefore never proof that it was removed.
pub fn discover_profiles() -> Discovery {
    combine(list_profile_list(), list(&sys::users()), probe)
}

/// What one key listed. A SID can appear twice if the key changed meanwhile, which
/// [`combine`] reports.
struct Listing {
    sids: Vec<Sid>,
    end: Result<(), ListFailure>,
}

fn list_profile_list() -> Listing {
    let view = View::Bits64;
    let key = open_ancestors(&ANCESTORS, view)
        .and_then(|parent| Key::open(parent.as_ref(), &utf16(PROFILE_LIST), view, sys::LIST));
    match key {
        Ok(key) => list(&key),
        Err(failure) => Listing {
            sids: Vec::new(),
            end: Err(ListFailure::Open(failure)),
        },
    }
}

fn list(key: &Key) -> Listing {
    list_names(|| key.stamp(), |index| key.subkey_name(index))
}

/// Lists as many names as there were at first, and looks for one more. It never
/// goes on after that, however often the key changes. The closures stand for the
/// key and give Windows error codes.
fn list_names(
    stamp: impl Fn() -> Result<Stamp, u32>,
    name_at: impl Fn(u32) -> Result<Option<Vec<u16>>, u32>,
) -> Listing {
    let mut sids = Vec::new();
    let mut list_each = || {
        let before = stamp().map_err(ListFailure::Windows)?;
        for index in 0..=before.subkeys {
            let name = name_at(index).map_err(ListFailure::Windows)?;
            sids.extend(name.as_deref().and_then(Sid::parse));
            // Only the last index should have no name.
            if name.is_none() != (index == before.subkeys) {
                return Err(ListFailure::Changed);
            }
        }
        match stamp().map_err(ListFailure::Windows)? {
            after if after == before => Ok(()),
            _ => Err(ListFailure::Changed),
        }
    };
    let end = list_each();
    Listing { sids, end }
}

/// Merges both listings. A SID in both is normal, but one listed twice by the same
/// key shows that the key changed, even if its stamps are equal.
fn combine(
    mut profile_list: Listing,
    mut users: Listing,
    probe: impl Fn(&Sid) -> Result<(), KeyFailure>,
) -> Discovery {
    // `and` keeps an earlier failure.
    let changed = Err(ListFailure::Changed);
    let mut sources = BTreeMap::new();
    for sid in profile_list.sids {
        if sources.insert(sid, Source::ProfileListOnly).is_some() {
            profile_list.end = profile_list.end.and(changed);
        }
    }
    for sid in users.sids {
        match sources.entry(sid) {
            Entry::Vacant(entry) => {
                entry.insert(Source::UsersOnly);
            }
            Entry::Occupied(mut entry) if *entry.get() == Source::ProfileListOnly => {
                entry.insert(Source::Both);
            }
            Entry::Occupied(_) => users.end = users.end.and(changed),
        }
    }
    let candidates = sources
        .into_iter()
        .map(|(sid, source)| Candidate {
            access: probe(&sid),
            sid,
            source,
        })
        .collect();
    Discovery {
        candidates,
        profile_list: profile_list.end,
        users: users.end,
    }
}

/// Opens the user's key and closes it at once, so that Windows can unload it.
pub(crate) fn probe(sid: &Sid) -> Result<(), KeyFailure> {
    let name = utf16(sid.as_str());
    Key::open(Some(&sys::users()), &name, View::Bits64, sys::READ_VALUES).map(drop)
}
