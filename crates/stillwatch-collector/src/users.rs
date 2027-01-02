//! Reads the registrations of one user. See [`read_user_registrations`].

use std::hash::{BuildHasher, Hash, Hasher, RandomState};
use std::ops::ControlFlow;
use std::time::SystemTime;

use crate::sys::{self, Key, Stamp};
use crate::{
    ANCESTORS, KeyFailure, Outcome, Registration, Scope, Sid, Stop, UNINSTALL, Values, View,
    read_values, utf16,
};

#[cfg(test)]
mod tests;

/// Both views share these keys, so they are read once. Every key on the way is
/// still opened in the same view.
pub(crate) const VIEW: View = View::Bits64;

/// How many entries [`fingerprint`] looks at before it closes the keys for a moment.
const CHUNK: u32 = 64;

/// Reads every registration that one user has in `HKEY_USERS` and gives each to
/// `visit` as soon as it is read, until `visit` breaks.
///
/// To cover the users that can be read now, call this once for every
/// [`Candidate`](crate::Candidate) of
/// [`discover_profiles`](crate::discover_profiles), even if a listing failed or
/// `access` is an error, because that hint can be outdated. Keep what the discovery
/// reported as well, because a complete pass over each candidate does not make an
/// incomplete list complete. [`UserMonitor`](crate::UserMonitor) does all of this, again
/// and again.
///
/// An open key can delay Windows when it unloads a profile. By default Windows can
/// force the unload, which makes open keys unusable, but a policy can make it wait
/// until they are closed. This therefore opens the keys again for each entry and
/// closes all of them before it calls `visit`, which never holds one and can take as
/// long as it likes. Keys are still open while an entry is read, so a delay remains
/// possible.
///
/// Like [`read_machine_registrations`](crate::read_machine_registrations), it blocks
/// the calling thread and keeps only one registration at a time, with at most 1 MiB
/// for each value. It reads no more entries than there were at first. It loads no
/// profile and uses no privilege to get access.
///
/// # Failures
///
/// - [`Stop::Profile`], [`Stop::Ancestor`] and [`Stop::Uninstall`] tell which key
///   could not be opened, which ends the pass. None of them means that the user has
///   no software. The profile may just not be loaded, so try again later.
/// - If only the key of one entry could not be opened, such as when access is
///   denied, the entry is still given with a [`KeyFailure`] and counts as a gap.
///   Later entries are still tried as long as the list stays the same.
/// - [`Stop::Changed`] means that the number of entries or the time of last write of
///   `Uninstall` differed, that its entries did not match that number, or that a
///   key which was there before is now missing, such as after a sign-out.
/// - [`Stop::Enumeration`] has the exact code if `Uninstall` could not be checked or
///   listed, such as `ERROR_KEY_DELETED` if Windows unloaded the profile while the
///   key was open.
///
/// An entry is not given if the check just after reading it fails. Entries given
/// before stay valid as a part, and [`Outcome::has_gaps`] covers only those. A pass
/// is complete only if it reached the end of the list and no entry had a gap.
///
/// # Limits
///
/// The [limits of this crate](crate#limits) apply, and fewer changes are noticed
/// than for the whole machine:
///
/// - The checks cover only the list of entries. They can miss changes to the values
///   of an entry, so even the values of one entry may not belong together. Reading a
///   single value may still notice a change, which gives
///   [`Value::Changed`](crate::Value::Changed) and does not end the pass.
/// - Entries can be replaced without changing the number or the time. The whole
///   profile can even be unloaded and another loaded under the same SID.
/// - Windows gives the entries in no particular order.
/// - Nothing here shows whether the user is signed in, or whether this is their
///   usual profile and not a temporary one.
pub fn read_user_registrations(
    sid: &Sid,
    visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    visit_entries(
        sid,
        || open_list(&sys::users(), sid.as_str(), &ANCESTORS, UNINSTALL),
        Key::stamp,
        Key::subkey_name,
        |key, name| read_values(key, name, VIEW),
        visit,
    )
}

/// Opens one key at a time, so that a link is noticed at every level. Only the
/// last stays open.
pub(crate) fn open_list(
    root: &Key,
    profile: &str,
    ancestors: &[&str],
    leaf: &str,
) -> Result<Key, Stop> {
    let open = |parent: &Key, name, access| Key::open(Some(parent), &utf16(name), VIEW, access);
    let mut key = open(root, profile, sys::READ_VALUES).map_err(Stop::Profile)?;
    for name in ancestors {
        key = open(&key, name, sys::READ_VALUES).map_err(Stop::Ancestor)?;
    }
    open(&key, leaf, sys::LIST).map_err(Stop::Uninstall)
}

/// Visits every entry until the end or the first reason to stop. `open` gives the
/// list of entries, and the other closures stand for what `Key` does with it.
fn visit_entries<K>(
    sid: &Sid,
    open: impl Fn() -> Result<K, Stop>,
    stamp: impl Fn(&K) -> Result<Stamp, u32>,
    name_at: impl Fn(&K, u32) -> Result<Option<Vec<u16>>, u32>,
    read: impl Fn(&K, &[u16]) -> Result<Values, KeyFailure>,
    mut visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    let mut first = None;
    // Gives the entry at `index`, or `None` after the last. The list is closed before
    // anything is visited.
    let mut read_entry = |index| {
        with_list(&mut first, &open, &stamp, |list, first| {
            match name_at(list, index).map_err(Stop::Enumeration)? {
                Some(key_name) if index < first.subkeys => Ok(Some(Registration {
                    scope: Scope::User(sid.clone()),
                    observed_at: SystemTime::now(),
                    values: read(list, &key_name),
                    key_name,
                })),
                None if index == first.subkeys => Ok(None),
                _ => Err(Stop::Changed),
            }
        })
    };
    let mut has_gaps = false;
    let mut visit_each = || {
        let mut index = 0;
        while let Some(registration) = read_entry(index)? {
            has_gaps |= registration.has_gaps();
            if visit(registration).is_break() {
                return Err(Stop::Cancelled);
            }
            // An entry is always below the first count, so this cannot overflow.
            index += 1;
        }
        Ok(())
    };
    let end = visit_each();
    Outcome { end, has_gaps }
}

/// Opens the list for `read` and closes it again. Fails if the list differs from
/// `first`, which is set the first time, before or after that.
fn with_list<K, T>(
    first: &mut Option<Stamp>,
    open: impl Fn() -> Result<K, Stop>,
    stamp: impl Fn(&K) -> Result<Stamp, u32>,
    read: impl FnOnce(&K, Stamp) -> Result<T, Stop>,
) -> Result<T, Stop> {
    let list = open().map_err(|stop| match stop {
        // It was there before.
        Stop::Profile(KeyFailure::Missing)
        | Stop::Ancestor(KeyFailure::Missing)
        | Stop::Uninstall(KeyFailure::Missing)
            if first.is_some() =>
        {
            Stop::Changed
        }
        stop => stop,
    })?;
    let before = stamp(&list).map_err(Stop::Enumeration)?;
    let first = *first.get_or_insert(before);
    if before != first {
        return Err(Stop::Changed);
    }
    let result = read(&list, first)?;
    match stamp(&list).map_err(Stop::Enumeration)? {
        after if after == first => Ok(result),
        _ => Err(Stop::Changed),
    }
}

/// Gives a number that most likely differs once the registrations of this user do. It
/// covers only the names of the entries and when each was last written, and opens
/// none of them. `random` must be the same for numbers that are compared.
///
/// This is only a hint. Equal numbers do not prove that nothing changed. Failures are
/// those of [`read_user_registrations`], or what `go_on` gives, which is asked each
/// time before the keys are opened.
pub(crate) fn fingerprint(
    sid: &Sid,
    random: &RandomState,
    go_on: impl Fn() -> Result<(), Stop>,
) -> Result<u64, Stop> {
    hash_entries(
        random,
        || open_list(&sys::users(), sid.as_str(), &ANCESTORS, UNINSTALL),
        Key::stamp,
        Key::subkey,
        go_on,
    )
}

/// The closures stand for the same as in [`visit_entries`].
fn hash_entries<K>(
    random: &RandomState,
    open: impl Fn() -> Result<K, Stop>,
    stamp: impl Fn(&K) -> Result<Stamp, u32>,
    entry_at: impl Fn(&K, u32) -> Result<Option<(Vec<u16>, u64)>, u32>,
    go_on: impl Fn() -> Result<(), Stop>,
) -> Result<u64, Stop> {
    let mut hasher = random.build_hasher();
    let mut first = None;
    let mut next = 0_u32;
    loop {
        go_on()?;
        let is_end = with_list(&mut first, &open, &stamp, |list, first| {
            let end = first.subkeys.min(next.saturating_add(CHUNK));
            for index in next..end {
                let entry = entry_at(list, index).map_err(Stop::Enumeration)?;
                entry.ok_or(Stop::Changed)?.hash(&mut hasher);
            }
            next = end;
            if end < first.subkeys {
                return Ok(false);
            }
            first.hash(&mut hasher);
            match entry_at(list, end).map_err(Stop::Enumeration)? {
                None => Ok(true),
                Some(_) => Err(Stop::Changed),
            }
        })?;
        if is_end {
            return Ok(hasher.finish());
        }
    }
}
