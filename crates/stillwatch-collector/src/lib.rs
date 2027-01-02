//! Reads the software registrations that Windows keeps for the whole machine and
//! for single users, and finds the user profiles to try. It can also read the
//! products that Windows Installer knows. Nothing uses this yet, and the
//! `stillwatch-collector` program does not either.
//!
//! [`read_machine_registrations`] reads the direct subkeys of
//! `HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall` in one registry
//! view. Call it once for each [`View`]. The two can hold different entries with
//! the same name, so their results are never merged or compared with each other.
//!
//! [`MachineMonitor`] reads both views and then again after changes, until it is
//! stopped. It gives complete new passes, and on request also what changed between
//! them.
//!
//! [`read_user_registrations`] reads the same key of one user, which both views
//! share. [`discover_profiles`] finds the users to call it for. Both have more
//! limits of their own. [`UserMonitor`] does both again and again until it is
//! stopped, and reads a user when something seems to have changed. On request it also
//! tells what changed between the passes over each user.
//!
//! [`msi`] asks Windows Installer instead of reading these keys. It is separate, has
//! its own types and limits, and is never compared with them here. [`MsiMonitor`]
//! asks it about the machine and all users that are found, about once a minute and when
//! Windows Installer logs something, until it is stopped. On request it also tells what
//! changed between the passes over each scope.
//!
//! [`DesktopMonitor`] runs these three monitors at the same time. It only starts reading
//! once all of them have asked Windows to report changes, and stops them together. What
//! they find stays separate.
//!
//! This only reads. It never follows registry links, expands or interprets registry
//! values, looks at the paths in them or runs any program it finds. Everything it
//! gives is untrusted and can be private.
//!
//! # Limits
//!
//! These are the limits of the registry readers. Those of Windows Installer are in
//! [`msi`].
//!
//! - These are registrations, not installed software. Some programs register
//!   nothing, and entries can be stale or false.
//! - Registrations of users whose profile is not loaded or not accessible are not
//!   read. That is reported, and never means that there are none.
//! - There is no snapshot. Every observation is provisional, even after a
//!   complete pass. A pass ends when its checks notice a change, but restoring or
//!   replacing a key can go unnoticed, and so can any later change. For a user, so
//!   can changes to the values of an entry.
//! - An entry that was not seen is therefore never proof that it was removed.

#![deny(unsafe_code)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("stillwatch-collector supports only 64-bit Windows");

use std::ops::ControlFlow;
use std::time::SystemTime;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ARITHMETIC_OVERFLOW, ERROR_FILE_NOT_FOUND, ERROR_KEY_DELETED,
    ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND,
};

use sys::{Found, Key};

pub use monitor::{
    ChangeKind, DesktopError, DesktopMonitor, DesktopSource, Direction, GapKind, MachineChange,
    MachineEvent, MachineGap, MachineMonitor, MachineUpdate, MsiChange, MsiChangeKind, MsiDeferral,
    MsiEvent, MsiGap, MsiMonitor, MsiUpdate, StopHandle, UserChange, UserEvent, UserGap,
    UserMonitor, UserUpdate,
};
pub use profiles::{Candidate, Discovery, ListFailure, Sid, Source, discover_profiles};
pub use users::read_user_registrations;

mod monitor;
pub mod msi;
mod profiles;
#[allow(unsafe_code)]
mod sys;
#[cfg(test)]
mod tests;
mod users;

const ANCESTORS: [&str; 4] = ["SOFTWARE", "Microsoft", "Windows", "CurrentVersion"];
const UNINSTALL: &str = "Uninstall";

/// The values that are read from each entry. [`Values`] has the same order.
pub const VALUE_NAMES: [&str; 9] = [
    "DisplayName",
    "Publisher",
    "DisplayVersion",
    "InstallLocation",
    "Version",
    "VersionMajor",
    "VersionMinor",
    "WindowsInstaller",
    "SystemComponent",
];

/// What was found for each of [`VALUE_NAMES`], in that order.
pub type Values = [Value; VALUE_NAMES.len()];

/// The most data read from one value, which is the limit of the standard
/// registry format. Newer formats allow more.
const MAX_VALUE_SIZE: u32 = 1024 * 1024;

/// One of the two registry views of 64-bit Windows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum View {
    Bits64,
    Bits32,
}

/// Where a registration was read. The same name in two scopes is two independent
/// registrations. Not `Debug`, because it can be private.
#[derive(Clone, PartialEq, Eq)]
pub enum Scope {
    /// One view of the keys for the whole machine.
    Machine(View),
    /// The keys of this user, which both views share.
    User(Sid),
}

/// What one pass found at one subkey. Not `Debug`, because it can be private.
pub struct Registration {
    pub scope: Scope,
    /// The exact UTF-16 name of the subkey, which may not be valid Unicode.
    pub key_name: Vec<u16>,
    /// The system time just before the subkey was read.
    pub observed_at: SystemTime,
    pub values: Result<Values, KeyFailure>,
}

impl Registration {
    fn has_gaps(&self) -> bool {
        self.values.as_ref().map_or(true, |values| {
            values
                .iter()
                .any(|value| !matches!(value, Value::Absent | Value::Data { .. }))
        })
    }
}

/// What was found for one value. Not `Debug`, because it can be private.
#[derive(PartialEq, Eq)]
pub enum Value {
    /// The value does not exist, which is normal.
    Absent,
    /// The exact type and bytes. They may not fit each other or the value's
    /// purpose, and text may have no terminator.
    Data { kind: u32, bytes: Vec<u8> },
    /// More than 1 MiB, so the data was not read.
    Oversized { kind: u32, size: u32 },
    /// The value changed or vanished while it was being read.
    Changed,
    /// Windows gave this error code.
    Failed(u32),
}

/// Why a key was not read.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyFailure {
    /// It does not exist.
    Missing,
    /// It was deleted or unloaded while it was in use here.
    Deleted,
    AccessDenied,
    /// It is a registry link, which is never followed.
    Link,
    /// Windows functions cannot open exactly this name, so it was not tried.
    InvalidName,
    /// Windows gave this error code.
    Windows(u32),
}

impl KeyFailure {
    fn from_code(code: u32) -> Self {
        match code {
            ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Self::Missing,
            ERROR_KEY_DELETED => Self::Deleted,
            ERROR_ACCESS_DENIED => Self::AccessDenied,
            code => Self::Windows(code),
        }
    }
}

/// How a pass over one view or one user ended.
#[must_use]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Outcome {
    /// `Ok` only if the list was read to its end and the checks noticed no change.
    /// Registrations can still have gaps.
    pub end: Result<(), Stop>,
    /// Whether any registration given so far has a [`KeyFailure`] or a value that
    /// exists but was not read.
    pub has_gaps: bool,
}

impl Outcome {
    /// Whether everything was listed and read. See the [limits](crate#limits) for
    /// what this does not prove.
    pub fn is_complete(&self) -> bool {
        self.end.is_ok() && !self.has_gaps
    }
}

/// Why a pass ended early. Any registrations already given are only a part.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stop {
    /// The user's own key in `HKEY_USERS` could not be opened. It is missing if the
    /// profile is not loaded.
    Profile(KeyFailure),
    /// Another key above `Uninstall` could not be opened.
    Ancestor(KeyFailure),
    /// `Uninstall` itself could not be opened.
    Uninstall(KeyFailure),
    /// Changes could not be detected, or a [`MachineMonitor`] or [`UserMonitor`] could
    /// not check whether to stop. Windows gave this error code.
    Watch(u32),
    /// The next subkey could not be listed, or the list of a user could not be
    /// checked for changes. Windows gave this error code, or its answer was unusable.
    Enumeration(u32),
    /// Something at or below `Uninstall` changed during the pass. For a user, see
    /// [`read_user_registrations`] for what is noticed.
    Changed,
    /// The caller asked to stop.
    Cancelled,
}

/// Reads every machine-wide registration in one view and gives each to `visit`
/// as soon as it is read, until `visit` breaks.
///
/// This blocks the calling thread, tries nothing twice and keeps only one
/// registration at a time, with at most 1 MiB for each value. There is no limit
/// on their number, so memory for what `visit` keeps is up to the caller.
pub fn read_machine_registrations(
    view: View,
    visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    read_subkeys(&ANCESTORS, UNINSTALL, view, visit)
}

/// Does the same for any key, so that tests never need the real one.
fn read_subkeys(
    ancestors: &[&str],
    leaf: &str,
    view: View,
    visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    match open_watched(ancestors, leaf, view) {
        Ok(parent) => visit_watched(&parent, view, visit),
        Err(stop) => Outcome {
            end: Err(stop),
            has_gaps: false,
        },
    }
}

fn visit_watched(
    parent: &sys::Watched,
    view: View,
    visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    visit_all(
        view,
        || parent.has_changed(),
        |index| parent.key.subkey_name(index),
        |name| read_values(&parent.key, name, view),
        visit,
    )
}

/// Opens one key at a time, so that a link is noticed at every level. Gives the
/// last, or `None` without ancestors.
fn open_ancestors(ancestors: &[&str], view: View) -> Result<Option<Key>, KeyFailure> {
    let mut parent = None;
    for name in ancestors {
        let key = Key::open(parent.as_ref(), &utf16(name), view, sys::READ_VALUES)?;
        parent = Some(key);
    }
    Ok(parent)
}

fn open_watched(ancestors: &[&str], leaf: &str, view: View) -> Result<sys::Watched, Stop> {
    let parent = open_ancestors(ancestors, view).map_err(Stop::Ancestor)?;
    Key::open(parent.as_ref(), &utf16(leaf), view, sys::LIST_AND_WATCH)
        .map_err(Stop::Uninstall)?
        .watch()
        .map_err(Stop::Watch)
}

/// Visits every subkey until the end or the first reason to stop. The closures
/// stand for the watched key and give Windows error codes.
fn visit_all(
    view: View,
    has_changed: impl Fn() -> Result<bool, u32>,
    name_at: impl Fn(u32) -> Result<Option<Vec<u16>>, u32>,
    read: impl Fn(&[u16]) -> Result<Values, KeyFailure>,
    mut visit: impl FnMut(Registration) -> ControlFlow<()>,
) -> Outcome {
    let require_unchanged = || match has_changed() {
        Ok(false) => Ok(()),
        Ok(true) => Err(Stop::Changed),
        Err(code) => Err(Stop::Watch(code)),
    };
    let mut has_gaps = false;
    let mut visit_each = || {
        for index in 0..=u32::MAX {
            // A change can move other subkeys to this index. This also notices
            // changes made during the previous visit.
            require_unchanged()?;
            let Some(key_name) = name_at(index).map_err(Stop::Enumeration)? else {
                return require_unchanged();
            };
            let registration = Registration {
                scope: Scope::Machine(view),
                observed_at: SystemTime::now(),
                values: read(&key_name),
                key_name,
            };
            has_gaps |= registration.has_gaps();
            if visit(registration).is_break() {
                return Err(Stop::Cancelled);
            }
        }
        Err(Stop::Enumeration(ERROR_ARITHMETIC_OVERFLOW))
    };
    let end = visit_each();
    Outcome { end, has_gaps }
}

fn read_values(parent: &Key, name: &[u16], view: View) -> Result<Values, KeyFailure> {
    let key = Key::open(Some(parent), name, view, sys::READ_VALUES)?;
    Ok(VALUE_NAMES.map(|name| read_value(|data| key.query(name, data))))
}

/// Asks for the size, then reads exactly that much. `query` is [`Key::query`] for
/// one value.
fn read_value(mut query: impl FnMut(&mut [u8]) -> Result<Found, u32>) -> Value {
    let found = match query(&mut []) {
        Ok(found) => found,
        Err(ERROR_FILE_NOT_FOUND) => return Value::Absent,
        Err(code) => return Value::Failed(code),
    };
    let Found { kind, size } = found;
    if size > MAX_VALUE_SIZE {
        return Value::Oversized { kind, size };
    }
    let mut bytes = vec![0; size as usize];
    // Without data, the first answer was already everything.
    if !bytes.is_empty() {
        match query(&mut bytes) {
            Ok(again) if again == found => {}
            Ok(_) | Err(ERROR_MORE_DATA | ERROR_FILE_NOT_FOUND) => return Value::Changed,
            Err(code) => return Value::Failed(code),
        }
    }
    Value::Data { kind, bytes }
}

fn utf16(text: &str) -> Vec<u16> {
    text.encode_utf16().collect()
}
