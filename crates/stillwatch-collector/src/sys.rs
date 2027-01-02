//! Thin wrappers around the Windows calls. All unsafe code is here, in `installer`, in
//! `service`, in `subscription` and, for tests, in `fixture`.

use std::cmp::Ordering;
use std::ffi::CStr;
use std::io;
use std::mem::ManuallyDrop;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::time::Duration;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_INVALID_DATA, ERROR_INVALID_HANDLE, ERROR_NO_MORE_ITEMS,
    ERROR_NO_TOKEN, ERROR_SUCCESS, FILETIME, FreeLibrary, HMODULE, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Globalization::{
    CSTR_EQUAL, CSTR_GREATER_THAN, CSTR_LESS_THAN, CompareStringOrdinal,
};
use windows_sys::Win32::Security::TOKEN_QUERY;
use windows_sys::Win32::System::LibraryLoader::{
    GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_ENUMERATE_SUB_KEYS, KEY_NOTIFY, KEY_QUERY_VALUE,
    KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_LINK, REG_NOTIFY_CHANGE_LAST_SET, REG_NOTIFY_CHANGE_NAME,
    REG_NOTIFY_CHANGE_SECURITY, REG_NOTIFY_FILTER, REG_OPTION_OPEN_LINK, REG_SAM_FLAGS,
    RegCloseKey, RegConnectRegistryW, RegEnumKeyExW, RegNotifyChangeKeyValue, RegOpenKeyExW,
    RegQueryInfoKeyW, RegQueryValueExW,
};
use windows_sys::Win32::System::Threading::{
    CreateEventW, GetCurrentThread, INFINITE, OpenThreadToken, SetEvent, WaitForMultipleObjects,
    WaitForSingleObject,
};

use crate::{KeyFailure, View, utf16};

#[cfg(test)]
pub mod fixture;
pub mod installer;
pub mod service;
pub mod subscription;

pub const READ_VALUES: REG_SAM_FLAGS = KEY_QUERY_VALUE;
pub const LIST: REG_SAM_FLAGS = KEY_QUERY_VALUE | KEY_ENUMERATE_SUB_KEYS;
pub const LIST_AND_WATCH: REG_SAM_FLAGS = LIST | KEY_NOTIFY;

/// Windows keeps the target of a registry link in this value.
const LINK_VALUE_NAME: &str = "SymbolicLinkValue";

/// The longest name of a key has 255 units. Windows adds a NUL.
const NAME_BUFFER: usize = 256;

/// An open registry key that is not a link, closed on drop.
pub struct Key(HKEY);

/// The type and size in bytes of an existing value.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct Found {
    pub kind: u32,
    pub size: u32,
}

/// Two values that differ show that a key changed. Equal ones do not prove that
/// it stayed the same.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Stamp {
    /// The number of direct subkeys.
    pub subkeys: u32,
    /// When the key was last written, as a `FILETIME`.
    pub written: u64,
}

/// Gives `HKEY_USERS`. It is predefined and only borrowed, so it is never closed.
pub fn users() -> ManuallyDrop<Key> {
    ManuallyDrop::new(Key(HKEY_USERS))
}

/// Opens `HKEY_USERS` of this computer with a handle of its own. Closing that ends
/// its notification, which is not possible with the predefined key.
pub fn connect_users() -> Result<Key, u32> {
    let mut key = null_mut();
    // SAFETY: without a name this means the local computer, `HKEY_USERS` is
    // predefined, and `key` is writable.
    let code = unsafe { RegConnectRegistryW(null(), HKEY_USERS, &mut key) };
    if code != ERROR_SUCCESS {
        return Err(code);
    }
    // All predefined keys have this bit. They are shared, so one must never be closed.
    if key.is_null() || key as usize & 0x8000_0000 != 0 {
        return Err(ERROR_INVALID_HANDLE);
    }
    Ok(Key(key))
}

impl Key {
    /// Opens a direct subkey of `parent`, or of `HKEY_LOCAL_MACHINE` without one.
    /// Every key on the way to another must be opened in the same view.
    pub fn open(
        parent: Option<&Self>,
        name: &[u16],
        view: View,
        access: REG_SAM_FLAGS,
    ) -> Result<Self, KeyFailure> {
        if !can_open(name) {
            return Err(KeyFailure::InvalidName);
        }
        let name = terminated(name);
        let mut key = null_mut();
        // SAFETY: the parent is open or predefined, `name` is NUL-terminated and
        // outlives the call, and `key` is writable.
        let code = unsafe {
            RegOpenKeyExW(
                parent.map_or(HKEY_LOCAL_MACHINE, |parent| parent.0),
                name.as_ptr(),
                REG_OPTION_OPEN_LINK,
                access | view_flag(view),
                &mut key,
            )
        };
        if code != ERROR_SUCCESS {
            return Err(KeyFailure::from_code(code));
        }
        let key = Self(key);
        // If this cannot be checked, the key is not used.
        match key.query(LINK_VALUE_NAME, &mut []) {
            Ok(found) if found.kind == REG_LINK => Err(KeyFailure::Link),
            Ok(_) | Err(ERROR_FILE_NOT_FOUND) => Ok(key),
            Err(code) => Err(KeyFailure::from_code(code)),
        }
    }

    /// Looks up a value and fills `data` with its bytes. If `data` is empty, this
    /// only gives the type and size. After an error, `data` is meaningless.
    pub fn query(&self, name: &str, data: &mut [u8]) -> Result<Found, u32> {
        let name = terminated(&utf16(name));
        let mut size = u32::try_from(data.len()).map_err(|_| ERROR_INVALID_DATA)?;
        let buffer = if data.is_empty() {
            null_mut()
        } else {
            data.as_mut_ptr()
        };
        let mut kind = 0;
        // SAFETY: the key is open, `name` is NUL-terminated and outlives the call,
        // `kind` and `size` are writable, and `buffer` is null or has `size`
        // writable bytes.
        let code = unsafe {
            RegQueryValueExW(self.0, name.as_ptr(), null(), &mut kind, buffer, &mut size)
        };
        match code {
            ERROR_SUCCESS => Ok(Found { kind, size }),
            code => Err(code),
        }
    }

    pub fn stamp(&self) -> Result<Stamp, u32> {
        let mut subkeys = 0;
        let mut written = FILETIME::default();
        // SAFETY: the key is open or predefined, `subkeys` and `written` are
        // writable, and the null arguments are optional.
        let code = unsafe {
            RegQueryInfoKeyW(
                self.0,
                null_mut(),
                null_mut(),
                null(),
                &mut subkeys,
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                null_mut(),
                &mut written,
            )
        };
        match code {
            ERROR_SUCCESS => Ok(Stamp {
                subkeys,
                written: filetime(written),
            }),
            code => Err(code),
        }
    }

    /// Gives the exact name of the subkey at `index`, or `None` after the last.
    pub fn subkey_name(&self, index: u32) -> Result<Option<Vec<u16>>, u32> {
        Ok(self.subkey(index)?.map(|(name, _)| name))
    }

    /// Also gives when that subkey was last written, like [`Stamp::written`], without
    /// opening it.
    pub fn subkey(&self, index: u32) -> Result<Option<(Vec<u16>, u64)>, u32> {
        let mut buffer = [0; NAME_BUFFER];
        let mut length = NAME_BUFFER as u32;
        let mut written = FILETIME::default();
        // SAFETY: the key is open or predefined, `buffer` has `length` writable
        // units, `length` and `written` are writable, and the null arguments are
        // optional.
        let code = unsafe {
            RegEnumKeyExW(
                self.0,
                index,
                buffer.as_mut_ptr(),
                &mut length,
                null(),
                null_mut(),
                null_mut(),
                &mut written,
            )
        };
        match code {
            ERROR_SUCCESS => counted_name(&buffer, length)
                .map(|name| Some((name, filetime(written))))
                .ok_or(ERROR_INVALID_DATA),
            ERROR_NO_MORE_ITEMS => Ok(None),
            code => Err(code),
        }
    }

    /// Starts noticing changes to this key and everything below it.
    pub fn watch(self) -> Result<Watched, u32> {
        let changes =
            REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET | REG_NOTIFY_CHANGE_SECURITY;
        self.notice(true, changes)
    }

    /// Starts noticing direct subkeys that are added or removed, and nothing else. In
    /// `HKEY_USERS`, Windows was seen to report a profile that is loaded, but not always
    /// one that is unloaded.
    pub fn watch_names(self) -> Result<Watched, u32> {
        self.notice(false, REG_NOTIFY_CHANGE_NAME)
    }

    /// Windows ties this to the calling thread, and `Watched` cannot leave it.
    fn notice(self, is_deep: bool, changes: REG_NOTIFY_FILTER) -> Result<Watched, u32> {
        let event = Event::new()?;
        // SAFETY: the key and the event are open. `Watched` closes the key, which
        // ends the notification, before the event.
        let code = unsafe {
            RegNotifyChangeKeyValue(self.0, is_deep.into(), changes, event.0.as_raw_handle(), 1)
        };
        match code {
            ERROR_SUCCESS => Ok(Watched { key: self, event }),
            code => Err(code),
        }
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: `self` owns this open key and closes it once. The predefined key
        // from `users` is never dropped.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Whether Windows functions can open a subkey with exactly this name.
pub fn can_open(name: &[u16]) -> bool {
    // An empty name means the parent, a NUL would end the name early, and a backslash
    // would make it a path.
    !name.is_empty() && !name.contains(&0) && !name.contains(&u16::from(b'\\'))
}

/// Compares the names of two keys without case, unit by unit and for every language the
/// same, like Windows does when it looks for a key. They need not be valid Unicode, and a
/// NUL is like any other unit. Gives `None` if Windows could not compare them.
pub fn compare_names(first: &[u16], second: &[u16]) -> Option<Ordering> {
    let first_length = i32::try_from(first.len()).ok()?;
    let second_length = i32::try_from(second.len()).ok()?;
    // SAFETY: both names have exactly as many readable units as given and outlive the
    // call. Lengths that are not negative need no terminator.
    let result = unsafe {
        CompareStringOrdinal(
            first.as_ptr(),
            first_length,
            second.as_ptr(),
            second_length,
            1,
        )
    };
    match result {
        CSTR_LESS_THAN => Some(Ordering::Less),
        CSTR_EQUAL => Some(Ordering::Equal),
        CSTR_GREATER_THAN => Some(Ordering::Greater),
        _ => None,
    }
}

/// An event without a name that starts unset and stays set once it is.
pub struct Event(OwnedHandle);

impl Event {
    pub fn new() -> Result<Self, u32> {
        // SAFETY: both pointers are optional.
        let event = unsafe { CreateEventW(null(), 1, 0, null()) };
        if event.is_null() {
            return Err(last_error());
        }
        // SAFETY: the call succeeded, so this is a new open handle that nothing
        // else owns and that `CloseHandle` closes.
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(event) }))
    }

    pub fn set(&self) -> Result<(), u32> {
        // SAFETY: the event is open.
        match unsafe { SetEvent(self.0.as_raw_handle()) } {
            0 => Err(last_error()),
            _ => Ok(()),
        }
    }

    /// Never waits.
    pub fn is_set(&self) -> Result<bool, u32> {
        // SAFETY: the event is open.
        match unsafe { WaitForSingleObject(self.0.as_raw_handle(), 0) } {
            WAIT_OBJECT_0 => Ok(true),
            WAIT_TIMEOUT => Ok(false),
            _ => Err(last_error()),
        }
    }
}

/// A key whose first change since [`Key::watch`] or [`Key::watch_names`] sets an event.
pub struct Watched {
    // Fields are dropped in this order.
    pub key: Key,
    event: Event,
}

impl Watched {
    /// Never waits.
    pub fn has_changed(&self) -> Result<bool, u32> {
        self.event.is_set()
    }
}

impl AsRef<Event> for Watched {
    /// It is set by the first change.
    fn as_ref(&self) -> &Event {
        &self.event
    }
}

/// Waits until `stop` or one of the other events is set or the time is over. Does not
/// tell which, because more than one can be true.
pub fn wait<'a>(
    stop: &Event,
    others: impl IntoIterator<Item = &'a Event>,
    timeout: Duration,
) -> Result<(), u32> {
    let mut handles = vec![stop.0.as_raw_handle()];
    handles.extend(others.into_iter().map(|event| event.0.as_raw_handle()));
    let count = u32::try_from(handles.len()).map_err(|_| ERROR_INVALID_DATA)?;
    // SAFETY: `handles` has `count` handles, and the events they belong to are
    // borrowed for the whole call, so they stay open.
    match unsafe { WaitForMultipleObjects(count, handles.as_ptr(), 0, milliseconds(timeout)) } {
        WAIT_TIMEOUT => Ok(()),
        index if index < WAIT_OBJECT_0 + count => Ok(()),
        _ => Err(last_error()),
    }
}

/// Whether the calling thread acts as someone else than its process. New threads never do,
/// even if the one that starts them does. Fails if Windows does not tell, such as at the
/// anonymous level, where nobody can open the token.
pub fn is_impersonating() -> Result<bool, u32> {
    let mut token = null_mut();
    // SAFETY: the handle of the current thread is always valid, and `token` is writable.
    // Windows checks the access as the process.
    let is_open = unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, 1, &mut token) } != 0;
    if !is_open {
        return match last_error() {
            ERROR_NO_TOKEN => Ok(false),
            code => Err(code),
        };
    }
    // SAFETY: the call succeeded, so this is a new open handle that nothing else owns and
    // that `CloseHandle` closes.
    drop(unsafe { OwnedHandle::from_raw_handle(token) });
    Ok(true)
}

/// An exported function of any type. It must be cast to its real one.
type Export = unsafe extern "system" fn() -> isize;

/// A loaded library, released on drop.
struct Library(HMODULE);

impl Library {
    /// Looks for the file in the system directory only.
    fn load(name: &str) -> Result<Self, u32> {
        let name = terminated(&utf16(name));
        // SAFETY: the name is NUL-terminated and outlives the call, and the file must
        // be null.
        let module =
            unsafe { LoadLibraryExW(name.as_ptr(), null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
        if module.is_null() {
            return Err(last_error());
        }
        Ok(Self(module))
    }

    fn export(&self, name: &CStr) -> Result<Export, u32> {
        // SAFETY: the library is loaded, and the name is NUL-terminated and outlives
        // the call.
        unsafe { GetProcAddress(self.0, name.as_ptr().cast()) }.ok_or_else(last_error)
    }
}

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: `self` owns this one reference to the library and releases it once.
        unsafe { FreeLibrary(self.0) };
    }
}

/// Rounds up, so that a wait does not end just before its time, and never gives
/// `INFINITE`.
pub fn milliseconds(time: Duration) -> u32 {
    u32::try_from(time.as_nanos().div_ceil(1_000_000))
        .map_or(INFINITE - 1, |ms| ms.min(INFINITE - 1))
}

/// Trusts the length only if the NUL that Windows adds is where it should be.
pub fn counted_name(buffer: &[u16; NAME_BUFFER], length: u32) -> Option<Vec<u16>> {
    let length = length as usize;
    (buffer.get(length) == Some(&0)).then(|| buffer[..length].to_vec())
}

fn filetime(time: FILETIME) -> u64 {
    u64::from(time.dwHighDateTime) << 32 | u64::from(time.dwLowDateTime)
}

fn view_flag(view: View) -> REG_SAM_FLAGS {
    match view {
        View::Bits64 => KEY_WOW64_64KEY,
        View::Bits32 => KEY_WOW64_32KEY,
    }
}

fn terminated(text: &[u16]) -> Vec<u16> {
    [text, &[0]].concat()
}

fn last_error() -> u32 {
    io::Error::last_os_error()
        .raw_os_error()
        .map_or(ERROR_INVALID_DATA, i32::cast_unsigned)
}
