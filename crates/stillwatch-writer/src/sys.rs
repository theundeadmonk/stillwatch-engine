//! Thin wrappers around the Windows calls. All unsafe code is here.

use std::io;
use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
use std::ptr::{null, null_mut};
use std::slice;

use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_SPECIFIC_ERROR, LUID,
};
use windows_sys::Win32::Security::{
    GetTokenInformation, LookupPrivilegeValueW, SE_CHANGE_NOTIFY_NAME, TOKEN_ACCESS_MASK,
    TOKEN_INFORMATION_CLASS, TOKEN_QUERY,
};
use windows_sys::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SERVICE_RUNNING, SERVICE_STATUS, SERVICE_STATUS_HANDLE,
    SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus,
    StartServiceCtrlDispatcherW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, OpenProcessToken};
use windows_sys::core::{PCWSTR, PWSTR, w};

use crate::Failure;

/// Windows ignores this name for a service with its own process.
const SERVICE_NAME: PCWSTR = w!("StillwatchWriter");

/// The most that one query may return. The expected token needs a few hundred
/// bytes, so anything larger is refused.
const MAX_INFORMATION: u32 = 64 * 1024;

/// Lets Windows call `service_main` on another thread, and returns once the
/// service has stopped. Gives `false` if Windows did not start this process as a
/// service.
pub fn run_service(service_main: extern "system" fn(u32, *mut PWSTR)) -> bool {
    let services = [
        SERVICE_TABLE_ENTRYW {
            lpServiceName: SERVICE_NAME.cast_mut(),
            lpServiceProc: Some(service_main),
        },
        // Marks the end.
        SERVICE_TABLE_ENTRYW::default(),
    ];
    // SAFETY: the table ends with a null entry and outlives the call. Its name is
    // a NUL-terminated constant that Windows does not modify, and the function
    // has the required signature and never unwinds.
    unsafe { StartServiceCtrlDispatcherW(services.as_ptr()) != 0 }
}

/// Reports to Windows how the service is doing. The handle needs no closing.
pub struct ServiceStatus(SERVICE_STATUS_HANDLE);

impl ServiceStatus {
    pub fn register() -> Option<Self> {
        // SAFETY: the name is a NUL-terminated constant, and the handler has the
        // required signature and never unwinds.
        let handle = unsafe { RegisterServiceCtrlHandlerW(SERVICE_NAME, Some(ignore_control)) };
        (!handle.is_null()).then_some(Self(handle))
    }

    /// Gives whether Windows accepted it.
    pub fn report_running(&self) -> bool {
        self.report(&status(SERVICE_RUNNING))
    }

    /// Call this as the last thing the service does. Windows may end the process
    /// right away. Gives whether Windows accepted it. Nothing can be reported
    /// afterwards, so this takes `self`.
    pub fn report_stopped(self, result: Result<(), Failure>) -> bool {
        self.report(&stopped(result))
    }

    fn report(&self, status: &SERVICE_STATUS) -> bool {
        // SAFETY: the handle came from a successful registration, and `status` is
        // valid during the call.
        unsafe { SetServiceStatus(self.0, status) != 0 }
    }
}

/// The service accepts no controls, so there is nothing to do.
extern "system" fn ignore_control(_: u32) {}

pub fn stopped(result: Result<(), Failure>) -> SERVICE_STATUS {
    let mut status = status(SERVICE_STOPPED);
    if let Err(failure) = result {
        status.dwWin32ExitCode = ERROR_SERVICE_SPECIFIC_ERROR;
        status.dwServiceSpecificExitCode = failure as u32;
    }
    status
}

/// Accepts no controls and reports no error or pending work.
fn status(state: u32) -> SERVICE_STATUS {
    SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        ..Default::default()
    }
}

/// An open access token, closed on drop.
pub struct Token(OwnedHandle);

impl Token {
    /// Opens this process's own token, only for reading.
    pub fn of_this_process() -> Option<Self> {
        Self::open(TOKEN_QUERY)
    }

    fn open(access: TOKEN_ACCESS_MASK) -> Option<Self> {
        let mut token = null_mut();
        // SAFETY: the current process's pseudo handle is always valid and needs
        // no closing, and `token` is writable.
        if unsafe { OpenProcessToken(GetCurrentProcess(), access, &mut token) } == 0 {
            return None;
        }
        // SAFETY: the call succeeded, so this is a new open handle that nothing
        // else owns and that `CloseHandle` closes.
        Some(Self(unsafe { OwnedHandle::from_raw_handle(token) }))
    }

    /// Gives `None` if Windows fails or the size is not plausible.
    pub fn query(&self, class: TOKEN_INFORMATION_CLASS) -> Option<Information> {
        let mut needed = 0;
        // SAFETY: the token is open for reading, no buffer is given and its length
        // is zero, and `needed` is writable.
        let succeeded = unsafe {
            GetTokenInformation(self.0.as_raw_handle(), class, null_mut(), 0, &mut needed)
        };
        if succeeded != 0
            || io::Error::last_os_error().raw_os_error()
                != Some(ERROR_INSUFFICIENT_BUFFER.cast_signed())
            || !(1..=MAX_INFORMATION).contains(&needed)
        {
            return None;
        }

        // Every structure that Windows writes here needs at most this alignment.
        let mut words = vec![0_u64; (needed as usize).div_ceil(size_of::<u64>())];
        let mut length = 0;
        // SAFETY: the token is open for reading, `words` is writable, aligned and
        // at least `needed` bytes long, and `length` is writable.
        let succeeded = unsafe {
            GetTokenInformation(
                self.0.as_raw_handle(),
                class,
                words.as_mut_ptr().cast(),
                needed,
                &mut length,
            )
        };
        (succeeded != 0 && (1..=needed).contains(&length)).then_some(Information {
            words,
            length: length as usize,
        })
    }
}

/// What Windows returned for one query. It can hold addresses of its own parts,
/// so the bytes are only ever used in place.
pub struct Information {
    words: Vec<u64>,
    /// In bytes, never more than `words` holds.
    length: usize,
}

impl AsRef<[u8]> for Information {
    fn as_ref(&self) -> &[u8] {
        // SAFETY: `words` is initialized and holds at least `length` bytes, which
        // need no alignment. It is not modified and lives as long as `self`.
        unsafe { slice::from_raw_parts(self.words.as_ptr().cast(), self.length) }
    }
}

/// The number that stands for `SeChangeNotifyPrivilege` on this computer.
pub fn change_notify_privilege() -> Option<LUID> {
    let mut luid = LUID::default();
    // SAFETY: the null system name means this computer, the privilege name is a
    // NUL-terminated constant, and `luid` is writable.
    let succeeded = unsafe { LookupPrivilegeValueW(null(), SE_CHANGE_NOTIFY_NAME, &mut luid) };
    (succeeded != 0).then_some(luid)
}

/// Only for tests.
#[cfg(test)]
pub mod testing {
    use super::*;
    use windows_sys::Win32::Foundation::MAX_PATH;
    use windows_sys::Win32::Security::{
        CreateRestrictedToken, LUID_AND_ATTRIBUTES, SID_AND_ATTRIBUTES, TOKEN_DUPLICATE,
    };
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    impl Token {
        /// Opens this process's own token so that [`Token::restricted`] works.
        pub fn for_restricting() -> Self {
            Self::open(TOKEN_QUERY | TOKEN_DUPLICATE).expect("open own token")
        }

        /// Makes a new token from this one, without the given privileges and with
        /// the given restricting SIDs. Panics if one is not exactly a complete SID.
        /// The token is only for reading. Nothing ever runs with it.
        pub fn restricted(&self, delete: &[LUID_AND_ATTRIBUTES], sids: &[&[u8]]) -> Self {
            // Windows needs aligned SIDs, and trusts the length inside each one.
            let sids: Vec<Vec<u32>> = sids
                .iter()
                .map(|sid| {
                    let complete = match **sid {
                        [1, count @ 0..=15, ..] => sid.len() == 8 + 4 * usize::from(count),
                        _ => false,
                    };
                    assert!(complete, "malformed SID");
                    // Nothing remains, because a complete SID is whole words.
                    let (words, _) = sid.as_chunks();
                    words.iter().map(|word| u32::from_ne_bytes(*word)).collect()
                })
                .collect();
            let restricting: Vec<SID_AND_ATTRIBUTES> = sids
                .iter()
                .map(|sid| SID_AND_ATTRIBUTES {
                    Sid: sid.as_ptr().cast_mut().cast(),
                    Attributes: 0,
                })
                .collect();
            let mut token = null_mut();
            // SAFETY: the token is open for duplication. Both lengths match their
            // arrays, which outlive the call together with the complete, aligned
            // SIDs. Windows does not modify them. No SIDs are disabled, and `token`
            // is writable.
            let succeeded = unsafe {
                CreateRestrictedToken(
                    self.0.as_raw_handle(),
                    0,
                    0,
                    null(),
                    delete.len() as u32,
                    delete.as_ptr(),
                    restricting.len() as u32,
                    restricting.as_ptr(),
                    &mut token,
                )
            };
            assert_ne!(succeeded, 0, "{}", io::Error::last_os_error());
            // SAFETY: the call succeeded, so this is a new open handle that
            // nothing else owns and that `CloseHandle` closes.
            Self(unsafe { OwnedHandle::from_raw_handle(token) })
        }
    }

    /// Such as `C:\Windows\System32`.
    pub fn system_directory() -> String {
        let mut buffer = [0; MAX_PATH as usize];
        // SAFETY: `buffer` is writable and has the given length.
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), MAX_PATH) };
        assert!((1..MAX_PATH).contains(&length), "find System32");
        String::from_utf16(&buffer[..length as usize]).expect("valid path")
    }
}
