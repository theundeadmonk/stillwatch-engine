//! Asks how the service of Windows Installer is doing. This never starts, stops or
//! controls it.

use std::mem::size_of;
use std::ptr::{from_mut, null};

use windows_sys::Win32::System::Services::{
    CloseServiceHandle, OpenSCManagerW, OpenServiceW, QueryServiceStatusEx, SC_HANDLE,
    SC_MANAGER_CONNECT, SC_STATUS_PROCESS_INFO, SERVICE_QUERY_STATUS, SERVICE_STATUS_PROCESS,
};
use windows_sys::core::w;

use super::last_error;

/// What Windows last heard from the service. It can be outdated.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Status {
    /// One of the constants like `SERVICE_RUNNING`.
    pub state: u32,
    /// The flags like `SERVICE_ACCEPT_STOP` of what the service accepts now.
    pub controls: u32,
}

/// An open handle of the service manager or a service, closed on drop.
struct Handle(SC_HANDLE);

impl Handle {
    /// Call this right after the function that gave `handle`, which nothing else may own.
    fn new(handle: SC_HANDLE) -> Result<Self, u32> {
        if handle.is_null() {
            return Err(last_error());
        }
        Ok(Self(handle))
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self` owns this open handle and closes it once.
        unsafe { CloseServiceHandle(self.0) };
    }
}

/// Keeps nothing open.
pub fn installer_status() -> Result<Status, u32> {
    // SAFETY: both pointers are optional. Without them this means the local computer.
    let manager = Handle::new(unsafe { OpenSCManagerW(null(), null(), SC_MANAGER_CONNECT) })?;
    // SAFETY: the manager is open, and the name is a NUL-terminated constant.
    let service =
        Handle::new(unsafe { OpenServiceW(manager.0, w!("msiserver"), SERVICE_QUERY_STATUS) })?;
    let mut status = SERVICE_STATUS_PROCESS::default();
    let mut needed = 0;
    // SAFETY: the service is open with the right to ask for this. `status` is the type for
    // this kind of answer and writable for its whole size, and so is `needed`.
    let is_ok = unsafe {
        QueryServiceStatusEx(
            service.0,
            SC_STATUS_PROCESS_INFO,
            from_mut(&mut status).cast(),
            size_of::<SERVICE_STATUS_PROCESS>() as u32,
            &mut needed,
        )
    };
    if is_ok == 0 {
        return Err(last_error());
    }
    Ok(Status {
        state: status.dwCurrentState,
        controls: status.dwControlsAccepted,
    })
}
