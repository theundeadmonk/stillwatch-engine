//! A Windows service that checks its own token, then verifies the existing
//! empty inventory database, reports the result and stops.
//!
//! It runs once per start. It saves nothing, takes no input and accepts no
//! controls. Nothing here installs or registers it.
//!
//! # Why it checks itself
//!
//! Only the service account with its restrictions may open the database after
//! setup. A wrong registration could run this program with more rights, so it
//! refuses any token other than the one that the intended registration gives.
//! [`token`] describes that token. Windows does not tell a service whether the
//! name it was started under is the expected one, so only the token counts.
//!
//! # Result
//!
//! When Windows starts it as a service, the result is the final service status:
//!
//! | Exit code | Service-specific code | Meaning |
//! | --- | --- | --- |
//! | 0 | 0 | The token and the database are as expected |
//! | 1066 | 1 to 6 | The [`Failure`] with that number |
//!
//! Anything else is a failed run, including a process that ends without a final
//! status. If Windows does not accept the service's handler or its final status,
//! the process exits with code 3. Started in any other way, it prints a short
//! notice and exits with code 2, before it checks anything.
//!
//! # Limits
//!
//! - The installer must protect the registration, this program and its folder.
//!   It must register an own-process service named `StillwatchWriter` with its
//!   virtual account, a restricted service SID and only
//!   `SeChangeNotifyPrivilege`. The token check catches mistakes in this, but
//!   proves nothing about the installer, this program's file or other processes.
//! - An administrator can get around all of this.
//! - The restrictions limit writing. They do not limit reading or networking.
//! - Success means what it means for [`stillwatch_storage::verify_existing`],
//!   whose caller obligations apply.

#![deny(unsafe_code)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[allow(unsafe_code)]
mod sys;
#[cfg(test)]
mod tests;
mod token;

use std::io::{self, Write};
use std::process::{self, ExitCode};

use windows_sys::Win32::Security::TOKEN_INFORMATION_CLASS;
use windows_sys::core::PWSTR;

use sys::{ServiceStatus, Token};

const NOT_A_SERVICE: u8 = 2;
/// Windows cannot be told the result.
const STATUS_LOST: i32 = 3;

/// Why the service stopped without success, with its service-specific code.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
enum Failure {
    /// The process does not run as the service account.
    WrongUser = 1,
    /// The token is not restricted as expected, or includes Administrators.
    WrongRestrictions = 2,
    /// The token has other privileges than expected.
    WrongPrivileges = 3,
    /// The token could not be read or understood.
    UnreadableToken = 4,
    /// The database was refused.
    Storage = 5,
    /// Windows did not accept that the service is running.
    NotRunning = 6,
}

fn main() -> ExitCode {
    // This returns once the service has stopped. Arguments are ignored.
    if sys::run_service(service_main) {
        return ExitCode::SUCCESS;
    }
    // Nobody may be there to read this, so a failure to write does not matter.
    let _ = io::stderr()
        .write_all(b"Stillwatch writer must be started by Windows Service Control Manager.\n");
    ExitCode::from(NOT_A_SERVICE)
}

/// Windows calls this on its own thread. A panic cannot leave this function. It
/// ends the process instead, which Windows treats as a failed service.
extern "system" fn service_main(_: u32, _: *mut PWSTR) {
    // Returning without a final status would leave the process waiting forever,
    // so both failures to talk to Windows end it. Nothing is open by then.
    let Some(status) = ServiceStatus::register() else {
        process::exit(STATUS_LOST);
    };
    let result = if status.report_running() {
        verify_own_store()
    } else {
        Err(Failure::NotRunning)
    };
    if !status.report_stopped(result) {
        process::exit(STATUS_LOST);
    }
}

fn verify_own_store() -> Result<(), Failure> {
    let token = Token::of_this_process().ok_or(Failure::UnreadableToken)?;
    verify(
        |class| token.query(class),
        stillwatch_storage::verify_existing,
    )
}

/// Calls `verify_store` only if the token that `query` reads is the expected one.
fn verify<T: AsRef<[u8]>>(
    query: impl Fn(TOKEN_INFORMATION_CLASS) -> Option<T>,
    verify_store: impl FnOnce() -> Result<(), stillwatch_storage::Error>,
) -> Result<(), Failure> {
    token::check(query)?;
    verify_store().map_err(|_| Failure::Storage)
}
