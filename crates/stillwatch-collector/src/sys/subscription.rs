//! A subscription to the events that Windows Installer writes to the local Application
//! log. It only tells that there was one. Nothing here looks at what an event says.
//!
//! The event object of a new subscription stayed unset when Windows Installer wrote
//! events, until `EvtNext` had been called once. Microsoft's example for such a
//! subscription also starts with a round of `EvtNext` before it waits, although the
//! documentation does not say that this is needed. [`Subscription::open`] therefore does
//! the first call itself.

use std::ffi::c_void;
use std::mem::{forget, transmute};
use std::os::windows::io::AsRawHandle;
use std::ptr::null;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::{ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, HANDLE};
use windows_sys::Win32::System::EventLog::{
    EVT_HANDLE, EVT_SUBSCRIBE_CALLBACK, EvtSubscribeToFutureEvents,
};
use windows_sys::core::{BOOL, PCWSTR, w};

use super::{Event, Export, Library, last_error};

#[cfg(test)]
mod tests;

type Subscribe = unsafe extern "system" fn(
    session: EVT_HANDLE,
    signal: HANDLE,
    channel: PCWSTR,
    query: PCWSTR,
    bookmark: EVT_HANDLE,
    context: *const c_void,
    callback: EVT_SUBSCRIBE_CALLBACK,
    flags: u32,
) -> EVT_HANDLE;

type Next = unsafe extern "system" fn(
    results: EVT_HANDLE,
    size: u32,
    events: *mut EVT_HANDLE,
    timeout: u32,
    flags: u32,
    returned: *mut u32,
) -> BOOL;

type Close = unsafe extern "system" fn(object: EVT_HANDLE) -> BOOL;

/// Compares the types with the declarations in `windows-sys`.
#[cfg(test)]
const _: (Subscribe, Next, Close) = {
    use windows_sys::Win32::System::EventLog as declared;
    (
        declared::EvtSubscribe,
        declared::EvtNext,
        declared::EvtClose,
    )
};

/// The functions of `wevtapi.dll`. They can be called at any time, because the library
/// they come from is never released.
struct Functions {
    subscribe: Subscribe,
    next: Next,
    close: Close,
}

/// Set once the library was loaded, and then used by all subscriptions of this process.
static FUNCTIONS: OnceLock<Functions> = OnceLock::new();

impl Functions {
    /// Loads `wevtapi.dll` from the system directory unless that was done before. A
    /// failure is not kept, so the next call tries again.
    ///
    /// Windows does not document that `EvtClose` waits for everything the library still
    /// does in the background. The one reference to it is therefore kept until the
    /// process ends.
    fn get() -> Result<&'static Self, u32> {
        if let Some(functions) = FUNCTIONS.get() {
            return Ok(functions);
        }
        let library = Library::load("wevtapi.dll")?;
        let subscribe = library.export(c"EvtSubscribe")?;
        let next = library.export(c"EvtNext")?;
        let close = library.export(c"EvtClose")?;
        let functions = Self {
            // SAFETY: this export has exactly this signature in `winevt.h`.
            subscribe: unsafe { transmute::<Export, Subscribe>(subscribe) },
            // SAFETY: as above.
            next: unsafe { transmute::<Export, Next>(next) },
            // SAFETY: as above.
            close: unsafe { transmute::<Export, Close>(close) },
        };
        // If another thread was faster, this drops the closure and releases the library
        // again. Nothing has called into it through this reference.
        Ok(FUNCTIONS.get_or_init(move || {
            forget(library);
            functions
        }))
    }
}

/// A subscription or an event, closed on drop.
struct Handle {
    handle: EVT_HANDLE,
    close: Close,
}

impl Drop for Handle {
    fn drop(&mut self) {
        // SAFETY: `self` owns this open handle and closes it once.
        unsafe { (self.close)(self.handle) };
    }
}

/// Sets an event when Windows Installer writes to the Application log. This is only a
/// hint, and can also be set by any other program that writes there in its name.
pub struct Subscription {
    // Fields are dropped in this order, so Windows never has a closed event.
    _handle: Handle,
    signal: Event,
}

impl Subscription {
    /// Covers only events from now on. `Ok` means that Windows accepted this, not that
    /// every event will be noticed.
    pub fn open() -> Result<Self, u32> {
        Self::open_with(Functions::get()?)
    }

    fn open_with(functions: &Functions) -> Result<Self, u32> {
        let signal = Event::new()?;
        // SAFETY: the event is open, and `Subscription` closes the new handle before it.
        // Both texts are NUL-terminated and static. Without a session, this is the local
        // computer. The bookmark, context and callback are optional.
        let handle = unsafe {
            (functions.subscribe)(
                0,
                signal.0.as_raw_handle(),
                w!("Application"),
                w!("*[System[Provider[@Name='MsiInstaller']]]"),
                0,
                null(),
                None,
                EvtSubscribeToFutureEvents,
            )
        };
        if handle == 0 {
            return Err(last_error());
        }
        let close = functions.close;
        let subscription = Self {
            _handle: Handle { handle, close },
            signal,
        };

        // Without this call, Windows did not set the event. See above.
        let (mut event, mut returned) = (0, 0);
        // SAFETY: the subscription is open, there is room for the one event asked for,
        // and both outputs are writable. Without a timeout, this does not wait.
        let succeeded =
            unsafe { (functions.next)(handle, 1, &mut event, 0, 0, &mut returned) } != 0;
        if !succeeded {
            return match last_error() {
                // This is the usual answer.
                ERROR_NO_MORE_ITEMS => Ok(subscription),
                code => Err(code),
            };
        }
        if event == 0 {
            return Err(ERROR_INVALID_DATA);
        }
        // Something was written already. That is all there is to know, so the event is
        // closed unread and no other is asked for.
        drop(Handle {
            handle: event,
            close,
        });
        subscription.signal.set()?;
        Ok(subscription)
    }
}

impl AsRef<Event> for Subscription {
    /// It is set by the first event, and stays set.
    fn as_ref(&self) -> &Event {
        &self.signal
    }
}
