//! Tests with functions that stand for those of Windows, and one that subscribes to the
//! real log. None of them writes to it.

use std::cell::{Cell, RefCell};
use std::ffi::c_void;
use std::ptr;
use std::slice;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INVALID_DATA, ERROR_NO_MORE_ITEMS, ERROR_TIMEOUT, HANDLE,
    SetLastError, WAIT_TIMEOUT,
};
use windows_sys::Win32::System::EventLog::{EVT_HANDLE, EVT_SUBSCRIBE_CALLBACK};
use windows_sys::Win32::System::Threading::WaitForSingleObject;
use windows_sys::core::{BOOL, PCWSTR};

use super::{Functions, Subscription};
use crate::sys::fixture::handle_count;
use crate::utf16;

const SUBSCRIPTION: EVT_HANDLE = 11;
const EVENT: EVT_HANDLE = 22;

const FAKES: Functions = Functions {
    subscribe: fake_subscribe,
    next: fake_next,
    close: fake_close,
};

thread_local! {
    /// What `EvtSubscribe` gives.
    static SUBSCRIBED: Cell<Result<EVT_HANDLE, u32>> = const { Cell::new(Ok(SUBSCRIPTION)) };
    /// What the first `EvtNext` gives.
    static NEXT: Cell<Result<EVT_HANDLE, u32>> = const { Cell::new(Ok(EVENT)) };
    static SIGNAL: Cell<HANDLE> = const { Cell::new(ptr::null_mut()) };
    static CALLS: RefCell<Vec<&'static str>> = const { RefCell::new(Vec::new()) };
}

fn log(call: &'static str) {
    CALLS.with_borrow_mut(|calls| calls.push(call));
}

fn fail(code: u32) {
    // SAFETY: this only sets the last error of this thread.
    unsafe { SetLastError(code) };
}

fn assert_text(text: PCWSTR, expected: &str) {
    let expected = utf16(&format!("{expected}\0"));
    // SAFETY: the text is static, and at least as long as what is expected, or this test
    // is wrong.
    let text = unsafe { slice::from_raw_parts(text, expected.len()) };
    assert_eq!(text, expected);
}

unsafe extern "system" fn fake_subscribe(
    session: EVT_HANDLE,
    signal: HANDLE,
    channel: PCWSTR,
    query: PCWSTR,
    bookmark: EVT_HANDLE,
    context: *const c_void,
    callback: EVT_SUBSCRIBE_CALLBACK,
    flags: u32,
) -> EVT_HANDLE {
    log("subscribe");
    assert_eq!((session, bookmark, flags), (0, 0, 1));
    assert!(context.is_null() && callback.is_none());
    assert_text(channel, "Application");
    assert_text(query, "*[System[Provider[@Name='MsiInstaller']]]");
    SIGNAL.set(signal);
    SUBSCRIBED.get().unwrap_or_else(|code| {
        fail(code);
        0
    })
}

unsafe extern "system" fn fake_next(
    results: EVT_HANDLE,
    size: u32,
    events: *mut EVT_HANDLE,
    timeout: u32,
    flags: u32,
    returned: *mut u32,
) -> BOOL {
    log("next");
    assert_eq!((results, size, timeout, flags), (SUBSCRIPTION, 1, 0, 0));
    match NEXT.get() {
        Ok(event) => {
            // SAFETY: the caller gives room for one event and for their number.
            unsafe {
                events.write(event);
                returned.write(u32::from(event != 0));
            }
            1
        }
        Err(code) => {
            fail(code);
            0
        }
    }
}

unsafe extern "system" fn fake_close(object: EVT_HANDLE) -> BOOL {
    log(match object {
        SUBSCRIPTION => "close subscription",
        EVENT => "close event",
        _ => panic!("closed something else"),
    });
    // SAFETY: this gives an error if the handle is closed.
    let state = unsafe { WaitForSingleObject(SIGNAL.get(), 0) };
    assert!(
        state == 0 || state == WAIT_TIMEOUT,
        "the event was closed first"
    );
    // It may have failed, but that must not hide an earlier reason.
    fail(ERROR_INVALID_DATA);
    0
}

#[test]
fn the_first_answer_decides_whether_there_is_a_hint_and_everything_is_closed() {
    let (armed, closed) = (vec!["subscribe", "next"], ["close subscription"].as_slice());
    for (subscribed, next, expected, before, after) in [
        // Nothing was written yet, or something was.
        (
            Ok(SUBSCRIPTION),
            Err(ERROR_NO_MORE_ITEMS),
            Ok(false),
            armed.clone(),
            closed,
        ),
        (
            Ok(SUBSCRIPTION),
            Ok(EVENT),
            Ok(true),
            vec!["subscribe", "next", "close event"],
            closed,
        ),
        // No other answer leaves anything open.
        (
            Err(ERROR_ACCESS_DENIED),
            Ok(EVENT),
            Err(ERROR_ACCESS_DENIED),
            vec!["subscribe"],
            &[],
        ),
        (
            Ok(SUBSCRIPTION),
            Err(ERROR_TIMEOUT),
            Err(ERROR_TIMEOUT),
            armed.clone(),
            closed,
        ),
        (
            Ok(SUBSCRIPTION),
            Ok(0),
            Err(ERROR_INVALID_DATA),
            armed.clone(),
            closed,
        ),
    ] {
        SUBSCRIBED.set(subscribed);
        NEXT.set(next);
        CALLS.take();
        let opened = Subscription::open_with(&FAKES);
        let calls = CALLS.with_borrow(Vec::clone);
        let result = opened.map(|subscription| {
            assert_eq!(calls, before);
            let is_set = subscription.as_ref().is_set().expect("check the event");
            drop(subscription);
            is_set
        });
        assert_eq!(result, expected);
        assert_eq!(CALLS.take(), [&before, after].concat());
    }
}

/// Whether this is allowed depends on the account. Other tests run at the same time and
/// use some handles, but far fewer than this would leak.
#[test]
fn the_real_log_can_be_watched_again_and_again_with_one_library() {
    let first = Functions::get().map(ptr::from_ref);
    assert!(first.is_ok(), "{first:?}");
    let before = handle_count();
    for _ in 0..500 {
        if let Err(code) = Subscription::open() {
            assert_eq!(code, ERROR_ACCESS_DENIED);
        }
    }
    let after = handle_count();
    assert!(after < before + 250, "{before} handles became {after}");
    assert_eq!(Functions::get().map(ptr::from_ref), first);
}
