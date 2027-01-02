//! Disposable registry keys for the ignored tests. They are volatile, so Windows
//! discards them at the latest when it restarts. This also has what other tests need from
//! Windows.

use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hasher};
use std::ops::ControlFlow;
use std::ptr::{null, null_mut};
use std::thread;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    ImpersonateSelf, PSECURITY_DESCRIPTOR, RevertToSelf, SECURITY_ATTRIBUTES,
    SECURITY_IMPERSONATION_LEVEL,
};
use windows_sys::Win32::System::Registry::{
    KEY_SET_VALUE, REG_CREATED_NEW_KEY, REG_OPTION_VOLATILE, RegCreateKeyExW, RegDeleteKeyExW,
    RegSetValueExW,
};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetProcessHandleCount};

use super::{Key, READ_VALUES, terminated, view_flag};
use crate::{Outcome, Registration, View, read_subkeys, utf16};

/// Lets Administrators delete a key, write its values and list its subkeys, but
/// not read its values. Nobody else gets access.
pub const NO_READING: &str = "D:P(A;;0x3000a;;;BA)";

/// A name for a new key that nothing else uses.
pub fn random_name() -> String {
    let random = RandomState::new().build_hasher().finish();
    format!("sw5b-{random:016x}")
}

/// How many handles this process has open.
pub fn handle_count() -> u32 {
    let mut count = 0;
    // SAFETY: the handle of the current process is always valid, and `count` is
    // writable.
    let succeeded = unsafe { GetProcessHandleCount(GetCurrentProcess(), &mut count) };
    assert_ne!(succeeded, 0, "count handles");
    count
}

/// Runs `act` while this thread impersonates the account of this process, which needs no
/// privilege. Only call this on a thread that does nothing else.
pub fn impersonate<T>(level: SECURITY_IMPERSONATION_LEVEL, act: impl FnOnce() -> T) -> T {
    struct Revert;
    impl Drop for Revert {
        fn drop(&mut self) {
            // SAFETY: this only concerns the current thread.
            let succeeded = unsafe { RevertToSelf() };
            assert!(succeeded != 0 || thread::panicking(), "stop impersonating");
        }
    }

    // SAFETY: this only concerns the current thread.
    let succeeded = unsafe { ImpersonateSelf(level) };
    assert_ne!(succeeded, 0, "impersonate");
    let _revert = Revert;
    act()
}

/// A new key directly under `HKLM\SOFTWARE` in one view. On drop it removes the
/// subkeys it created, then the key. This is never recursive.
pub struct Fixture {
    view: View,
    name: String,
    software: Key,
    key: Key,
    children: Vec<(Vec<u16>, Key)>,
}

impl Fixture {
    /// Needs elevation. Panics if the key exists, and then leaves it alone.
    pub fn new(name: &str, view: View) -> Self {
        let software =
            Key::open(None, &utf16("SOFTWARE"), view, READ_VALUES).expect("open HKLM\\SOFTWARE");
        Self {
            view,
            name: name.to_owned(),
            key: create(&software, &utf16(name), view, None),
            software,
            children: Vec::new(),
        }
    }

    /// Creates a subkey, with its own security if `sddl` is given.
    pub fn add(&mut self, name: &[u16], sddl: Option<&str>, values: &[(&str, u32, &[u8])]) {
        let child = create(&self.key, name, self.view, sddl);
        self.children.push((name.to_vec(), child));
        for (value, kind, data) in values {
            self.set_value(name, value, *kind, data);
        }
    }

    /// Deletes a subkey that [`add`](Self::add) created.
    pub fn remove(&mut self, name: &[u16]) {
        assert!(delete(&self.key, name, self.view), "delete key");
        self.children.retain(|(child, _)| child != name);
    }

    pub fn set_value(&self, child: &[u16], name: &str, kind: u32, data: &[u8]) {
        let (_, key) = self
            .children
            .iter()
            .find(|(name, _)| name == child)
            .expect("created by this fixture");
        let name = terminated(&utf16(name));
        let size = u32::try_from(data.len()).expect("small value");
        // Windows looks for a terminator just after a string without one, and
        // would store it. This gives it something else to find.
        let data = [data, &[0xFF; 4]].concat();
        // SAFETY: the key is open, `name` is NUL-terminated, `data` has more than
        // `size` bytes, enough for the look beyond, and both outlive the call.
        let code = unsafe { RegSetValueExW(key.0, name.as_ptr(), 0, kind, data.as_ptr(), size) };
        assert_eq!(code, ERROR_SUCCESS, "write value");
    }

    /// Reads this key in place of the real `Uninstall`.
    pub fn read(&self, visit: impl FnMut(Registration) -> ControlFlow<()>) -> Outcome {
        read_subkeys(&["SOFTWARE"], &self.name, self.view, visit)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let mut removed = true;
        for (name, _) in &self.children {
            removed &= delete(&self.key, name, self.view);
        }
        removed &= delete(&self.software, &utf16(&self.name), self.view);
        if !removed {
            eprintln!("fixture {} was not removed: {:?}", self.name, self.view);
            assert!(thread::panicking(), "fixture cleanup failed");
        }
    }
}

fn create(parent: &Key, name: &[u16], view: View, sddl: Option<&str>) -> Key {
    let name = terminated(name);
    let descriptor = sddl.map(Descriptor::new);
    let attributes = descriptor.as_ref().map(|descriptor| SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    });
    let (mut key, mut disposition) = (null_mut(), 0);
    // SAFETY: the parent is open, `name` is NUL-terminated, it, `attributes` and
    // the valid `descriptor` outlive the call, both outputs are writable, and the
    // null arguments are optional.
    let code = unsafe {
        RegCreateKeyExW(
            parent.0,
            name.as_ptr(),
            0,
            null_mut(),
            REG_OPTION_VOLATILE,
            KEY_SET_VALUE | view_flag(view),
            attributes.as_ref().map_or(null(), |attributes| attributes),
            &mut key,
            &mut disposition,
        )
    };
    assert_eq!(code, ERROR_SUCCESS, "create key, which needs elevation");
    let key = Key(key);
    assert_eq!(disposition, REG_CREATED_NEW_KEY, "the key already exists");
    key
}

/// Windows refuses if the key has subkeys.
fn delete(parent: &Key, name: &[u16], view: View) -> bool {
    let name = terminated(name);
    // SAFETY: the parent is open, and `name` is NUL-terminated and outlives the
    // call.
    unsafe { RegDeleteKeyExW(parent.0, name.as_ptr(), view_flag(view), 0) == ERROR_SUCCESS }
}

/// Owns a valid security descriptor that Windows allocated with `LocalAlloc`.
struct Descriptor(PSECURITY_DESCRIPTOR);

impl Descriptor {
    fn new(sddl: &str) -> Self {
        let sddl = terminated(&utf16(sddl));
        let mut descriptor = null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call, `descriptor` is
        // writable, and the null size output is optional.
        let succeeded = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        assert_ne!(succeeded, 0, "convert security descriptor");
        Self(descriptor)
    }
}

impl Drop for Descriptor {
    fn drop(&mut self) {
        // SAFETY: `self` owns this `LocalAlloc` allocation and frees it once.
        unsafe { LocalFree(self.0) };
    }
}
