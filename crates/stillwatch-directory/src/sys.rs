//! Thin wrappers around the Windows calls. All unsafe code is here.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use std::slice;

use windows_sys::Win32::Foundation::{
    ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_SUCCESS, HANDLE, LocalFree, MAX_PATH,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT, SE_OBJECT_TYPE, SE_REGISTRY_KEY,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, GetSecurityDescriptorControl, GetSecurityDescriptorLength,
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, SE_SELF_RELATIVE, SECURITY_ATTRIBUTES,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, FILE_ADD_FILE, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_LIST_DIRECTORY, FILE_READ_ATTRIBUTES,
    FILE_SHARE_READ, FileIdInfo, GetDriveTypeW, GetFileInformationByHandle,
    GetFileInformationByHandleEx, GetFinalPathNameByHandleW, GetVolumeInformationByHandleW,
    QueryDosDeviceW, READ_CONTROL, VOLUME_NAME_NT,
};
pub use windows_sys::Win32::System::Registry::REG_BINARY;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_QUERY_VALUE, KEY_SET_VALUE, REG_CREATED_NEW_KEY, REG_NONE,
    REG_OPTION_NON_VOLATILE, REG_OPTION_OPEN_LINK, REG_VALUE_TYPE, RegCloseKey, RegCreateKeyExW,
    RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
};
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::{EntryId, Error, windows_error};

// Defined here to avoid enabling two large windows-sys features.
const DRIVE_FIXED: u32 = 3;
const FILE_PERSISTENT_ACLS: u32 = 8;

/// Opens an entry itself, even if it is a link, to read its security and
/// attributes.
pub fn open(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

/// Opens like [`open`], and fails with a sharing violation while another such
/// handle is open.
///
/// Windows ignores sharing for handles that reach only attributes and security,
/// so this also asks to list and add files, but shares only reading. That
/// conflicts with itself and with any handle that could delete or rename.
pub fn open_locked(path: &str) -> io::Result<File> {
    OpenOptions::new()
        .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES | FILE_LIST_DIRECTORY | FILE_ADD_FILE)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
}

pub fn windows_directory() -> Result<String, Error> {
    // SAFETY: `read_string` supplies a writable buffer of the given length.
    read_string(|buffer, length| unsafe { GetSystemWindowsDirectoryW(buffer, length) })
}

/// Every mapping of a device such as `C:`, each followed by a NUL, then a
/// final NUL.
pub fn dos_device(name: &str) -> Result<String, Error> {
    let name = wide(name);
    // SAFETY: `name` is NUL-terminated and outlives the call, and `read_string`
    // supplies a writable buffer of the given length.
    read_string(|buffer, length| unsafe { QueryDosDeviceW(name.as_ptr(), buffer, length) })
}

/// The path of an open file, starting with its device name.
pub fn final_device_path(file: &File) -> Result<String, Error> {
    // SAFETY: the handle is open, and `read_string` supplies a writable buffer
    // of the given length.
    read_string(|buffer, length| unsafe {
        GetFinalPathNameByHandleW(file.as_raw_handle(), buffer, length, VOLUME_NAME_NT)
    })
}

pub fn is_fixed_drive(root: &str) -> bool {
    let root = wide(root);
    // SAFETY: `root` is NUL-terminated and outlives the call.
    unsafe { GetDriveTypeW(root.as_ptr()) == DRIVE_FIXED }
}

pub fn is_ntfs_with_acls(file: &File) -> Result<bool, Error> {
    let mut flags = 0;
    let mut name = [0; MAX_PATH as usize + 1];
    // SAFETY: the handle is open, `flags` and `name` are writable, the length
    // matches `name`, and the null outputs are optional.
    let succeeded = unsafe {
        GetVolumeInformationByHandleW(
            file.as_raw_handle(),
            null_mut(),
            0,
            null_mut(),
            null_mut(),
            &mut flags,
            name.as_mut_ptr(),
            name.len() as u32,
        )
    };
    if succeeded == 0 {
        return Err(last_error());
    }
    Ok(name.starts_with(&wide("NTFS")) && flags & FILE_PERSISTENT_ACLS != 0)
}

pub fn entry_id(file: &File) -> Result<EntryId, Error> {
    let mut info = FILE_ID_INFO::default();
    // SAFETY: the handle is open, and `info` is writable and has the type and
    // size that `FileIdInfo` requires.
    let succeeded = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&raw mut info).cast(),
            size_of::<FILE_ID_INFO>() as u32,
        )
    };
    if succeeded == 0 {
        return Err(last_error());
    }
    Ok(EntryId {
        volume: info.VolumeSerialNumber,
        file: info.FileId.Identifier,
    })
}

/// How many names, or hard links, an open file has.
pub fn link_count(file: &File) -> Result<u32, Error> {
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the handle is open, and `info` is writable.
    if unsafe { GetFileInformationByHandle(file.as_raw_handle(), &mut info) } == 0 {
        return Err(last_error());
    }
    Ok(info.nNumberOfLinks)
}

/// Creates a directory that has the given security from the start.
pub fn create_directory(path: &str, sddl: &str) -> Result<(), Error> {
    let path = wide(path);
    let descriptor = LocalDescriptor::from_sddl(sddl)?;
    let attributes = descriptor.attributes();
    // SAFETY: `path` is NUL-terminated, and it, `attributes` and the valid
    // `descriptor` all outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Reads the owner and access list of an open file.
pub fn security_descriptor(file: &File) -> Result<LocalDescriptor, Error> {
    // SAFETY: the handle is an open file.
    unsafe { owner_and_dacl(file.as_raw_handle(), SE_FILE_OBJECT) }
}

/// # Safety
///
/// `handle` must be open and of the given `kind`.
unsafe fn owner_and_dacl(handle: HANDLE, kind: SE_OBJECT_TYPE) -> Result<LocalDescriptor, Error> {
    let mut descriptor = null_mut();
    // SAFETY: the caller supplies a matching open handle, `descriptor` is
    // writable, and the null outputs are optional.
    let code = unsafe {
        GetSecurityInfo(
            handle,
            kind,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    check(code)?;
    Ok(LocalDescriptor(descriptor))
}

/// What a query for one exact value found. Not `Debug`, because the data can
/// identify a real volume and its files.
#[derive(PartialEq, Eq)]
pub enum Value<const N: usize> {
    Absent,
    /// Binary data of exactly the expected length.
    Exact([u8; N]),
    /// Another type or length.
    Other,
}

/// An open key directly under `HKLM\SOFTWARE`, closed on drop.
///
/// Only 64-bit builds exist, so this is always the native registry view.
pub struct Key(HKEY);

impl Key {
    /// Opens an existing key itself, even if it is a link, only for reading.
    /// Gives `None` only if `SOFTWARE` was opened and has no such key.
    pub fn open(leaf: &str) -> Result<Option<Self>, Error> {
        let software = Self::software()?;
        let access = KEY_QUERY_VALUE | READ_CONTROL;
        // SAFETY: `software` is open during the call.
        match unsafe { Self::open_child(software.0, leaf, REG_OPTION_OPEN_LINK, access) } {
            Ok(key) => Ok(Some(key)),
            Err(ERROR_FILE_NOT_FOUND) => Ok(None),
            Err(code) => Err(code_error(code)),
        }
    }

    /// Creates a key that has the given security from the start and survives a
    /// restart. Gives `None` if the key exists, which leaves it unchanged.
    pub fn create(leaf: &str, sddl: &str) -> Result<Option<Self>, Error> {
        let software = Self::software()?;
        let leaf = wide(leaf);
        let descriptor = LocalDescriptor::from_sddl(sddl)?;
        let attributes = descriptor.attributes();
        let (mut key, mut disposition) = (null_mut(), 0);
        // SAFETY: `software` is open, `leaf` is NUL-terminated, it, `attributes`
        // and the valid `descriptor` outlive the call, both outputs are
        // writable, and the class is optional.
        let code = unsafe {
            RegCreateKeyExW(
                software.0,
                leaf.as_ptr(),
                0,
                null_mut(),
                REG_OPTION_NON_VOLATILE,
                KEY_QUERY_VALUE | KEY_SET_VALUE | READ_CONTROL,
                &attributes,
                &mut key,
                &mut disposition,
            )
        };
        check(code)?;
        let key = Self(key);
        Ok((disposition == REG_CREATED_NEW_KEY).then_some(key))
    }

    /// Windows checks access to children against their own security, or the
    /// parent's when creating one, so this handle needs few rights.
    fn software() -> Result<Self, Error> {
        // SAFETY: the predefined key is always open.
        unsafe { Self::open_child(HKEY_LOCAL_MACHINE, "SOFTWARE", 0, KEY_QUERY_VALUE) }
            .map_err(code_error)
    }

    /// Gives the Windows error code on failure.
    ///
    /// # Safety
    ///
    /// `parent` must be an open key.
    unsafe fn open_child(parent: HKEY, name: &str, options: u32, access: u32) -> Result<Self, u32> {
        let name = wide(name);
        let mut key = null_mut();
        // SAFETY: the caller supplies an open key, `name` is NUL-terminated and
        // outlives the call, and `key` is writable.
        match unsafe { RegOpenKeyExW(parent, name.as_ptr(), options, access, &mut key) } {
            ERROR_SUCCESS => Ok(Self(key)),
            code => Err(code),
        }
    }

    /// Reads the owner and access list.
    pub fn security_descriptor(&self) -> Result<LocalDescriptor, Error> {
        // SAFETY: the handle is an open registry key.
        unsafe { owner_and_dacl(self.0, SE_REGISTRY_KEY) }
    }

    /// Queries a value once. Larger data is never read.
    pub fn value<const N: usize>(&self, name: &str) -> Result<Value<N>, Error> {
        let name = wide(name);
        let (mut kind, mut data, mut length) = (0, [0; N], N as u32);
        // SAFETY: the key is open, `name` is NUL-terminated and outlives the
        // call, the outputs are writable, and `length` matches `data`.
        let code = unsafe {
            RegQueryValueExW(
                self.0,
                name.as_ptr(),
                null_mut(),
                &mut kind,
                data.as_mut_ptr(),
                &mut length,
            )
        };
        match code {
            ERROR_SUCCESS if kind == REG_BINARY && length as usize == N => Ok(Value::Exact(data)),
            ERROR_SUCCESS | ERROR_MORE_DATA => Ok(Value::Other),
            ERROR_FILE_NOT_FOUND => Ok(Value::Absent),
            code => Err(code_error(code)),
        }
    }

    /// Writes a value. Only a key from [`Key::create`] allows this. Panics for
    /// a type other than `REG_BINARY` and `REG_NONE`.
    pub fn set_value(&self, name: &str, kind: REG_VALUE_TYPE, data: &[u8]) -> Result<(), Error> {
        assert!(matches!(kind, REG_BINARY | REG_NONE), "unsupported type");
        let name = wide(name);
        let length = u32::try_from(data.len()).map_err(|_| Error::Windows(None))?;
        // SAFETY: the key is open, `name` is NUL-terminated, `length` matches
        // `data`, and both outlive the call. The type is not a string, which
        // would need a terminator in `data`.
        check(unsafe { RegSetValueExW(self.0, name.as_ptr(), 0, kind, data.as_ptr(), length) })
    }
}

impl Drop for Key {
    fn drop(&mut self) {
        // SAFETY: `self` owns this open key and closes it once.
        unsafe { RegCloseKey(self.0) };
    }
}

/// Deletes a disposable key under `HKLM\SOFTWARE`. Windows refuses if it has
/// subkeys.
#[cfg(any(test, feature = "test-fixture"))]
pub fn delete_key(leaf: &str) -> Result<(), Error> {
    use windows_sys::Win32::System::Registry::{KEY_WOW64_64KEY, RegDeleteKeyExW};

    let software = Key::software()?;
    let leaf = wide(leaf);
    // SAFETY: `software` is open, and `leaf` is NUL-terminated and outlives the
    // call.
    check(unsafe { RegDeleteKeyExW(software.0, leaf.as_ptr(), KEY_WOW64_64KEY, 0) })
}

/// Owns a valid security descriptor that Windows allocated with `LocalAlloc`.
pub struct LocalDescriptor(PSECURITY_DESCRIPTOR);

impl LocalDescriptor {
    pub fn from_sddl(sddl: &str) -> Result<Self, Error> {
        let sddl = wide(sddl);
        let mut descriptor = null_mut();
        // SAFETY: `sddl` is NUL-terminated and outlives the call, `descriptor`
        // is writable, and the null size output is optional.
        let succeeded = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                null_mut(),
            )
        };
        if succeeded == 0 {
            return Err(last_error());
        }
        Ok(Self(descriptor))
    }

    /// For creating an object with this security. Valid only while `self` lives.
    fn attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: self.0,
            bInheritHandle: 0,
        }
    }

    /// The self-relative bytes. An absolute descriptor is not contiguous, so it
    /// gives no bytes, which every check refuses.
    pub fn bytes(&self) -> &[u8] {
        let (mut control, mut revision) = (0, 0);
        // SAFETY: the descriptor is valid while `self` lives, and both outputs
        // are writable.
        let succeeded =
            unsafe { GetSecurityDescriptorControl(self.0, &mut control, &mut revision) };
        if succeeded == 0 || control & SE_SELF_RELATIVE == 0 {
            return &[];
        }
        // SAFETY: a valid self-relative descriptor is one initialized block of
        // this length. It is not modified and lives as long as `self`.
        unsafe {
            let length = GetSecurityDescriptorLength(self.0) as usize;
            slice::from_raw_parts(self.0.cast::<u8>(), length)
        }
    }
}

impl Drop for LocalDescriptor {
    fn drop(&mut self) {
        // SAFETY: `self` owns this `LocalAlloc` allocation and frees it once.
        unsafe { LocalFree(self.0) };
    }
}

/// Runs a call that fills a UTF-16 buffer and returns the length, or zero on
/// failure. No supported result comes close to filling the buffer.
fn read_string(read: impl FnOnce(*mut u16, u32) -> u32) -> Result<String, Error> {
    let mut buffer = [0; MAX_PATH as usize];
    match read(buffer.as_mut_ptr(), MAX_PATH) {
        0 => Err(last_error()),
        length => buffer
            .get(..length as usize)
            .and_then(|text| String::from_utf16(text).ok())
            .ok_or(Error::UnsupportedVolume),
    }
}

fn wide(text: &str) -> Vec<u16> {
    text.encode_utf16().chain([0]).collect()
}

fn check(code: u32) -> Result<(), Error> {
    match code {
        ERROR_SUCCESS => Ok(()),
        code => Err(code_error(code)),
    }
}

fn code_error(code: u32) -> Error {
    Error::Windows(Some(code.cast_signed()))
}

fn last_error() -> Error {
    windows_error(io::Error::last_os_error())
}
