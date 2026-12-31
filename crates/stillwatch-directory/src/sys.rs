//! Thin wrappers around the Windows calls. All unsafe code is here.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::ptr::null_mut;
use std::slice;

use windows_sys::Win32::Foundation::{ERROR_SUCCESS, LocalFree, MAX_PATH};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, GetSecurityInfo, SDDL_REVISION_1,
    SE_FILE_OBJECT,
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
use windows_sys::Win32::System::SystemInformation::GetSystemWindowsDirectoryW;

use crate::{DirectoryId, Error, windows_error};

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

pub fn directory_id(file: &File) -> Result<DirectoryId, Error> {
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
    Ok(DirectoryId {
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
    let attributes = SECURITY_ATTRIBUTES {
        nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: descriptor.0,
        bInheritHandle: 0,
    };
    // SAFETY: `path` is NUL-terminated, and it, `attributes` and the valid
    // `descriptor` all outlive the call.
    if unsafe { CreateDirectoryW(path.as_ptr(), &attributes) } == 0 {
        return Err(last_error());
    }
    Ok(())
}

/// Reads the owner and access list of an open file.
pub fn security_descriptor(file: &File) -> Result<LocalDescriptor, Error> {
    let mut descriptor = null_mut();
    // SAFETY: the handle is open with `READ_CONTROL`, `descriptor` is writable,
    // and the null outputs are optional.
    let code = unsafe {
        GetSecurityInfo(
            file.as_raw_handle(),
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            null_mut(),
            null_mut(),
            &mut descriptor,
        )
    };
    if code != ERROR_SUCCESS {
        return Err(Error::Windows(Some(code.cast_signed())));
    }
    Ok(LocalDescriptor(descriptor))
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

fn last_error() -> Error {
    windows_error(io::Error::last_os_error())
}
