//! Creates or verifies the protected directory that will hold Stillwatch data.
//!
//! The directory is always `StillwatchData` at the root of the drive that
//! Windows runs from. Its DACL grants access only to SYSTEM and Administrators,
//! but other users may see its name when listing the drive root. Neither
//! function accepts a path.
//!
//! # Caller obligations
//!
//! Call these functions only from trusted, elevated setup or maintenance code
//! that is not impersonating another user. Drive letters must not be remapped
//! and no other privileged program may change the directory or the drive root
//! during a call.
//!
//! # Limits
//!
//! Each check describes one moment. No handle outlives the call, so later use
//! of the directory needs its own checks. Success does not authenticate the
//! contents or rule out earlier or offline tampering, and nothing here defends
//! against an administrator or SYSTEM.
//!
//! Any user who can add folders to the drive root can take the name first.
//! That blocks setup, but the existing entry is never adopted, repaired or
//! deleted.

#![deny(unsafe_code)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("stillwatch-directory supports only 64-bit Windows");

mod security;
#[allow(unsafe_code)]
mod sys;
#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io;
use std::os::windows::fs::MetadataExt;

use windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS;
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

const LEAF: &str = "StillwatchData";

/// Identifies one directory on one volume.
///
/// It tells a directory from its replacement, but it is not a credential.
/// Windows can reuse an identity after the directory is deleted.
#[derive(Clone, PartialEq, Eq)]
pub struct DirectoryId {
    volume: u64,
    file: [u8; 16],
}

impl fmt::Debug for DirectoryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DirectoryId(..)")
    }
}

/// Why an operation failed. No variant carries a path.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    /// Windows does not run from a directly mapped, fixed NTFS volume.
    UnsupportedVolume,
    /// The drive root could let other users redirect or replace the directory.
    UnsafeParent,
    /// Something already has the directory's name. It was left in place.
    AlreadyExists,
    /// The directory was created but could not be verified. It was left in
    /// place.
    CreatedUnverified,
    /// Nothing has the directory's name.
    Absent,
    /// The entry is not a plain directory with exactly the expected owner and
    /// permissions.
    NotProtected,
    /// The directory is protected but is not the expected one.
    IdentityMismatch,
    /// Any other Windows failure, with its error code if it has one.
    Windows(Option<i32>),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::UnsupportedVolume => "the Windows volume is not supported",
            Self::UnsafeParent => "the drive root permissions are not safe",
            Self::AlreadyExists => "the protected directory's name is already in use",
            Self::CreatedUnverified => "the directory was created but could not be verified",
            Self::Absent => "the protected directory does not exist",
            Self::NotProtected => "the directory is not protected as expected",
            Self::IdentityMismatch => "the directory is not the expected one",
            Self::Windows(Some(code)) => return write!(f, "Windows failure {code}"),
            Self::Windows(None) => "Windows failure",
        })
    }
}

impl std::error::Error for Error {}

/// Creates the protected directory, refusing to touch an existing entry.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// The drive root is checked before anything is created.
pub fn create_new() -> Result<DirectoryId, Error> {
    create(LEAF)
}

/// Checks that the directory is still the `expected` one and still protected,
/// without changing it.
///
/// The caller must meet the [caller obligations](crate#caller-obligations).
/// The drive root is checked as well.
pub fn verify_existing(expected: &DirectoryId) -> Result<(), Error> {
    verify(LEAF, expected)
}

fn create(leaf: &str) -> Result<DirectoryId, Error> {
    let root = SystemRoot::open()?;
    sys::create_directory(&root.child(leaf), security::PROTECTED_SDDL).map_err(
        |error| match error {
            Error::Windows(Some(code)) if code == ERROR_ALREADY_EXISTS.cast_signed() => {
                Error::AlreadyExists
            }
            error => error,
        },
    )?;
    root.inspect(leaf).map_err(|_| Error::CreatedUnverified)
}

fn verify(leaf: &str, expected: &DirectoryId) -> Result<(), Error> {
    if SystemRoot::open()?.inspect(leaf)? == *expected {
        Ok(())
    } else {
        Err(Error::IdentityMismatch)
    }
}

/// The checked root of the Windows drive, held open while in use.
struct SystemRoot {
    path: String,
    volume: u64,
    _handle: File,
}

impl SystemRoot {
    fn open() -> Result<Self, Error> {
        let windows = sys::windows_directory()?;
        let drive = windows
            .get(..3)
            .filter(|drive| drive.starts_with(|c: char| c.is_ascii_alphabetic()))
            .filter(|drive| drive.ends_with(":\\"))
            .ok_or(Error::UnsupportedVolume)?;
        let mapping = sys::dos_device(&drive[..2])?;
        let device = direct_volume(&mapping).ok_or(Error::UnsupportedVolume)?;
        if !sys::is_fixed_drive(drive) {
            return Err(Error::UnsupportedVolume);
        }

        let path = format!(r"\\?\{drive}");
        let handle = sys::open(&path).map_err(windows_error)?;
        if !is_plain_directory(&handle)?
            || sys::final_device_path(&handle)? != format!("{device}\\")
            || !sys::is_ntfs_with_acls(&handle)?
        {
            return Err(Error::UnsupportedVolume);
        }
        if !security::is_safe_parent(sys::security_descriptor(&handle)?.bytes()) {
            return Err(Error::UnsafeParent);
        }
        Ok(Self {
            path,
            volume: sys::directory_id(&handle)?.volume,
            _handle: handle,
        })
    }

    fn child(&self, leaf: &str) -> String {
        format!("{}{leaf}", self.path)
    }

    /// Checks the entry itself, never the target of a link.
    fn inspect(&self, leaf: &str) -> Result<DirectoryId, Error> {
        let handle = sys::open(&self.child(leaf)).map_err(|error| match error.kind() {
            io::ErrorKind::NotFound => Error::Absent,
            _ => windows_error(error),
        })?;
        let id = sys::directory_id(&handle)?;
        if is_plain_directory(&handle)?
            && id.volume == self.volume
            && security::is_protected(sys::security_descriptor(&handle)?.bytes())
        {
            Ok(id)
        } else {
            Err(Error::NotProtected)
        }
    }
}

/// Extracts the device from a `QueryDosDeviceW` result that holds exactly one
/// mapping, directly to a disk volume. A `subst` drive maps to a path instead.
fn direct_volume(mapping: &str) -> Option<&str> {
    let device = mapping.strip_suffix("\0\0")?;
    let number = device.strip_prefix(r"\Device\HarddiskVolume")?;
    (!number.is_empty() && number.bytes().all(|byte| byte.is_ascii_digit())).then_some(device)
}

fn is_plain_directory(handle: &File) -> Result<bool, Error> {
    let metadata = handle.metadata().map_err(windows_error)?;
    Ok(metadata.is_dir() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

fn windows_error(error: io::Error) -> Error {
    Error::Windows(error.raw_os_error())
}
