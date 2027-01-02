//! Creates and locks the protected directory that holds Stillwatch data, and
//! remembers it together with its database and journal files.
//!
//! The directory is always `StillwatchData` at the root of the drive that
//! Windows runs from. No function accepts a path, a name or an account.
//!
//! # Access
//!
//! Only SYSTEM, Administrators and one fixed service account get access. Other
//! users may still see the directory's name when listing the drive root. The
//! account is `NT SERVICE\StillwatchWriter`, for the `stillwatch-writer` service,
//! which is meant to maintain the database with few rights. Nothing here
//! installs, starts or checks that service.
//!
//! | Object | SYSTEM and Administrators | Service account |
//! | --- | --- | --- |
//! | Directory | Full control | List it and add files |
//! | Files that setup creates | Full control | Read and write |
//! | Registry key | Full control | Read values and permissions |
//!
//! The service account cannot add folders, delete or rename the directory or
//! the files that setup creates, or change the permissions of either. It can
//! delete files that it creates itself. By default it cannot change their
//! permissions, although an owner normally could.
//!
//! These permissions are set when each object is created and never changed. Every
//! check requires exactly the expected owner and grants. A directory or key from
//! an earlier build, which granted nothing to the service account, is refused
//! and left as it was. It is never upgraded.
//!
//! # Identity record
//!
//! Setup ends by writing one registry value, `Identity` in the new key
//! `HKLM\SOFTWARE\StillwatchData`. It holds the volume and the file system's
//! identities of the directory, the database and the database's journal.
//! [`open_recorded`] needs nothing else, so it works in a later process. The
//! record is written once and never updated or deleted. A record from an earlier
//! build, which had no journal, is refused and left as it was.
//!
//! # Caller obligations
//!
//! There are two kinds of caller, and neither may impersonate another user:
//!
//! - Trusted, elevated setup code, only during a known first installation and
//!   before the service is registered. It may call both functions.
//! - The service itself, later. It may only call [`open_recorded`], and only after
//!   it has checked that its own token is the restricted one it should have.
//!
//! The service account has access from the moment the directory exists, so setup
//! must:
//!
//! 1. Have exclusive control of the installation, and establish that the service
//!    name is unused and that no process or token can still act as its account.
//! 2. Create the directory and both files, publish the record and finish every
//!    elevated check, including any after [`Error::RecordUnconfirmed`].
//! 3. Only then register or start the service.
//!
//! None of this is checked. Otherwise the service account could, for example, add
//! a file right after a check found none.
//!
//! Once the service has ever run, its account may have changed the files, even if
//! it is now stopped. Elevated code must treat them as untrusted input and never
//! parse them again.
//!
//! Drive letters must not be remapped, and the process must see the normal
//! machine registry, without overrides or redirection. `HKLM\SOFTWARE` must have
//! its usual protection. This is not checked. No other privileged program may
//! change the directory, the drive root or the record during a call.
//!
//! Use [`begin_setup`] only for a known first installation. Finding no record
//! and no directory does not prove that there never were any.
//!
//! # Concurrency
//!
//! Nothing waits. Creating the directory decides which of two simultaneous
//! setups continues, and the other reports [`Error::AlreadyExists`] or
//! [`Error::RecordExists`]. Until setup has finished, [`open_recorded`] can
//! report [`Error::RecordAbsent`], [`Error::RecordIncomplete`] or
//! [`Error::Busy`]. Both functions check the record first, so its problems hide
//! those of the directory.
//!
//! # Limits
//!
//! - Each check describes one moment. Success does not authenticate the
//!   contents or rule out earlier or offline tampering, and nothing here defends
//!   against an administrator or SYSTEM.
//! - The permissions limit what the service account can change. They do not prove
//!   that a process is the service or that its token is restricted, and they do
//!   not protect the contents if the service is compromised.
//! - The service account can fill the directory with files of any name and give
//!   its own files other permissions. It can also change attributes and alternate
//!   data streams, which are not checked. It may be able to add hard links or
//!   reparse data, which make later checks fail.
//! - The record tells the original entries from replacements. It does not notice
//!   edits made in place or an older version restored over the same file.
//!   Windows can reuse an identity after the entry is deleted.
//! - Failed or interrupted setup leaves whatever it had created, possibly even a
//!   usable record. Later calls never adopt, repair or delete the rest, so it
//!   needs manual attention.
//! - The registry and the disk are not updated together. Windows writes registry
//!   changes to disk a little later, so losing power soon after setup can lose
//!   the record but keep the directory.
//! - System Restore, a backup or a disk copy can bring back only one of the two,
//!   or give the entries new identities. Both are then refused.
//! - Any user who can add folders to the drive root can take the name first.
//!   That blocks setup, but the existing entry is never adopted, repaired or
//!   deleted.

#![deny(unsafe_code)]
#![warn(clippy::undocumented_unsafe_blocks)]

#[cfg(not(all(windows, target_pointer_width = "64")))]
compile_error!("stillwatch-directory supports only 64-bit Windows");

#[cfg(any(test, feature = "test-fixture"))]
pub mod fixture;
mod record;
mod security;
#[allow(unsafe_code)]
mod sys;
#[cfg(test)]
mod tests;

use std::fmt;
use std::fs::File;
use std::io;
use std::os::windows::fs::MetadataExt;

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, ERROR_SHARING_VIOLATION};
use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

use record::Record;

/// The name of both the directory and the registry key.
const LEAF: &str = "StillwatchData";

/// Identifies one file or directory on one volume.
#[derive(PartialEq, Eq)]
struct EntryId {
    volume: u64,
    file: [u8; 16],
}

impl fmt::Debug for EntryId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("EntryId(..)")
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
    /// The directory is protected but is not the recorded one.
    IdentityMismatch,
    /// Another handle, such as another [`Setup`] or [`RecordedDirectory`], is in
    /// the way.
    Busy,
    /// The file is not a regular file on this volume with one name and exactly
    /// the owner and permissions of a file that setup creates in the directory.
    FileNotProtected,
    /// The file is protected but is not the recorded one. When publishing, both
    /// files are the same one.
    FileMismatch,
    /// There is no identity record.
    RecordAbsent,
    /// Setup found an existing identity record, or anything else with its name.
    /// It was left in place.
    RecordExists,
    /// The record's key exists but holds no identity, as interrupted setup can
    /// leave it.
    RecordIncomplete,
    /// The record is a link, is not protected as expected or has contents that
    /// this build does not support.
    RecordInvalid,
    /// The record's key was created but the record could not be written or
    /// confirmed. It was left in place, and may even be usable.
    RecordUnconfirmed,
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
            Self::Busy => "the protected directory is in use",
            Self::FileNotProtected => "the file is not protected as expected",
            Self::FileMismatch => "the file is not the expected one",
            Self::RecordAbsent => "the identity record does not exist",
            Self::RecordExists => "the identity record's name is already in use",
            Self::RecordIncomplete => "the identity record is incomplete",
            Self::RecordInvalid => "the identity record is unsafe or unsupported",
            Self::RecordUnconfirmed => "the identity record was created but could not be confirmed",
            Self::Windows(Some(code)) => return write!(f, "Windows failure {code}"),
            Self::Windows(None) => "Windows failure",
        })
    }
}

impl std::error::Error for Error {}

/// Creates and locks the protected directory, refusing to continue if it or its
/// identity record exists.
///
/// The caller must meet the [caller obligations](crate#caller-obligations) until
/// the result is dropped. The record's name and the drive root are checked
/// before anything is created.
pub fn begin_setup() -> Result<Setup, Error> {
    set_up(LEAF)
}

/// Reads the identity record, then checks and locks the directory it names,
/// without changing either.
///
/// The caller must meet the [caller obligations](crate#caller-obligations) until
/// the result is dropped. The drive root is checked as well.
pub fn open_recorded() -> Result<RecordedDirectory, Error> {
    open_by_record(LEAF)
}

/// A directory that was just created, held locked, with no identity record yet.
///
/// Dropping this abandons setup and leaves the directory in place.
pub struct Setup {
    leaf: String,
    directory: DirectoryLock,
}

impl Setup {
    /// The directory's ordinary `X:\name` path, valid while this is held.
    pub fn path(&self) -> &str {
        &self.directory.path
    }

    /// Checks that an open file is protected as files that setup creates in the
    /// directory are.
    ///
    /// `file` needs read access. This does not check which directory holds it.
    pub fn check_file(&self, file: &File) -> Result<(), Error> {
        self.directory.protected_file_id(file).map(drop)
    }

    /// Checks both files again, then records them and the directory for
    /// [`open_recorded`]. This is the last step of setup, once the contents of
    /// both are complete.
    ///
    /// Each must be the handle that has been open since the file was created in
    /// this directory. They are closed before the directory is unlocked.
    pub fn publish(self, database: File, journal: File) -> Result<(), Error> {
        let directory = &self.directory.id;
        let record = Record {
            volume: directory.volume,
            directory: directory.file,
            database: self.directory.protected_file_id(&database)?.file,
            journal: self.directory.protected_file_id(&journal)?.file,
        };
        if record.database == record.journal {
            return Err(Error::FileMismatch);
        }
        record::publish(&self.leaf, &record)
    }
}

/// The recorded directory, held locked.
pub struct RecordedDirectory {
    directory: DirectoryLock,
    database: EntryId,
    journal: EntryId,
}

impl RecordedDirectory {
    /// The directory's ordinary `X:\name` path, valid while this is held.
    pub fn path(&self) -> &str {
        &self.directory.path
    }

    /// Checks that an open file is still protected and is the recorded database.
    ///
    /// `file` needs read access. Call this before trusting anything in it.
    pub fn check_database(&self, file: &File) -> Result<(), Error> {
        self.check_file(file, &self.database)
    }

    /// Does the same for the recorded journal.
    pub fn check_journal(&self, file: &File) -> Result<(), Error> {
        self.check_file(file, &self.journal)
    }

    fn check_file(&self, file: &File, expected: &EntryId) -> Result<(), Error> {
        if self.directory.protected_file_id(file)? == *expected {
            Ok(())
        } else {
            Err(Error::FileMismatch)
        }
    }
}

/// The checked directory, held open.
///
/// Only one lock can exist at a time, in any process. Meanwhile Windows refuses
/// ordinary attempts to rename or delete the directory. This is file sharing,
/// not a barrier: it does not stop handles opened only for attributes, changes
/// to the entries inside, or a privileged program set on getting around it.
struct DirectoryLock {
    path: String,
    id: EntryId,
    _handle: File,
    _root: SystemRoot,
}

impl DirectoryLock {
    fn protected_file_id(&self, file: &File) -> Result<EntryId, Error> {
        let id = sys::entry_id(file)?;
        if is_plain_file(file)?
            && sys::link_count(file)? == 1
            && id.volume == self.id.volume
            && security::is_protected_file(sys::security_descriptor(file)?.bytes())
        {
            Ok(id)
        } else {
            Err(Error::FileNotProtected)
        }
    }
}

/// Fails with [`Error::CreatedUnverified`] whenever this call created the
/// directory but could not lock it.
fn set_up(leaf: &str) -> Result<Setup, Error> {
    record::require_absent(leaf)?;
    let id = create(leaf)?;
    let directory = lock(leaf, &id).map_err(|_| Error::CreatedUnverified)?;
    Ok(Setup {
        leaf: leaf.to_owned(),
        directory,
    })
}

fn open_by_record(leaf: &str) -> Result<RecordedDirectory, Error> {
    let record = record::read(leaf)?;
    Ok(RecordedDirectory {
        directory: lock(leaf, &record.directory())?,
        database: record.database(),
        journal: record.journal(),
    })
}

fn create(leaf: &str) -> Result<EntryId, Error> {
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

fn lock(leaf: &str, expected: &EntryId) -> Result<DirectoryLock, Error> {
    let root = SystemRoot::open()?;
    let handle = sys::open_locked(&root.child(leaf)).map_err(child_error)?;
    let id = root.check(&handle)?;
    if id != *expected {
        return Err(Error::IdentityMismatch);
    }
    Ok(DirectoryLock {
        path: format!("{}{leaf}", root.drive),
        id,
        _handle: handle,
        _root: root,
    })
}

/// The checked root of the Windows drive, held open while in use.
struct SystemRoot {
    /// Such as `C:\`.
    drive: String,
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

        let handle = sys::open(&format!(r"\\?\{drive}")).map_err(windows_error)?;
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
            drive: drive.to_owned(),
            volume: sys::entry_id(&handle)?.volume,
            _handle: handle,
        })
    }

    fn child(&self, leaf: &str) -> String {
        format!(r"\\?\{}{leaf}", self.drive)
    }

    /// Checks the entry itself, never the target of a link.
    fn inspect(&self, leaf: &str) -> Result<EntryId, Error> {
        self.check(&sys::open(&self.child(leaf)).map_err(child_error)?)
    }

    fn check(&self, handle: &File) -> Result<EntryId, Error> {
        let id = sys::entry_id(handle)?;
        if is_plain_directory(handle)?
            && id.volume == self.volume
            && security::is_protected(sys::security_descriptor(handle)?.bytes())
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

fn is_plain_file(handle: &File) -> Result<bool, Error> {
    let metadata = handle.metadata().map_err(windows_error)?;
    Ok(metadata.is_file() && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0)
}

fn child_error(error: io::Error) -> Error {
    match error.raw_os_error() {
        Some(code) if code == ERROR_SHARING_VIOLATION.cast_signed() => Error::Busy,
        _ if error.kind() == io::ErrorKind::NotFound => Error::Absent,
        _ => windows_error(error),
    }
}

fn windows_error(error: io::Error) -> Error {
    Error::Windows(error.raw_os_error())
}
