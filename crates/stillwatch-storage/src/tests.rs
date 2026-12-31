//! Most tests use ordinary temporary directories, whose files cannot have the
//! required owner and permissions. They call the shared routines with a
//! substitute for that one check. The ignored test uses the real check.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::{env, fs, process};

use rusqlite::{Connection, OpenFlags};
use stillwatch_directory::fixture::{Fixture as DirectoryFixture, pause_if_requested};
use stillwatch_directory::{DirectoryId, Error as DirectoryError};

use super::{Error, FILE_NAME, TEMP_STORE_MEMORY};

const JOURNAL_NAME: &str = "inventory.sqlite3-journal";

type Files = BTreeMap<OsString, Vec<u8>>;

thread_local! {
    /// The files as they were just before this thread's last creation
    /// committed. A crash at that moment would leave exactly these.
    static UNCOMMITTED: RefCell<Files> = RefCell::default();
}

/// Called by every creation inside its transaction, after the last check.
pub fn before_commit(connection: &Connection) {
    let database = Path::new(connection.path().expect("database path"));
    let directory = database.parent().expect("database directory");
    let files = snapshot(directory);
    assert!(files.contains_key(&OsString::from(JOURNAL_NAME)));
    UNCOMMITTED.set(files);

    let leaf = directory.file_name().and_then(|leaf| leaf.to_str());
    if let Some(leaf) = leaf.filter(|leaf| leaf.starts_with("sw2b-")) {
        pause_if_requested(leaf);
    }
}

/// A new directory under the system temporary directory, removed on drop.
/// Avoiding Cargo's paths lets the test executable run on another host.
struct Fixture(PathBuf);

impl Fixture {
    fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("stillwatch-storage-{}-{name}", process::id()));
        fs::create_dir(&path).expect("create fixture");
        Self(path)
    }

    fn database(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("UTF-8 fixture path")
    }

    fn create(&self) -> Result<(), Error> {
        super::create(self.path(), |_| Ok(true))
    }

    fn verify(&self) -> Result<(), Error> {
        super::verify(self.path(), |_| Ok(true))
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every file in the directory with its contents.
fn snapshot(directory: &Path) -> Files {
    fs::read_dir(directory)
        .expect("list fixture")
        .map(|entry| {
            let entry = entry.expect("read fixture entry");
            let bytes = fs::read(entry.path()).expect("read fixture file");
            (entry.file_name(), bytes)
        })
        .collect()
}

/// The bytes of a valid database after running `sql` on it.
fn altered_database(name: &str, sql: &str) -> Vec<u8> {
    let fixture = Fixture::new(name);
    fixture.create().expect("create database");
    let connection = Connection::open(fixture.database()).expect("open database");
    connection.execute_batch(sql).expect("alter database");
    connection.close().expect("close database");
    fs::read(fixture.database()).expect("read database")
}

#[test]
fn bundled_sqlite_is_the_reviewed_version() {
    assert_eq!(rusqlite::version(), "3.55.0");
}

#[test]
fn creates_once_and_verifies() {
    let fixture = Fixture::new("créé-在庫-📦");
    assert_eq!(fixture.create(), Ok(()));

    let created = snapshot(&fixture.0);
    assert_eq!(created.keys().collect::<Vec<_>>(), [FILE_NAME]);
    let bytes = &created[&OsString::from(FILE_NAME)];
    assert_eq!(bytes[18..20], [1, 1], "rollback journal format");
    assert_eq!(bytes[60..64], 1_u32.to_be_bytes(), "user_version");
    assert_eq!(bytes[68..72], *b"SWEN", "application_id");

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(fixture.create(), Err(Error::AlreadyExists));
    assert_eq!(snapshot(&fixture.0), created);
}

#[test]
fn missing_database_stays_missing() {
    let fixture = Fixture::new("missing");
    assert_eq!(fixture.verify(), Err(Error::Absent));
    assert!(snapshot(&fixture.0).is_empty());
}

#[test]
fn temporary_storage_stays_in_memory() {
    let fixture = Fixture::new("temporary");
    fixture.create().expect("create database");
    let path = super::database_path(fixture.path());
    let connection = super::open(&path, OpenFlags::SQLITE_OPEN_READ_ONLY).expect("open database");

    let temp_store: i32 = connection
        .pragma_query_value(None, "temp_store", |row| row.get(0))
        .expect("read temp_store");
    assert_eq!(temp_store, TEMP_STORE_MEMORY);
    // Mode 0 would ignore the setting. This is the mode that was reviewed.
    let is_reviewed_mode: bool = connection
        .query_row(
            "SELECT sqlite_compileoption_used('TEMP_STORE=1')",
            (),
            |row| row.get(0),
        )
        .expect("read compile option");
    assert!(is_reviewed_mode);
}

#[test]
fn protection_is_checked_before_contents() {
    let fixture = Fixture::new("unprotected");
    let refuse = |_: &fs::File| Ok(false);

    assert_eq!(
        super::create(fixture.path(), refuse),
        Err(Error::UnprotectedFile)
    );
    let reserved = snapshot(&fixture.0);
    assert_eq!(reserved, Files::from([(FILE_NAME.into(), Vec::new())]));
    assert_eq!(
        super::verify(fixture.path(), refuse),
        Err(Error::UnprotectedFile)
    );
    let failed = DirectoryError::Windows(Some(5));
    assert_eq!(
        super::verify(fixture.path(), |_| Err(failed)),
        Err(Error::Directory(failed))
    );
    assert_eq!(snapshot(&fixture.0), reserved);
    assert_eq!(fixture.create(), Err(Error::AlreadyExists));
    assert_eq!(fixture.verify(), Err(Error::Uninitialized));
}

#[test]
fn database_is_pinned_until_the_call_ends() {
    let fixture = Fixture::new("pinned");
    let other = fixture.0.join("other");
    fs::write(&other, b"other").expect("write other file");
    let database = fixture.database();
    let is_pinned = |_: &fs::File| {
        let before = snapshot(&fixture.0);
        assert!(fs::rename(&other, &database).is_err(), "replace");
        assert!(fs::rename(&database, fixture.0.join("moved")).is_err());
        assert!(fs::remove_file(&database).is_err(), "delete");
        assert_eq!(snapshot(&fixture.0), before);
        Ok(true)
    };

    assert_eq!(super::create(fixture.path(), is_pinned), Ok(()));
    assert_eq!(super::verify(fixture.path(), is_pinned), Ok(()));
    fs::rename(&other, &database).expect("replace after release");
}

#[test]
fn refused_files_are_unchanged() {
    let valid = altered_database("valid", "");
    let wal = altered_database("wal", "PRAGMA journal_mode = wal");
    assert_eq!(wal[18..20], [2, 2], "WAL format");
    let foreign = altered_database("foreign", "PRAGMA application_id = 1");
    let newer = altered_database("newer", "PRAGMA user_version = 2");
    let schema = altered_database("schema", "CREATE TABLE extra (value)");

    let cases: [(&str, &[u8], Error); 9] = [
        ("blank", b"", Error::Uninitialized),
        ("arbitrary", &[b'x'; 4096], Error::Malformed),
        ("short header", &valid[..99], Error::Malformed),
        ("header only", &valid[..100], Error::Malformed),
        ("partial page", &valid[..2048], Error::Malformed),
        ("wal", &wal, Error::Unsupported),
        ("foreign", &foreign, Error::Unsupported),
        ("newer", &newer, Error::Unsupported),
        ("extra schema", &schema, Error::Malformed),
    ];

    let fixture = Fixture::new("refused");
    for (name, bytes, expected) in cases {
        fs::write(fixture.database(), bytes).expect("write database");
        let before = snapshot(&fixture.0);

        assert_eq!(fixture.verify(), Err(expected), "verify {name}");
        assert_eq!(
            fixture.create(),
            Err(Error::AlreadyExists),
            "create over {name}"
        );
        assert_eq!(snapshot(&fixture.0), before, "files for {name}");
    }
}

#[test]
fn sidecars_are_preserved() {
    let valid = altered_database("sidecar-valid", "");
    for suffix in ["-journal", "-wal", "-shm"] {
        let fixture = Fixture::new(&format!("sidecar{suffix}"));
        let sidecar = fixture.0.join(format!("{FILE_NAME}{suffix}"));
        fs::write(sidecar, b"recovery data").expect("write sidecar");

        // First without a database, then beside a valid one.
        for database in [None, Some(&valid)] {
            if let Some(bytes) = database {
                fs::write(fixture.database(), bytes).expect("write database");
            }
            let before = snapshot(&fixture.0);
            assert_eq!(fixture.create(), Err(Error::SidecarPresent));
            assert_eq!(fixture.verify(), Err(Error::SidecarPresent));
            assert_eq!(snapshot(&fixture.0), before, "files for {suffix}");
        }
    }
}

#[test]
fn interrupted_creation_is_preserved() {
    let fixture = Fixture::new("interrupted");
    fixture.create().expect("create database");
    let interrupted = UNCOMMITTED.take();
    assert!(!interrupted[&OsString::from(JOURNAL_NAME)].is_empty());
    for (name, bytes) in &interrupted {
        fs::write(fixture.0.join(name), bytes).expect("restore file");
    }

    assert_eq!(fixture.create(), Err(Error::SidecarPresent));
    assert_eq!(fixture.verify(), Err(Error::SidecarPresent));
    assert_eq!(snapshot(&fixture.0), interrupted);
}

#[test]
fn locked_database_is_busy_until_released() {
    let fixture = Fixture::new("busy");
    fixture.create().expect("create database");
    let connection = Connection::open(fixture.database()).expect("open database");

    connection.execute_batch("BEGIN EXCLUSIVE").expect("lock");
    assert_eq!(fixture.verify(), Err(Error::Busy));

    connection.execute_batch("ROLLBACK").expect("unlock");
    assert_eq!(fixture.verify(), Ok(()));

    drop(connection);
    let exclusive = fs::OpenOptions::new()
        .read(true)
        .share_mode(0)
        .open(fixture.database())
        .expect("open without sharing");
    assert_eq!(fixture.verify(), Err(Error::Busy));
    drop(exclusive);
    assert_eq!(fixture.verify(), Ok(()));
}

#[test]
fn directory_lock_failures_are_reported() {
    for (failure, expected) in [
        (DirectoryError::Busy, Error::Busy),
        (
            DirectoryError::IdentityMismatch,
            Error::Directory(DirectoryError::IdentityMismatch),
        ),
    ] {
        assert_eq!(super::create_locked(Err(failure)), Err(expected));
        assert_eq!(super::verify_locked(Err(failure)), Err(expected));
    }
}

/// A protected directory at the drive root. On drop, only the names that the
/// test uses are removed from it, never recursively.
struct ProtectedFixture {
    path: PathBuf,
    id: DirectoryId,
    directory: DirectoryFixture,
}

impl ProtectedFixture {
    const OTHER_NAME: &str = "other";

    fn new() -> Self {
        let (directory, id) = DirectoryFixture::protected();
        let path = directory.lock(&id).expect("lock directory").path().into();
        Self {
            path,
            id,
            directory,
        }
    }

    // These differ from the public functions only in the directory's name.
    fn create(&self, id: &DirectoryId) -> Result<(), Error> {
        super::create_locked(self.directory.lock(id))
    }

    fn verify(&self, id: &DirectoryId) -> Result<(), Error> {
        super::verify_locked(self.directory.lock(id))
    }

    fn assert_refused(&self, create: Error, verify: Error, name: &str) {
        let before = snapshot(&self.path);
        assert_eq!(self.create(&self.id), Err(create), "create: {name}");
        assert_eq!(self.verify(&self.id), Err(verify), "verify: {name}");
        assert_eq!(snapshot(&self.path), before, "files: {name}");
    }
}

impl Drop for ProtectedFixture {
    fn drop(&mut self) {
        let sidecars = super::SIDECAR_SUFFIXES.map(|suffix| format!("{FILE_NAME}{suffix}"));
        for name in [FILE_NAME, Self::OTHER_NAME]
            .into_iter()
            .chain(sidecars.iter().map(String::as_str))
        {
            let path = self.path.join(name);
            // The directory's own cleanup fails if anything is left.
            let _ = fs::remove_file(&path).or_else(|_| fs::remove_dir(&path));
        }
    }
}

#[test]
#[ignore = "needs elevation and creates directories at the drive root"]
fn uses_a_real_protected_directory() {
    let fixture = ProtectedFixture::new();
    let id = &fixture.id;
    let database = fixture.path.join(FILE_NAME);
    let journal = fixture.path.join(JOURNAL_NAME);
    let other = fixture.path.join(ProtectedFixture::OTHER_NAME);

    // Nothing is created without the right directory and the lock.
    assert_eq!(fixture.verify(id), Err(Error::Absent));
    let mismatch = Err(Error::Directory(DirectoryError::IdentityMismatch));
    let stranger = ProtectedFixture::new().id.clone();
    assert_eq!(fixture.create(&stranger), mismatch);
    let lock = fixture.directory.lock(id).expect("lock directory");
    fixture.assert_refused(Error::Busy, Error::Busy, "locked directory");
    drop(lock);
    assert!(snapshot(&fixture.path).is_empty());

    // This pauses before committing if requested. See the README.
    assert_eq!(fixture.create(id), Ok(()));
    let interrupted = UNCOMMITTED.take();
    let valid = snapshot(&fixture.path);
    assert_eq!(valid.keys().collect::<Vec<_>>(), [FILE_NAME]);
    assert_eq!(fixture.verify(id), Ok(()));
    assert_eq!(fixture.create(id), Err(Error::AlreadyExists));
    assert_eq!(fixture.verify(&stranger), mismatch);
    assert_eq!(snapshot(&fixture.path), valid);

    for suffix in super::SIDECAR_SUFFIXES {
        let sidecar = fixture.path.join(format!("{FILE_NAME}{suffix}"));
        fs::write(&sidecar, b"recovery data").expect("write sidecar");
        fixture.assert_refused(Error::SidecarPresent, Error::SidecarPresent, suffix);
        fs::remove_file(&sidecar).expect("remove sidecar");
    }

    // What a crash during creation would have left.
    for (name, bytes) in &interrupted {
        fs::write(fixture.path.join(name), bytes).expect("restore file");
    }
    fixture.assert_refused(Error::SidecarPresent, Error::SidecarPresent, "interrupted");
    fs::remove_file(&journal).expect("remove journal");
    fs::write(&database, &valid[&OsString::from(FILE_NAME)]).expect("restore database");
    assert_eq!(fixture.verify(id), Ok(()));

    let refused = |name| fixture.assert_refused(Error::AlreadyExists, Error::UnprotectedFile, name);
    fs::hard_link(&database, &other).expect("create hard link");
    refused("hard link");
    fs::remove_file(&database).expect("remove hard link");

    symlink_file(&other, &database).expect("create link");
    refused("symbolic link");
    fs::remove_file(&database).expect("remove link");
    fs::rename(&other, &database).expect("restore database");
    assert_eq!(fixture.verify(id), Ok(()));

    let granted = Command::new("icacls.exe")
        .arg(&database)
        .args(["/grant", "*S-1-5-32-545:(RX)"])
        .output()
        .expect("run icacls");
    assert!(granted.status.success(), "icacls failed");
    refused("changed permissions");
    fs::write(&database, b"").expect("empty database");
    refused("empty file with changed permissions");
    fs::remove_file(&database).expect("remove database");

    fs::create_dir(&database).expect("create directory");
    assert_eq!(fixture.create(id), Err(Error::AlreadyExists));
    assert_eq!(fixture.verify(id), Err(Error::UnprotectedFile));
    fs::remove_dir(&database).expect("remove directory");
    assert_eq!(fixture.verify(id), Err(Error::Absent));
}
