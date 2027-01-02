//! Most tests use ordinary temporary directories, whose files cannot have the
//! required owner and permissions. They call the shared routines with a
//! substitute for that one check. The ignored tests use the real check.

use std::cell::RefCell;
use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::windows::fs::{OpenOptionsExt, symlink_file};
use std::path::{Path, PathBuf};
use std::process::{self, Command, Stdio};
use std::{env, fs};

use rusqlite::{Connection, OpenFlags};
use stillwatch_directory::Error as DirectoryError;
use stillwatch_directory::fixture::{
    Fixture as DirectoryFixture, open_recorded, pause_after_recording, pause_if_requested,
};

use super::{EnumerationFailure, Error, FILE_NAME, MachineSource, SaveError, TEMP_STORE_MEMORY};

const JOURNAL_NAME: &str = "inventory.sqlite3-journal";

/// The first save for a source that has none yet.
pub const FIRST_FAILURE: EnumerationFailure = EnumerationFailure {
    source: MachineSource::Registry64,
    expected_revision: 0,
    attempted: 100,
    error: 5,
    has_gaps: false,
};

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
        // Nothing is recorded before the database is complete.
        let recorded = open_recorded(leaf).err();
        assert_eq!(recorded, Some(DirectoryError::RecordAbsent));
        pause_if_requested(leaf);
    }
}

/// A new directory under the system temporary directory, removed on drop.
/// Avoiding Cargo's paths lets the test executable run on another host.
pub struct Fixture(pub PathBuf);

impl Fixture {
    pub fn new(name: &str) -> Self {
        let path = env::temp_dir().join(format!("stillwatch-storage-{}-{name}", process::id()));
        fs::create_dir(&path).expect("create fixture");
        Self(path)
    }

    pub fn database(&self) -> PathBuf {
        self.0.join(FILE_NAME)
    }

    fn path(&self) -> &str {
        self.0.to_str().expect("UTF-8 fixture path")
    }

    pub fn create(&self) -> Result<(), Error> {
        super::create(self.path(), |_| Ok(())).map(drop)
    }

    /// Opens the database for writing in the same way as creation does.
    pub fn open(&self) -> Connection {
        let path = super::database_path(self.path());
        super::open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("open database")
    }

    pub fn verify(&self) -> Result<(), Error> {
        super::verify(self.path(), |_| Ok(()))
    }

    pub fn save(&self, failure: EnumerationFailure) -> Result<i64, SaveError> {
        super::save::save(self.path(), |_| Ok(()), failure)
    }

    /// Verifying and saving must both fail in this way.
    pub fn assert_refused(&self, expected: Error, name: &str) {
        assert_eq!(self.verify(), Err(expected), "verify: {name}");
        let refused = Err(SaveError::NotSaved(expected));
        assert_eq!(self.save(FIRST_FAILURE), refused, "save: {name}");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// Every file in the directory with its contents.
pub fn snapshot(directory: &Path) -> Files {
    fs::read_dir(directory)
        .expect("list fixture")
        .map(|entry| {
            let entry = entry.expect("read fixture entry");
            let bytes = fs::read(entry.path()).expect("read fixture file");
            (entry.file_name(), bytes)
        })
        .collect()
}

/// The bytes of a database that `fill` makes from nothing.
fn new_database(name: &str, fill: impl FnOnce(&Connection) -> rusqlite::Result<()>) -> Vec<u8> {
    let fixture = Fixture::new(name);
    let connection = Connection::open(fixture.database()).expect("create database");
    fill(&connection).expect("fill database");
    connection.close().expect("close database");
    fs::read(fixture.database()).expect("read database")
}

/// The bytes of a valid database after running `sql` on it.
pub fn altered_database(name: &str, sql: &str) -> Vec<u8> {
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
    assert_eq!(bytes[56..60], 1_u32.to_be_bytes(), "UTF-8");
    assert_eq!(bytes[60..64], 2_u32.to_be_bytes(), "user_version");
    assert_eq!(bytes[68..72], *b"SWEN", "application_id");

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(fixture.create(), Err(Error::AlreadyExists));
    assert_eq!(snapshot(&fixture.0), created);
}

#[test]
fn missing_database_stays_missing() {
    let fixture = Fixture::new("missing");
    fixture.assert_refused(Error::Absent, "missing");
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
fn file_is_checked_before_contents() {
    let fixture = Fixture::new("unprotected");
    let create = |error| super::create(fixture.path(), |_| Err(error)).map(drop);
    let verify = |error| super::verify(fixture.path(), |_| Err(error));

    let unprotected = create(DirectoryError::FileNotProtected);
    assert_eq!(unprotected, Err(Error::UnprotectedFile));
    let reserved = snapshot(&fixture.0);
    assert_eq!(reserved, Files::from([(FILE_NAME.into(), Vec::new())]));

    // The empty file itself would be reported as uninitialized.
    let failed = DirectoryError::Windows(Some(5));
    for (error, expected) in [
        (DirectoryError::FileNotProtected, Error::UnprotectedFile),
        (DirectoryError::FileMismatch, Error::ReplacedFile),
        (failed, Error::Directory(failed)),
    ] {
        assert_eq!(verify(error), Err(expected));
    }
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
        Ok(())
    };

    let created = super::create(fixture.path(), is_pinned).expect("create database");
    // The returned file still pins the name until it has been recorded.
    is_pinned(&created).expect("check created file");
    drop(created);
    assert_eq!(super::verify(fixture.path(), is_pinned), Ok(()));
    fs::rename(&other, &database).expect("replace after release");
}

#[test]
fn refused_files_are_unchanged() {
    let valid = altered_database("valid", "");
    let wal = altered_database("wal", "PRAGMA journal_mode = wal");
    assert_eq!(wal[18..20], [2, 2], "WAL format");
    let foreign = altered_database("foreign", "PRAGMA application_id = 1");
    let newer = altered_database("newer", "PRAGMA user_version = 3");
    let older = altered_database("older", "PRAGMA user_version = 1");
    // Version 1 had no tables, so SQLite never set the text encoding.
    let version_1 = new_database("version-1", |connection| {
        connection.execute_batch("PRAGMA application_id = 0x5357454E; PRAGMA user_version = 1")
    });
    assert_eq!(version_1[56..60], [0; 4], "no text encoding");
    assert_eq!(version_1[60..64], 1_u32.to_be_bytes(), "version 1");
    let utf_16 = new_database("utf-16", |connection| {
        connection.execute_batch(
            "PRAGMA encoding = 'UTF-16le';
             PRAGMA application_id = 0x5357454E; PRAGMA user_version = 2",
        )?;
        super::schema::create(connection)
    });
    assert_eq!(utf_16[56..60], 2_u32.to_be_bytes(), "UTF-16");

    let cases: [(&str, &[u8], Error); 11] = [
        ("blank", b"", Error::Uninitialized),
        ("arbitrary", &[b'x'; 4096], Error::Malformed),
        ("short header", &valid[..99], Error::Malformed),
        ("header only", &valid[..100], Error::Malformed),
        ("partial page", &valid[..2048], Error::Malformed),
        ("wal", &wal, Error::Unsupported),
        ("foreign", &foreign, Error::Unsupported),
        ("newer", &newer, Error::Unsupported),
        ("older", &older, Error::Unsupported),
        ("version 1", &version_1, Error::Unsupported),
        ("utf-16", &utf_16, Error::Unsupported),
    ];

    let fixture = Fixture::new("refused");
    for (name, bytes, expected) in cases {
        fs::write(fixture.database(), bytes).expect("write database");
        let before = snapshot(&fixture.0);

        fixture.assert_refused(expected, name);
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
            fixture.assert_refused(Error::SidecarPresent, suffix);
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
    fixture.assert_refused(Error::Busy, "locked");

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
fn directory_and_record_failures_are_reported() {
    for (failure, expected) in [
        (DirectoryError::Busy, Error::Busy),
        (
            DirectoryError::IdentityMismatch,
            Error::Directory(DirectoryError::IdentityMismatch),
        ),
        (
            DirectoryError::RecordAbsent,
            Error::Directory(DirectoryError::RecordAbsent),
        ),
    ] {
        assert_eq!(super::set_up(Err(failure)), Err(expected));
        assert_eq!(super::verify_recorded(Err(failure)), Err(expected));
        let saved = super::save::save_recorded(Err(failure), FIRST_FAILURE);
        assert_eq!(saved, Err(SaveError::NotSaved(expected)));
    }
}

const OTHER_NAME: &str = "other";
const CHILD_TEST: &str = "tests::reopens_a_real_database_by_name";
const CHILD_VARIABLE: &str = "STILLWATCH_TEST_REOPEN";

/// A generated name for a protected directory and its record.
struct ProtectedFixture(DirectoryFixture);

impl ProtectedFixture {
    fn new() -> Self {
        Self(DirectoryFixture::new(&[
            FILE_NAME,
            JOURNAL_NAME,
            "inventory.sqlite3-wal",
            "inventory.sqlite3-shm",
            OTHER_NAME,
        ]))
    }

    // These differ from the public functions only in the name.
    fn create(&self) -> Result<(), Error> {
        let result = super::set_up(self.0.begin_setup());
        let unconfirmed = Err(Error::Directory(DirectoryError::RecordUnconfirmed));
        if result.is_ok() || result == unconfirmed {
            self.0.claim_record();
        }
        result
    }

    fn verify(&self) -> Result<(), Error> {
        super::verify_recorded(self.0.open_recorded())
    }

    fn save(&self) -> Result<i64, SaveError> {
        super::save::save_recorded(self.0.open_recorded(), FIRST_FAILURE)
    }

    /// Verifies in a new process that is given only the name.
    fn verify_in_new_process(&self) -> String {
        let output = Command::new(env::current_exe().expect("find test executable"))
            .args(["--exact", CHILD_TEST, "--ignored", "--nocapture"])
            .env(CHILD_VARIABLE, self.0.leaf())
            .stdin(Stdio::null())
            .output()
            .expect("run child process");
        assert!(output.status.success(), "child process failed");
        // A run that matched no test would succeed too, but print no outcome.
        let output = String::from_utf8(output.stdout).expect("UTF-8 output");
        let marker = format!("REOPENED {} ", self.0.leaf());
        let mut outcomes = output.lines().filter_map(|line| line.strip_prefix(&marker));
        let outcome = outcomes.next().expect("child outcome").to_owned();
        assert_eq!(outcomes.next(), None, "one outcome");
        outcome
    }

    fn assert_refused(&self, setup: DirectoryError, verify: Error, name: &str) {
        let path = Path::new(self.0.path());
        let before = snapshot(path);
        let setup = Err(Error::Directory(setup));
        assert_eq!(self.create(), setup, "create: {name}");
        assert_eq!(self.verify(), Err(verify), "verify: {name}");
        let save = Err(SaveError::NotSaved(verify));
        assert_eq!(self.save(), save, "save: {name}");
        assert_eq!(snapshot(path), before, "files: {name}");
    }
}

/// Only reads, and accepts only generated names, so it has nothing to clean up.
#[test]
#[ignore = "started by creates_and_reopens_a_real_database, does nothing alone"]
fn reopens_a_real_database_by_name() {
    if let Some(leaf) = env::var_os(CHILD_VARIABLE) {
        let leaf = leaf.to_str().expect("UTF-8 name");
        let result = super::verify_recorded(open_recorded(leaf));
        // The test harness may have left its own text on the current line.
        println!("\nREOPENED {leaf} {result:?}");
    }
}

#[test]
#[ignore = "needs elevation and creates entries at the drive root and in HKLM"]
fn creates_and_reopens_a_real_database() {
    let fixture = ProtectedFixture::new();
    let directory = Path::new(fixture.0.path());
    let [database, journal, other] =
        [FILE_NAME, JOURNAL_NAME, OTHER_NAME].map(|name| directory.join(name));
    let no_record = Error::Directory(DirectoryError::RecordAbsent);
    assert_eq!(fixture.verify(), Err(no_record));
    assert!(!directory.exists());

    // This pauses before committing if requested. See the README.
    assert_eq!(fixture.create(), Ok(()));
    let interrupted = UNCOMMITTED.take();
    let valid = snapshot(directory);
    assert_eq!(valid.keys().collect::<Vec<_>>(), [FILE_NAME]);
    pause_after_recording(fixture.0.leaf());
    assert_eq!(fixture.verify_in_new_process(), "Ok(())");
    assert_eq!(fixture.verify(), Ok(()));

    assert_eq!(fixture.save(), Ok(1));
    let saved = snapshot(directory);
    assert_eq!(saved.keys().collect::<Vec<_>>(), [FILE_NAME]);
    assert!(saved != valid);
    assert_eq!(fixture.save(), Err(SaveError::Conflict { current: 1 }));
    assert_eq!(snapshot(directory), saved);
    assert_eq!(fixture.verify_in_new_process(), "Ok(())");

    let refused = |verify, name| {
        fixture.assert_refused(DirectoryError::RecordExists, verify, name);
    };
    let lock = fixture.0.open_recorded().expect("lock directory");
    refused(Error::Busy, "locked directory");
    drop(lock);

    for suffix in super::SIDECAR_SUFFIXES {
        let sidecar = directory.join(format!("{FILE_NAME}{suffix}"));
        fs::write(&sidecar, b"recovery data").expect("write sidecar");
        refused(Error::SidecarPresent, suffix);
        fs::remove_file(&sidecar).expect("remove sidecar");
    }

    // The original stays, so its identity cannot be reused. The identity is
    // compared before the contents, which are first valid and then not.
    fs::rename(&database, &other).expect("move database");
    refused(Error::Absent, "missing database");
    fs::copy(&other, &database).expect("copy database");
    let copied = snapshot(directory);
    assert_eq!(
        copied[&OsString::from(FILE_NAME)],
        copied[&OsString::from(OTHER_NAME)]
    );
    refused(Error::ReplacedFile, "identical copy");
    assert_eq!(fixture.verify_in_new_process(), "Err(ReplacedFile)");
    fs::write(&database, b"other").expect("write other contents");
    refused(Error::ReplacedFile, "other file");
    fs::remove_file(&database).expect("remove other file");

    symlink_file(&other, &database).expect("create link");
    refused(Error::UnprotectedFile, "symbolic link");
    fs::remove_file(&database).expect("remove link");
    fs::create_dir(&database).expect("create directory");
    assert_eq!(fixture.verify(), Err(Error::UnprotectedFile));
    fs::remove_dir(&database).expect("remove directory");

    fs::rename(&other, &database).expect("restore database");
    assert_eq!(fixture.verify(), Ok(()));
    fs::hard_link(&database, &other).expect("create hard link");
    refused(Error::UnprotectedFile, "hard link");
    fs::remove_file(&other).expect("remove hard link");
    assert_eq!(fixture.verify(), Ok(()));

    fixture.0.grant_users_read(Some(FILE_NAME));
    refused(Error::UnprotectedFile, "changed permissions");

    // A crash during creation would have left these files and no record.
    fixture.0.remove_record().expect("remove record");
    for (name, bytes) in &interrupted {
        fs::write(directory.join(name), bytes).expect("restore file");
    }
    assert!(journal.exists());
    fixture.assert_refused(DirectoryError::AlreadyExists, no_record, "interrupted");
}
