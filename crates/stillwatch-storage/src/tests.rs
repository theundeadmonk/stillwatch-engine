//! Most tests use ordinary temporary directories, whose files cannot have the
//! required owner and permissions. They call the shared routines with
//! substitutes for the checks of that and of the identity. The ignored tests use
//! the real checks.

use std::cell::{Cell, RefCell};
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

use super::save::Request;
use super::save::tests::FIRST_ATTEMPT;
use super::{Error, FILE_NAME, MachinePass, MachineSource, SaveError, TEMP_STORE_MEMORY};

const JOURNAL_NAME: &str = "inventory.sqlite3-journal";

/// The first save for a source that has none yet.
pub const FIRST_FAILURE: Request = Request {
    source: MachineSource::Registry64,
    expected_revision: 0,
    failure: FIRST_ATTEMPT,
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

    pub fn journal(&self) -> PathBuf {
        self.0.join(JOURNAL_NAME)
    }

    /// Writes this database beside an empty journal.
    pub fn write(&self, database: &[u8]) {
        fs::write(self.database(), database).expect("write database");
        fs::write(self.journal(), b"").expect("write journal");
    }

    pub fn path(&self) -> &str {
        self.0.to_str().expect("UTF-8 fixture path")
    }

    pub fn create(&self) -> Result<(), Error> {
        super::create(self.path(), |_| Ok(())).map(drop)
    }

    /// Opens the database for writing in the same way as saving does, so that
    /// the journal stays.
    pub fn open(&self) -> Connection {
        let path = super::database_path(self.path());
        let connection =
            super::open(&path, OpenFlags::SQLITE_OPEN_READ_WRITE).expect("open database");
        super::save::keep_journal(&connection).expect("keep journal");
        connection
    }

    pub fn verify(&self) -> Result<(), Error> {
        super::verify(self.path(), |_| Ok(()), |_| Ok(()))
    }

    pub fn begin(&self, source: MachineSource) -> Result<MachinePass, Error> {
        super::pass::begin(self.path(), |_| Ok(()), |_| Ok(()), source)
    }

    pub fn save(&self, request: Request) -> Result<i64, SaveError> {
        super::save::save(self.path(), |_| Ok(()), |_| Ok(()), request)
    }

    pub fn recover(&self) -> Result<(), Error> {
        super::recover::recover(self.path(), |_| Ok(()), |_| Ok(()))
    }

    /// Verifying, beginning a pass and saving must all fail in this way.
    pub fn assert_refused(&self, expected: Error, name: &str) {
        assert_eq!(self.verify(), Err(expected), "verify: {name}");
        let begun = self.begin(MachineSource::Registry64);
        assert_eq!(begun.map(drop), Err(expected), "begin: {name}");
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
    assert_eq!(
        created.keys().collect::<Vec<_>>(),
        [FILE_NAME, JOURNAL_NAME]
    );
    assert!(created[&OsString::from(JOURNAL_NAME)].is_empty());
    let bytes = &created[&OsString::from(FILE_NAME)];
    assert_eq!(bytes[18..20], [1, 1], "rollback journal format");
    assert_eq!(bytes[56..60], 1_u32.to_be_bytes(), "UTF-8");
    assert_eq!(bytes[60..64], 2_u32.to_be_bytes(), "user_version");
    assert_eq!(bytes[68..72], *b"SWEN", "application_id");

    assert_eq!(fixture.verify(), Ok(()));
    assert_eq!(fixture.create(), Err(Error::SidecarPresent));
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
    let verify = |error| super::verify(fixture.path(), |_| Err(error), |_| Ok(()));
    let verify_journal = |error| super::verify(fixture.path(), |_| Ok(()), |_| Err(error));

    let unprotected = create(DirectoryError::FileNotProtected);
    assert_eq!(unprotected, Err(Error::UnprotectedFile));
    let reserved = snapshot(&fixture.0);
    assert_eq!(reserved, Files::from([(FILE_NAME.into(), Vec::new())]));

    // Without these errors, the empty file would be reported as uninitialized.
    fs::write(fixture.journal(), b"").expect("write journal");
    let reserved = snapshot(&fixture.0);
    let failed = DirectoryError::Windows(Some(5));
    for (error, expected) in [
        (DirectoryError::FileNotProtected, Error::UnprotectedFile),
        (DirectoryError::FileMismatch, Error::ReplacedFile),
        (failed, Error::Directory(failed)),
    ] {
        assert_eq!(verify(error), Err(expected));
        assert_eq!(verify_journal(error), Err(expected));
    }
    assert_eq!(fixture.verify(), Err(Error::Uninitialized));
    assert_eq!(snapshot(&fixture.0), reserved);
}

#[test]
fn journal_is_checked_before_the_contents() {
    let fixture = Fixture::new("journal");
    fixture.write(b"not a database");
    fixture.assert_refused(Error::Malformed, "empty journal");

    fs::remove_file(fixture.journal()).expect("remove journal");
    let before = snapshot(&fixture.0);
    fixture.assert_refused(Error::Absent, "missing journal");
    assert_eq!(snapshot(&fixture.0), before);

    fs::write(fixture.journal(), [0]).expect("write journal");
    let before = snapshot(&fixture.0);
    fixture.assert_refused(Error::SidecarPresent, "journal with one zero");
    assert_eq!(snapshot(&fixture.0), before);
}

#[test]
fn both_files_are_pinned_until_the_call_ends() {
    let fixture = Fixture::new("pinned");
    let other = fixture.0.join("other");
    fs::write(&other, b"other").expect("write other file");
    let assert_pinned = |path: &Path| {
        let before = snapshot(&fixture.0);
        assert!(fs::rename(&other, path).is_err(), "replace");
        assert!(fs::rename(path, fixture.0.join("moved")).is_err());
        assert!(fs::remove_file(path).is_err(), "delete");
        assert_eq!(snapshot(&fixture.0), before);
    };
    let checks = Cell::new(0);
    let database_is_pinned = |_: &fs::File| {
        assert_pinned(&fixture.database());
        Ok(())
    };
    let both_are_pinned = |_: &fs::File| {
        assert_pinned(&fixture.database());
        assert_pinned(&fixture.journal());
        checks.set(checks.get() + 1);
        Ok(())
    };

    let created = super::create(fixture.path(), database_is_pinned).expect("create database");
    // The returned files still pin the names until they have been recorded.
    both_are_pinned(&created.1).expect("check created files");
    drop(created);
    let verified = super::verify(fixture.path(), database_is_pinned, both_are_pinned);
    assert_eq!(verified, Ok(()));
    let path = fixture.path();
    checks.set(0);
    let saved = super::save::save(path, database_is_pinned, both_are_pinned, FIRST_FAILURE);
    assert_eq!(saved, Ok(1));
    assert_eq!(checks.get(), 2, "also after SQLite closed the database");
    checks.set(0);
    let recovered = super::recover::recover(path, database_is_pinned, both_are_pinned);
    assert_eq!(recovered, Ok(()));
    assert_eq!(checks.get(), 2, "also after SQLite closed the database");

    for path in [fixture.database(), fixture.journal()] {
        fs::write(&other, b"other").expect("write other file");
        fs::rename(&other, path).expect("replace after release");
    }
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
        fixture.write(bytes);
        let before = snapshot(&fixture.0);

        fixture.assert_refused(expected, name);
        assert_eq!(snapshot(&fixture.0), before, "files for {name}");

        // Without the journal, only the database is in the way of creation.
        fs::remove_file(fixture.journal()).expect("remove journal");
        let before = snapshot(&fixture.0);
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
        let before = snapshot(&fixture.0);
        assert_eq!(fixture.create(), Err(Error::SidecarPresent));
        assert_eq!(snapshot(&fixture.0), before, "only {suffix}");

        fs::write(fixture.database(), &valid).expect("write database");
        if suffix != "-journal" {
            fs::write(fixture.journal(), b"").expect("write journal");
        }
        let before = snapshot(&fixture.0);
        assert_eq!(fixture.create(), Err(Error::SidecarPresent));
        fixture.assert_refused(Error::SidecarPresent, suffix);
        assert_eq!(snapshot(&fixture.0), before, "files for {suffix}");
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
    fixture.assert_refused(Error::SidecarPresent, "before the commit");
    assert_eq!(snapshot(&fixture.0), interrupted);
}

#[test]
fn creation_without_its_journal_is_preserved() {
    let fixture = Fixture::new("no-journal");
    let complete = altered_database("no-journal-complete", "");
    fs::write(fixture.database(), complete).expect("write database");
    let before = snapshot(&fixture.0);
    assert_eq!(fixture.create(), Err(Error::AlreadyExists));
    fixture.assert_refused(Error::Absent, "before the journal");
    assert_eq!(snapshot(&fixture.0), before);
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
        let recovered = super::recover::recover_recorded(Err(failure));
        assert_eq!(recovered, Err(expected));
        let begun = super::pass::begin_recorded(Err(failure), MachineSource::Registry64);
        assert_eq!(begun.map(drop), Err(expected));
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

    fn begin(&self) -> Result<MachinePass, Error> {
        super::pass::begin_recorded(self.0.open_recorded(), MachineSource::Registry64)
    }

    fn save(&self, request: Request) -> Result<i64, SaveError> {
        super::save::save_recorded(self.0.open_recorded(), request)
    }

    fn recover(&self) -> Result<(), Error> {
        super::recover::recover_recorded(self.0.open_recorded())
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
        assert_eq!(self.begin().map(drop), Err(verify), "begin: {name}");
        let save = Err(SaveError::NotSaved(verify));
        assert_eq!(self.save(FIRST_FAILURE), save, "save: {name}");
        assert_eq!(self.recover(), Err(verify), "recover: {name}");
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
    let assert_clean = |files: &Files| {
        assert_eq!(files.keys().collect::<Vec<_>>(), [FILE_NAME, JOURNAL_NAME]);
        assert!(files[&OsString::from(JOURNAL_NAME)].is_empty());
    };
    assert_clean(&valid);
    pause_after_recording(fixture.0.leaf());
    assert_eq!(fixture.verify_in_new_process(), "Ok(())");
    assert_eq!(fixture.verify(), Ok(()));

    // Each call takes the lock again, so a pass does not hold it.
    assert_eq!(fixture.recover(), Ok(()));
    let [first, stale] = [(); 2].map(|()| fixture.begin().expect("begin"));
    let record = |pass: MachinePass| {
        let recovered = pass.record(FIRST_ATTEMPT, |request| fixture.save(request));
        recovered.map(drop)
    };
    assert_eq!(record(first), Ok(()));
    let saved = snapshot(directory);
    assert_clean(&saved);
    assert!(saved != valid);
    assert_eq!(record(stale), Err(SaveError::Conflict { current: 1 }));
    assert_eq!(fixture.recover(), Ok(()));
    assert_eq!(snapshot(directory), saved);
    assert_eq!(fixture.verify_in_new_process(), "Ok(())");

    let refused = |verify, name| {
        fixture.assert_refused(DirectoryError::RecordExists, verify, name);
    };
    let lock = fixture.0.open_recorded().expect("lock directory");
    refused(Error::Busy, "locked directory");
    drop(lock);

    for suffix in super::WAL_SUFFIXES {
        let sidecar = directory.join(format!("{FILE_NAME}{suffix}"));
        fs::write(&sidecar, b"recovery data").expect("write sidecar");
        refused(Error::SidecarPresent, suffix);
        fs::remove_file(&sidecar).expect("remove sidecar");
    }

    // The recorded journal itself, then another empty one in its place.
    fs::write(&journal, b"recovery data").expect("fill journal");
    refused(Error::SidecarPresent, "journal with contents");
    fs::write(&journal, b"").expect("empty journal");
    assert_eq!(fixture.verify(), Ok(()));
    fs::rename(&journal, &other).expect("move journal");
    refused(Error::Absent, "missing journal");
    fs::write(&journal, b"").expect("replace journal");
    refused(Error::ReplacedFile, "other empty journal");
    fs::remove_file(&journal).expect("remove other journal");
    symlink_file(&other, &journal).expect("create link");
    refused(Error::UnprotectedFile, "symbolic link to the journal");
    fs::remove_file(&journal).expect("remove link");
    fs::rename(&other, &journal).expect("restore journal");
    fs::hard_link(&journal, &other).expect("create hard link");
    refused(Error::UnprotectedFile, "hard link to the journal");
    fs::remove_file(&other).expect("remove hard link");
    assert_eq!(fixture.verify(), Ok(()));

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

#[test]
#[ignore = "needs elevation and creates entries at the drive root"]
fn a_real_database_without_a_record_is_refused() {
    let fixture = ProtectedFixture::new();
    let setup = fixture
        .0
        .begin_setup()
        .expect("begin setup, which needs elevation");
    // As if setup was interrupted just before it published the record.
    let files = super::create(setup.path(), |file| setup.check_file(file));
    drop(files.expect("create database"));
    drop(setup);
    let no_record = Error::Directory(DirectoryError::RecordAbsent);
    fixture.assert_refused(DirectoryError::AlreadyExists, no_record, "no record");
}
