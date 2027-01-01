//! Disposable directories and identity records for tests, compiled only for
//! them.
//!
//! Every name is generated here and used for both. The real name is never used.
//! [`open_recorded`] is the only function that accepts a name. It takes nothing
//! but generated ones and changes nothing.

use std::cell::Cell;
use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use std::process::Command;
use std::{env, fs, thread};

use windows_sys::Win32::Foundation::ERROR_FILE_NOT_FOUND;

use crate::{Error, RecordedDirectory, Setup, SystemRoot, open_by_record, set_up, sys};

const PREFIX: &str = "sw2b-";

/// A generated name for an entry at the drive root and a registry key. On drop
/// it removes each of them only if this fixture created it.
pub struct Fixture {
    leaf: String,
    /// The verbatim path, unlike [`Fixture::path()`].
    path: String,
    /// The only names that are ever removed from inside the directory.
    files: &'static [&'static str],
    owns_entry: Cell<bool>,
    owns_record: Cell<bool>,
}

impl Fixture {
    /// Creates nothing yet. `files` are plain names that the test may create
    /// directly inside the directory.
    pub fn new(files: &'static [&'static str]) -> Self {
        assert!(files.iter().all(|name| is_plain_name(name)));
        let root = SystemRoot::open().expect("check drive root");
        let random = RandomState::new().build_hasher().finish();
        let leaf = format!("{PREFIX}{random:016x}");
        Self {
            path: root.child(&leaf),
            leaf,
            files,
            owns_entry: Cell::new(false),
            owns_record: Cell::new(false),
        }
    }

    pub fn leaf(&self) -> &str {
        &self.leaf
    }

    /// The ordinary path that the directory has once it exists.
    pub fn path(&self) -> &str {
        self.path.trim_start_matches(r"\\?\")
    }

    /// Does what [`begin_setup`](crate::begin_setup) does, with this name.
    pub fn begin_setup(&self) -> Result<Setup, Error> {
        let setup = set_up(&self.leaf);
        if matches!(setup, Ok(_) | Err(Error::CreatedUnverified)) {
            self.owns_entry.set(true);
        }
        setup
    }

    /// Does what [`open_recorded`](crate::open_recorded) does, with this name.
    pub fn open_recorded(&self) -> Result<RecordedDirectory, Error> {
        open_by_record(&self.leaf)
    }

    /// Makes this fixture remove the record. Call this whenever its
    /// [`Setup::publish`] succeeded or gave [`Error::RecordUnconfirmed`], and
    /// never otherwise, because only then did it create the record.
    pub fn claim_record(&self) {
        self.owns_record.set(true);
    }

    /// Removes the record if this fixture created it. After a failure, drop
    /// tries again unless the record was already gone.
    pub fn remove_record(&self) -> Result<(), Error> {
        if !self.owns_record.get() {
            return Ok(());
        }
        let deleted = sys::delete_key(&self.leaf);
        let missing = Err(Error::Windows(Some(ERROR_FILE_NOT_FOUND.cast_signed())));
        self.owns_record.set(deleted.is_err() && deleted != missing);
        deleted
    }

    /// Removes the entry if this fixture created it. Never recursive. For a
    /// junction this removes the link and leaves its target alone. After a
    /// failure, drop tries again unless the entry was deleted or already gone.
    pub fn remove_entry(&self) -> io::Result<()> {
        if !self.owns_entry.get() {
            return Ok(());
        }
        let deleted = self.delete_entry();
        let missing = matches!(&deleted, Err(error) if error.kind() == ErrorKind::NotFound);
        // Once it is gone, anything with this name may belong to someone else.
        self.owns_entry.set(deleted.is_err() && !missing);
        deleted?;
        match fs::symlink_metadata(&self.path) {
            Err(error) if error.kind() == ErrorKind::NotFound => Ok(()),
            // Drop does not try this again, so the error carries the name.
            _ => Err(io::Error::other(format!("{} may still exist", self.leaf))),
        }
    }

    /// Succeeds only if Windows accepted the deletion of the entry itself.
    fn delete_entry(&self) -> io::Result<()> {
        let kind = fs::symlink_metadata(&self.path)?.file_type();
        if kind.is_file() {
            return fs::remove_file(&self.path);
        }
        // False for a junction.
        if kind.is_dir() {
            for name in self.files {
                let path = format!("{}\\{name}", self.path);
                // Removing the directory fails if anything is left.
                let _ = fs::remove_file(&path).or_else(|_| fs::remove_dir(&path));
            }
        }
        fs::remove_dir(&self.path)
    }

    /// Lets standard users read this directory, or the named entry directly
    /// inside it, so that its protection is no longer valid.
    pub fn grant_users_read(&self, name: Option<&str>) {
        assert!(self.owns_entry.get(), "not created by this fixture");
        let mut path = self.path().to_owned();
        if let Some(name) = name {
            assert!(is_plain_name(name), "not a plain name: {name:?}");
            path = format!("{path}\\{name}");
        }
        run("icacls.exe", &[&path, "/grant", "*S-1-5-32-545:(RX)"]);
    }
}

/// Incomplete or unsafe states, for the tests of this crate.
#[cfg(test)]
impl Fixture {
    /// Creates only the protected directory. This needs elevation.
    pub(crate) fn create_directory(&self) -> crate::EntryId {
        let created = crate::create(&self.leaf);
        if matches!(created, Ok(_) | Err(Error::CreatedUnverified)) {
            self.owns_entry.set(true);
        }
        created.expect("create fixture, which needs elevation")
    }

    /// Runs `create` with the ordinary path. It must panic if it did not create
    /// the entry.
    pub(crate) fn create_entry(&self, create: impl FnOnce(&str)) {
        create(self.path());
        self.owns_entry.set(true);
    }

    /// Creates only a registry key, with the given security and values.
    pub(crate) fn create_record(&self, sddl: &str, values: &[(&str, u32, &[u8])]) {
        let key = sys::Key::create(&self.leaf, sddl)
            .expect("create key, which needs elevation")
            .expect("key name is new");
        self.owns_record.set(true);
        for (name, kind, data) in values {
            key.set_value(name, *kind, data).expect("write value");
        }
    }

    /// The bytes of the key's security and what its value holds.
    pub(crate) fn record_state(&self) -> (Vec<u8>, sys::Value<{ crate::record::LEN }>) {
        let key = sys::Key::open(&self.leaf).expect("open key").expect("key");
        let security = key.security_descriptor().expect("read key security");
        let value = key.value(crate::record::VALUE_NAME).expect("read value");
        (security.bytes().to_vec(), value)
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        // Both are attempted, whatever happens to the first.
        let record = self.remove_record();
        let entry = self.remove_entry();
        if record.is_err() || entry.is_err() {
            eprintln!(
                "fixture {} was not removed: record {record:?}, entry {entry:?}",
                self.leaf
            );
            assert!(thread::panicking(), "fixture cleanup failed");
        }
    }
}

/// Does what [`open_recorded`](crate::open_recorded) does for a fixture that
/// another process owns. Refuses every name that is not a generated one.
pub fn open_recorded(leaf: &str) -> Result<RecordedDirectory, Error> {
    assert!(is_generated(leaf), "not a fixture name");
    open_by_record(leaf)
}

pub(crate) fn is_generated(leaf: &str) -> bool {
    leaf.strip_prefix(PREFIX).is_some_and(|digits| {
        digits.len() == 16
            && digits
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
    })
}

fn is_plain_name(name: &str) -> bool {
    Path::new(name).file_name() == Some(OsStr::new(name))
}

/// Runs a tool from the Windows directory, never from the search path, and gives
/// what it printed.
pub(crate) fn run(program: &str, arguments: &[&str]) -> Vec<u8> {
    let windows = sys::windows_directory().expect("find Windows");
    let output = Command::new(format!("{windows}\\System32\\{program}"))
        .args(arguments)
        .output()
        .expect("run Windows tool");
    assert!(output.status.success(), "{program} failed");
    output.stdout
}

/// Lets someone else test access to the fixture. See the README.
pub fn pause_if_requested(leaf: &str) {
    pause("STILLWATCH_TEST_PAUSE", "READY", leaf);
}

/// Does the same at a separate point, after the identity has been recorded.
pub fn pause_after_recording(leaf: &str) {
    pause("STILLWATCH_TEST_PAUSE_RECORDED", "RECORDED", leaf);
}

fn pause(variable: &str, announcement: &str, leaf: &str) {
    if env::var_os(variable).is_some_and(|value| value == "1") {
        // The test harness may have left its own text on the current line.
        let mut stdout = io::stdout();
        writeln!(stdout, "\n{announcement} {leaf}").expect("announce fixture");
        stdout.flush().expect("flush announcement");
        io::stdin()
            .read_line(&mut String::new())
            .expect("wait for input");
    }
}
