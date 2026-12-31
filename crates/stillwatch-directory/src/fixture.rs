//! Disposable directories for tests, compiled only for them.
//!
//! Every name is generated here. Nothing accepts a path, opens an entry it did
//! not create, or uses the real directory's name.

use std::collections::hash_map::RandomState;
use std::ffi::OsStr;
use std::hash::{BuildHasher, Hasher};
use std::io::{self, ErrorKind, Write};
use std::path::Path;
use std::process::Command;
use std::{env, fs, thread};

use crate::{DirectoryId, DirectoryLock, Error, SystemRoot, create, lock, sys};

/// An entry with a generated name at the drive root, removed on drop.
pub struct Fixture {
    pub(crate) leaf: String,
    pub(crate) path: String,
}

impl Fixture {
    /// Runs `create` with a new name and path. It must panic only if it left
    /// nothing behind.
    pub(crate) fn new<T>(create: impl FnOnce(&str, &str) -> T) -> (Self, T) {
        let root = SystemRoot::open().expect("check drive root");
        let random = RandomState::new().build_hasher().finish();
        let leaf = format!("sw2b-{random:016x}");
        let path = root.child(&leaf);
        let created = create(&leaf, &path);
        (Self { leaf, path }, created)
    }

    /// Creates a protected directory. This needs elevation.
    pub fn protected() -> (Self, DirectoryId) {
        let (fixture, created) = Self::new(|leaf, _| {
            let created = create(leaf);
            assert!(
                matches!(created, Ok(_) | Err(Error::CreatedUnverified)),
                "create fixture, which needs elevation: {created:?}"
            );
            created
        });
        // Checked only now, so that an unverified directory is still removed.
        let id = created.expect("verify new fixture");
        (fixture, id)
    }

    /// Does what [`lock_existing`](crate::lock_existing) does, for this
    /// directory.
    pub fn lock(&self, expected: &DirectoryId) -> Result<DirectoryLock, Error> {
        lock(&self.leaf, expected)
    }

    /// Lets standard users read this directory, or the named entry directly
    /// inside it, so that its protection is no longer valid.
    pub fn grant_users_read(&self, name: Option<&str>) {
        let mut path = self.path.trim_start_matches(r"\\?\").to_owned();
        if let Some(name) = name {
            let is_plain_name = Path::new(name).file_name() == Some(OsStr::new(name));
            assert!(is_plain_name, "not a plain name: {name:?}");
            path = format!("{path}\\{name}");
        }
        run("icacls.exe", &[&path, "/grant", "*S-1-5-32-545:(RX)"]);
    }
}

impl Drop for Fixture {
    /// Never recursive, so tests must first remove any files they added. For a
    /// junction this removes the link, not its target.
    fn drop(&mut self) {
        let removed = match fs::symlink_metadata(&self.path) {
            Ok(metadata) if metadata.is_file() => fs::remove_file(&self.path),
            _ => fs::remove_dir(&self.path),
        };
        let is_gone = fs::symlink_metadata(&self.path)
            .is_err_and(|error| error.kind() == ErrorKind::NotFound);
        if !is_gone {
            eprintln!("fixture {} was not removed: {removed:?}", self.leaf);
            assert!(thread::panicking(), "fixture cleanup failed");
        }
    }
}

/// Runs a tool from the Windows directory, never from the search path.
pub(crate) fn run(program: &str, arguments: &[&str]) {
    let windows = sys::windows_directory().expect("find Windows");
    let output = Command::new(format!("{windows}\\System32\\{program}"))
        .args(arguments)
        .output()
        .expect("run Windows tool");
    assert!(output.status.success(), "{program} failed");
}

/// Lets someone else test access to the fixture. See the README.
pub fn pause_if_requested(leaf: &str) {
    if env::var_os("STILLWATCH_TEST_PAUSE").is_some_and(|value| value == "1") {
        // The test harness may have left its own text on the current line.
        let mut stdout = io::stdout();
        writeln!(stdout, "\nREADY {leaf}").expect("announce fixture");
        stdout.flush().expect("flush announcement");
        io::stdin()
            .read_line(&mut String::new())
            .expect("wait for input");
    }
}
