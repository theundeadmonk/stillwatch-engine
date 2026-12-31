# Stillwatch

Stillwatch is planned as a protected, offline inventory of the software on a
Windows PC. **It does not collect anything yet.**

The current version contains one program, `stillwatch-collector`, which can only
report its version. Any other use prints a short notice and exits with code 2.

Two internal libraries prepare for storing that inventory. The collector does
not use either yet, and neither adds a service or installer.

`stillwatch-directory` can create, verify or lock the protected directory meant
to hold the database: `StillwatchData` at the root of the drive Windows runs
from. The directory's DACL grants access only to SYSTEM and Administrators, but
other users may see its name when listing the drive root. It needs a fixed NTFS
drive with safe root permissions, and trusted, elevated setup code. It never
adopts or repairs an existing entry, so any user who can add folders to the
drive root can block setup by taking the name first.

`stillwatch-storage` can create an empty, versioned SQLite database in that
directory or verify an existing one. Setup must create the directory first and
pass on the identity it returns, never a path. Each call locks the directory,
checks the database file's owner and permissions, and holds both until it is
done. A second call at the same time reports that the database is busy. There
are no inventory tables.

If anything is unexpected, such as a leftover journal or changed permissions,
the call fails and leaves every file as it was. A failed creation can leave an
empty or partial file behind. Nothing is migrated, repaired, reset or deleted
automatically, so these cases need manual attention.

These checks do not protect against administrators or offline changes, and they
do not notice a valid database swapped in between calls. The directory's
identity is not saved yet, so only the process that created the directory can
use the database. See the documentation of
[the directory](crates/stillwatch-directory/src/lib.rs) and
[the database](crates/stillwatch-storage/src/lib.rs) for all the limits.

## Build and test

You need 64-bit Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

### Testing the protected directory and database

Normal test runs never change the drive root. One ignored test only reads it:

```powershell
cargo test --locked -p stillwatch-directory system_root -- --ignored
```

The other two need an elevated terminal. They create and remove entries named
`sw2b-` plus 16 random hex digits at the drive root, and never use
`StillwatchData`. If a test is killed, remove any leftover entry by hand.

```powershell
cargo test --locked -p stillwatch-directory protects_a_real -- --ignored --nocapture
cargo test --locked -p stillwatch-storage uses_a_real -- --ignored --nocapture
```

To check access from a standard user account during either test, first set
`STILLWATCH_TEST_PAUSE` to `1`. The test prints `READY sw2b-<hex digits>` on its
own line, naming the new directory, then waits for a newline or the end of
standard input before it continues and cleans up. The storage test pauses once,
just before it commits a new database, while `inventory.sqlite3` and
`inventory.sqlite3-journal` both exist.

The directories for these tests come from the `test-fixture` feature of
`stillwatch-directory`. Only enable it for development dependencies.

## Updating SQLite

SQLite is compiled from the source bundled with `rusqlite`. After updating
`rusqlite` or `libsqlite3-sys`, compare the bundled version with the
[latest SQLite release](https://sqlite.org/changes.html), update the expected
version in `crates/stillwatch-storage/src/tests.rs`, then confirm the
version actually linked:

```powershell
cargo test --locked -p stillwatch-storage bundled_sqlite
```

## License

No license has been chosen yet.
