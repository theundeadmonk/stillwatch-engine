# Stillwatch

Stillwatch is planned as a protected, offline inventory of the software on a
Windows PC. **It does not collect anything yet.**

The current version contains one program, `stillwatch-collector`, which can only
report its version. Any other use prints a short notice and exits with code 2.

An internal library, `stillwatch-storage`, can create an empty, versioned SQLite
database or verify an existing one. The collector does not use it yet. It has no
inventory tables, and it does not migrate, repair or reset databases, or set up
permissions. Callers must supply a protected local directory, as described in
[its documentation](crates/stillwatch-storage/src/lib.rs).

Another internal library, `stillwatch-directory`, can create or verify the
protected directory meant to hold that database: `StillwatchData` at the root of
the drive Windows runs from. The directory's DACL grants access only to SYSTEM
and Administrators, but other users may see its name when listing the drive root.
Nothing uses this library yet, and it adds no files, service access or installer.
It needs a fixed NTFS drive with safe root permissions, and trusted, elevated
setup code. It never adopts or repairs an existing entry, so any user who can add
folders to the drive root can block setup by taking the name first. Its checks
describe one moment and do not protect against administrators or offline changes.
See [its documentation](crates/stillwatch-directory/src/lib.rs).

## Build and test

You need 64-bit Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

### Testing the protected directory

Normal test runs never change the drive root. One ignored test only reads it:

```powershell
cargo test --locked -p stillwatch-directory system_root -- --ignored
```

The other needs an elevated terminal. It creates and removes empty entries named
`sw2b-` plus 16 random hex digits at the drive root, and never uses
`StillwatchData`. If the test is killed, remove any leftover entry by hand.

```powershell
cargo test --locked -p stillwatch-directory protects_a_real -- --ignored --nocapture
```

To check access from a standard user account during that test, first set
`STILLWATCH_TEST_PAUSE` to `1`. The test prints `READY sw2b-<hex digits>` on its
own line, naming the new directory, then waits for a newline or the end of
standard input before it continues and cleans up.

## Updating SQLite

SQLite is compiled from the source bundled with `rusqlite`. After updating
`rusqlite` or `libsqlite3-sys`, compare the bundled version with the
[latest SQLite release](https://sqlite.org/changes.html), update the expected
version in `crates/stillwatch-storage/tests/database.rs`, then confirm the
version actually linked:

```powershell
cargo test --locked -p stillwatch-storage bundled_sqlite
```

## License

No license has been chosen yet.
