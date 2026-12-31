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

## Build and test

You need Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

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
