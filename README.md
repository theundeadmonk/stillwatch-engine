# Stillwatch

Stillwatch is planned as a protected, offline inventory of the software on a
Windows PC. **It does not collect anything yet.**

The current version contains one program, `stillwatch-collector`, which can only
report its version. Any other use prints a short notice and exits with code 2.

## Build and test

You need Windows and stable Rust with the MSVC toolchain.

```powershell
cargo test --locked
cargo build --release --locked
.\target\release\stillwatch-collector.exe --version
```

## License

No license has been chosen yet.
