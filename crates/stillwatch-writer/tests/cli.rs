use std::process::Command;

/// Only Windows can start the service, so this never gets as far as the token or
/// the database.
#[test]
fn refuses_to_run_outside_the_service_manager() {
    let cases: [&[&str]; 3] = [&[], &["--version"], &["StillwatchWriter", "extra"]];
    for args in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_stillwatch-writer"))
            .args(args)
            .output()
            .expect("run stillwatch-writer");

        assert_eq!(output.status.code(), Some(2), "exit code for {args:?}");
        assert_eq!(output.stdout, b"", "stdout for {args:?}");
        assert_eq!(
            output.stderr,
            b"Stillwatch writer must be started by Windows Service Control Manager.\n",
            "stderr for {args:?}"
        );
    }
}
