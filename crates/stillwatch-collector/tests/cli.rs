use std::process::Command;

#[test]
fn only_a_lone_version_flag_succeeds() {
    let version = concat!("stillwatch-collector ", env!("CARGO_PKG_VERSION"), "\n");
    let refusal = "Stillwatch is not collecting inventory yet. Only --version is supported.\n";
    let cases: [(&[&str], i32, &str, &str); 4] = [
        (&["--version"], 0, version, ""),
        (&[], 2, "", refusal),
        (&["unknown"], 2, "", refusal),
        (&["--version", "extra"], 2, "", refusal),
    ];

    for (args, code, stdout, stderr) in cases {
        let output = Command::new(env!("CARGO_BIN_EXE_stillwatch-collector"))
            .args(args)
            .output()
            .expect("run stillwatch-collector");

        assert_eq!(output.status.code(), Some(code), "exit code for {args:?}");
        assert_eq!(output.stdout, stdout.as_bytes(), "stdout for {args:?}");
        assert_eq!(output.stderr, stderr.as_bytes(), "stderr for {args:?}");
    }
}
