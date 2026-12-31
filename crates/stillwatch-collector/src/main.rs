use std::{env, process::ExitCode};

fn main() -> ExitCode {
    // `args_os` accepts arguments that are not valid Unicode.
    let mut args = env::args_os().skip(1);

    if args.next().is_some_and(|arg| arg == "--version") && args.next().is_none() {
        println!("stillwatch-collector {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }

    // Arguments are untrusted, so the message never repeats them.
    eprintln!("Stillwatch is not collecting inventory yet. Only --version is supported.");
    ExitCode::from(2)
}
