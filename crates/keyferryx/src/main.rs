//! Binary entry point. All command dispatch lives in the library crate.

use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--version" => {
            println!("keyferryx {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [command, rest @ ..] if command == "presence-helper" => {
            let reason = OsString::from("--reason");
            let timeout = OsString::from("--timeout");
            let mut helper_args = vec![reason, timeout];
            let mut iter = rest.iter();
            while let Some(flag) = iter.next() {
                if flag == "--reason" || flag == "--timeout" {
                    helper_args.push(flag.clone());
                    if let Some(value) = iter.next() {
                        helper_args.push(value.clone());
                    }
                }
            }
            let helper_args: Vec<&std::ffi::OsStr> = helper_args
                .iter()
                .map(OsString::as_os_str)
                .collect();
            return keyferryx::presence_helper::run(&helper_args);
        }
        _ => {}
    }
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(error) => {
            eprintln!("keyferryx runtime failed: {error}");
            return ExitCode::from(4);
        }
    };
    runtime.block_on(keyferryx::cli::run(&args, &keyferryx::cli::SocketTransport))
}
