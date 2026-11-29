//! Binary entry point. All command dispatch lives in the library crate.

use keyferryx::cli::{self, SocketTransport};
use std::env;
use std::ffi::OsString;
use std::process::ExitCode;

fn main() -> ExitCode {
    let args: Vec<OsString> = env::args_os().skip(1).collect();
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
    runtime.block_on(cli::run(&args, &SocketTransport))
}
