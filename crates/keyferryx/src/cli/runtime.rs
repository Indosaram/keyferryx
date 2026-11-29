//! Local runtime commands: the daemon and the bounded presence helper.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use super::{Error, HelperArgs};

/// Seam used to keep the daemon runtime testable from library callers.
pub trait DaemonRuntime: Send + Sync {
    /// Runs the broker until a shutdown signal arrives.
    ///
    /// # Errors
    /// Returns startup or shutdown failures.
    fn run(&self, home: Option<PathBuf>) -> Result<(), Error>;
}

/// Uses the real daemon implementation from this crate.
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeDaemon;

impl DaemonRuntime for NativeDaemon {
    fn run(&self, home: Option<PathBuf>) -> Result<(), Error> {
        let home = home.or_else(super::home().ok()).ok_or_else(|| {
            Error::Usage("provide --home or KEYFERRYX_HOME for daemon".into())
        })?;
        match crate::daemon::main(home) {
            ExitCode::SUCCESS => Ok(()),
            code => Err(Error::Broker(format!(
                "daemon exited with {}",
                u8::from(code)
            ))),
        }
    }
}

/// Runs the daemon's blocking runtime entry point.
pub fn daemon(home: Option<PathBuf>) -> Result<(), Error> {
    NativeDaemon.run(home)
}

/// Runs the one-decision presence helper with the binary's exact protocol.
pub fn presence_helper(args: &HelperArgs) -> ExitCode {
    let reason = OsString::from(&args.reason);
    let timeout = OsString::from(&args.timeout);
    let arguments = [
        OsStr::new("--reason"),
        reason.as_os_str(),
        OsStr::new("--timeout"),
        timeout.as_os_str(),
    ];
    crate::presence_helper::run(&arguments)
}
