mod daemon;

use keyferryx_core::presence::{encode_helper_result, OsPresence, Presence, PresenceError};
use std::env;
use std::io::Write;
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

fn main() -> ExitCode {
    let args: Vec<String> = env::args().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--version" => {
            println!("keyferryx {}", env!("CARGO_PKG_VERSION"));
            ExitCode::SUCCESS
        }
        [command, rest @ ..] if command == "presence-helper" => presence_helper(rest),
        [command, rest @ ..] if command == "daemon" => daemon_command(rest),
        _ => {
            eprintln!(
                "usage: keyferryx --version | daemon [--home <path>] | presence-helper --reason <text> --timeout <secs>"
            );
            ExitCode::from(2)
        }
    }
}

fn daemon_command(args: &[String]) -> ExitCode {
    let home = match parse_home(args) {
        Ok(home) => home,
        Err(error) => {
            eprintln!("daemon arguments: {error}");
            return ExitCode::from(2);
        }
    };
    daemon::main(home)
}

fn parse_home(args: &[String]) -> Result<PathBuf, String> {
    let mut args = args.iter();
    let mut home = None;
    while let Some(flag) = args.next() {
        let value = args
            .next()
            .ok_or_else(|| format!("missing value for {flag}"))?;
        match flag.as_str() {
            "--home" if home.is_none() => home = Some(PathBuf::from(value)),
            _ => return Err(format!("unknown or duplicate option {flag}")),
        }
    }
    home.or_else(|| {
        std::env::var_os("HOME")
            .map(PathBuf::from)
            .map(|path| path.join(".local/share/keyferryx").join("home"))
    })
    .ok_or_else(|| "provide --home <path>".to_owned())
}

fn presence_helper(args: &[String]) -> ExitCode {
    let result = match helper_arguments(args) {
        Ok((reason, timeout)) => match env::var("KEYFERRYX_PRESENCE_NONCE") {
            Ok(nonce) if !nonce.is_empty() => OsPresence.confirm(reason, timeout),
            Ok(_) | Err(_) => Err(PresenceError::Failed("missing helper nonce".into())),
        },
        Err(error) => Err(error),
    };
    let nonce = env::var("KEYFERRYX_PRESENCE_NONCE").unwrap_or_default();
    match encode_helper_result(&nonce, result) {
        Ok((line, exit)) => match std::io::stdout().lock().write_all(line.as_bytes()) {
            Ok(()) => ExitCode::from(exit),
            Err(error) => {
                eprintln!("presence helper output failed: {error}");
                ExitCode::from(4)
            }
        },
        Err(error) => {
            eprintln!("presence helper encoding failed: {error}");
            ExitCode::from(4)
        }
    }
}

fn helper_arguments(args: &[String]) -> Result<(&str, Duration), PresenceError> {
    let mut reason = None;
    let mut timeout = None;
    let mut arguments = args.iter();
    while let Some(flag) = arguments.next() {
        let value = arguments
            .next()
            .ok_or_else(|| PresenceError::Failed("missing option value".into()))?;
        match flag.as_str() {
            "--reason" if reason.is_none() => reason = Some(value.as_str()),
            "--timeout" if timeout.is_none() => {
                let seconds = value
                    .parse::<f64>()
                    .map_err(|error| PresenceError::Failed(error.to_string()))?;
                timeout = Some(
                    Duration::try_from_secs_f64(seconds)
                        .map_err(|error| PresenceError::Failed(error.to_string()))?,
                );
            }
            _ => {
                return Err(PresenceError::Failed(
                    "unknown or duplicate helper option".into(),
                ))
            }
        }
    }
    match (reason, timeout) {
        (Some(reason), Some(timeout)) if !reason.trim().is_empty() => Ok((reason, timeout)),
        _ => Err(PresenceError::Failed(
            "reason and timeout are required".into(),
        )),
    }
}
