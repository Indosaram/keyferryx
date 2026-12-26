//! Answers a broker's polkit prompt in the owner's terminal, for a machine without a desktop.

use std::io::{IsTerminal as _, Read as _};
use std::process::{Child, Command, Stdio};

use nix::sys::termios::{tcgetattr, tcsetattr, SetArg, Termios};

/// A `pkttyagent` that asks for the login password in this terminal while the broker waits for
/// presence. polkit checks the password; neither the caller nor the broker sees it.
///
/// A desktop's own polkit agent keeps precedence. Dropping this ends the agent.
#[derive(Debug)]
pub struct TerminalPrompt {
    agent: Child,
    terminal: Option<Termios>,
}

impl TerminalPrompt {
    /// Serves prompts raised for the broker process `pid`. Returns `None` when there is no terminal
    /// or no `pkttyagent`; the broker then reports presence as unavailable.
    ///
    /// Blocks until the agent is registered, so the owner request must follow this call.
    #[must_use]
    pub fn for_broker(pid: u32) -> Option<Self> {
        if !std::io::stdin().is_terminal() || !std::io::stderr().is_terminal() {
            return None;
        }
        let terminal = tcgetattr(std::io::stdin()).ok();
        // pkttyagent talks to /dev/tty, so its stdout is free to report the registration.
        let mut agent = Command::new("pkttyagent")
            .args(["--process", &pid.to_string(), "--fallback"])
            .args(["--notify-fd", "1"])
            .stdin(Stdio::inherit())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .ok()?;
        // The agent closes the descriptor once it is registered, or by exiting.
        if let Some(mut registered) = agent.stdout.take() {
            let _ = registered.read_to_end(&mut Vec::new());
        }
        Some(Self { agent, terminal })
    }
}

impl Drop for TerminalPrompt {
    fn drop(&mut self) {
        let _ = self.agent.kill();
        let _ = self.agent.wait();
        // An agent stopped during a password entry leaves echo off.
        if let Some(terminal) = &self.terminal {
            let _ = tcsetattr(std::io::stdin(), SetArg::TCSANOW, terminal);
        }
    }
}
