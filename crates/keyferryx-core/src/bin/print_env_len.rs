//! Compiled non-interpreter fixture for exec integration tests.
//!
//! Mode is the first argument: `len`, `raw`, `b64`, `env` or `exit7`.

use base64::engine::general_purpose::STANDARD;
use base64::Engine as _;

fn main() {
    let mode = std::env::args().nth(1).unwrap_or_else(|| "len".to_owned());
    let secret = std::env::var("KEYFERRYX_SECRET").unwrap_or_default();
    match mode.as_str() {
        "len" => println!("{}", secret.len()),
        "raw" => println!("{secret}"),
        "b64" => println!("{}", STANDARD.encode(secret.as_bytes())),
        "env" => {
            let mut names: Vec<String> = std::env::vars().map(|(key, _)| key).collect();
            names.sort_unstable();
            println!("{}", names.join(","));
        }
        "exit7" => std::process::exit(7),
        _ => std::process::exit(2),
    }
}
