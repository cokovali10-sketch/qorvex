//! Command-line wrapper around the Qorvex sandbox.
//!
//! Usage: `qorvex-sandbox <command> [args...]`
//!
//! stdin is forwarded to the child process. The result is printed as JSON on
//! stdout. Exit codes: child exit code, 124 on timeout, 125 on sandbox error.

use qorvex_sandbox::{execute, SandboxConfig};
use std::io::Read;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let Some((cmd, rest)) = args.split_first() else {
        eprintln!("usage: qorvex-sandbox <command> [args...]");
        std::process::exit(2);
    };

    let mut stdin = Vec::new();
    let _ = std::io::stdin().read_to_end(&mut stdin);

    let mut config = SandboxConfig::default();
    if let Ok(value) = std::env::var("QORVEX_SANDBOX_TIMEOUT_SECS") {
        if let Ok(seconds) = value.parse::<u64>() {
            config.timeout_secs = seconds.max(1);
        }
    }

    match execute(cmd, rest, &stdin, &config) {
        Ok(result) => {
            match serde_json::to_string_pretty(&result) {
                Ok(json) => println!("{}", json),
                Err(error) => eprintln!("failed to encode result: {}", error),
            }
            if result.timed_out {
                std::process::exit(124);
            }
            std::process::exit(result.exit_code.clamp(0, 255));
        }
        Err(error) => {
            eprintln!("sandbox error: {}", error);
            std::process::exit(125);
        }
    }
}
