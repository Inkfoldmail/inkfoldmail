#![forbid(unsafe_code)]
//! The `vault-auth` binary (spec B4; `scr/064-vault-auth-socket.md`). The socket, the serving loop and all its answers
//! are built (card T22d3, part one), and nothing starts them yet: the process refuses to run until it can verify a
//! signed configuration (INV-8) and has its login secret. **Not reviewed by a cryptographer** (spec B6.9).

use std::process::ExitCode;

#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod answers;
#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod guesses;
#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod listen;
mod sandbox;
#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod seldom;
#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod service;
#[cfg_attr(not(test), expect(dead_code, reason = "part two starts the service"))]
mod socket;

fn main() -> ExitCode {
    eprintln!("vault-auth: refusing to start: this version cannot read a signed configuration");
    ExitCode::FAILURE
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_program_does_not_start() {
        assert_eq!(main(), ExitCode::FAILURE);
    }
}
