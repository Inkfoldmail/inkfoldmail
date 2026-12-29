#![forbid(unsafe_code)]
//! The `inkfoldmail` binary (spec B4), with `inkfoldmail doctor` (spec B5.12, task card T44a): is the DNS of
//! one domain and one edge right?
//!
//! Three steps: `parse` makes `Options` of the arguments, `gather` asks DNS for the `Facts`, and `judge`
//! makes one `Line` for each check. Only `gather` asks anything. A fact that is missing is a value, so that
//! a check that was not made cannot look like one that passed.

mod facts;
mod options;
mod report;
mod sandbox;

#[cfg(test)]
mod tests;

use facts::{RETRIES, TRY_TIME, gather};
use inkfold_authcheck::{HickoryResolver, MonotonicClock};
use options::{Command, Options, parse};
use report::{exit_code, judge, write_report};
use std::error::Error;
use std::fmt::Display;
use std::io::Write;
use std::net::SocketAddr;
use std::process::ExitCode;

fn main() -> ExitCode {
    match parse(std::env::args_os().skip(1)) {
        Ok(Command::Doctor(options)) => match doctor(&options) {
            Ok(code) => ExitCode::from(code),
            Err(error) => complain(&error, 1),
        },
        Ok(Command::Init) => complain(&"inkfoldmail: init is not built yet", 1),
        Err(wrong) => complain(&wrong, 2),
    }
}

/// One line on standard error. When that cannot be written either, the exit code still tells.
fn complain(message: &dyn Display, code: u8) -> ExitCode {
    drop(writeln!(std::io::stderr(), "{message}"));
    ExitCode::from(code)
}

fn doctor(options: &Options) -> Result<u8, Box<dyn Error>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    let facts = runtime.block_on(async {
        let server = SocketAddr::new(options.resolver, 53);
        let resolver = HickoryResolver::new(server, TRY_TIME, RETRIES)?;
        let facts = gather(options, &resolver, &MonotonicClock::new()).await?;
        Ok::<_, Box<dyn Error>>(facts)
    })?;
    let lines = judge(options, &facts);
    write_report(&mut std::io::stdout().lock(), &options.domain, &lines)?;
    Ok(exit_code(&lines))
}
