#![forbid(unsafe_code)]
//! The `inkfoldmail` binary (spec B4), with `inkfoldmail doctor` (spec B5.12, task card T44a): is the DNS of
//! one domain and one edge right?
//!
//! Three steps: `parse` makes `Options` of the arguments, `gather` asks DNS for the `Facts`, and `judge`
//! makes one `Line` for each check. Only `gather` asks anything. A fact that is missing is a value, so that
//! a check that was not made cannot look like one that passed.
//!
//! `inkfoldmail doctor --vault <dir>` looks at the vault's files instead (card T44d1, module `vault_files`),
//! and with `--web-name` at the DNS records of the web page (card T44c1, module `web`).
//!
//! `inkfoldmail init vault` makes the folders and databases of an empty vault (card T44e3, module
//! `init::vault`).

mod facts;
mod ids;
mod init;
mod options;
mod report;
mod sandbox;
mod vault_files;
mod web;

#[cfg(test)]
mod tests;

use facts::{RETRIES, TRY_TIME, gather, gather_web};
use inkfold_authcheck::{Clock, HickoryResolver, MonotonicClock, Resolver};
use options::{Command, Options, Web, parse};
use report::{exit_code, judge, write_report};
use std::error::Error;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};
use std::process::ExitCode;
use tokio::runtime::{Builder, Runtime};

fn main() -> ExitCode {
    let mut errors = std::io::stderr();
    let code = match parse(std::env::args_os().skip(1)) {
        Ok(Command::Doctor(options)) => {
            let result = product(options.resolver).and_then(|(runtime, resolver)| {
                runtime.block_on(async move {
                    let mut out = std::io::stdout().lock();
                    doctor(&options, &resolver, &MonotonicClock::new(), &mut out).await
                })
            });
            settle(result, &mut errors)
        }
        Ok(Command::Vault(vault, web)) => {
            let result =
                web_lines(web.as_ref(), product, &MonotonicClock::new()).and_then(|lines| {
                    let mut out = std::io::stdout().lock();
                    Ok(vault_files::doctor(&vault, lines, &mut out)?)
                });
            settle(result, &mut errors)
        }
        Ok(Command::InitVault(vault)) => settle(init::vault::run(&vault), &mut errors),
        Ok(Command::Init) => settle(
            init::records::run(
                std::path::Path::new("/etc/inkfoldmail"),
                std::path::Path::new("/var/lib/inkfoldmail"),
                &mut std::io::stdin().lock(),
                &mut std::io::stdout().lock(),
            )
            .map_err(Into::into),
            &mut errors,
        ),
        Err(wrong) => {
            complain(&wrong, &mut errors);
            2
        }
    };
    ExitCode::from(code)
}

/// The runtime and the resolver of the product. No test runs what they do: it would open a socket.
fn product(server: IpAddr) -> Result<(Runtime, HickoryResolver), Box<dyn Error>> {
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let server = SocketAddr::new(server, 53);
    let resolver = runtime.block_on(async { HickoryResolver::new(server, TRY_TIME, RETRIES) })?;
    Ok((runtime, resolver))
}

/// Without a web name nothing is asked, and no resolver is made.
fn web_lines<R: Resolver>(
    web: Option<&Web>,
    make: impl FnOnce(IpAddr) -> Result<(Runtime, R), Box<dyn Error>>,
    clock: &impl Clock,
) -> Result<[vault_files::Line; 2], Box<dyn Error>> {
    let Some(web) = web else {
        return Ok(web::not_checked());
    };
    let (runtime, resolver) = make(web.resolver)?;
    let facts = runtime.block_on(gather_web(web, &resolver, clock));
    Ok(web::judge(web, &facts))
}

/// The whole of `doctor`. The exit code comes only after the report was written.
async fn doctor<R: Resolver, C: Clock>(
    options: &Options,
    resolver: &R,
    clock: &C,
    out: &mut impl Write,
) -> Result<u8, Box<dyn Error>> {
    let facts = gather(options, resolver, clock).await?;
    let lines = judge(options, &facts);
    write_report(out, &options.domain, &lines)?;
    Ok(exit_code(&lines))
}

/// The exit code: 1 for an error, which gets a line of its own.
fn settle(result: Result<u8, Box<dyn Error>>, errors: &mut impl Write) -> u8 {
    result.unwrap_or_else(|error| {
        complain(error.as_ref(), errors);
        1
    })
}

/// When the line cannot be written either, the exit code still tells.
fn complain(error: &dyn Error, errors: &mut impl Write) {
    drop(writeln!(errors, "{error}"));
}
