#![forbid(unsafe_code)]
//! A measurement for card T19b1, deliverable 8 (SCR-092, "Owed later"), not a product and not to be merged: the
//! memory that `into_type` takes with the real types of the methods, in the way of SCR-092, "The measurement".
//!
//! `write <shape> <file>` makes a body; `measure <shape> <file>` reads it in a process of its own.

use std::error::Error;
use std::fs::File;
use std::io::Read;

use inkfold_wire::{Arguments, Budget, EmailSet, MailboxSet, Request, read};

const LIMITS: Budget = Budget {
    bytes: 1_048_576,
    items: 65_536,
    depth: 16,
};

/// The `/set` of a shape.
fn method(shape: &str) -> Result<&'static str, Box<dyn Error>> {
    Ok(match shape {
        "email-mailbox-keys" | "email-256-patches" => "EncryptedEmail/set",
        "mailbox-creates" => "Mailbox/set",
        _ => {
            return Err(
                "the shape is email-mailbox-keys, email-256-patches or mailbox-creates".into(),
            );
        }
    })
}

/// The number of an id, as `inkfold-wire` writes it.
fn number(mut n: u32) -> String {
    let mut text = String::new();
    loop {
        text.insert(
            0,
            char::from(b"0123456789ABCDEFGHIJKLMNOPQRSTUV"[(n % 32) as usize]),
        );
        n /= 32;
        if n == 0 {
            return text;
        }
    }
}

/// Entries until the next one would pass what a body and its items may be.
fn filled(most_bytes: usize, most: u32, entry: impl Fn(u32) -> String) -> String {
    let mut all = String::new();
    for n in 1..=most {
        let next = entry(n);
        if all.len() + next.len() + 1 > most_bytes {
            break;
        }
        if !all.is_empty() {
            all.push(',');
        }
        all.push_str(&next);
    }
    all
}

fn body(shape: &str) -> Result<String, Box<dyn Error>> {
    let method = method(shape)?;
    let account = "00010203-0405-0607-0809-0a0b0c0d0e0f";
    let room = 1_048_000;
    let keys = |count| {
        filled(room, count, |n| {
            format!(r#""mailboxIds/m{}":null"#, number(n))
        })
    };
    let arguments = match shape {
        // One patch with as many keys as the body holds.
        "email-mailbox-keys" => format!(r#""update":{{"e1":{{{}}}}}"#, keys(65_400)),
        // The most entries of a call, each with as many keys as is left for it.
        "email-256-patches" => {
            let patch = keys(180);
            let patches = filled(room, 256, |n| format!(r#""e{}":{{{patch}}}"#, number(n)));
            format!(r#""update":{{{patches}}}"#)
        }
        _ => {
            let name = "A".repeat(1_366);
            let creates = filled(room, 256, |n| {
                format!(
                    r#""{n:0>255}":{{"role":"archive","encName":"{name}","parentId":"m7VVVVVVVVVVV","sort":2147483647}}"#
                )
            });
            format!(r#""create":{{{creates}}}"#)
        }
    };
    Ok(format!(
        r#"{{"using":["urn:x-inkfoldmail:crypto"],"methodCalls":[["{method}",{{"accountId":"{account}",{arguments}}},"c0"]]}}"#
    ))
}

/// The figures of a file in `/proc/self` in bytes, 0 where it cannot be read. It uses the stack only, so
/// that looking takes nothing from the allocator.
fn figures<const N: usize>(path: &str, names: [&str; N]) -> [i64; N] {
    let (mut text, mut end) = ([0; 16_384], 0);
    if let Ok(mut file) = File::open(path) {
        while let Ok(count @ 1..) = file.read(&mut text[end..]) {
            end += count;
        }
    }
    let text = std::str::from_utf8(&text[..end]).unwrap_or_default();
    names.map(|name| {
        text.lines()
            .find_map(|line| line.strip_prefix(name)?.strip_prefix(':'))
            .and_then(|rest| rest.trim().strip_suffix(" kB")?.parse::<i64>().ok())
            .map_or(0, |kilobytes| kilobytes * 1_024)
    })
}

/// Peak and resident memory.
fn memory() -> [i64; 2] {
    figures("/proc/self/status", ["VmHWM", "VmRSS"])
}

/// Resident memory by the page tables: the counters behind `status` can lag by some pages.
fn exact() -> i64 {
    figures("/proc/self/smaps_rollup", ["Rss"])[0]
}

fn measure(shape: &str, path: &str) -> Result<(), Box<dyn Error>> {
    let method = method(shape)?;
    let bytes = std::fs::read(path)?;
    let length = bytes.len();
    let mut budget = LIMITS;

    // Twice: the first look brings in the pages of the code that looks.
    let _ = (exact(), memory());
    let [p0, r0] = memory();

    let request: Request = read(&bytes, &mut budget)?;
    let [p1, _] = memory();
    let items = LIMITS.items - budget.items;

    let mut calls = request.method_calls;
    let arguments: Arguments = calls.pop().ok_or("no call")?.1;
    // As in the handler: the arguments are turned into the type of the method, and both are held.
    let typed: (Option<MailboxSet>, Option<EmailSet>) = if method == "Mailbox/set" {
        (Some(arguments.into_type()?), None)
    } else {
        (None, Some(arguments.into_type()?))
    };
    let [p2, _] = memory();

    drop((typed, calls, request.using, bytes));
    let [_, r3] = memory();

    let counts = if p0 <= r0 { "yes" } else { "NO" };
    println!(
        "MEASURE shape={shape} arch={} env={} counts={counts} length={length} items={items} P0={p0} R0={r0} \
         P1-R0={} P2-R0={} R3-R0={} read_per_item={:.3} into_type_per_item={:.3}",
        std::env::consts::ARCH,
        if cfg!(target_env = "musl") {
            "musl"
        } else {
            "gnu"
        },
        p1 - r0,
        p2 - r0,
        r3 - r0,
        per_item(p1 - r0, length, items)?,
        per_item(p2 - r0, length, items)?,
    );
    Ok(())
}

/// (peak - length) / items, the peak being what came on top of the resident memory before the read.
fn per_item(peak: i64, length: usize, items: usize) -> Result<f64, Box<dyn Error>> {
    let over = i32::try_from(peak - i64::try_from(length)?)?;
    Ok(f64::from(over) / f64::from(u32::try_from(items)?))
}

fn main() -> Result<(), Box<dyn Error>> {
    let given: Vec<String> = std::env::args().skip(1).collect();
    let given: Vec<&str> = given.iter().map(String::as_str).collect();
    match given[..] {
        ["write", shape, path] => Ok(std::fs::write(path, body(shape)?)?),
        ["measure", shape, path] => measure(shape, path),
        _ => Err("write|measure <shape> <file>".into()),
    }
}
