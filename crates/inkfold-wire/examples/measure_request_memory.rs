#![forbid(unsafe_code)]
//! A measurement for SCR-092, not a product and not to be merged: the memory that one parsed request takes.
//!
//! `write <shape> <file>` makes a body; `measure <shape> <file>` reads it in a process of its own.

use std::collections::BTreeMap;
use std::error::Error;
use std::fs::File;
use std::io::Read;

use inkfold_wire::{Arguments, Budget, Request, read};
use serde_json::{Map, Value};

const LIMITS: Budget = Budget {
    bytes: 1_048_576,
    items: 65_536,
    depth: 16,
};

/// The length and the items that SCR-092 names for a shape.
fn expected(shape: &str) -> Result<(usize, usize), Box<dyn Error>> {
    Ok(match shape {
        "control" => (256_051, 64_007),
        "list" => (382_282, 65_528),
        "members" => (414_028, 65_527),
        _ => return Err("the shape is control, list or members".into()),
    })
}

fn body(shape: &str) -> String {
    let chain = |levels| format!("{}\"b\"{}", r#"{"a":"#.repeat(levels), "}".repeat(levels));
    let quota = |arguments: String| {
        format!(
            r#"{{"using":["urn:ietf:params:jmap:core"],"methodCalls":[["Quota/get",{{{arguments}}},"c0"]]}}"#
        )
    };
    match shape {
        "control" => format!(
            r#"{{"using":[],"methodCalls":[["A/a",{{"list":[{}]}},"a"]]}}"#,
            vec![r#"{"a":1}"#; 32_000].join(",")
        ),
        "list" => quota(format!(r#""x":[{}]"#, vec![chain(11); 5_460].join(","))),
        _ => {
            let members: Vec<_> = (0..5_040)
                .map(|n| format!(r#""{n:x}":{}"#, chain(12)))
                .collect();
            quota(members.join(","))
        }
    }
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
    let (length, items) = expected(shape)?;
    let bytes = std::fs::read(path)?;
    if bytes.len() != length {
        return Err(format!("{} bytes, not {length}", bytes.len()).into());
    }
    let mut budget = LIMITS;

    // Twice: the first look brings in the pages of the code that looks.
    let _ = (exact(), memory());
    let e0 = exact();
    let [p0, r0] = memory();

    let request: Request = read(&bytes, &mut budget)?;
    let [p1, r1] = memory();
    let e1 = exact();

    let charged = LIMITS.items - budget.items;
    if charged != items {
        return Err(format!("{charged} items, not {items}").into());
    }

    // No type of a method takes these members, so this is the widest type that does: all is built again.
    let mut calls = request.method_calls;
    let arguments: Arguments = calls.pop().ok_or("no call")?.1;
    let again: BTreeMap<String, Value> = arguments.into_type()?;
    let [p2, _] = memory();

    drop((again, calls, request.using, bytes));
    let [_, r3] = memory();
    let e3 = exact();

    let [page] = figures("/proc/self/smaps", ["KernelPageSize"]);
    let system = if p0 == 0 { "not Linux" } else { "Linux" };
    let counts = if p0 <= r0 { "yes" } else { "NO" };
    println!(
        "MEASURE shape={shape} system={system} arch={} counts={counts} length={length} items={charged} \
         page={page} P0={p0} R0={r0} P1={p1} R1={r1} P2={p2} R3={r3} exact0={e0} exact1={e1} exact3={e3} \
         P1-R0={} P2-R0={} R3-R0={} read_per_item={:.3} into_type_per_item={:.3} \
         key={} value={} map={}",
        std::env::consts::ARCH,
        p1 - r0,
        p2 - r0,
        r3 - r0,
        per_item(p1 - r0, length, items)?,
        per_item(p2 - r0, length, items)?,
        size_of::<String>(),
        size_of::<Value>(),
        size_of::<Map<String, Value>>(),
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
        ["write", shape, path] => {
            expected(shape)?;
            let body = body(shape);
            // The two chains need all 16 levels.
            let mut budget = Budget {
                depth: 15,
                ..LIMITS
            };
            let shallow = read::<Request>(body.as_bytes(), &mut budget).err();
            if shape != "control" && shallow != Some(inkfold_wire::Error::DepthSpent) {
                return Err("the depth is not 16".into());
            }
            Ok(std::fs::write(path, body)?)
        }
        ["measure", shape, path] => measure(shape, path),
        _ => Err("write|measure <shape> <file>".into()),
    }
}
