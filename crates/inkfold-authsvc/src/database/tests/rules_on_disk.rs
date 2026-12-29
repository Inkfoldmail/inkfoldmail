//! The test list of T22b3 again, over a real file with the settings of the product.

use inkfold_wire::{AccountId, DeviceId};

use crate::tokens::*;

const SYNCHRONOUS: &str = "FULL";

#[allow(dead_code, reason = "the other list uses the rest")]
#[path = "fixture.rs"]
mod fixture;
#[path = "../../tokens/tests/histories.rs"]
mod histories;
#[allow(dead_code, reason = "the other list uses the rest")]
#[path = "../../tokens/tests/fixture.rs"]
mod memory;
#[path = "../../tokens/tests/rules.rs"]
mod rules;
