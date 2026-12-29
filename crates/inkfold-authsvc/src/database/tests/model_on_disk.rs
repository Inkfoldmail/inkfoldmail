//! The model of T22b3 again, over a real file: some hundred thousand transactions. **`synchronous` is off
//! here,** which changes no answer. What is on the disk after a commit is the matter of the crash test.

use inkfold_wire::{AccountId, DeviceId};
use zeroize::Zeroizing;

use crate::tokens::*;

const SYNCHRONOUS: &str = "OFF";

#[allow(dead_code, reason = "the other list uses the rest")]
#[path = "fixture.rs"]
mod fixture;
#[allow(dead_code, reason = "the other list uses the rest")]
#[path = "../../tokens/tests/fixture.rs"]
mod memory;
#[path = "../../tokens/tests/model.rs"]
mod model;
