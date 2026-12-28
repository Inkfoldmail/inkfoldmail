pub fn seed() -> u32 { use opaque_ke::rand::{rngs::OsRng, RngCore}; OsRng.next_u32() }
