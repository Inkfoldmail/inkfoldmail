//! The tests that SCR-045 lists. A comment gives the number in its list.

use ed25519_dalek::{Signature, Signer, SigningKey, Verifier};
use inkfold_wire::Budget;
use sha2::{Digest, Sha256};

use super::Refusal::{self, *};
use super::{
    Accepted, Checked, Error, Freshness, Limits, ReplayCache, Request, Standing, base64url, check,
    decode, same_url, thumbprint, verifies,
};

mod cache;
mod fixture;
mod memory;
mod proof;
mod properties;
mod published;
mod without_token;
