//! Randomness from the operating system.

use crate::error::{Error, Result};

pub(crate) fn random_array<const N: usize>() -> Result<[u8; N]> {
    let mut out = [0u8; N];
    getrandom::fill(&mut out).map_err(|_| Error::random())?;
    Ok(out)
}
