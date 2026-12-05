//! Where fresh bytes come from.

use std::fmt;
use std::io::Read;

/// The operating system's random source.
const RANDOM_DEVICE: &str = "/dev/urandom";

/// The operating system could not give a fresh value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RandomnessError(pub String);

impl fmt::Display for RandomnessError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// Fills 32 bytes with fresh random bytes.
pub type Source<'a> = &'a mut dyn FnMut(&mut [u8; 32]) -> Result<(), RandomnessError>;

/// Fresh bytes from the operating system.
pub fn operating_system(bytes: &mut [u8; 32]) -> Result<(), RandomnessError> {
    let mut device = std::fs::File::open(RANDOM_DEVICE)
        .map_err(|error| RandomnessError(format!("cannot open {RANDOM_DEVICE}: {error}")))?;
    device
        .read_exact(bytes)
        .map_err(|error| RandomnessError(format!("cannot read {RANDOM_DEVICE}: {error}")))
}
