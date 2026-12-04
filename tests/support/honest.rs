//! The honest example and its inputs, built from the fixed test inputs.

use super::inputs;
use super::numbers::hex;
use verifiable_encryption::reference::encryption::{encrypt, Encryption};
use verifiable_encryption::reference::field::U256;
use verifiable_encryption::reference::jubjub::{generator, multiply, Point};

pub struct Keys {
    pub secret: U256,
    pub public: Point,
}

pub fn recipient() -> Keys {
    let secret = hex(inputs::RECIPIENT_SECRET);
    let public = multiply(&secret, &generator());
    Keys { secret, public }
}

pub fn ephemeral_scalar() -> U256 {
    hex(inputs::EPHEMERAL_SCALAR)
}

pub fn salt() -> U256 {
    hex(inputs::SALT)
}

/// Encrypt `bytes` to the recipient with the fixed salt and ephemeral scalar.
pub fn encrypt_to_recipient(bytes: &[u8]) -> Encryption {
    encrypt(&recipient().public, &ephemeral_scalar(), &salt(), bytes)
        .expect("the fixed inputs are valid")
}

pub fn honest() -> Encryption {
    encrypt_to_recipient(inputs::SOURCE)
}
