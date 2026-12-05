//! The released encryption path: how a secret key and a salt are drawn, the key pair, the byte
//! packing and the plaintext hash, and the commands that write their files.
//!
//! This crate has no dependency on the independent reference arithmetic. The comparison with the
//! committed test vectors reads the vectors file, never reference code.

pub mod commands;
pub mod encryption;
pub mod manifest;
pub mod output;
pub mod record;
pub mod source;
