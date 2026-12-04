//! The fixed test inputs. They are for tests only: anyone can read these secrets, and no key
//! made from them protects anything. They live here and in no part of the released program.

/// The recipient's secret scalar (below the subgroup order).
pub const RECIPIENT_SECRET: &str =
    "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcde";
/// The sender's ephemeral scalar (below the subgroup order).
pub const EPHEMERAL_SCALAR: &str =
    "0a1b2c3d4e5f60718293a4b5c6d7e8f90a1b2c3d4e5f60718293a4b5c6d7e8f";
/// The salt (below the modulus).
pub const SALT: &str = "1f2e3d4c5b6a79880f1e2d3c4b5a69788796a5b4c3d2e1f00f1e2d3c4b5a6978";
/// The source bytes: 16 bytes, the last of them zero.
pub const SOURCE: &[u8] = b"verifiable data\0";
