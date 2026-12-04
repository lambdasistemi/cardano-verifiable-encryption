//! The width-three Poseidon permutation over the BLS12-381 scalar field and the sponge that
//! absorbs a frame of field words (`Poseidon.lean`): four full rounds, 57 partial rounds, four
//! full rounds, exponent five.

use super::field::{modulus, Field, U256};
use super::poseidon_constants::{MATRIX, ROUND_CONSTANTS};
use std::sync::OnceLock;

/// Three field words, in lane order.
pub type State = [Field; 3];

/// Why a frame cannot be absorbed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SpongeError {
    /// A word at this index is at or above the modulus.
    WordAtOrAboveModulus { index: usize },
    /// The frame does not fill a whole number of pairs.
    OddLength { length: usize },
}

fn word(hex: &str) -> U256 {
    U256::from_hex(hex).expect("a constant is hexadecimal")
}

/// One triple of round constants for each of the 65 rounds, in lane order.
pub fn round_constants() -> Vec<[U256; 3]> {
    ROUND_CONSTANTS.iter().map(|row| row.map(word)).collect()
}

/// The mixing matrix, one row after the other; the state is multiplied as a column.
pub fn matrix() -> [[U256; 3]; 3] {
    MATRIX.map(|row| row.map(word))
}

fn field(hex: &str) -> Field {
    Field::from_canonical(&word(hex)).expect("a constant is below the modulus")
}

struct Parameters {
    rounds: Vec<[Field; 3]>,
    matrix: [[Field; 3]; 3],
}

fn parameters() -> &'static Parameters {
    static VALUE: OnceLock<Parameters> = OnceLock::new();
    VALUE.get_or_init(|| Parameters {
        rounds: ROUND_CONSTANTS.iter().map(|row| row.map(field)).collect(),
        matrix: MATRIX.map(|row| row.map(field)),
    })
}

fn fifth_power(x: &Field) -> Field {
    let square = x.mul(x);
    square.mul(&square).mul(x)
}

fn dot(row: &[Field; 3], column: &[Field; 3]) -> Field {
    row[0]
        .mul(&column[0])
        .add(&row[1].mul(&column[1]))
        .add(&row[2].mul(&column[2]))
}

pub fn permute(input: State) -> State {
    let parameters = parameters();
    let mut state = input;
    for (i, constants) in parameters.rounds.iter().enumerate() {
        let full = !(4..61).contains(&i);
        let added = [
            state[0].add(&constants[0]),
            state[1].add(&constants[1]),
            state[2].add(&constants[2]),
        ];
        let powered = [
            fifth_power(&added[0]),
            if full {
                fifth_power(&added[1])
            } else {
                added[1]
            },
            if full {
                fifth_power(&added[2])
            } else {
                added[2]
            },
        ];
        state = [
            dot(&parameters.matrix[0], &powered),
            dot(&parameters.matrix[1], &powered),
            dot(&parameters.matrix[2], &powered),
        ];
    }
    state
}

/// Absorb successive pairs into lanes zero and one from the state `(0, 0, 0)` and return lane zero.
/// A word at or above the modulus is refused before addition; the pairs are read in order.
pub fn sponge(frame: &[U256]) -> Result<Field, SpongeError> {
    let mut state: State = [Field::zero(); 3];
    let mut chunks = frame.chunks_exact(2);
    let mut index = 0;
    for pair in chunks.by_ref() {
        for (offset, value) in pair.iter().enumerate() {
            if *value >= modulus() {
                return Err(SpongeError::WordAtOrAboveModulus {
                    index: index + offset,
                });
            }
        }
        let a = Field::from_canonical(&pair[0]).expect("checked above");
        let b = Field::from_canonical(&pair[1]).expect("checked above");
        state = permute([state[0].add(&a), state[1].add(&b), state[2]]);
        index += 2;
    }
    if chunks.remainder().is_empty() {
        Ok(state[0])
    } else {
        Err(SpongeError::OddLength {
            length: frame.len(),
        })
    }
}
