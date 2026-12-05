//// A Groth16 proof over BLS12-381, checked with the pairing builtins of Plutus V3.

use aiken/builtin.{
  bls12_381_final_verify, bls12_381_g1_add, bls12_381_g1_scalar_mul,
  bls12_381_g1_uncompress, bls12_381_g2_uncompress, bls12_381_miller_loop,
  bls12_381_mul_miller_loop_result, bytearray_to_integer, integer_to_bytearray,
  length_of_bytearray,
}
use aiken/collection/list
use aiken/primitive/bytearray

/// The order of the scalar field of BLS12-381: a public input is a number below it.
pub const scalar_modulus: Int =
  52435875175126190479447740508185965837690552500527637822603658699938581184513

/// The verification key as compressed points: `alpha` in G1; `beta`, `gamma` and `delta` in G2;
/// and in `input_points` the constant term followed by one G1 point for each public input.
pub type VerificationKey {
  alpha: ByteArray,
  beta: ByteArray,
  gamma: ByteArray,
  delta: ByteArray,
  input_points: List<ByteArray>,
}

/// A proof as compressed points: `a` and `c` in G1, `b` in G2.
pub type Proof {
  a: ByteArray,
  b: ByteArray,
  c: ByteArray,
}

/// Whether the proof verifies for these public inputs, given as 32-byte big-endian words.
///
/// Every word is read first, and the check ends there unless each is 32 bytes and below the
/// modulus: the builtin that scales a point reduces its scalar, so a word at or above the modulus
/// would otherwise stand for the same input as a smaller word.
pub fn verify(
  key: VerificationKey,
  public_inputs: List<ByteArray>,
  proof: Proof,
) -> Bool {
  expect [constant, ..points] = key.input_points
  if list.length(points) != list.length(public_inputs) {
    trace @"there are not six public inputs"
    False
  } else {
    when decode_words(public_inputs) is {
      None -> {
        trace @"a public input is not a canonical field element"
        False
      }
      Some(scalars) -> equation_holds(key, constant, points, scalars, proof)
    }
  }
}

/// The pairing of `A` and `B` must equal the product of the pairings of `alpha` and `beta`, of `L`
/// and `gamma`, and of `C` and `delta`, where `L` is the constant point plus each input point
/// scaled by its public input.
fn equation_holds(
  key: VerificationKey,
  constant: ByteArray,
  points: List<ByteArray>,
  scalars: List<Int>,
  proof: Proof,
) -> Bool {
  let linear =
    add_scaled_points(bls12_381_g1_uncompress(constant), points, scalars)
  let proven =
    bls12_381_miller_loop(
      bls12_381_g1_uncompress(proof.a),
      bls12_381_g2_uncompress(proof.b),
    )
  let expected =
    bls12_381_mul_miller_loop_result(
      bls12_381_mul_miller_loop_result(
        bls12_381_miller_loop(
          bls12_381_g1_uncompress(key.alpha),
          bls12_381_g2_uncompress(key.beta),
        ),
        bls12_381_miller_loop(linear, bls12_381_g2_uncompress(key.gamma)),
      ),
      bls12_381_miller_loop(
        bls12_381_g1_uncompress(proof.c),
        bls12_381_g2_uncompress(key.delta),
      ),
    )
  if bls12_381_final_verify(proven, expected) {
    True
  } else {
    trace @"the pairing equation does not hold"
    False
  }
}

/// The sum of `start` and each of the compressed `points` scaled by the scalar at its position.
fn add_scaled_points(start, points: List<ByteArray>, scalars: List<Int>) {
  when points is {
    [] -> start
    [point, ..rest] -> {
      expect [scalar, ..remaining] = scalars
      add_scaled_points(
        bls12_381_g1_add(
          start,
          bls12_381_g1_scalar_mul(scalar, bls12_381_g1_uncompress(point)),
        ),
        rest,
        remaining,
      )
    }
  }
}

/// A word as a number, or nothing unless it is 32 bytes and below the modulus (`decodeField`).
pub fn decode_word(word: ByteArray) -> Option<Int> {
  if length_of_bytearray(word) == 32 {
    let number = bytearray_to_integer(True, word)
    if number < scalar_modulus {
      Some(number)
    } else {
      None
    }
  } else {
    None
  }
}

/// Every word as a number, or nothing if any one is refused.
fn decode_words(words: List<ByteArray>) -> Option<List<Int>> {
  when words is {
    [] -> Some([])
    [word, ..rest] ->
      when decode_word(word) is {
        None -> None
        Some(number) ->
          when decode_words(rest) is {
            None -> None
            Some(numbers) -> Some([number, ..numbers])
          }
      }
  }
}

fn word_of(number: Int) -> ByteArray {
  integer_to_bytearray(True, 32, number)
}

test the_largest_canonical_word_is_read() {
  decode_word(word_of(scalar_modulus - 1)) == Some(scalar_modulus - 1)
}

test the_modulus_itself_is_refused() {
  decode_word(word_of(scalar_modulus)) == None
}

test a_word_of_another_length_is_refused() {
  and {
    decode_word(bytearray.drop(word_of(1), 1)) == None,
    decode_word(bytearray.concat(#"00", word_of(1))) == None,
  }
}
