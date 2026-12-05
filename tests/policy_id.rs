//! `policy-id`, run as the built program: the recipient key is checked before anything is read from
//! the archive or written. The keys and the compiled policy of the archive sit beside the program;
//! in a build directory there are none, so these tests cover what needs none of them: the notice,
//! the refusal of each key that is not a point of the prime-order subgroup, and that a refused key
//! writes nothing. The applied policy and its id for the example key are checked by `check-release`
//! against the archive.

mod support;

use ark_ec::{AffineRepr, CurveGroup};
use ark_ed_on_bls12_381::{EdwardsAffine, EdwardsProjective, Fq, Fr};
use ark_ff::{BigInteger, One, PrimeField, Zero};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use support::honest::recipient;
use verifiable_encryption::reference::jubjub::encode_point;

const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

/// The sentence the issue fixes, typed here and nowhere else in the tests.
const NOTICE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

struct Scratch(PathBuf);

impl Scratch {
    fn new(name: &str) -> Scratch {
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-policy-id-{}-{name}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.0.join(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn policy_id(key: &Path, script: &Path) -> Output {
    Command::new(PROGRAM)
        .arg("policy-id")
        .arg(key)
        .arg(script)
        .output()
        .unwrap()
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn word(value: Fq) -> [u8; 32] {
    value.into_bigint().to_bytes_be().try_into().unwrap()
}

/// The 64 bytes of a key file: x, then y, each big-endian.
fn key_file(x: [u8; 32], y: [u8; 32]) -> Vec<u8> {
    [x, y].concat()
}

fn of_point(point: &EdwardsAffine) -> Vec<u8> {
    key_file(word(point.x), word(point.y))
}

/// The points of order dividing eight, the identity left out, derived from the curve's own group
/// law in arkworks: multiplying a point of the full group by the prime subgroup order leaves its
/// component of order dividing eight, and one point of order eight generates all of them.
fn small_order_points() -> Vec<EdwardsAffine> {
    let order = Fr::MODULUS;
    let mut candidate = 2u64;
    let generator = loop {
        let y = Fq::from(candidate);
        candidate += 1;
        let Some((x, _)) = EdwardsAffine::get_xs_from_y_unchecked(y) else {
            continue;
        };
        let point = EdwardsAffine::new_unchecked(x, y);
        let torsion = point.mul_bigint(order).into_affine();
        // Order eight: four times it is not the identity.
        if !(EdwardsProjective::from(torsion) * Fr::from(4u64)).is_zero() {
            break torsion;
        }
    };
    (1..8u64)
        .map(|multiple| (EdwardsProjective::from(generator) * Fr::from(multiple)).into_affine())
        .collect()
}

/// A point of the full group that is not of small order and not in the prime subgroup: the
/// subgroup generator plus a point of small order.
fn full_group_points() -> Vec<EdwardsAffine> {
    small_order_points()
        .iter()
        .map(|small| (EdwardsProjective::from(EdwardsAffine::generator()) + small).into_affine())
        .collect()
}

/// A refused key: the program fails, begins with the notice, says why in the reason's words and
/// writes no file.
fn assert_refused(scratch: &Scratch, name: &str, key: &[u8], reason: &str) {
    let key_path = scratch.write("key", key);
    let script = scratch.path("applied-policy");
    let output = policy_id(&key_path, &script);
    assert!(!output.status.success(), "{name}: accepted");
    assert_eq!(
        text(&output.stdout).lines().next(),
        Some(NOTICE),
        "{name}: no notice first"
    );
    let message = text(&output.stderr);
    assert!(
        message.starts_with("verifiable-encryption: recipient key: ") && message.contains(reason),
        "{name}: wanted a recipient key refusal saying '{reason}', got: {message}"
    );
    assert!(!script.exists(), "{name}: a file was written");
}

#[test]
fn the_usage_lists_the_command() {
    let output = Command::new(PROGRAM).output().unwrap();
    assert!(!output.status.success());
    assert!(text(&output.stderr)
        .contains("verifiable-encryption policy-id RECIPIENT-KEY-FILE APPLIED-SCRIPT-FILE"));
}

#[test]
fn the_derived_small_order_points_are_seven_points_of_order_two_four_and_eight() {
    // The control of the list the refusals below walk: seven distinct points, each killed by
    // eight and none by one, and the identity is not among them.
    let points = small_order_points();
    assert_eq!(points.len(), 7);
    let mut orders = [0usize; 9];
    for point in &points {
        assert!(!point.is_zero());
        let times = |n: u64| (EdwardsProjective::from(*point) * Fr::from(n)).is_zero();
        assert!(times(8));
        let order = (1..=8u64).find(|n| times(*n)).unwrap();
        orders[order as usize] += 1;
    }
    assert_eq!((orders[2], orders[4], orders[8]), (1, 2, 4));
    for (index, point) in points.iter().enumerate() {
        assert!(!points[index + 1..].contains(point));
    }
    // The control of the full-group list: not small, not in the prime subgroup.
    for point in full_group_points() {
        assert!(point.is_on_curve());
        assert!(!point.is_in_correct_subgroup_assuming_on_curve());
    }
}

#[test]
fn every_key_that_is_not_a_point_of_the_subgroup_is_refused_before_a_file_is_written() {
    let scratch = Scratch::new("refusals");

    // The identity, written as the byte format writes it: x = 0, y = 1.
    assert_refused(
        &scratch,
        "the identity",
        &key_file(word(Fq::zero()), word(Fq::one())),
        "identity",
    );

    // Every point of order two, four and eight.
    for (index, point) in small_order_points().iter().enumerate() {
        assert_refused(
            &scratch,
            &format!("small-order point {}", index + 1),
            &of_point(point),
            "not in the subgroup",
        );
    }

    // The honest subgroup generator plus a point of small order is on the curve and in the full
    // group, and is no key either.
    for (index, point) in full_group_points().iter().enumerate() {
        assert_refused(
            &scratch,
            &format!("generator plus small-order point {}", index + 1),
            &of_point(point),
            "not in the subgroup",
        );
    }

    // Off the curve: the honest point with y changed by one, and the origin.
    let honest = EdwardsAffine::generator();
    assert_refused(
        &scratch,
        "a point with y changed by one",
        &key_file(word(honest.x), word(honest.y + Fq::one())),
        "not on the curve",
    );
    assert_refused(
        &scratch,
        "the origin",
        &key_file(word(Fq::zero()), word(Fq::zero())),
        "not on the curve",
    );

    // A coordinate at or above the modulus, as the same field element written twice: each
    // alias of a good point and of the identity.
    let modulus = Fq::MODULUS.to_bytes_be();
    let plus_modulus = |value: Fq| -> [u8; 32] {
        let mut sum = [0u8; 32];
        let mut carry = 0u16;
        let bytes = word(value);
        for position in (0..32).rev() {
            let digit = bytes[position] as u16 + modulus[position] as u16 + carry;
            sum[position] = (digit & 0xff) as u8;
            carry = digit >> 8;
        }
        assert_eq!(carry, 0, "the alias fits in 256 bits");
        sum
    };
    assert_refused(
        &scratch,
        "x written as x plus the modulus",
        &key_file(plus_modulus(Fq::zero()), word(honest.y)),
        "x at or above the modulus",
    );
    assert_refused(
        &scratch,
        "y written as y plus the modulus",
        &key_file(word(honest.x), plus_modulus(honest.y)),
        "y at or above the modulus",
    );
    assert_refused(
        &scratch,
        "the identity with y written as one plus the modulus",
        &key_file(word(Fq::zero()), plus_modulus(Fq::one())),
        "y at or above the modulus",
    );
    let all_ones = [0xffu8; 32];
    assert_refused(
        &scratch,
        "x of 32 bytes of ones",
        &key_file(all_ones, word(honest.y)),
        "x at or above the modulus",
    );

    // A file that is not 64 bytes.
    let honest_file = of_point(&honest);
    assert_refused(
        &scratch,
        "a key of 63 bytes",
        &honest_file[..63],
        "wrong length, 63 bytes where a point has 64",
    );
    let mut long = honest_file.clone();
    long.push(0);
    assert_refused(
        &scratch,
        "a key of 65 bytes",
        &long,
        "wrong length, more than 64 bytes where a point has 64",
    );
    assert_refused(&scratch, "an empty key file", &[], "wrong length");
}

#[test]
fn a_key_that_is_a_point_of_the_subgroup_is_not_refused_as_a_key() {
    // The control of the refusals: the recipient key of the example passes the check of the key and
    // fails later, for the file of the archive that a test build does not have.
    let scratch = Scratch::new("accepted");
    let key = scratch.write("key", &encode_point(&recipient().public));
    let script = scratch.path("applied-policy");
    let output = policy_id(&key, &script);
    assert!(!output.status.success());
    assert_eq!(text(&output.stdout).lines().next(), Some(NOTICE));
    let message = text(&output.stderr);
    assert!(
        message.starts_with("verifiable-encryption: cannot read ")
            && message.contains("policy/recipient-policy.json"),
        "{message}"
    );
    assert!(!script.exists());
}

#[test]
fn a_key_file_that_cannot_be_read_is_refused_after_the_notice() {
    let scratch = Scratch::new("unreadable");
    let output = policy_id(&scratch.path("missing"), &scratch.path("applied-policy"));
    assert!(!output.status.success());
    assert_eq!(text(&output.stdout).lines().next(), Some(NOTICE));
    assert!(text(&output.stderr).contains("cannot read"));
}
