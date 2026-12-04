//! The Jubjub curve in twisted Edwards form, `-x^2 + y^2 = 1 - (10240/10241) x^2 y^2`, with the
//! affine and projective points, the checks and the scalar multiplication of
//! `ByteFormat.lean`. A scalar is an integer and is never reduced.

use super::field::{modulus, subgroup_order, Field, U256};

/// An affine point, x first.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Point {
    pub x: Field,
    pub y: Field,
}

/// Coordinates `(X/Z, Y/Z)` for a nonzero `Z`.
#[derive(Clone, Copy, Debug)]
pub struct Projective {
    pub x: Field,
    pub y: Field,
    pub z: Field,
}

/// Why 64 bytes are not an accepted point.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PointError {
    WrongLength { length: usize },
    XAtOrAboveModulus,
    YAtOrAboveModulus,
    NotOnCurve,
    Identity,
    NotInSubgroup,
}

/// `ByteFormat.generator`.
pub fn generator() -> Point {
    let word = |hex: &str| {
        Field::from_canonical(&U256::from_hex(hex).expect("hexadecimal"))
            .expect("below the modulus")
    };
    Point {
        x: word("11dafe5d23e1218086a365b99fbf3d3be72f6afd7d1f72623e6b071492d1122b"),
        y: word("1d523cf1ddab1a1793132e78c866c0c33e26ba5cc220fed7cc3f870e59d292aa"),
    }
}

/// `ByteFormat.validScalar`: `0 < n < subgroupOrder`.
pub fn valid_scalar(n: &U256) -> bool {
    *n != U256::ZERO && *n < subgroup_order()
}

/// Cleared of the denominator: `10241 y^2 + 10240 x^2 y^2 = 10241 (1 + x^2)`.
pub fn on_curve(p: &Point) -> bool {
    let c = Field::from_u64;
    let xx = p.x.mul(&p.x);
    let yy = p.y.mul(&p.y);
    c(10241).mul(&yy).add(&c(10240).mul(&xx).mul(&yy)) == c(10241).mul(&Field::one().add(&xx))
}

impl Projective {
    pub fn of_affine(p: &Point) -> Projective {
        Projective {
            x: p.x,
            y: p.y,
            z: Field::one(),
        }
    }

    pub fn identity() -> Projective {
        Projective {
            x: Field::zero(),
            y: Field::one(),
            z: Field::one(),
        }
    }

    pub fn is_identity(&self) -> bool {
        self.z != Field::zero() && self.x == Field::zero() && self.y == self.z
    }

    /// The twisted Edwards addition with `a = -1`, homogenised and multiplied by 10241 so that
    /// no inverse of `d` is needed.
    pub fn add(&self, other: &Projective) -> Projective {
        let c = Field::from_u64;
        let zz = self.z.mul(&other.z);
        let xx = self.x.mul(&other.x);
        let yy = self.y.mul(&other.y);
        let base = c(10241).mul(&zz).mul(&zz);
        let term = c(10240).mul(&xx).mul(&yy);
        let plus = base.sub(&term);
        let minus = base.add(&term);
        let scale = c(10241).mul(&zz);
        let cross = self.x.mul(&other.y).add(&self.y.mul(&other.x));
        Projective {
            x: scale.mul(&minus).mul(&cross),
            y: scale.mul(&plus).mul(&yy.add(&xx)),
            z: plus.mul(&minus),
        }
    }

    /// The affine point, or `None` when `Z` is zero.
    pub fn to_affine(&self) -> Option<Point> {
        let inverse = self.z.inverse()?;
        Some(Point {
            x: self.x.mul(&inverse),
            y: self.y.mul(&inverse),
        })
    }
}

/// Double the half multiple and add the point when the low bit is set, from the highest bit down.
pub fn scalar_mul(n: &U256, p: &Projective) -> Projective {
    let mut result = Projective::identity();
    for i in (0..n.bit_length()).rev() {
        result = result.add(&result);
        if n.bit(i) {
            result = result.add(p);
        }
    }
    result
}

/// Multiplying by the subgroup order gives the identity.
pub fn in_subgroup(p: &Point) -> bool {
    scalar_mul(&subgroup_order(), &Projective::of_affine(p)).is_identity()
}

/// `n * p` as an affine point; the sum of points of the curve has a nonzero `Z`.
pub fn multiply(n: &U256, p: &Point) -> Point {
    scalar_mul(n, &Projective::of_affine(p))
        .to_affine()
        .expect("the addition law of this curve is complete, so Z is never zero")
}

/// 32 bytes of x then 32 bytes of y, each big-endian.
pub fn encode_point(p: &Point) -> [u8; 64] {
    let mut out = [0u8; 64];
    out[..32].copy_from_slice(&p.x.to_u256().to_be_bytes());
    out[32..].copy_from_slice(&p.y.to_u256().to_be_bytes());
    out
}

/// The checks a point must pass wherever it comes from: on the curve, not the identity, in the
/// subgroup.
pub fn check_point(point: &Point) -> Result<(), PointError> {
    if !on_curve(point) {
        return Err(PointError::NotOnCurve);
    }
    if point.x == Field::zero() && point.y == Field::one() {
        return Err(PointError::Identity);
    }
    if !in_subgroup(point) {
        return Err(PointError::NotInSubgroup);
    }
    Ok(())
}

/// `ByteFormat.decodePoint`: canonical words, on the curve, not the identity, in the subgroup.
pub fn decode_point(bytes: &[u8]) -> Result<Point, PointError> {
    if bytes.len() != 64 {
        return Err(PointError::WrongLength {
            length: bytes.len(),
        });
    }
    let word = |slice: &[u8]| {
        let mut array = [0u8; 32];
        array.copy_from_slice(slice);
        U256::from_be_bytes(&array)
    };
    let (x, y) = (word(&bytes[..32]), word(&bytes[32..]));
    if x >= modulus() {
        return Err(PointError::XAtOrAboveModulus);
    }
    if y >= modulus() {
        return Err(PointError::YAtOrAboveModulus);
    }
    let point = Point {
        x: Field::from_canonical(&x).expect("checked above"),
        y: Field::from_canonical(&y).expect("checked above"),
    };
    check_point(&point)?;
    Ok(point)
}

impl std::fmt::Display for PointError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PointError::WrongLength { length } => {
                write!(
                    formatter,
                    "wrong length, {} where a point has 64",
                    super::byte_format::bytes_given(*length, 64)
                )
            }
            PointError::XAtOrAboveModulus => write!(formatter, "x at or above the modulus"),
            PointError::YAtOrAboveModulus => write!(formatter, "y at or above the modulus"),
            PointError::NotOnCurve => write!(formatter, "not on the curve"),
            PointError::Identity => write!(formatter, "identity"),
            PointError::NotInSubgroup => write!(formatter, "not in the subgroup"),
        }
    }
}
