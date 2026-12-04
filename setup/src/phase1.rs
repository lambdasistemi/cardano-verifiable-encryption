//! Phase 1: the powers of `tau`, `alpha` and `beta` in both groups, from a public seed.

use crate::settings::Settings;
use crate::{labelled_rng, sha256_hex};
use ark_bls12_381::{Bls12_381, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::pairing::Pairing;
use ark_ec::scalar_mul::BatchMulPreprocessing;
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{One, UniformRand};
use ark_serialize::{CanonicalDeserialize, CanonicalSerialize};

const MAGIC: &[u8; 4] = b"VEP1";

/// What phase 1 publishes for a domain of `size = 2^degree_log2` points.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Phase1 {
    pub degree_log2: u32,
    /// `tau^i · G1` for `i < 2·size - 1`.
    pub tau_g1: Vec<G1Affine>,
    /// `tau^i · G2` for `i < size`.
    pub tau_g2: Vec<G2Affine>,
    /// `alpha·tau^i · G1` for `i < size`.
    pub alpha_tau_g1: Vec<G1Affine>,
    /// `beta·tau^i · G1` for `i < size`.
    pub beta_tau_g1: Vec<G1Affine>,
    pub alpha_g1: G1Affine,
    pub beta_g1: G1Affine,
    pub beta_g2: G2Affine,
}

/// The three secrets of phase 1 for a seed. The seed is public, so are they; the function exists so
/// that a test can compute the keys the direct way and compare them with phase 2.
pub fn secrets(seed: &str) -> (Fr, Fr, Fr) {
    let mut rng = labelled_rng(&[b"phase 1", seed.as_bytes()]);
    (Fr::rand(&mut rng), Fr::rand(&mut rng), Fr::rand(&mut rng))
}

/// Draw the secrets from the seed and publish their powers. The secrets are dropped here.
pub fn generate(settings: &Settings) -> Result<Phase1, String> {
    let degree_log2 = settings.degree_log2()?;
    let size = 1usize << degree_log2;
    let seed = settings.get("phase1-seed")?;
    let (tau, alpha, beta) = secrets(seed);

    let mut powers = Vec::with_capacity(2 * size - 1);
    let mut power = Fr::one();
    for _ in 0..(2 * size - 1) {
        powers.push(power);
        power *= tau;
    }
    let alpha_powers: Vec<Fr> = powers[..size].iter().map(|p| alpha * p).collect();
    let beta_powers: Vec<Fr> = powers[..size].iter().map(|p| beta * p).collect();

    let g1 = G1Projective::from(G1Affine::generator());
    let g2 = G2Projective::from(G2Affine::generator());
    let table1 = BatchMulPreprocessing::new(g1, 3 * size);
    let table2 = BatchMulPreprocessing::new(g2, size);
    Ok(Phase1 {
        degree_log2,
        tau_g1: table1.batch_mul(&powers),
        tau_g2: table2.batch_mul(&powers[..size]),
        alpha_tau_g1: table1.batch_mul(&alpha_powers),
        beta_tau_g1: table1.batch_mul(&beta_powers),
        alpha_g1: (g1 * alpha).into_affine(),
        beta_g1: (g1 * beta).into_affine(),
        beta_g2: (g2 * beta).into_affine(),
    })
}

impl Phase1 {
    /// The bytes of the phase 1 file: a tag, the degree and the arkworks compressed encoding of
    /// every list and point.
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut bytes = MAGIC.to_vec();
        bytes.push(self.degree_log2 as u8);
        let mut write = |value: &dyn Fn(&mut Vec<u8>)| value(&mut bytes);
        write(&|b| self.tau_g1.serialize_compressed(&mut *b).expect("a vector"));
        write(&|b| self.tau_g2.serialize_compressed(&mut *b).expect("a vector"));
        write(&|b| {
            self.alpha_tau_g1
                .serialize_compressed(&mut *b)
                .expect("a vector")
        });
        write(&|b| {
            self.beta_tau_g1
                .serialize_compressed(&mut *b)
                .expect("a vector")
        });
        write(&|b| {
            self.alpha_g1
                .serialize_compressed(&mut *b)
                .expect("a point")
        });
        write(&|b| self.beta_g1.serialize_compressed(&mut *b).expect("a point"));
        write(&|b| self.beta_g2.serialize_compressed(&mut *b).expect("a point"));
        bytes
    }

    pub fn from_bytes(bytes: &[u8]) -> Result<Phase1, String> {
        if bytes.len() < 5 || &bytes[..4] != MAGIC {
            return Err("not a phase 1 file".to_string());
        }
        let degree_log2 = bytes[4] as u32;
        let mut reader = &bytes[5..];
        let error = |e: ark_serialize::SerializationError| format!("phase 1 file: {e}");
        let tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut reader).map_err(error)?;
        let tau_g2 = Vec::<G2Affine>::deserialize_compressed(&mut reader).map_err(error)?;
        let alpha_tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut reader).map_err(error)?;
        let beta_tau_g1 = Vec::<G1Affine>::deserialize_compressed(&mut reader).map_err(error)?;
        let alpha_g1 = G1Affine::deserialize_compressed(&mut reader).map_err(error)?;
        let beta_g1 = G1Affine::deserialize_compressed(&mut reader).map_err(error)?;
        let beta_g2 = G2Affine::deserialize_compressed(&mut reader).map_err(error)?;
        if !reader.is_empty() {
            return Err("phase 1 file: bytes after the last point".to_string());
        }
        Ok(Phase1 {
            degree_log2,
            tau_g1,
            tau_g2,
            alpha_tau_g1,
            beta_tau_g1,
            alpha_g1,
            beta_g1,
            beta_g2,
        })
    }

    pub fn checksum(&self) -> String {
        sha256_hex(&self.to_bytes())
    }

    /// The transcript check: the lengths, and that every list is one geometric progression in `tau`
    /// with `alpha` and `beta` the same in every list, by pairings against the published points.
    pub fn check(&self) -> Result<Vec<String>, String> {
        let size = 1usize << self.degree_log2;
        let mut lines = Vec::new();
        let fail = |what: &str| Err(format!("phase 1 check failed: {what}"));
        if self.tau_g1.len() != 2 * size - 1
            || self.tau_g2.len() != size
            || self.alpha_tau_g1.len() != size
            || self.beta_tau_g1.len() != size
        {
            return fail("a list has the wrong length");
        }
        lines.push(format!(
            "lengths: tau in G1 {}, tau in G2 {}, alpha tau {}, beta tau {}",
            self.tau_g1.len(),
            self.tau_g2.len(),
            self.alpha_tau_g1.len(),
            self.beta_tau_g1.len()
        ));
        let g1 = G1Affine::generator();
        let g2 = G2Affine::generator();
        let pair = |a: G1Affine, b: G2Affine| Bls12_381::pairing(a, b);
        if self.tau_g1[0] != g1 || self.tau_g2[0] != g2 {
            return fail("the first power is not the generator");
        }
        // One random combination checks a whole list in two pairings. The weights are drawn from the
        // digest of every point of the file, so a change anywhere changes them and no change can be
        // built to cancel in a fixed combination.
        let mut rng = labelled_rng(&[b"phase 1 check", &self.to_bytes()]);
        let rho: Vec<Fr> = (0..2 * size).map(|_| Fr::rand(&mut rng)).collect();
        let combine1 = |points: &[G1Affine], from: usize| -> G1Projective {
            use ark_ec::VariableBaseMSM;
            G1Projective::msm(points, &rho[from..from + points.len()]).expect("same length")
        };
        let tau_2 = self.tau_g2[1];
        // tau_g1: e(sum rho_i tau^{i+1} G1, G2) = e(sum rho_i tau^i G1, tau G2)
        let n = self.tau_g1.len() - 1;
        let lhs = combine1(&self.tau_g1[1..], 0).into_affine();
        let rhs = combine1(&self.tau_g1[..n], 0).into_affine();
        if pair(lhs, g2) != pair(rhs, tau_2) {
            return fail("the powers of tau in G1 are not a geometric progression");
        }
        lines.push("tau in G1 is a geometric progression in the tau of G2: ok".to_string());
        // tau_g2 against tau_g1: e(tau^i G1, G2) = e(G1, tau^i G2)
        let lhs = combine1(&self.tau_g1[..size], 0).into_affine();
        let rhs = {
            use ark_ec::VariableBaseMSM;
            G2Projective::msm(&self.tau_g2, &rho[..size])
                .expect("same length")
                .into_affine()
        };
        if pair(lhs, g2) != pair(g1, rhs) {
            return fail("the powers of tau in G2 differ from those in G1");
        }
        lines.push("tau in G2 equals tau in G1: ok".to_string());
        for (name, list, secret_g2) in [
            ("alpha tau", &self.alpha_tau_g1, None),
            ("beta tau", &self.beta_tau_g1, Some(self.beta_g2)),
        ] {
            // list_i = secret · tau^i G1: e(list_i, G2) = e(tau^i G1, secret G2); alpha has no G2 point,
            // so its progression is checked against the first element alone: list_{i+1} = tau list_i.
            let n = list.len() - 1;
            let lhs = combine1(&list[1..], 0).into_affine();
            let rhs = combine1(&list[..n], 0).into_affine();
            if pair(lhs, g2) != pair(rhs, tau_2) {
                return fail(&format!("{name} is not a geometric progression in tau"));
            }
            if let Some(secret_g2) = secret_g2 {
                if pair(list[0], g2) != pair(self.beta_g1, g2) || list[0] != self.beta_g1 {
                    return fail("beta tau starts at another point than beta in G1");
                }
                if pair(self.beta_g1, g2) != pair(g1, secret_g2) {
                    return fail("beta in G1 differs from beta in G2");
                }
            } else if list[0] != self.alpha_g1 {
                return fail("alpha tau starts at another point than alpha in G1");
            }
            lines.push(format!(
                "{name}: a geometric progression in tau, starting at its published point: ok"
            ));
        }
        lines.push("beta in G1 equals beta in G2: ok".to_string());
        Ok(lines)
    }

    /// The `tau` powers as Lagrange coefficients are computed by phase 2; here only the shape.
    pub fn size(&self) -> usize {
        1 << self.degree_log2
    }
}
