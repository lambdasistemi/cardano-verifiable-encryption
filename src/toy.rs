//! The toy primitives: whole numbers, subtraction that stops at zero, and an overflow is an error.

use std::fmt;

/// A natural number of the toy instance.
pub type Whole = u64;

/// A computation left the range of whole numbers the program holds.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ToyError {
    Overflow,
}

impl fmt::Display for ToyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ToyError::Overflow => write!(f, "a number is too large for the toy arithmetic"),
        }
    }
}

impl std::error::Error for ToyError {}

/// What a request tells the policy, and the secret part that stands in for a proof.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Request {
    pub ephemeral: Whole,
    pub body_digest: Vec<Whole>,
    pub plaintext_hash: Whole,
    pub scalar: Whole,
    pub plaintext: Vec<Whole>,
    pub body: Vec<Whole>,
}

/// The name a request mints: ephemeral point, body digest, plaintext hash.
pub type Name = (Whole, Vec<Whole>, Whole);

/// The curve's generator: the "curve" is multiplication, so it is one.
const GENERATOR: Whole = 1;

/// Addition; a result beyond the range is an error.
pub fn add(a: Whole, b: Whole) -> Result<Whole, ToyError> {
    a.checked_add(b).ok_or(ToyError::Overflow)
}

/// Multiplication; a result beyond the range is an error.
pub fn mul(a: Whole, b: Whole) -> Result<Whole, ToyError> {
    a.checked_mul(b).ok_or(ToyError::Overflow)
}

/// Subtraction stops at zero.
pub fn sub(a: Whole, b: Whole) -> Whole {
    a.saturating_sub(b)
}

/// The pad of a position: the shared secret, the tag and the position added.
pub fn pad(key: Whole, tag: Whole, position: Whole) -> Result<Whole, ToyError> {
    add(add(key, tag)?, position)
}

/// Start from zero; for each element, multiply by thirty-one and add the element.
pub fn hash(plaintext: &[Whole]) -> Result<Whole, ToyError> {
    plaintext
        .iter()
        .try_fold(0, |acc, &x| add(mul(31, acc)?, x))
}

/// The body's digest is the body itself.
pub fn digest(body: &[Whole]) -> Vec<Whole> {
    body.to_vec()
}

pub fn public_key(secret: Whole) -> Result<Whole, ToyError> {
    mul(secret, GENERATOR)
}

fn positions(length: usize) -> impl Iterator<Item = Whole> {
    (0..length).map(|position| position as Whole)
}

/// Add the pad of each position to the plaintext element there.
pub fn mask(key: Whole, tag: Whole, plaintext: &[Whole]) -> Result<Vec<Whole>, ToyError> {
    plaintext
        .iter()
        .zip(positions(plaintext.len()))
        .map(|(&x, position)| add(x, pad(key, tag, position)?))
        .collect()
}

/// Remove the pad of each position from the body element there, stopping at zero.
pub fn unmask(key: Whole, tag: Whole, body: &[Whole]) -> Result<Vec<Whole>, ToyError> {
    body.iter()
        .zip(positions(body.len()))
        .map(|(&x, position)| Ok(sub(x, pad(key, tag, position)?)))
        .collect()
}

/// The ephemeral point and the masked body of a plaintext encrypted to `key`.
pub fn encrypt(
    key: Whole,
    scalar: Whole,
    plaintext: &[Whole],
) -> Result<(Whole, Vec<Whole>), ToyError> {
    let ephemeral = mul(scalar, GENERATOR)?;
    let body = mask(mul(scalar, key)?, ephemeral, plaintext)?;
    Ok((ephemeral, body))
}

/// What the holder of `secret` recovers from a ciphertext.
pub fn decrypt(secret: Whole, ephemeral: Whole, body: &[Whole]) -> Result<Vec<Whole>, ToyError> {
    unmask(mul(secret, ephemeral)?, ephemeral, body)
}

/// The four comparisons of the circuit's relation, in order, each true when it holds: the
/// ephemeral point is the scalar times the generator; the body is the plaintext masked with the pads
/// of the scalar times the key; the body has the stated digest; the plaintext has the stated hash.
/// The witness is checked in the clear.
pub fn constraints(key: Whole, request: &Request) -> Result<[bool; 4], ToyError> {
    Ok([
        request.ephemeral == mul(request.scalar, GENERATOR)?,
        request.body
            == mask(
                mul(request.scalar, key)?,
                request.ephemeral,
                &request.plaintext,
            )?,
        digest(&request.body) == request.body_digest,
        hash(&request.plaintext)? == request.plaintext_hash,
    ])
}

/// The circuit's relation: all four comparisons hold.
pub fn circuit_holds(key: Whole, request: &Request) -> Result<bool, ToyError> {
    Ok(constraints(key, request)?.iter().all(|holds| *holds))
}

/// The name a request mints: ephemeral point, body digest, plaintext hash.
pub fn name(request: &Request) -> Name {
    (
        request.ephemeral,
        request.body_digest.clone(),
        request.plaintext_hash,
    )
}

/// What a transaction presents to the policy: an attestation with its request, or a burn.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Redeemer {
    Attest(Request),
    Burn,
}

/// The policy for `key`. An attestation is accepted when the proof verifies and the entries are
/// exactly one token of the request's name. A burn is accepted when the entries are not empty and
/// every quantity is below zero; it carries no proof.
pub fn policy(key: Whole, redeemer: &Redeemer, entries: &[(Name, i64)]) -> Result<bool, ToyError> {
    match redeemer {
        Redeemer::Attest(request) => {
            Ok(circuit_holds(key, request)? && entries == [(name(request), 1)])
        }
        Redeemer::Burn => {
            Ok(!entries.is_empty() && entries.iter().all(|(_, quantity)| *quantity < 0))
        }
    }
}

/// The names of the positive entries, in order.
pub fn minted_names(entries: &[(Name, i64)]) -> Vec<Name> {
    entries
        .iter()
        .filter(|(_, quantity)| *quantity > 0)
        .map(|(name, _)| name.clone())
        .collect()
}

/// The mint history after one transaction: the history extended by the minted names when the
/// policy accepts it, as it was when the policy refuses it.
pub fn step(
    history: &[Name],
    key: Whole,
    redeemer: &Redeemer,
    entries: &[(Name, i64)],
) -> Result<Vec<Name>, ToyError> {
    let mut next = history.to_vec();
    if policy(key, redeemer, entries)? {
        next.extend(minted_names(entries));
    }
    Ok(next)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn honest() -> Request {
        let plaintext = vec![7, 11, 13];
        let key = public_key(3).unwrap();
        let (ephemeral, body) = encrypt(key, 5, &plaintext).unwrap();
        Request {
            ephemeral,
            body_digest: body.clone(),
            plaintext_hash: hash(&plaintext).unwrap(),
            scalar: 5,
            plaintext,
            body,
        }
    }

    fn attest(request: &Request) -> Redeemer {
        Redeemer::Attest(request.clone())
    }

    fn one_token(request: &Request) -> Vec<(Name, i64)> {
        vec![(name(request), 1)]
    }

    #[test]
    fn subtraction_stops_at_zero() {
        assert_eq!(sub(5, 3), 2);
        assert_eq!(sub(3, 5), 0);
        assert_eq!(sub(0, 0), 0);
    }

    #[test]
    fn an_overflow_is_an_error_and_never_wraps() {
        assert_eq!(add(Whole::MAX, 1), Err(ToyError::Overflow));
        assert_eq!(mul(Whole::MAX, 2), Err(ToyError::Overflow));
        assert_eq!(hash(&[Whole::MAX, 1]), Err(ToyError::Overflow));
        assert_eq!(public_key(Whole::MAX).unwrap(), Whole::MAX);
        assert_eq!(pad(Whole::MAX, 1, 0), Err(ToyError::Overflow));
    }

    #[test]
    fn the_pad_adds_key_tag_and_position() {
        assert_eq!(pad(15, 5, 2), Ok(22));
    }

    #[test]
    fn the_hash_multiplies_by_thirty_one_and_adds_each_element() {
        assert_eq!(hash(&[]), Ok(0));
        assert_eq!(hash(&[4]), Ok(4));
        assert_eq!(hash(&[1, 2]), Ok(33));
    }

    #[test]
    fn unmasking_undoes_masking() {
        for plaintext in [vec![], vec![0], vec![7, 11, 13], vec![1, 2, 3, 4, 5]] {
            let body = mask(15, 5, &plaintext).unwrap();
            assert_eq!(unmask(15, 5, &body).unwrap(), plaintext);
        }
    }

    #[test]
    fn the_key_holder_recovers_what_was_encrypted_and_nobody_else_does() {
        let plaintext = vec![7, 11, 13];
        let (ephemeral, body) = encrypt(public_key(3).unwrap(), 5, &plaintext).unwrap();
        assert_eq!(decrypt(3, ephemeral, &body).unwrap(), plaintext);
        assert_ne!(decrypt(4, ephemeral, &body).unwrap(), plaintext);
    }

    #[test]
    fn the_policy_accepts_the_honest_request_for_its_key() {
        let request = honest();
        assert_eq!(policy(3, &attest(&request), &one_token(&request)), Ok(true));
    }

    #[test]
    fn the_policy_refuses_the_request_for_another_key() {
        let request = honest();
        let other = public_key(4).unwrap();
        assert_eq!(
            policy(other, &attest(&request), &one_token(&request)),
            Ok(false)
        );
    }

    #[test]
    fn the_policy_refuses_a_hash_that_is_not_the_plaintexts() {
        let mut request = honest();
        request.plaintext_hash = 0;
        assert_eq!(
            policy(3, &attest(&request), &one_token(&request)),
            Ok(false)
        );
    }

    #[test]
    fn the_policy_refuses_two_tokens_and_a_wrong_name() {
        let request = honest();
        let attest = attest(&request);
        assert_eq!(policy(3, &attest, &[(name(&request), 2)]), Ok(false));
        assert_eq!(policy(3, &attest, &[((0, vec![], 0), 1)]), Ok(false));
        assert_eq!(policy(3, &attest, &[]), Ok(false));
    }

    /// Each request is the input of the Lean counterexample for one constraint
    /// (`ephemeral_binding_is_necessary`, `masking_is_necessary`, `digest_binding_is_necessary`,
    /// `hash_binding_is_necessary`): every other comparison holds, so only the named one refuses.
    fn only_refused_by(key: Whole, request: &Request, constraint: usize) {
        let mut expected = [true; 4];
        expected[constraint] = false;
        assert_eq!(constraints(key, request), Ok(expected));
        assert_eq!(circuit_holds(key, request), Ok(false));
    }

    #[test]
    fn the_honest_request_satisfies_every_constraint() {
        assert_eq!(constraints(3, &honest()), Ok([true; 4]));
        assert_eq!(circuit_holds(3, &honest()), Ok(true));
    }

    #[test]
    fn a_point_unrelated_to_the_pads_is_refused_by_the_ephemeral_comparison_alone() {
        let honest = honest();
        let fake = 2;
        let body = mask(mul(honest.scalar, 3).unwrap(), fake, &honest.plaintext).unwrap();
        let request = Request {
            ephemeral: fake,
            body_digest: digest(&body),
            body,
            ..honest
        };
        only_refused_by(3, &request, 0);
    }

    #[test]
    fn a_body_that_masks_nothing_is_refused_by_the_masking_comparison_alone() {
        let body = vec![0, 0, 0];
        let request = Request {
            body_digest: digest(&body),
            body,
            ..honest()
        };
        only_refused_by(3, &request, 1);
    }

    #[test]
    fn a_digest_of_something_else_is_refused_by_the_digest_comparison_alone() {
        let request = Request {
            body_digest: vec![1, 2, 3],
            ..honest()
        };
        only_refused_by(3, &request, 2);
    }

    #[test]
    fn a_hash_of_something_else_is_refused_by_the_hash_comparison_alone() {
        let request = Request {
            plaintext_hash: 0,
            ..honest()
        };
        only_refused_by(3, &request, 3);
    }

    fn named(point: Whole) -> Name {
        (point, vec![point + 1], point + 2)
    }

    /// Every entries list of up to three entries over three names and quantities around zero.
    fn small_entries() -> Vec<Vec<(Name, i64)>> {
        let quantities = [i64::MIN, -2, -1, 0, 1, 2, i64::MAX];
        let entry_choices: Vec<(Name, i64)> = (0..3)
            .flat_map(|point| quantities.map(|quantity| (named(point), quantity)))
            .collect();
        let mut lists: Vec<Vec<(Name, i64)>> = vec![vec![]];
        let mut frontier = lists.clone();
        for _ in 0..3 {
            frontier = frontier
                .iter()
                .flat_map(|list| {
                    entry_choices.iter().map(|entry| {
                        let mut extended = list.clone();
                        extended.push(entry.clone());
                        extended
                    })
                })
                .collect();
            lists.extend(frontier.clone());
        }
        lists
    }

    #[test]
    fn a_burn_is_accepted_exactly_when_the_entries_are_not_empty_and_every_quantity_is_below_zero()
    {
        let lists = small_entries();
        assert!(lists.len() > 9000);
        let mut accepted = 0;
        for entries in &lists {
            let expected = !entries.is_empty() && entries.iter().all(|(_, quantity)| *quantity < 0);
            accepted += usize::from(expected);
            assert_eq!(
                policy(3, &Redeemer::Burn, entries),
                Ok(expected),
                "{entries:?}"
            );
        }
        assert!(accepted > 10);
    }

    #[test]
    fn a_burn_needs_no_proof_and_no_key() {
        let entries = [(named(0), -1)];
        for key in [0, 3, 4, Whole::MAX] {
            assert_eq!(policy(key, &Redeemer::Burn, &entries), Ok(true));
        }
    }

    #[test]
    fn the_minted_names_are_those_of_the_positive_entries_in_order() {
        let entries = [
            (named(0), 1),
            (named(1), -1),
            (named(2), 0),
            (named(3), 2),
            (named(0), 1),
        ];
        assert_eq!(minted_names(&entries), vec![named(0), named(3), named(0)]);
        assert_eq!(minted_names(&[]), Vec::<Name>::new());
        assert_eq!(
            minted_names(&[(named(1), -4), (named(2), 0)]),
            Vec::<Name>::new()
        );
    }

    #[test]
    fn an_accepted_attestation_extends_the_history_by_its_name() {
        let request = honest();
        let history = vec![named(0), named(1)];
        let next = step(&history, 3, &attest(&request), &one_token(&request)).unwrap();
        assert_eq!(next, vec![named(0), named(1), name(&request)]);
    }

    #[test]
    fn an_accepted_burn_leaves_the_history_as_it_was() {
        let history = vec![named(0), named(1)];
        let entries = [(named(0), -1), (named(1), -3)];
        assert_eq!(policy(3, &Redeemer::Burn, &entries), Ok(true));
        assert_eq!(step(&history, 3, &Redeemer::Burn, &entries), Ok(history));
    }

    #[test]
    fn a_refused_transaction_leaves_the_history_as_it_was() {
        let request = honest();
        let history = vec![named(0), named(1)];
        let refused = [
            step(&history, 3, &Redeemer::Burn, &[]),
            step(
                &history,
                3,
                &Redeemer::Burn,
                &[(named(0), -1), ((0, vec![], 0), 1)],
            ),
            step(&history, 4, &attest(&request), &one_token(&request)),
            step(&history, 3, &attest(&request), &[(name(&request), 2)]),
        ];
        for outcome in refused {
            assert_eq!(outcome, Ok(history.clone()));
        }
    }

    #[test]
    fn a_mint_then_a_burn_keeps_the_name_in_the_history() {
        let request = honest();
        let minted = step(&[], 3, &attest(&request), &one_token(&request)).unwrap();
        assert_eq!(minted, vec![name(&request)]);
        let burned = step(&minted, 3, &Redeemer::Burn, &[(name(&request), -1)]).unwrap();
        assert_eq!(burned, vec![name(&request)]);
    }
}
