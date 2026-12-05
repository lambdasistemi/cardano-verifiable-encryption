//! The values the `example` command prints, one `label: value` line each.

use crate::toy::{
    decrypt, digest, encrypt, hash, name, policy, public_key, Redeemer, Request, ToyError, Whole,
};

const SECRET: Whole = 3;
const OTHER_SECRET: Whole = 4;
const EPHEMERAL_SCALAR: Whole = 5;
const PLAINTEXT: [Whole; 3] = [7, 11, 13];

fn request_lines(
    label: &str,
    policy_key: Whole,
    request: &Request,
) -> Result<Vec<String>, ToyError> {
    let accepted = policy(
        policy_key,
        &Redeemer::Attest(request.clone()),
        &[(name(request), 1)],
    )?;
    Ok(vec![
        format!("{label}, policy key: {policy_key}"),
        format!("{label}, ephemeral point: {}", request.ephemeral),
        format!("{label}, body digest: {:?}", request.body_digest),
        format!("{label}, claimed hash: {}", request.plaintext_hash),
        format!(
            "{label}, verdict: {}",
            if accepted { "accepted" } else { "refused" }
        ),
    ])
}

/// The key of the example's recipient and the honest request encrypted to it.
pub(crate) fn honest_request() -> Result<(Whole, Request), ToyError> {
    let key = public_key(SECRET)?;
    let (ephemeral, body) = encrypt(key, EPHEMERAL_SCALAR, &PLAINTEXT)?;
    let honest = Request {
        ephemeral,
        body_digest: digest(&body),
        plaintext_hash: hash(&PLAINTEXT)?,
        scalar: EPHEMERAL_SCALAR,
        plaintext: PLAINTEXT.to_vec(),
        body,
    };
    Ok((key, honest))
}

/// The example's lines, computed from the toy primitives.
pub fn lines() -> Result<Vec<String>, ToyError> {
    let (key, honest) = honest_request()?;
    let (ephemeral, body) = (honest.ephemeral, honest.body.clone());
    let wrong_hash = Request {
        plaintext_hash: 0,
        ..honest.clone()
    };

    let mut lines = Vec::new();
    for (index, number) in decrypt(SECRET, ephemeral, &body)?.iter().enumerate() {
        lines.push(format!("recovered number {}: {number}", index + 1));
    }
    let (point, digest, plaintext_hash) = name(&honest);
    lines.push(format!(
        "minted name: ({point}, {digest:?}, {plaintext_hash})"
    ));
    lines.extend(request_lines("honest request", key, &honest)?);
    lines.extend(request_lines(
        "request to the policy of another key",
        public_key(OTHER_SECRET)?,
        &honest,
    )?);
    lines.extend(request_lines(
        "request claiming the wrong hash",
        key,
        &wrong_hash,
    )?);
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_value_has_its_label_in_order() {
        let labels: Vec<String> = lines()
            .expect("the example evaluates")
            .iter()
            .map(|line| line.split(": ").next().unwrap_or("").to_string())
            .collect();
        let expected = [
            "recovered number 1",
            "recovered number 2",
            "recovered number 3",
            "minted name",
            "honest request, policy key",
            "honest request, ephemeral point",
            "honest request, body digest",
            "honest request, claimed hash",
            "honest request, verdict",
            "request to the policy of another key, policy key",
            "request to the policy of another key, ephemeral point",
            "request to the policy of another key, body digest",
            "request to the policy of another key, claimed hash",
            "request to the policy of another key, verdict",
            "request claiming the wrong hash, policy key",
            "request claiming the wrong hash, ephemeral point",
            "request claiming the wrong hash, body digest",
            "request claiming the wrong hash, claimed hash",
            "request claiming the wrong hash, verdict",
        ];
        assert_eq!(labels, expected);
    }

    #[test]
    fn the_honest_request_is_accepted_and_the_two_others_are_refused() {
        let lines = lines().expect("the example evaluates");
        let verdicts: Vec<&str> = lines
            .iter()
            .filter(|line| line.contains("verdict: "))
            .map(String::as_str)
            .collect();
        assert_eq!(verdicts.len(), 3);
        assert!(verdicts[0].ends_with("verdict: accepted"));
        assert!(verdicts[1].ends_with("verdict: refused"));
        assert!(verdicts[2].ends_with("verdict: refused"));
    }
}
