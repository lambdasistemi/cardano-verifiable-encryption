//! The values the `example burn` command prints, three `label: value` lines for each of four
//! transactions: the entries the policy sees, its verdict and the mint history after it.

use crate::example::honest_request;
use crate::toy::{name, policy, step, Name, Redeemer, ToyError};

/// A name as Lean writes it: point, digest, hash.
fn written_name((point, digest, hash): &Name) -> String {
    format!("({point}, {digest:?}, {hash})")
}

fn written_entries(entries: &[(Name, i64)]) -> String {
    let items: Vec<String> = entries
        .iter()
        .map(|(name, quantity)| format!("({}, {quantity})", written_name(name)))
        .collect();
    format!("[{}]", items.join(", "))
}

fn written_history(history: &[Name]) -> String {
    let items: Vec<String> = history.iter().map(written_name).collect();
    format!("[{}]", items.join(", "))
}

/// The lines of the four transactions, computed with the toy policy and its ledger step: from an
/// empty mint history, the honest mint, the burn of its token, a burn of nothing and a burn that
/// also mints.
pub fn lines() -> Result<Vec<String>, ToyError> {
    let (key, honest) = honest_request()?;
    let minted = name(&honest);
    let transactions = [
        ("mint", Redeemer::Attest(honest), vec![(minted.clone(), 1)]),
        ("burn", Redeemer::Burn, vec![(minted.clone(), -1)]),
        ("empty burn", Redeemer::Burn, vec![]),
        (
            "burn with a mint",
            Redeemer::Burn,
            vec![(minted, -1), ((0, vec![], 0), 1)],
        ),
    ];
    let mut history: Vec<Name> = Vec::new();
    let mut lines = Vec::new();
    for (label, redeemer, entries) in &transactions {
        let accepted = policy(key, redeemer, entries)?;
        history = step(&history, key, redeemer, entries)?;
        lines.push(format!("{label}, entries: {}", written_entries(entries)));
        lines.push(format!(
            "{label}, verdict: {}",
            if accepted { "accepted" } else { "refused" }
        ));
        lines.push(format!(
            "{label}, mint history: {}",
            written_history(&history)
        ));
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use super::*;

    const TRANSACTIONS: [&str; 4] = ["mint", "burn", "empty burn", "burn with a mint"];

    fn labels() -> Vec<String> {
        TRANSACTIONS
            .iter()
            .flat_map(|transaction| {
                ["entries", "verdict", "mint history"].map(|what| format!("{transaction}, {what}"))
            })
            .collect()
    }

    fn value<'a>(lines: &'a [String], label: &str) -> &'a str {
        let prefix = format!("{label}: ");
        lines
            .iter()
            .find_map(|line| line.strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no line for {label}"))
    }

    /// Lean's `repr` of a name: `(point, digest, hash)`.
    fn written(name: &Name) -> String {
        let (point, digest, hash) = name;
        format!("({point}, {digest:?}, {hash})")
    }

    #[test]
    fn the_twelve_labels_are_in_the_order_of_the_transactions() {
        let lines = lines().expect("the example evaluates");
        let printed: Vec<String> = lines
            .iter()
            .map(|line| line.split(": ").next().unwrap_or("").to_string())
            .collect();
        assert_eq!(printed, labels());
    }

    #[test]
    fn the_verdicts_are_accepted_accepted_refused_refused() {
        let lines = lines().expect("the example evaluates");
        let verdicts: Vec<&str> = TRANSACTIONS
            .iter()
            .map(|transaction| value(&lines, &format!("{transaction}, verdict")))
            .collect();
        assert_eq!(verdicts, ["accepted", "accepted", "refused", "refused"]);
    }

    #[test]
    fn the_entries_are_the_ones_the_policy_sees() {
        let lines = lines().expect("the example evaluates");
        let (_, honest) = honest_request().expect("the honest request");
        let minted = written(&name(&honest));
        assert_eq!(value(&lines, "mint, entries"), format!("[({minted}, 1)]"));
        assert_eq!(value(&lines, "burn, entries"), format!("[({minted}, -1)]"));
        assert_eq!(value(&lines, "empty burn, entries"), "[]");
        assert_eq!(
            value(&lines, "burn with a mint, entries"),
            format!("[({minted}, -1), ((0, [], 0), 1)]")
        );
    }

    #[test]
    fn the_mint_history_holds_the_minted_name_after_every_transaction() {
        let lines = lines().expect("the example evaluates");
        let (_, honest) = honest_request().expect("the honest request");
        let held = format!("[{}]", written(&name(&honest)));
        for transaction in TRANSACTIONS {
            assert_eq!(
                value(&lines, &format!("{transaction}, mint history")),
                held,
                "{transaction}"
            );
        }
    }

    #[test]
    fn the_history_is_the_ledger_step_of_the_toy_policy_and_nothing_else() {
        let (key, honest) = honest_request().expect("the honest request");
        let minted = name(&honest);
        let after_mint = step(&[], key, &Redeemer::Attest(honest), &[(minted.clone(), 1)])
            .expect("the mint steps");
        assert_eq!(after_mint, vec![minted.clone()]);
        let after_burn = step(&after_mint, key, &Redeemer::Burn, &[(minted.clone(), -1)])
            .expect("the burn steps");
        assert_eq!(after_burn, vec![minted.clone()]);
        assert!(policy(key, &Redeemer::Burn, &[(minted, -1)]).expect("the burn is judged"));
    }
}
