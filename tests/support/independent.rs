//! The answers published by others, and the comparison of the reference with them. The files
//! under `vectors/independent/` are written by hand once and read here; no code writes them.

use super::json::{self, Json};
use std::path::Path;
use verifiable_encryption::reference::field::{Field, U256};
use verifiable_encryption::reference::jubjub::{self, valid_scalar};
use verifiable_encryption::reference::poseidon;

/// Half the modulus, rounded down: the arkworks encoding sets the top bit of a public key when
/// x is above it.
const HALF_MODULUS: &str = "39f6d3a994cebea4199cec0404d0ec02a9ded2017fff2dff7fffffff80000000";

pub struct Answers {
    pub poseidon: Json,
    pub jubjub: Json,
}

pub fn load(directory: &Path) -> Result<Answers, String> {
    let read = |name: &str| -> Result<Json, String> {
        let path = directory.join(name);
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("{}: {e}", path.display()))?;
        json::parse(&text).map_err(|e| format!("{}: {e}", path.display()))
    };
    Ok(Answers {
        poseidon: read("poseidon-permutation.json")?,
        jubjub: read("jubjub-multiples.json")?,
    })
}

fn word(text: &Json) -> Result<U256, String> {
    let text = text.as_str()?;
    U256::from_hex(text).ok_or_else(|| format!("not a hexadecimal word: {text}"))
}

fn words(list: &Json) -> Result<Vec<U256>, String> {
    list.as_array()?.iter().map(word).collect()
}

fn show(n: &U256) -> String {
    format!("0x{}", n.to_hex())
}

/// Compare two lists of words one by one. The lengths must be equal first: a published list
/// that is shorter than the reference list (or empty) is a refusal, never a smaller comparison.
fn compare_words(label: &str, published: &[U256], reference: &[U256]) -> Result<(), String> {
    if published.len() != reference.len() {
        return Err(format!(
            "{label}: published {} words, reference {} words",
            published.len(),
            reference.len()
        ));
    }
    for (i, (p, r)) in published.iter().zip(reference).enumerate() {
        if p != r {
            return Err(format!(
                "{label} {i}: published {}, reference {}",
                show(p),
                show(r)
            ));
        }
    }
    Ok(())
}

/// Compare the reference permutation, constants and matrix with the published ones. A mismatch
/// names the value and both sides.
pub fn check_poseidon(doc: &Json) -> Result<Vec<String>, String> {
    let constants = doc.get("constants")?;
    let reference_rounds: Vec<U256> = poseidon::round_constants().into_iter().flatten().collect();
    compare_words(
        "Poseidon round constant",
        &words(constants.get("round_constants")?)?,
        &reference_rounds,
    )?;
    let reference_matrix: Vec<U256> = poseidon::matrix().into_iter().flatten().collect();
    compare_words(
        "Poseidon matrix word",
        &words(constants.get("matrix")?)?,
        &reference_matrix,
    )?;
    let mut lines = vec![format!(
        "Poseidon: {} round constants and {} matrix words equal the published ones",
        reference_rounds.len(),
        reference_matrix.len()
    )];
    let permutations = doc.get("permutations")?.as_array()?;
    if permutations.is_empty() {
        return Err("Poseidon: no published permutation to compare".to_string());
    }
    for case in permutations {
        let name = case.get("name")?.as_str()?;
        let input = words(case.get("input")?)?;
        let output = words(case.get("output")?)?;
        let state: Vec<Field> = input
            .iter()
            .map(|n| {
                Field::from_canonical(n).ok_or_else(|| format!("{name}: input word {}", show(n)))
            })
            .collect::<Result<_, _>>()?;
        let state: [Field; 3] = state
            .try_into()
            .map_err(|_| format!("{name}: the input is not three words"))?;
        let got = poseidon::permute(state).map(|f| f.to_u256());
        compare_words(
            &format!("Poseidon permutation {name}, output word"),
            &output,
            &got,
        )?;
        lines.push(format!(
            "Poseidon: permutation {name} gives the three published words"
        ));
    }
    Ok(lines)
}

/// The same file with the first published permutation word changed; returns the changed file,
/// the published word and the changed word.
pub fn perturb_first_poseidon_word(doc: &Json) -> Result<(Json, String, String), String> {
    let mut changed = doc.clone();
    let Json::Object(top) = &mut changed else {
        return Err("not an object".into());
    };
    let (_, permutations) = top
        .iter_mut()
        .find(|(k, _)| k == "permutations")
        .ok_or("no permutations")?;
    let Json::Array(cases) = permutations else {
        return Err("permutations is not an array".into());
    };
    let Json::Object(case) = cases.first_mut().ok_or("no permutation")? else {
        return Err("a permutation is not an object".into());
    };
    let (_, output) = case
        .iter_mut()
        .find(|(k, _)| k == "output")
        .ok_or("no output")?;
    let Json::Array(output) = output else {
        return Err("output is not an array".into());
    };
    let Json::Str(first) = output.first_mut().ok_or("no output word")? else {
        return Err("an output word is not a string".into());
    };
    let original = first.clone();
    let last = first.pop().ok_or("empty word")?;
    first.push(if last == '0' { '1' } else { '0' });
    let altered = first.clone();
    Ok((changed, original, altered))
}

fn bytes32(text: &Json) -> Result<[u8; 32], String> {
    let text = text.as_str()?;
    let digits: Vec<u8> = (0..text.len() / 2)
        .map(|i| {
            u8::from_str_radix(&text[2 * i..2 * i + 2], 16).map_err(|e| format!("{text}: {e}"))
        })
        .collect::<Result<_, _>>()?;
    digits
        .try_into()
        .map_err(|_| format!("not 32 bytes: {text}"))
}

fn hex_bytes(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Compare the reference scalar multiples of the generator with the published public keys.
pub fn check_jubjub(doc: &Json) -> Result<Vec<String>, String> {
    let generator = doc.get("generator")?;
    let published = |key: &str| -> Result<U256, String> {
        let text = generator.get(key)?.as_str()?;
        U256::from_decimal(text).ok_or_else(|| format!("not a decimal number: {text}"))
    };
    let reference = jubjub::generator();
    for (name, value, ours) in [
        ("x", published("x")?, reference.x.to_u256()),
        ("y", published("y")?, reference.y.to_u256()),
    ] {
        if value != ours {
            return Err(format!(
                "Jubjub generator {name}: published {}, reference {}",
                show(&value),
                show(&ours)
            ));
        }
    }
    let order_text = doc.get("subgroup_order")?.get("value")?.as_str()?;
    let order = U256::from_decimal(order_text).ok_or("the subgroup order is not decimal")?;
    if order != super::subgroup_order() {
        return Err(format!(
            "Jubjub subgroup order: published {}, reference {}",
            show(&order),
            show(&super::subgroup_order())
        ));
    }
    let half = U256::from_hex(HALF_MODULUS).ok_or("half modulus")?;
    let multiples = doc.get("multiples")?.as_array()?;
    if multiples.is_empty() {
        return Err("Jubjub: no published public key to compare".to_string());
    }
    let mut count = 0;
    for case in multiples {
        let scalar_bytes = bytes32(case.get("scalar")?)?;
        let mut big_endian = scalar_bytes;
        big_endian.reverse();
        let scalar = U256::from_be_bytes(&big_endian);
        if !valid_scalar(&scalar) {
            return Err(format!(
                "published scalar {} is not valid",
                hex_bytes(&scalar_bytes)
            ));
        }
        let expected = bytes32(case.get("public_key")?)?;
        let point = jubjub::multiply(&scalar, &reference);
        let mut got = point.y.to_u256().to_be_bytes();
        got.reverse();
        if point.x.to_u256() > half {
            got[31] |= 0x80;
        }
        if got != expected {
            return Err(format!(
                "Jubjub public key of scalar {}: published {}, reference {}",
                hex_bytes(&scalar_bytes),
                hex_bytes(&expected),
                hex_bytes(&got)
            ));
        }
        count += 1;
    }
    Ok(vec![
        "Jubjub: the generator and the subgroup order equal the published ones".to_string(),
        format!("Jubjub: {count} public keys equal the generator times the published scalars"),
    ])
}

/// The same file without the last element of the array found by following `path`; a step that is
/// a number indexes an array. Used to show that a comparison refuses a published list that is
/// shorter than the reference one.
pub fn without_last_element(doc: &Json, path: &[&str]) -> Result<Json, String> {
    match (path.split_first(), doc) {
        (None, Json::Array(items)) => {
            let mut items = items.clone();
            items.pop().ok_or("the array is already empty")?;
            Ok(Json::Array(items))
        }
        (Some((step, rest)), Json::Object(pairs)) => {
            let mut pairs = pairs.clone();
            let (_, inner) = pairs
                .iter_mut()
                .find(|(k, _)| k == step)
                .ok_or(format!("no key {step}"))?;
            *inner = without_last_element(inner, rest)?;
            Ok(Json::Object(pairs))
        }
        (Some((step, rest)), Json::Array(items)) => {
            let index: usize = step
                .parse()
                .map_err(|_| format!("{step} is not an index"))?;
            let mut items = items.clone();
            let inner = items.get_mut(index).ok_or(format!("no element {index}"))?;
            *inner = without_last_element(inner, rest)?;
            Ok(Json::Array(items))
        }
        _ => Err("the path does not lead to an array".to_string()),
    }
}
