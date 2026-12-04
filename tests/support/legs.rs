//! The legs of the check that are not a comparison with a published list: Blake2b against
//! `b2sum`, the pinned Lean files, the byte-for-byte comparison of corpora, and the generator
//! that may write one file only.

use super::corpus::{self, CORPUS_PATH, LEAN_FILES};
use super::json::{self, Json};
use super::sha256::sha256_hex;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use verifiable_encryption::reference::blake2b::blake2b_256;

/// The digest of `data` as `b2sum -l 256` prints it.
pub fn b2sum_256(data: &[u8]) -> Result<String, String> {
    let mut child = Command::new("b2sum")
        .args(["-l", "256"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("could not run b2sum: {e}"))?;
    child
        .stdin
        .take()
        .ok_or("no stdin")?
        .write_all(data)
        .map_err(|e| e.to_string())?;
    let output = child.wait_with_output().map_err(|e| e.to_string())?;
    if !output.status.success() {
        return Err(format!("b2sum exited with {}", output.status));
    }
    let printed = String::from_utf8_lossy(&output.stdout).to_string();
    printed
        .split_whitespace()
        .next()
        .map(str::to_string)
        .ok_or("b2sum printed nothing".into())
}

/// The reference digest of `reference_input` against the digest `b2sum` prints for `tool_input`;
/// the two inputs are the same bytes except in the control that shows the comparison can fail.
pub fn compare_with_b2sum(
    name: &str,
    reference_input: &[u8],
    tool_input: &[u8],
) -> Result<String, String> {
    let reference = corpus::bytes_hex(&blake2b_256(reference_input));
    let tool = b2sum_256(tool_input)?;
    if reference != tool {
        return Err(format!(
            "Blake2b-256 of {name} ({} bytes): b2sum {tool}, reference {reference}",
            tool_input.len()
        ));
    }
    Ok(format!(
        "Blake2b-256 of {name} ({} bytes) equals b2sum: {tool}",
        tool_input.len()
    ))
}

/// Compare the reference digest of each preimage with the one `b2sum` prints for the same bytes.
pub fn check_blake2b(preimages: &[(String, Vec<u8>)]) -> Result<Vec<String>, String> {
    if preimages.is_empty() {
        return Err("Blake2b-256: no preimage to compare".to_string());
    }
    preimages
        .iter()
        .map(|(name, bytes)| compare_with_b2sum(name, bytes, bytes))
        .collect()
}

/// Compare the pinned hashes of the Lean files in a corpus with the files of the checkout.
pub fn check_pins(corpus: &Json, checkout: &Path) -> Result<Vec<String>, String> {
    let pinned = corpus.get("pinned")?.get("lean_files")?.as_array()?;
    let names: Vec<&str> = pinned
        .iter()
        .map(|f| f.get("path").and_then(Json::as_str))
        .collect::<Result<_, _>>()?;
    if names != LEAN_FILES {
        return Err(format!(
            "the corpus pins {names:?}, the reference implements {LEAN_FILES:?}"
        ));
    }
    let mut lines = Vec::new();
    for entry in pinned {
        let path = entry.get("path")?.as_str()?;
        let expected = entry.get("sha256")?.as_str()?;
        let bytes = std::fs::read(checkout.join(path)).map_err(|e| format!("{path}: {e}"))?;
        let actual = sha256_hex(&bytes);
        if actual != expected {
            return Err(format!(
                "pinned Lean file {path} differs: the corpus pins {expected}, the checkout has {actual}"
            ));
        }
        lines.push(format!("pinned Lean file {path} is unchanged ({actual})"));
    }
    Ok(lines)
}

/// The same corpus with the hash of the first pinned Lean file changed; returns it with the
/// path of that file.
pub fn perturb_first_pin(corpus: &Json) -> Result<(Json, String), String> {
    let mut changed = corpus.clone();
    let Json::Object(top) = &mut changed else {
        return Err("not an object".into());
    };
    let (_, pinned) = top
        .iter_mut()
        .find(|(k, _)| k == "pinned")
        .ok_or("no pinned")?;
    let Json::Object(pinned) = pinned else {
        return Err("pinned is not an object".into());
    };
    let (_, files) = pinned
        .iter_mut()
        .find(|(k, _)| k == "lean_files")
        .ok_or("no files")?;
    let Json::Array(files) = files else {
        return Err("files is not an array".into());
    };
    let Json::Object(entry) = files.first_mut().ok_or("no pinned file")? else {
        return Err("a pinned file is not an object".into());
    };
    let path = entry
        .iter()
        .find(|(k, _)| k == "path")
        .and_then(|(_, v)| v.as_str().ok().map(str::to_string))
        .ok_or("no path")?;
    let (_, hash) = entry
        .iter_mut()
        .find(|(k, _)| k == "sha256")
        .ok_or("no hash")?;
    let Json::Str(hash) = hash else {
        return Err("hash is not a string".into());
    };
    let last = hash.pop().ok_or("empty hash")?;
    hash.push(if last == '0' { '1' } else { '0' });
    Ok((changed, path))
}

/// Compare two corpora byte for byte; the refusal names the line of the first difference.
pub fn same_bytes(committed: &str, generated: &str) -> Result<(), String> {
    if committed == generated {
        return Ok(());
    }
    let mut committed_lines = committed.lines();
    let mut generated_lines = generated.lines();
    let mut number = 1;
    loop {
        match (committed_lines.next(), generated_lines.next()) {
            (Some(a), Some(b)) if a == b => number += 1,
            (a, b) => {
                return Err(format!(
                    "the generated corpus differs from the committed one at line {number}: committed {}, generated {}",
                    a.map_or("nothing".to_string(), |l| format!("`{}`", l.trim())),
                    b.map_or("nothing".to_string(), |l| format!("`{}`", l.trim()))
                ))
            }
        }
    }
}

/// The corpus the checkout would have, and the file the generator writes in `root`.
pub fn corpus_path(root: &Path) -> PathBuf {
    root.join(CORPUS_PATH)
}

/// The generator: build the corpus under `root` and write it to the one file `CORPUS_PATH`. The
/// text goes to a new file beside the destination and is renamed over it, so a destination that
/// is a symbolic link or a hard link to another file (an independent answer, for instance) is
/// replaced and never written through.
pub fn write_corpus(root: &Path) -> Result<(), String> {
    let text = corpus::build(root)?;
    let path = corpus_path(root);
    let temporary = path.with_file_name(".corpus.json.new");
    match std::fs::remove_file(&temporary) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(format!("{}: {e}", temporary.display())),
    }
    // `create_new` refuses a name that exists, a link included, so nothing is followed.
    let mut file = std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|e| format!("{}: {e}", temporary.display()))?;
    file.write_all(text.as_bytes()).map_err(|e| e.to_string())?;
    file.sync_all().map_err(|e| e.to_string())?;
    std::fs::rename(&temporary, &path).map_err(|e| format!("{}: {e}", path.display()))
}

/// The hash of each file of a directory, by name.
pub fn directory_hashes(directory: &Path) -> Result<Vec<(String, String)>, String> {
    let mut entries: Vec<_> = std::fs::read_dir(directory)
        .map_err(|e| format!("{}: {e}", directory.display()))?
        .collect::<Result<_, _>>()
        .map_err(|e| e.to_string())?;
    entries.sort_by_key(|e| e.file_name());
    entries
        .iter()
        .map(|e| {
            let bytes = std::fs::read(e.path()).map_err(|err| err.to_string())?;
            Ok((
                e.file_name().to_string_lossy().to_string(),
                sha256_hex(&bytes),
            ))
        })
        .collect()
}

/// Compare the hashes of the independent answers before and after the generator ran.
pub fn same_answers(before: &[(String, String)], after: &[(String, String)]) -> Result<(), String> {
    if before.is_empty() {
        return Err("no independent answer file to protect".to_string());
    }
    if before != after {
        let changed: Vec<&str> = before
            .iter()
            .filter(|b| !after.contains(b))
            .map(|(name, _)| name.as_str())
            .collect();
        return Err(format!(
            "the generator changed independent answer files: {changed:?}"
        ));
    }
    Ok(())
}

/// A copy of the files the generator reads and writes, in a new directory.
pub fn copy_checkout_subset(checkout: &Path, into: &Path) -> Result<(), String> {
    let copy = |relative: &str| -> Result<(), String> {
        let from = checkout.join(relative);
        let to = into.join(relative);
        std::fs::create_dir_all(to.parent().ok_or("no parent")?).map_err(|e| e.to_string())?;
        std::fs::copy(&from, &to).map_err(|e| format!("{}: {e}", from.display()))?;
        Ok(())
    };
    for path in LEAN_FILES {
        copy(path)?;
    }
    for entry in
        std::fs::read_dir(checkout.join("vectors/independent")).map_err(|e| e.to_string())?
    {
        let name = entry.map_err(|e| e.to_string())?.file_name();
        copy(&format!("vectors/independent/{}", name.to_string_lossy()))?;
    }
    Ok(())
}

pub fn parse_corpus(text: &str) -> Result<Json, String> {
    json::parse(text)
}

/// The value of the leaf that `path` names in a corpus: object keys and array positions, joined by
/// dots. Text is returned as it is, a flag as `true` or `false` and a number in decimal.
pub fn corpus_value(corpus: &Json, path: &str) -> Result<String, String> {
    let mut current = corpus;
    for step in path.split('.') {
        current = match current {
            Json::Object(_) => current.get(step).map_err(|e| format!("{path}: {e}"))?,
            Json::Array(items) => {
                let index: usize = step
                    .parse()
                    .map_err(|_| format!("{path}: {step} is not a position"))?;
                items
                    .get(index)
                    .ok_or_else(|| format!("{path}: no element {index}"))?
            }
            _ => return Err(format!("{path}: {step} follows a value that has no parts")),
        };
    }
    match current {
        Json::Str(s) => Ok(s.clone()),
        Json::Bool(b) => Ok(b.to_string()),
        Json::Int(n) => Ok(n.to_string()),
        _ => Err(format!("{path}: not a single value")),
    }
}

/// The longest run of hexadecimal digits that a prose line may hold; longer runs are values.
const LONGEST_UNCHECKED_RUN: usize = 31;

fn longest_hex_run(line: &str) -> usize {
    let mut longest = 0;
    let mut current = 0;
    for c in line.chars() {
        if c.is_ascii_hexdigit() {
            current += 1;
            longest = longest.max(current);
        } else {
            current = 0;
        }
    }
    longest
}

/// Compare the values a documentation section shows with the corpus. The section named
/// `section` of `page` is read from its heading to the next heading of the same level. Every
/// fenced block of it other than a diagram must follow the line `<!-- corpus-values -->` and holds
/// lines `path: value` that equal the corpus value at that path; a block without the marker, a
/// long hexadecimal value in the prose around the blocks, a missing section and a section with no
/// value are refused, so that no value on the page is outside the comparison.
pub fn check_page_values(
    corpus: &Json,
    page_name: &str,
    page: &str,
    section: &str,
) -> Result<usize, String> {
    let lines: Vec<&str> = page.lines().collect();
    let heading = format!("## {section}");
    let start = lines
        .iter()
        .position(|l| l.trim_end() == heading)
        .ok_or_else(|| format!("{page_name}: no section \"{section}\""))?;
    let end = lines[start + 1..]
        .iter()
        .position(|l| l.starts_with("## "))
        .map_or(lines.len(), |offset| start + 1 + offset);
    #[derive(PartialEq)]
    enum Block {
        Outside,
        Diagram,
        Values,
    }
    let mut block = Block::Outside;
    let mut count = 0;
    for number in start + 1..end {
        let line = lines[number];
        if let Some(language) = line.strip_prefix("```") {
            if block != Block::Outside {
                block = Block::Outside;
            } else if language.trim() == "mermaid" {
                block = Block::Diagram;
            } else if number > 0 && lines[number - 1].trim() == "<!-- corpus-values -->" {
                block = Block::Values;
            } else {
                return Err(format!(
                    "{page_name}: the block at line {} is not marked, so its values are not compared",
                    number + 1
                ));
            }
            continue;
        }
        match block {
            Block::Diagram => {}
            Block::Values => {
                if line.trim().is_empty() {
                    continue;
                }
                let (path, shown) = line.split_once(": ").ok_or_else(|| {
                    format!(
                        "{page_name}: line {} has no path and value: {line}",
                        number + 1
                    )
                })?;
                let expected = corpus_value(corpus, path.trim())?;
                if expected != shown.trim() {
                    return Err(format!(
                        "{page_name}: {path} shows {}, the corpus has {expected}",
                        shown.trim()
                    ));
                }
                count += 1;
            }
            Block::Outside => {
                if longest_hex_run(line) > LONGEST_UNCHECKED_RUN {
                    return Err(format!(
                        "{page_name}: line {} shows a value outside a compared block: {}",
                        number + 1,
                        line.trim()
                    ));
                }
            }
        }
    }
    if block != Block::Outside {
        return Err(format!("{page_name}: a block is not closed"));
    }
    if count == 0 {
        return Err(format!(
            "{page_name}: the section \"{section}\" shows no corpus value"
        ));
    }
    Ok(count)
}

/// Names that must not appear in the dependency lock: arithmetic, curve, Poseidon and
/// zero-knowledge libraries. The reference does its own arithmetic.
const FORBIDDEN_FRAGMENTS: [&str; 9] = [
    "poseidon", "jubjub", "bls12", "snark", "groth", "halo2", "bellman", "arkworks", "zkcrypto",
];
const FORBIDDEN_PREFIXES: [&str; 2] = ["ark-", "zcash"];
const FORBIDDEN_NAMES: [&str; 5] = ["ff", "group", "pairing", "pasta_curves", "sapling-crypto"];

/// The package of the reference arithmetic, which must reach no other package.
const REFERENCE_PACKAGE: &str = "verifiable-encryption-reference";

fn forbidden(name: &str) -> bool {
    FORBIDDEN_FRAGMENTS.iter().any(|f| name.contains(f))
        || FORBIDDEN_PREFIXES.iter().any(|p| name.starts_with(p))
        || FORBIDDEN_NAMES.contains(&name)
}

/// The packages the reference reaches in the lock file, itself included. It must reach no other
/// package: an arithmetic, curve, Poseidon or zero-knowledge library is named when found, and so
/// is any other dependency. Other packages of the lock (the circuit and its libraries) are not
/// the reference's concern; the build keeps the two apart. A lock file with no reference package
/// is refused: it would pass without being read.
pub fn check_lock(lock: &str) -> Result<Vec<String>, String> {
    let mut graph: Vec<(String, Vec<String>)> = Vec::new();
    for block in lock.split("[[package]]").skip(1) {
        let mut name = None;
        let mut dependencies = Vec::new();
        let mut in_dependencies = false;
        for line in block.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("name = \"") {
                name = rest.strip_suffix('"').map(str::to_string);
            } else if line.starts_with("dependencies = [") {
                in_dependencies = true;
            } else if in_dependencies && line == "]" {
                in_dependencies = false;
            } else if in_dependencies {
                let entry = line.trim_end_matches(',').trim_matches('"');
                dependencies.push(entry.split(' ').next().unwrap_or("").to_string());
            }
        }
        if let Some(name) = name {
            graph.push((name, dependencies));
        }
    }
    let mut blocks = graph
        .iter()
        .filter(|(name, _)| name == REFERENCE_PACKAGE)
        .peekable();
    if blocks.peek().is_none() {
        return Err(format!("Cargo.lock: no package {REFERENCE_PACKAGE}"));
    }
    if let Some(dependency) = blocks.flat_map(|(_, dependencies)| dependencies).next() {
        let kind = if forbidden(dependency) {
            "an arithmetic, curve, Poseidon or zero-knowledge library"
        } else {
            "a dependency"
        };
        return Err(format!(
            "Cargo.lock: the reference depends on {dependency}, {kind}; it has none"
        ));
    }
    Ok(vec![REFERENCE_PACKAGE.to_string()])
}
