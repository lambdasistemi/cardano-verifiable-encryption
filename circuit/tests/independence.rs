//! The reference and the circuit never depend on each other, and arkworks is pinned: read from the
//! build's own dependency graph (`cargo metadata`), not from source text.

mod support;

use support::json::{parse, Json};

fn metadata() -> Json {
    let cargo = std::env::var("CARGO").unwrap_or_else(|_| "cargo".to_string());
    let manifest = concat!(env!("CARGO_MANIFEST_DIR"), "/../Cargo.toml");
    let output = std::process::Command::new(cargo)
        .args([
            "metadata",
            "--format-version",
            "1",
            "--locked",
            "--offline",
            "--manifest-path",
            manifest,
        ])
        .output()
        .expect("cargo runs");
    assert!(
        output.status.success(),
        "cargo metadata failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    parse(&String::from_utf8(output.stdout).unwrap()).expect("metadata is JSON")
}

fn package<'a>(metadata: &'a Json, name: &str) -> &'a Json {
    metadata
        .get("packages")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .find(|p| p.get("name").unwrap().as_str().unwrap() == name)
        .unwrap_or_else(|| panic!("no package {name}"))
}

fn dependency_names(package: &Json) -> Vec<String> {
    package
        .get("dependencies")
        .unwrap()
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d.get("name").unwrap().as_str().unwrap().to_string())
        .collect()
}

/// Every package the named one reaches, by the resolved graph, through normal, build and
/// development dependencies alike.
fn reachable(metadata: &Json, root: &str) -> Vec<String> {
    let nodes = metadata
        .get("resolve")
        .unwrap()
        .get("nodes")
        .unwrap()
        .as_array()
        .unwrap();
    let id_of = |name: &str| {
        package(metadata, name)
            .get("id")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    let name_of = |id: &str| {
        metadata
            .get("packages")
            .unwrap()
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p.get("id").unwrap().as_str().unwrap() == id)
            .unwrap()
            .get("name")
            .unwrap()
            .as_str()
            .unwrap()
            .to_string()
    };
    let mut seen = vec![id_of(root)];
    let mut index = 0;
    while index < seen.len() {
        let current = seen[index].clone();
        index += 1;
        let node = nodes
            .iter()
            .find(|n| n.get("id").unwrap().as_str().unwrap() == current)
            .unwrap();
        for dependency in node.get("dependencies").unwrap().as_array().unwrap() {
            let id = dependency.as_str().unwrap().to_string();
            if !seen.contains(&id) {
                seen.push(id);
            }
        }
    }
    seen.iter().map(|id| name_of(id)).collect()
}

#[test]
fn the_reference_has_no_dependency_at_all() {
    let metadata = metadata();
    let reference = package(&metadata, "verifiable-encryption-reference");
    assert_eq!(dependency_names(reference), Vec::<String>::new());
}

#[test]
fn the_circuit_and_the_setup_reach_no_reference_code_and_the_reference_reaches_neither() {
    let metadata = metadata();
    let from_setup = reachable(&metadata, "verifiable-encryption-setup");
    assert!(
        !from_setup.iter().any(
            |name| name == "verifiable-encryption-reference" || name == "verifiable-encryption"
        ),
        "the setup reaches the reference or the command line crate: {from_setup:?}"
    );
    let from_circuit = reachable(&metadata, "verifiable-encryption-circuit");
    assert!(
        !from_circuit
            .iter()
            .any(|name| name == "verifiable-encryption-reference"),
        "the circuit reaches the reference: {from_circuit:?}"
    );
    assert!(
        !from_circuit
            .iter()
            .any(|name| name == "verifiable-encryption"),
        "the circuit reaches the command line crate"
    );
    let from_reference = reachable(&metadata, "verifiable-encryption-reference");
    assert_eq!(from_reference, ["verifiable-encryption-reference"]);
}

#[test]
fn the_production_path_reaches_no_reference_code_and_no_command_line_code() {
    let metadata = metadata();
    let from_production = reachable(&metadata, "verifiable-encryption-production");
    assert!(
        from_production
            .iter()
            .any(|name| name == "verifiable-encryption-circuit"),
        "the production path builds on the circuit: {from_production:?}"
    );
    for forbidden in ["verifiable-encryption-reference", "verifiable-encryption"] {
        assert!(
            !from_production.iter().any(|name| name == forbidden),
            "the production path reaches {forbidden}: {from_production:?}"
        );
    }
}

#[test]
fn every_arkworks_crate_of_the_circuit_and_the_setup_is_pinned_to_one_exact_version() {
    let metadata = metadata();
    let mut pinned = 0;
    for crate_name in [
        "verifiable-encryption-circuit",
        "verifiable-encryption-production",
        "verifiable-encryption-setup",
    ] {
        let circuit = package(&metadata, crate_name);
        for dependency in circuit.get("dependencies").unwrap().as_array().unwrap() {
            let name = dependency.get("name").unwrap().as_str().unwrap();
            if name.starts_with("ark-") || ["rand_chacha", "sha2"].contains(&name) {
                let requirement = dependency.get("req").unwrap().as_str().unwrap();
                assert!(
                    requirement.starts_with('=')
                        && requirement[1..]
                            .chars()
                            .all(|c| c.is_ascii_digit() || c == '.'),
                    "{name} is required as {requirement}, not pinned"
                );
                let resolved = package(&metadata, name)
                    .get("version")
                    .unwrap()
                    .as_str()
                    .unwrap();
                assert_eq!(
                    format!("={resolved}"),
                    requirement,
                    "{name} resolves to its pin"
                );
                pinned += 1;
            }
        }
    }
    assert!(
        pinned >= 20,
        "the circuit and the setup use pinned crates: {pinned}"
    );
}
