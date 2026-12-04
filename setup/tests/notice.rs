//! The notice of the development keys is one sentence in every place that carries it: the setting
//! the packaging reads, the manifest, and the constant every program that loads the keys prints.

use verifiable_encryption_circuit::proof::DEVELOPMENT_KEYS_NOTICE;
use verifiable_encryption_setup::keys::Manifest;
use verifiable_encryption_setup::settings::Settings;

const ISSUE_SENTENCE: &str =
    "development keys, test networks only, whoever ran the setup could forge attestations";

fn read(path: &str) -> String {
    std::fs::read_to_string(format!("{}/{path}", env!("CARGO_MANIFEST_DIR"))).unwrap()
}

#[test]
fn the_notice_is_the_same_sentence_in_the_settings_the_manifest_and_the_program() {
    assert_eq!(DEVELOPMENT_KEYS_NOTICE, ISSUE_SENTENCE);
    let settings = Settings::parse(&read("settings.txt")).unwrap();
    assert_eq!(settings.get("notice").unwrap(), ISSUE_SENTENCE);
    let manifest = Manifest::parse(&read("manifest.txt")).unwrap();
    assert_eq!(manifest.notice, ISSUE_SENTENCE);
    for transcript in ["transcript-phase1.txt", "transcript-phase2.txt"] {
        assert!(
            read(transcript)
                .lines()
                .any(|l| l == format!("notice: {ISSUE_SENTENCE}")),
            "{transcript}"
        );
    }
}

/// Every command of the setup that reads the settings or the manifest prints the fixed sentence
/// and refuses a file that carries another, rather than echoing it.
#[test]
fn a_manifest_or_settings_file_with_another_notice_is_refused_by_every_command() {
    use std::process::Command;
    let program = env!("CARGO_BIN_EXE_development-setup");
    let directory = std::env::temp_dir().join(format!("setup-notice-{}", std::process::id()));
    std::fs::create_dir_all(&directory).unwrap();
    let other = "development keys, any network, nobody could forge anything";
    let manifest = read("manifest.txt").replace(ISSUE_SENTENCE, other);
    let settings = read("settings.txt").replace(ISSUE_SENTENCE, other);
    assert_ne!(manifest, read("manifest.txt"));
    assert_ne!(settings, read("settings.txt"));
    let manifest_path = directory.join("manifest.txt");
    let settings_path = directory.join("settings.txt");
    std::fs::write(&manifest_path, manifest).unwrap();
    std::fs::write(&settings_path, settings).unwrap();
    let nothing = directory.join("nothing");
    let run = |arguments: &[&std::path::Path]| {
        let output = Command::new(program).args(arguments).output().unwrap();
        (
            output.status.success(),
            String::from_utf8_lossy(&output.stderr).into_owned(),
        )
    };
    let cases: [(&str, Vec<&std::path::Path>); 4] = [
        ("check", vec![&manifest_path, &nothing, &nothing]),
        (
            "phase2",
            vec![&settings_path, &manifest_path, &nothing, &nothing],
        ),
        ("phase1", vec![&settings_path, &nothing]),
        ("manifest", vec![&settings_path, &nothing, &nothing]),
    ];
    for (command, files) in cases {
        let mut arguments = vec![std::path::Path::new(command)];
        arguments.extend(files);
        let (success, message) = run(&arguments);
        assert!(!success, "{command}");
        assert!(
            message.contains("refused: the notice of") && message.contains(ISSUE_SENTENCE),
            "{command}: {message}"
        );
    }
    let _ = std::fs::remove_dir_all(&directory);
}
