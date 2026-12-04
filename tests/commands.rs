//! The commands, run as the built program: files in, files out. Every output file is compared with
//! the bytes that went in, never with a decoded copy of itself, and every refusal is asserted by
//! its message and by the absence of an output file.

mod support;

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use support::honest::{ephemeral_scalar, recipient, salt};
use support::inputs::{EPHEMERAL_SCALAR, RECIPIENT_SECRET, SALT};
use support::numbers::{hex, plus_modulus, slot_limit};
use verifiable_encryption::reference::byte_format::{
    decode_body, encode, encode_words, MAXIMUM_LENGTH,
};
use verifiable_encryption::reference::encryption::{decrypt, mask, Ciphertext};
use verifiable_encryption::reference::field::{modulus, Field, U256};
use verifiable_encryption::reference::jubjub::{decode_point, encode_point, generator, multiply};

const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

/// A directory of its own, removed when the test ends.
struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-commands-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn write(&self, name: &str, bytes: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, bytes).unwrap();
        path
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn run(arguments: &[&Path]) -> Output {
    Command::new(PROGRAM)
        .args(arguments)
        .output()
        .expect("the program starts")
}

fn run_words(arguments: &[&str]) -> Output {
    Command::new(PROGRAM)
        .args(arguments)
        .output()
        .expect("the program starts")
}

fn describe(output: &Output) -> String {
    format!(
        "status {:?}, stdout {:?}, stderr {:?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

fn recipient_key_file(scratch: &Scratch) -> PathBuf {
    scratch.write("recipient-key", &encode_point(&recipient().public))
}

fn secret_key_file(scratch: &Scratch) -> PathBuf {
    scratch.write("secret-key", &recipient().secret.to_be_bytes())
}

/// Encrypt `input` to the test recipient with the program, and return the ciphertext file.
fn encrypt_with_the_program(scratch: &Scratch, input: &[u8], name: &str) -> Vec<u8> {
    let key = recipient_key_file(scratch);
    let input_file = scratch.write("input", input);
    let ciphertext = scratch.path(name);
    let output = run(&[
        Path::new("reference"),
        Path::new("encrypt"),
        &key,
        &input_file,
        &ciphertext,
    ]);
    assert!(
        output.status.success(),
        "encrypt failed: {}",
        describe(&output)
    );
    std::fs::read(&ciphertext).expect("encrypt wrote the ciphertext file")
}

/// The file the program is expected to refuse, and the words its message must contain.
fn assert_refused(output: &Output, output_file: &Path, words: &[&str]) {
    let message = String::from_utf8_lossy(&output.stderr).to_string();
    assert_eq!(output.status.code(), Some(1), "{}", describe(output));
    assert!(
        message.starts_with("verifiable-encryption: "),
        "the message does not start with the program's name: {}",
        describe(output)
    );
    for word in words {
        assert!(
            message.contains(word),
            "the message lacks {word:?}: {}",
            describe(output)
        );
    }
    assert!(!output_file.exists(), "a refusal wrote an output file");
}

/// A name, the key file, the message file and the words the refusal must contain.
type EncryptCase<'a> = (&'a str, Vec<u8>, Vec<u8>, Vec<&'a str>);

fn zero_ending_inputs() -> Vec<Vec<u8>> {
    let mut inputs: Vec<Vec<u8>> = vec![
        vec![],
        vec![0],
        b"a\0".to_vec(),
        b"verifiable data\0".to_vec(),
        vec![0; MAXIMUM_LENGTH],
    ];
    for length in [1, 30, 31, 32, 33, 61, 62, 63, 64, 92, 93] {
        let mut bytes: Vec<u8> = (0..length).map(|i| (i as u8) | 1).collect();
        *bytes.last_mut().unwrap() = 0;
        inputs.push(bytes);
    }
    inputs
}

#[test]
fn a_file_comes_back_exactly_with_its_final_zero_bytes() {
    for input in zero_ending_inputs() {
        let scratch = Scratch::new();
        encrypt_with_the_program(&scratch, &input, "ciphertext");
        let secret = secret_key_file(&scratch);
        let ciphertext = scratch.path("ciphertext");
        let recovered = scratch.path("recovered");
        let output = run(&[
            Path::new("reference"),
            Path::new("decrypt"),
            &secret,
            &ciphertext,
            &recovered,
        ]);
        assert!(
            output.status.success(),
            "decrypt failed: {}",
            describe(&output)
        );
        assert_eq!(
            std::fs::read(&recovered).unwrap(),
            input,
            "the recovered file differs from the file of {} bytes",
            input.len()
        );
    }
}

#[test]
fn two_encryptions_of_one_file_differ_and_both_open_to_the_file() {
    let scratch = Scratch::new();
    let input = b"verifiable data\0";
    let first = encrypt_with_the_program(&scratch, input, "first");
    let second = encrypt_with_the_program(&scratch, input, "second");
    assert_ne!(first, second);
    let secret = secret_key_file(&scratch);
    for name in ["first", "second"] {
        let ciphertext = scratch.path(name);
        let recovered = scratch.path("recovered");
        let output = run(&[
            Path::new("reference"),
            Path::new("decrypt"),
            &secret,
            &ciphertext,
            &recovered,
        ]);
        assert!(
            output.status.success(),
            "decrypt failed: {}",
            describe(&output)
        );
        assert_eq!(std::fs::read(&recovered).unwrap(), input);
    }
}

/// The ciphertext file is the ephemeral point, then the body, read here with the reference's own
/// decoders and opened with the reference's own decryption.
#[test]
fn a_ciphertext_file_is_the_ephemeral_point_then_the_body_and_each_draw_is_fresh() {
    let scratch = Scratch::new();
    let input = b"layout\0";
    let secret = recipient().secret;
    let mut salts = Vec::new();
    let mut points = Vec::new();
    for _ in 0..6 {
        let file = encrypt_with_the_program(&scratch, input, "ciphertext");
        assert_eq!(file.len(), 224);
        let ephemeral = decode_point(&file[..64]).expect("the first 64 bytes are a point");
        let body = decode_body(&file[64..]).expect("the last 160 bytes are a body");
        let opened = decrypt(&secret, &Ciphertext { ephemeral, body }).expect("opens");
        assert_eq!(opened.bytes, input);
        salts.push(opened.salt);
        points.push(file[..64].to_vec());
    }
    for (i, left) in salts.iter().enumerate() {
        assert!(*left < modulus());
        for right in &salts[i + 1..] {
            assert_ne!(left, right, "two encryptions drew one salt");
        }
    }
    for (i, left) in points.iter().enumerate() {
        for right in &points[i + 1..] {
            assert_ne!(left, right, "two encryptions drew one ephemeral scalar");
        }
    }
}

#[test]
fn encrypt_refuses_each_input_the_byte_format_refuses() {
    let public = recipient().public;
    let mut off_curve = encode_point(&public);
    off_curve[63] ^= 1;
    let mut identity = [0u8; 64];
    identity[63] = 1;
    // (0, -1) lies on the curve, has order two and is not in the subgroup.
    let mut order_two = [0u8; 64];
    order_two[32..].copy_from_slice(&hex(&hex_of_minus_one()).to_be_bytes());
    let mut x_too_large = encode_point(&public);
    x_too_large[..32].copy_from_slice(&plus_modulus(&public.x.to_u256()).to_be_bytes());
    let message = b"abc".to_vec();

    let cases: Vec<EncryptCase> = vec![
        (
            "a message of 94 bytes",
            encode_point(&public).to_vec(),
            vec![7; 94],
            vec!["length above 93"],
        ),
        (
            "a key of 63 bytes",
            encode_point(&public)[..63].to_vec(),
            message.clone(),
            vec!["recipient key", "wrong length"],
        ),
        (
            "a key of 65 bytes",
            [encode_point(&public).to_vec(), vec![0]].concat(),
            message.clone(),
            vec!["recipient key", "wrong length"],
        ),
        (
            "a key off the curve",
            off_curve.to_vec(),
            message.clone(),
            vec!["recipient key", "not on the curve"],
        ),
        (
            "the identity as a key",
            identity.to_vec(),
            message.clone(),
            vec!["recipient key", "identity"],
        ),
        (
            "a key outside the subgroup",
            order_two.to_vec(),
            message.clone(),
            vec!["recipient key", "not in the subgroup"],
        ),
        (
            "a key whose x is a valid value plus the modulus",
            x_too_large.to_vec(),
            message.clone(),
            vec!["recipient key", "x at or above the modulus"],
        ),
    ];
    for (name, key, input, words) in cases {
        let scratch = Scratch::new();
        let key_file = scratch.write("recipient-key", &key);
        let input_file = scratch.write("input", &input);
        let ciphertext = scratch.path("ciphertext");
        let output = run(&[
            Path::new("reference"),
            Path::new("encrypt"),
            &key_file,
            &input_file,
            &ciphertext,
        ]);
        eprintln!("case: {name}");
        assert_refused(&output, &ciphertext, &words);
    }
}

fn hex_of_minus_one() -> String {
    support::numbers::modulus_minus_one().to_hex()
}

/// A ciphertext file made with the reference from fixed inputs: the ephemeral point and the body
/// of the message, as 224 bytes.
fn honest_ciphertext() -> Vec<u8> {
    support::honest::encrypt_to_recipient(b"abc\0").into_file()
}

trait IntoFile {
    fn into_file(self) -> Vec<u8>;
}

impl IntoFile for verifiable_encryption::reference::encryption::Encryption {
    fn into_file(self) -> Vec<u8> {
        [
            encode_point(&self.ephemeral).to_vec(),
            encode_words(&self.body),
        ]
        .concat()
    }
}

/// A ciphertext file whose unmasked fields are exactly `fields`, masked with the test recipient's
/// shared point.
fn ciphertext_of_fields(fields: [U256; 5]) -> Vec<u8> {
    let ephemeral = multiply(&ephemeral_scalar(), &generator());
    let shared = multiply(&ephemeral_scalar(), &recipient().public);
    let plaintext = fields.map(|n| Field::from_canonical(&n).expect("below the modulus"));
    let body = mask(&plaintext, &shared, &ephemeral);
    [encode_point(&ephemeral).to_vec(), encode_words(&body)].concat()
}

#[test]
fn decrypt_refuses_each_ciphertext_the_byte_format_refuses() {
    let honest = honest_ciphertext();
    let point = |bytes: &[u8]| [bytes.to_vec(), honest[64..].to_vec()].concat();
    let public = recipient().public;
    let mut off_curve = encode_point(&multiply(&ephemeral_scalar(), &generator()));
    off_curve[63] ^= 1;
    let mut identity = [0u8; 64];
    identity[63] = 1;
    let mut order_two = [0u8; 64];
    order_two[32..].copy_from_slice(&hex(&hex_of_minus_one()).to_be_bytes());
    let mut x_too_large = encode_point(&public);
    x_too_large[..32].copy_from_slice(&plus_modulus(&public.x.to_u256()).to_be_bytes());
    let word_at = |index: usize, value: &U256| {
        let mut bytes = honest.clone();
        bytes[64 + 32 * index..64 + 32 * (index + 1)].copy_from_slice(&value.to_be_bytes());
        bytes
    };
    let salt = salt();
    let n = |value: u64| U256::from_u64(value);

    let cases: Vec<(&str, Vec<u8>, Vec<&str>)> = vec![
        (
            "a body with an extra field",
            [honest.clone(), vec![0; 32]].concat(),
            vec!["body", "wrong length"],
        ),
        (
            "a body with a field missing",
            honest[..honest.len() - 32].to_vec(),
            vec!["body", "wrong length"],
        ),
        (
            "a file shorter than the point",
            honest[..63].to_vec(),
            vec!["ephemeral point", "wrong length"],
        ),
        (
            "a body field equal to the modulus",
            word_at(2, &modulus()),
            vec!["body", "field 3", "at or above the modulus"],
        ),
        (
            "a body field that is a valid value plus the modulus",
            word_at(0, &plus_modulus(&n(5))),
            vec!["body", "field 1", "at or above the modulus"],
        ),
        (
            "an ephemeral point off the curve",
            point(&off_curve),
            vec!["ephemeral point", "not on the curve"],
        ),
        (
            "the identity as the ephemeral point",
            point(&identity),
            vec!["ephemeral point", "identity"],
        ),
        (
            "an ephemeral point outside the subgroup",
            point(&order_two),
            vec!["ephemeral point", "not in the subgroup"],
        ),
        (
            "an ephemeral point whose x is a valid value plus the modulus",
            point(&x_too_large),
            vec!["ephemeral point", "x at or above the modulus"],
        ),
        (
            "unmasked fields claiming a length of 94",
            ciphertext_of_fields([salt, n(94), n(0), n(0), n(0)]),
            vec!["length above 93"],
        ),
        (
            "an unmasked slot of 256^31",
            ciphertext_of_fields([salt, n(1), slot_limit(), n(0), n(0)]),
            vec!["slot above 248 bits"],
        ),
    ];
    for (name, ciphertext, words) in cases {
        let scratch = Scratch::new();
        let secret = secret_key_file(&scratch);
        let file = scratch.write("ciphertext", &ciphertext);
        let recovered = scratch.path("recovered");
        let output = run(&[
            Path::new("reference"),
            Path::new("decrypt"),
            &secret,
            &file,
            &recovered,
        ]);
        eprintln!("case: {name}");
        assert_refused(&output, &recovered, &words);
    }
}

#[test]
fn decrypt_refuses_unmasked_padding_that_is_not_zero() {
    // The message is one byte, 0x41, and the second byte of the first slot is 0x42.
    let slot = hex(&format!("4142{}", "00".repeat(29)));
    let ciphertext =
        ciphertext_of_fields([salt(), U256::from_u64(1), slot, U256::ZERO, U256::ZERO]);
    let scratch = Scratch::new();
    let secret = secret_key_file(&scratch);
    let file = scratch.write("ciphertext", &ciphertext);
    let recovered = scratch.path("recovered");
    let output = run(&[
        Path::new("reference"),
        Path::new("decrypt"),
        &secret,
        &file,
        &recovered,
    ]);
    assert_refused(&output, &recovered, &["nonzero padding"]);
}

#[test]
fn decrypt_refuses_a_secret_key_that_is_not_a_scalar() {
    let honest = honest_ciphertext();
    let order = support::subgroup_order();
    let cases: Vec<(&str, Vec<u8>, Vec<&str>)> = vec![
        ("31 bytes", vec![1; 31], vec!["secret key", "31 bytes"]),
        (
            "33 bytes",
            vec![1; 33],
            vec!["secret key", "more than 32 bytes"],
        ),
        ("zero", vec![0; 32], vec!["secret key", "valid scalar"]),
        (
            "the subgroup order",
            order.to_be_bytes().to_vec(),
            vec!["secret key", "valid scalar"],
        ),
    ];
    for (name, secret_bytes, words) in cases {
        let scratch = Scratch::new();
        let secret = scratch.write("secret-key", &secret_bytes);
        let file = scratch.write("ciphertext", &honest);
        let recovered = scratch.path("recovered");
        let output = run(&[
            Path::new("reference"),
            Path::new("decrypt"),
            &secret,
            &file,
            &recovered,
        ]);
        eprintln!("case: {name}");
        assert_refused(&output, &recovered, &words);
    }
}

#[test]
fn a_file_that_cannot_be_read_is_refused_without_an_output_file() {
    let scratch = Scratch::new();
    let key = scratch.path("no-such-key");
    let input = scratch.write("input", b"abc");
    let ciphertext = scratch.path("ciphertext");
    let output = run(&[
        Path::new("reference"),
        Path::new("encrypt"),
        &key,
        &input,
        &ciphertext,
    ]);
    assert_refused(&output, &ciphertext, &["no-such-key"]);
}

#[test]
fn format_prints_the_byte_format_page_and_its_trailing_zero_example() {
    let output = run_words(&["format"]);
    assert!(
        output.status.success(),
        "format failed: {}",
        describe(&output)
    );
    let page = std::fs::read(support::checkout().join("docs/project/byte-format.md")).unwrap();
    assert_eq!(
        output.stdout, page,
        "format prints something else than the page"
    );

    // The example of the page is what the reference computes: encode 7 [0x41, 0].
    let fields = encode(&U256::from_u64(7), &[0x41, 0]).unwrap();
    let rendered = format!(
        "[{}, {}, 0x41 · 256^30, {}, {}]",
        fields[0].0[0], fields[1].0[0], fields[3].0[0], fields[4].0[0]
    );
    assert_eq!(fields[2], hex(&format!("41{}", "00".repeat(30))));
    assert_eq!(rendered, "[7, 2, 0x41 · 256^30, 0, 0]");
    assert!(
        String::from_utf8(output.stdout)
            .unwrap()
            .contains(&rendered),
        "the printed text lacks the trailing-zero example"
    );
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

/// The fixed test inputs, as text and as the raw bytes of the integer.
fn fixed_inputs() -> Vec<(&'static str, Vec<u8>)> {
    [RECIPIENT_SECRET, EPHEMERAL_SCALAR, SALT]
        .into_iter()
        .flat_map(|text| {
            [
                (text, text.as_bytes().to_vec()),
                (text, hex(text).to_be_bytes().to_vec()),
            ]
        })
        .collect()
}

#[test]
fn the_released_program_holds_none_of_the_fixed_test_inputs() {
    let program = std::fs::read(PROGRAM).unwrap();
    let harness = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    for (name, needle) in fixed_inputs() {
        assert!(!contains(&program, &needle), "the program holds {name}");
    }
    // The search can find what it looks for: the test harness holds the text, and a file that
    // ends with the raw bytes holds them.
    assert!(contains(&harness, RECIPIENT_SECRET.as_bytes()));
    for (name, needle) in fixed_inputs() {
        let planted = [program.clone(), needle.clone()].concat();
        assert!(contains(&planted, &needle), "the search missed {name}");
    }
}

/// Run the program and kill it when it has not finished in `seconds`: a command that reads a
/// file without a bound never finishes on an endless file.
fn run_within(arguments: &[&Path], seconds: u64) -> Output {
    let mut child = Command::new(PROGRAM)
        .args(arguments)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("the program starts");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(seconds);
    loop {
        if child.try_wait().unwrap().is_some() {
            return child.wait_with_output().unwrap();
        }
        if std::time::Instant::now() > deadline {
            child.kill().unwrap();
            let _ = child.wait();
            panic!("the program was still reading after {seconds} seconds: {arguments:?}");
        }
        std::thread::sleep(std::time::Duration::from_millis(20));
    }
}

/// Each input file is read only as far as the format can hold, so an endless file is refused for
/// its length and does not exhaust memory.
#[test]
fn every_input_file_is_read_within_the_size_the_format_can_hold() {
    let scratch = Scratch::new();
    let key = recipient_key_file(&scratch);
    let secret = secret_key_file(&scratch);
    let endless = Path::new("/dev/zero");
    let ciphertext = scratch.path("ciphertext");
    let honest = scratch.write("honest-ciphertext", &honest_ciphertext());
    let recovered = scratch.path("recovered");
    let reference = Path::new("reference");

    let output = run_within(
        &[reference, Path::new("encrypt"), &key, endless, &ciphertext],
        30,
    );
    assert_refused(
        &output,
        &ciphertext,
        &["length above 93", "more than 93 bytes"],
    );
    let output = run_within(
        &[reference, Path::new("encrypt"), endless, &key, &ciphertext],
        30,
    );
    assert_refused(
        &output,
        &ciphertext,
        &["recipient key", "more than 64 bytes"],
    );
    let output = run_within(
        &[
            reference,
            Path::new("decrypt"),
            endless,
            &honest,
            &recovered,
        ],
        30,
    );
    assert_refused(&output, &recovered, &["secret key", "more than 32 bytes"]);
    let output = run_within(
        &[
            reference,
            Path::new("decrypt"),
            &secret,
            endless,
            &recovered,
        ],
        30,
    );
    assert_refused(&output, &recovered, &["ephemeral point"]);
}

/// A file name is bytes on Linux; one that is not text is a valid name and works.
#[test]
fn file_names_that_are_not_text_work() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let scratch = Scratch::new();
    let name = |bytes: &[u8]| scratch.0.join(OsStr::from_bytes(bytes));
    let key = name(b"key-\xff");
    let message = name(b"message-\xfe\xff");
    let ciphertext = name(b"ciphertext-\xc0");
    let recovered = name(b"recovered-\x80");
    std::fs::write(&key, encode_point(&recipient().public)).unwrap();
    std::fs::write(&message, b"ab\0").unwrap();
    let secret = secret_key_file(&scratch);
    let output = run(&[
        Path::new("reference"),
        Path::new("encrypt"),
        &key,
        &message,
        &ciphertext,
    ]);
    assert!(
        output.status.success(),
        "encrypt failed: {}",
        describe(&output)
    );
    let output = run(&[
        Path::new("reference"),
        Path::new("decrypt"),
        &secret,
        &ciphertext,
        &recovered,
    ]);
    assert!(
        output.status.success(),
        "decrypt failed: {}",
        describe(&output)
    );
    assert_eq!(std::fs::read(&recovered).unwrap(), b"ab\0");
}
