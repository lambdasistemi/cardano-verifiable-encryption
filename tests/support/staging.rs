// Each test binary that includes this module uses part of it.
#![allow(dead_code)]

//! A staged archive to run the program in, and a statement made by the program's own commands.

use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::OnceLock;

pub const PROGRAM: &str = env!("CARGO_BIN_EXE_verifiable-encryption");

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

pub fn unhex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|at| u8::from_str_radix(&text[at..at + 2], 16).expect("hexadecimal"))
        .collect()
}

pub fn describe(output: &Output) -> String {
    format!(
        "status {:?}, stdout {:?}, stderr {:?}",
        output.status.code(),
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    )
}

pub fn stdout(output: &Output) -> String {
    String::from_utf8_lossy(&output.stdout).into_owned()
}

pub fn stderr(output: &Output) -> String {
    String::from_utf8_lossy(&output.stderr).into_owned()
}

pub fn succeeded(output: Output) -> Output {
    assert!(output.status.success(), "{}", describe(&output));
    output
}

/// A working directory of its own with the archive directory inside it.
pub struct Scratch(PathBuf);

impl Scratch {
    pub fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-chain-commands-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    pub fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    pub fn write(&self, name: &str, contents: &[u8]) -> PathBuf {
        let path = self.path(name);
        std::fs::write(&path, contents).unwrap();
        path
    }

    /// The program of the staged archive, run in the working directory.
    pub fn run(&self, arguments: &[&str]) -> Output {
        self.run_with_path(arguments, None)
    }

    /// The same, with a directory put first on the search path of the program when one is given: it
    /// holds a program of the name a command might look up there.
    pub fn run_with_path(&self, arguments: &[&str], path: Option<&Path>) -> Output {
        // A program copied a moment ago can still be held open for writing by a child that another
        // test forked in that moment: the system says so with "text file busy".
        for _ in 0..100 {
            let mut command = Command::new(self.path("archive/verifiable-encryption"));
            command.current_dir(&self.0).args(arguments);
            if let Some(path) = path {
                let existing = std::env::var_os("PATH").unwrap_or_default();
                let mut search = std::ffi::OsString::from(path);
                search.push(":");
                search.push(existing);
                command.env("PATH", search);
            }
            match command.output() {
                Err(error) if error.kind() == std::io::ErrorKind::ExecutableFileBusy => {
                    std::thread::sleep(std::time::Duration::from_millis(50));
                }
                other => return other.expect("the program starts"),
            }
        }
        panic!("the program is still busy after five seconds")
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub fn package(variable: &str) -> PathBuf {
    PathBuf::from(
        std::env::var_os(variable)
            .unwrap_or_else(|| panic!("{variable} must name the package of that name")),
    )
}

/// A working directory whose archive holds the program, the manifest, the keys and the compiled
/// policy.
pub fn staged() -> Scratch {
    let scratch = Scratch::new();
    let archive = scratch.path("archive");
    std::fs::create_dir(&archive).unwrap();
    let program = archive.join("verifiable-encryption");
    std::fs::copy(PROGRAM, &program).unwrap();
    std::fs::set_permissions(&program, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::copy(
        concat!(env!("CARGO_MANIFEST_DIR"), "/setup/manifest.txt"),
        archive.join("manifest.txt"),
    )
    .unwrap();
    let keys = package("VERIFIABLE_ENCRYPTION_DEVELOPMENT_KEYS");
    std::fs::create_dir(archive.join("keys")).unwrap();
    for name in ["proving-key.bin", "verification-key.bin"] {
        let copy = archive.join("keys").join(name);
        std::fs::copy(keys.join("keys").join(name), &copy).unwrap();
        std::fs::set_permissions(&copy, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
    std::fs::create_dir(archive.join("policy")).unwrap();
    std::fs::copy(
        package("VERIFIABLE_ENCRYPTION_COMPILED_POLICY").join("recipient-policy.json"),
        archive.join("policy/recipient-policy.json"),
    )
    .unwrap();
    scratch
}

/// What the sender holds: a recipient key, the ciphertext and the plaintext hash, and the proof the
/// encryption made for the statement.
pub struct Statement {
    pub key: Vec<u8>,
    pub ciphertext: Vec<u8>,
    pub plaintext_hash: Vec<u8>,
    pub public_inputs: Vec<u8>,
    pub proof: Vec<u8>,
}

/// A statement made by the program with fresh randomness: a key pair, the salted hash of a message,
/// the encryption and its proof. Made once for the whole run: one proof takes seconds.
pub fn statement() -> &'static Statement {
    static STATEMENT: OnceLock<Statement> = OnceLock::new();
    STATEMENT.get_or_init(|| {
        let scratch = staged();
        scratch.write("message", b"the file the sender attests to");
        succeeded(scratch.run(&["keygen", "secret.key", "public.key"]));
        succeeded(scratch.run(&["prepare-hash", "message", "record", "hash"]));
        succeeded(scratch.run(&[
            "encrypt-prove",
            "public.key",
            "message",
            "record",
            "hash",
            "ciphertext",
            "proof",
            "public-inputs",
        ]));
        let read = |name: &str| std::fs::read(scratch.path(name)).unwrap();
        Statement {
            key: read("public.key"),
            ciphertext: read("ciphertext"),
            plaintext_hash: read("hash"),
            public_inputs: read("public-inputs"),
            proof: read("proof"),
        }
    })
}
