//! The `verifiable-encryption` command line: a teaching example with whole numbers, and the
//! reference commands that encrypt a file to a key and open it again.

use std::ffi::OsString;
use std::io::{Read, Write};
use std::path::Path;
use std::process::ExitCode;
use verifiable_encryption::command::{
    self, CIPHERTEXT_BYTES, MESSAGE_BYTES, POINT_BYTES, SECRET_KEY_BYTES,
};

const USAGE: &str = "usage: verifiable-encryption example
       verifiable-encryption format
       verifiable-encryption reference encrypt RECIPIENT-KEY-FILE MESSAGE-FILE CIPHERTEXT-FILE
       verifiable-encryption reference decrypt SECRET-KEY-FILE CIPHERTEXT-FILE MESSAGE-FILE";

/// The file, up to one byte more than the format can hold: a longer file is refused for its
/// length, and an endless one is not read to its end.
fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let fail = |error: std::io::Error| format!("cannot read {}: {error}", path.display());
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    Ok(bytes)
}

/// Write the file only when there is a result to write.
fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}

fn encrypt(key: &Path, message: &Path, ciphertext: &Path) -> Result<(), String> {
    let file = command::encrypt_file(
        &read(key, POINT_BYTES)?,
        &read(message, MESSAGE_BYTES)?,
        &mut command::operating_system,
    )
    .map_err(|refusal| refusal.to_string())?;
    write(ciphertext, &file)
}

fn decrypt(secret: &Path, ciphertext: &Path, message: &Path) -> Result<(), String> {
    let bytes = command::decrypt_file(
        &read(secret, SECRET_KEY_BYTES)?,
        &read(ciphertext, CIPHERTEXT_BYTES)?,
    )
    .map_err(|refusal| refusal.to_string())?;
    write(message, &bytes)
}

fn format() -> Result<(), String> {
    std::io::stdout()
        .write_all(command::FORMAT.as_bytes())
        .map_err(|error| format!("cannot write the specification: {error}"))
}

fn example() -> Result<(), String> {
    for line in verifiable_encryption::example::lines().map_err(|error| error.to_string())? {
        println!("{line}");
    }
    Ok(())
}

fn main() -> ExitCode {
    // File names are bytes on Linux and need not be text; only the command words are compared.
    let args: Vec<OsString> = std::env::args_os().skip(1).collect();
    let words: Vec<Option<&str>> = args.iter().map(|argument| argument.to_str()).collect();
    let path = |index: usize| Path::new(&args[index]);
    let result = match words.as_slice() {
        [Some("example")] => example(),
        [Some("format")] => format(),
        [Some("reference"), Some("encrypt"), _, _, _] => encrypt(path(2), path(3), path(4)),
        [Some("reference"), Some("decrypt"), _, _, _] => decrypt(path(2), path(3), path(4)),
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::FAILURE;
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            eprintln!("verifiable-encryption: {message}");
            ExitCode::FAILURE
        }
    }
}
