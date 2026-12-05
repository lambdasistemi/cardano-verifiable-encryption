//! The files the commands read and write.

use std::io::Read;
use std::path::Path;

/// The file, up to one byte more than the format can hold: a longer file is refused for its
/// length, and an endless one is not read to its end.
pub fn read(path: &Path, limit: usize) -> Result<Vec<u8>, String> {
    let fail = |error: std::io::Error| format!("cannot read {}: {error}", path.display());
    let mut bytes = Vec::new();
    std::fs::File::open(path)
        .map_err(fail)?
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(fail)?;
    Ok(bytes)
}

/// The file as text, refused when it is longer than the limit or is not text.
pub fn read_text(path: &Path, limit: usize) -> Result<String, String> {
    let bytes = read(path, limit)?;
    if bytes.len() > limit {
        return Err(format!("{}: more than {limit} bytes", path.display()));
    }
    String::from_utf8(bytes).map_err(|_| format!("{}: not text", path.display()))
}

/// Write the file only when there is a result to write.
pub fn write(path: &Path, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|error| format!("cannot write {}: {error}", path.display()))
}
