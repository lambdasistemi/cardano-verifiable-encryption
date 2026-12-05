//! Output files written all or none, never over a file that exists.
//!
//! Every file is staged beside its destination, with its mode from creation, and then placed with
//! a hard link, which fails when the destination entry exists however the path to it is spelled
//! and however many mounts reach its directory. When a placement fails, the files this write
//! placed and staged are removed and nothing else is. A crash between two placements is not
//! covered.

use std::ffi::OsString;
use std::fs::OpenOptions;
use std::io::{self, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::{Path, PathBuf};

/// One file to write.
pub struct Destination<'a> {
    pub path: &'a Path,
    pub bytes: &'a [u8],
    /// Readable by the owner only, from creation.
    pub private: bool,
}

/// Why the files were not written.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WriteError(pub String);

impl std::fmt::Display for WriteError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The directory and the name of a path, the directory as the system names it when it exists.
fn split(path: &Path) -> (PathBuf, OsString) {
    let directory = match path.parent() {
        Some(parent) if !parent.as_os_str().is_empty() => parent.to_path_buf(),
        _ => PathBuf::from("."),
    };
    let directory = directory.canonicalize().unwrap_or(directory);
    (
        directory,
        path.file_name().map(OsString::from).unwrap_or_default(),
    )
}

/// Whether two paths name one file: the same directory and name, or the same existing file.
pub fn same_file(first: &Path, second: &Path) -> bool {
    if split(first) == split(second) {
        return true;
    }
    match (std::fs::metadata(first), std::fs::metadata(second)) {
        (Ok(a), Ok(b)) => (a.dev(), a.ino()) == (b.dev(), b.ino()),
        _ => false,
    }
}

fn sibling(path: &Path, kind: &str, index: usize) -> PathBuf {
    let (directory, name) = split(path);
    let mut hidden = OsString::from(".");
    hidden.push(name);
    hidden.push(format!(".{kind}-{}-{index}", std::process::id()));
    directory.join(hidden)
}

/// Where the file at `index` of a write is staged before it is placed.
pub fn staging_path(destination: &Path, index: usize) -> PathBuf {
    sibling(destination, "staged", index)
}

/// The staged files this write has created, and no others: a name that was already taken is never
/// recorded, so cleaning up never removes a file this write did not create.
struct Made {
    staged: Vec<Option<PathBuf>>,
    placed: Vec<PathBuf>,
}

impl Made {
    fn remove_staged(&mut self) {
        for path in self.staged.iter_mut().filter_map(Option::take) {
            let _ = std::fs::remove_file(path);
        }
    }

    fn remove_everything(&mut self) {
        for path in self.placed.drain(..).rev() {
            let _ = std::fs::remove_file(path);
        }
        self.remove_staged();
    }
}

/// Create the staged file with its mode. The name is recorded in `slot` only once the file
/// exists, and this write created it.
fn stage(path: PathBuf, destination: &Destination, slot: &mut Option<PathBuf>) -> io::Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(if destination.private { 0o600 } else { 0o644 })
        .open(&path)?;
    *slot = Some(path);
    file.write_all(destination.bytes)?;
    file.sync_all()
}

/// Write every file, or none. A destination that exists is refused and left as it is.
pub fn write_all_or_none(files: &[Destination]) -> Result<(), WriteError> {
    write_with(files, &mut |staged, destination| {
        std::fs::hard_link(staged, destination)
    })
}

/// The same, with the step that places a staged file supplied, so that a test can make it fail or
/// make a destination appear while the files are being placed. The step must not replace an
/// existing entry.
pub fn write_with(
    files: &[Destination],
    place: &mut dyn FnMut(&Path, &Path) -> io::Result<()>,
) -> Result<(), WriteError> {
    check_destinations(&files.iter().map(|file| file.path).collect::<Vec<_>>())?;
    let staged: Vec<PathBuf> = (0..files.len())
        .map(|index| staging_path(files[index].path, index))
        .collect();
    let mut made = Made {
        staged: vec![None; files.len()],
        placed: Vec::new(),
    };
    let fail = |path: &Path, error: io::Error| {
        WriteError(format!("cannot write {}: {error}", path.display()))
    };
    for (index, file) in files.iter().enumerate() {
        if let Err(error) = stage(staged[index].clone(), file, &mut made.staged[index]) {
            made.remove_everything();
            return Err(fail(file.path, error));
        }
    }
    for (index, file) in files.iter().enumerate() {
        if let Err(error) = place(&staged[index], file.path) {
            made.remove_everything();
            return Err(fail(file.path, error));
        }
        made.placed.push(file.path.to_path_buf());
    }
    made.remove_staged();
    Ok(())
}

/// Refuse destinations that name one file twice or that exist, before anything is made. The
/// placement of each file is what keeps an existing file safe; this gives the message, and lets a
/// command refuse before it does expensive work.
pub fn check_destinations(paths: &[&Path]) -> Result<(), WriteError> {
    for (index, path) in paths.iter().enumerate() {
        for other in &paths[..index] {
            if same_file(path, other) {
                return Err(WriteError(format!(
                    "{} and {} are the same file; each output needs its own",
                    other.display(),
                    path.display()
                )));
            }
        }
        if std::fs::symlink_metadata(path).is_ok() {
            return Err(WriteError(format!(
                "{} already exists; it is not replaced",
                path.display()
            )));
        }
    }
    Ok(())
}
