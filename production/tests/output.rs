//! Writing files all or none: every file with its mode from creation, nothing left when one
//! cannot be written, and an existing entry never replaced.

use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use verifiable_encryption_production::output::{
    staging_path, write_all_or_none, write_with, Destination,
};

struct Scratch(PathBuf);

impl Scratch {
    fn new() -> Scratch {
        static COUNT: AtomicUsize = AtomicUsize::new(0);
        let path = std::env::temp_dir().join(format!(
            "verifiable-encryption-output-{}-{}",
            std::process::id(),
            COUNT.fetch_add(1, Ordering::SeqCst)
        ));
        std::fs::create_dir_all(&path).unwrap();
        Scratch(path)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.join(name)
    }

    fn names(&self) -> Vec<String> {
        let mut names: Vec<String> = std::fs::read_dir(&self.0)
            .unwrap()
            .map(|e| e.unwrap().file_name().into_string().unwrap())
            .collect();
        names.sort();
        names
    }
}

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn mode(path: &Path) -> u32 {
    std::fs::metadata(path).unwrap().permissions().mode() & 0o777
}

/// Every entry of the directory with its bytes (or what reading it says).
fn snapshot(scratch: &Scratch) -> Vec<(String, Vec<u8>)> {
    scratch
        .names()
        .into_iter()
        .map(|name| {
            let bytes = std::fs::read(scratch.path(&name))
                .unwrap_or_else(|error| format!("unreadable: {error}").into_bytes());
            (name, bytes)
        })
        .collect()
}

fn files<'a>(paths: &'a [PathBuf], bytes: &'a [u8]) -> Vec<Destination<'a>> {
    paths
        .iter()
        .map(|path| Destination {
            path,
            bytes,
            private: false,
        })
        .collect()
}

#[test]
fn every_file_is_written_the_private_one_for_its_owner_only_and_nothing_else_is_left() {
    let scratch = Scratch::new();
    let (secret, public) = (scratch.path("secret"), scratch.path("public"));
    write_all_or_none(&[
        Destination {
            path: &secret,
            bytes: b"private bytes",
            private: true,
        },
        Destination {
            path: &public,
            bytes: b"public bytes",
            private: false,
        },
    ])
    .unwrap();
    assert_eq!(std::fs::read(&secret).unwrap(), b"private bytes");
    assert_eq!(std::fs::read(&public).unwrap(), b"public bytes");
    assert_eq!(mode(&secret), 0o600);
    assert_eq!(mode(&public) & 0o022, 0, "not writable by group or others");
    assert_eq!(scratch.names(), ["public", "secret"]);
}

#[test]
fn a_file_that_cannot_be_written_leaves_none_of_them() {
    let scratch = Scratch::new();
    let first = scratch.path("first");
    let second = scratch.path("missing-directory").join("second");
    let error = write_all_or_none(&files(&[first, second], b"x")).unwrap_err();
    assert!(!error.0.is_empty());
    assert_eq!(
        scratch.names(),
        Vec::<String>::new(),
        "no file, no temporary file"
    );
}

#[test]
fn two_names_for_one_file_are_refused_before_anything_is_written() {
    let scratch = Scratch::new();
    let paths = [scratch.path("one"), scratch.path("./one")];
    write_all_or_none(&files(&paths, b"a")).unwrap_err();
    assert_eq!(scratch.names(), Vec::<String>::new());
}

#[test]
fn a_second_spelling_of_one_directory_through_a_symbolic_link_is_refused() {
    let scratch = Scratch::new();
    std::fs::create_dir(scratch.path("real")).unwrap();
    std::os::unix::fs::symlink(scratch.path("real"), scratch.path("alias")).unwrap();
    let paths = [scratch.path("real/key"), scratch.path("alias/key")];
    write_all_or_none(&files(&paths, b"a")).unwrap_err();
    assert_eq!(
        std::fs::read_dir(scratch.path("real")).unwrap().count(),
        0,
        "nothing written under either spelling"
    );
}

#[test]
fn an_existing_destination_is_refused_and_every_entry_is_left_as_it_was() {
    let scratch = Scratch::new();
    let (one, two) = (scratch.path("one"), scratch.path("two"));
    // A file, a directory and a dangling symbolic link at the destination, each beside a free one.
    std::fs::write(&one, b"old one").unwrap();
    std::fs::create_dir(scratch.path("directory")).unwrap();
    std::os::unix::fs::symlink(scratch.path("nowhere"), scratch.path("dangling")).unwrap();
    for taken in [
        one.clone(),
        scratch.path("directory"),
        scratch.path("dangling"),
    ] {
        for order in [[taken.clone(), two.clone()], [two.clone(), taken.clone()]] {
            let before = snapshot(&scratch);
            let error = write_all_or_none(&files(&order, b"new")).unwrap_err();
            assert!(error.0.contains("already exists"), "{}", error.0);
            assert_eq!(snapshot(&scratch), before, "{taken:?}");
        }
    }
}

#[test]
fn a_failure_while_placing_the_second_file_removes_the_first_and_leaves_nothing() {
    let scratch = Scratch::new();
    let (one, two) = (scratch.path("one"), scratch.path("two"));
    let mut placed = 0;
    let error = write_with(
        &files(&[one.clone(), two.clone()], b"new"),
        &mut |from, to| {
            placed += 1;
            if placed == 2 {
                return Err(io::Error::other("the second placement fails"));
            }
            std::fs::hard_link(from, to)
        },
    )
    .unwrap_err();
    assert!(
        error.0.contains("the second placement fails"),
        "{}",
        error.0
    );
    assert_eq!(
        placed, 2,
        "the failing step was reached after one placement"
    );
    assert_eq!(scratch.names(), Vec::<String>::new());
}

#[test]
fn a_destination_that_appears_while_the_files_are_placed_is_never_replaced() {
    // The same entry reached by a spelling the early checks cannot see (a second mount of one
    // directory) is an entry that exists when the placement is made: the stand-in creates it just
    // before the second placement.
    let scratch = Scratch::new();
    let (one, two) = (scratch.path("one"), scratch.path("two"));
    let mut placed = 0;
    let error = write_with(
        &files(&[one.clone(), two.clone()], b"new"),
        &mut |from, to| {
            placed += 1;
            if placed == 2 {
                std::fs::write(to, b"somebody else's file").unwrap();
            }
            std::fs::hard_link(from, to)
        },
    )
    .unwrap_err();
    assert!(error.0.contains("exists"), "{}", error.0);
    assert_eq!(
        snapshot(&scratch),
        [("two".to_string(), b"somebody else's file".to_vec())],
        "the file of another is intact and the first placement is removed"
    );
}

#[test]
fn no_destination_may_be_the_staging_path_of_another_output() {
    // Every ordered pair of two and of three outputs, the staging name written plainly and
    // through `./`.
    for count in [2usize, 3] {
        for target in 0..count {
            for other in (0..count).filter(|other| *other != target) {
                for alias in [false, true] {
                    let scratch = Scratch::new();
                    let mut paths: Vec<PathBuf> = (0..count)
                        .map(|i| scratch.path(&format!("out{i}")))
                        .collect();
                    let working = staging_path(&paths[target], target);
                    paths[other] = if alias {
                        scratch.0.join(".").join(working.file_name().unwrap())
                    } else {
                        working
                    };
                    write_all_or_none(&files(&paths, b"payload")).unwrap_err();
                    assert_eq!(
                        scratch.names(),
                        Vec::<String>::new(),
                        "{count} files, {other} named as the staging path of {target}, alias {alias}"
                    );
                }
            }
        }
    }
}

#[test]
fn a_private_payload_never_lands_on_a_public_destination_through_a_working_name() {
    let scratch = Scratch::new();
    let public = scratch.path("public");
    let secret = staging_path(&public, 1);
    write_all_or_none(&[
        Destination {
            path: &secret,
            bytes: b"the secret",
            private: true,
        },
        Destination {
            path: &public,
            bytes: b"the public part",
            private: false,
        },
    ])
    .unwrap_err();
    assert!(!public.exists(), "no public file holds the secret");
    assert!(!secret.exists());
}

#[test]
fn a_refusal_over_a_taken_staging_name_leaves_every_existing_file_byte_identical() {
    for taken in ["first", "second"] {
        let scratch = Scratch::new();
        let (one, two) = (scratch.path("one"), scratch.path("two"));
        let occupied = match taken {
            "first" => staging_path(&one, 0),
            _ => staging_path(&two, 1),
        };
        std::fs::write(&occupied, b"somebody else's file").unwrap();
        let before = snapshot(&scratch);
        write_all_or_none(&files(&[one.clone(), two.clone()], b"new")).unwrap_err();
        assert_eq!(
            snapshot(&scratch),
            before,
            "the {taken} staging name is taken"
        );
    }
}
