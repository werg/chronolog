//! The jet translator pin covers every file of this workspace the jet guest compiles: a change to
//! any of them (this crate's sources included) changes it, and a file the guest does not compile
//! leaves it alone.

use chronolog_wasi_proof_core::sources::{jet_sources, jet_sources_digest};
use std::path::{Path, PathBuf};

fn wasi_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("..")
}

fn digest(root: &Path) -> String {
    jet_sources_digest(&jet_sources(root).unwrap()).unwrap()
}

/// A scratch copy of both crate directories (without build output), plus one test file of this
/// crate; removed when dropped, also when an assertion fails.
struct Scratch(PathBuf);

impl Drop for Scratch {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn scratch() -> Scratch {
    let root = std::env::temp_dir().join(format!("chronolog-jet-sources-{}-{:?}", std::process::id(), std::thread::current().id()));
    let _ = std::fs::remove_dir_all(&root);
    for dir in ["guest-jet", "core"] {
        copy_tree(&wasi_root().join(dir), &root.join(dir));
    }
    std::fs::create_dir_all(root.join("core/tests")).unwrap();
    std::fs::write(root.join("core/tests/probe.rs"), "fn main() {}\n").unwrap();
    Scratch(root)
}

fn copy_tree(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).unwrap();
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        if entry.file_name() == "target" {
            continue;
        }
        if entry.path().is_dir() {
            copy_tree(&entry.path(), &to.join(entry.file_name()));
        } else {
            std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
        }
    }
}

fn append(root: &Path, path: &str) {
    let mut bytes = std::fs::read(root.join(path)).unwrap();
    bytes.extend_from_slice(b"\n// changed\n");
    std::fs::write(root.join(path), bytes).unwrap();
}

#[test]
fn the_pin_lists_every_file_the_jet_guest_compiles() {
    let listed: Vec<String> = jet_sources(&wasi_root()).unwrap().into_iter().map(|(path, _)| path).collect();
    // Plain assert_eq!: the mutation runner takes only `assertion ... failed` panics as evidence
    let missing: Vec<&str> = ["core/Cargo.toml", "core/src/lib.rs", "core/src/vfs.rs", "core/src/sources.rs", "guest-jet/Cargo.lock",
        "guest-jet/Cargo.toml", "guest-jet/build.rs", "guest-jet/src/main.rs", "guest-jet/runtime/jet-rt.c",
        "guest-jet/runtime/include/wasm-rt.h"].into_iter().filter(|path| !listed.iter().any(|p| p == path)).collect();
    assert_eq!(missing, Vec::<&str>::new(), "files the jet guest compiles that the pin leaves out");
    let tests: Vec<&String> = listed.iter().filter(|p| p.starts_with("core/tests/")).collect();
    assert_eq!(tests, Vec::<&String>::new(), "test files are not compiled into the guest");
    let mut sorted = listed.clone();
    sorted.sort();
    assert_eq!(listed, sorted);
}

#[test]
fn a_change_to_a_compiled_file_changes_the_pin_and_another_file_does_not() {
    let scratch = scratch();
    let root = scratch.0.as_path();
    let base = digest(root);
    // Not compiled into the guest: the pin stays
    append(root, "core/tests/probe.rs");
    assert_eq!(digest(root), base);
    for path in ["core/src/vfs.rs", "core/Cargo.toml", "guest-jet/Cargo.lock", "guest-jet/runtime/include/wasm-rt.h", "guest-jet/src/main.rs"] {
        let original = std::fs::read(root.join(path)).unwrap();
        append(root, path);
        assert_ne!(digest(root), base, "a change to {path} leaves the pin");
        std::fs::write(root.join(path), original).unwrap();
        assert_eq!(digest(root), base);
    }
    // A new source file is compiled too
    std::fs::write(root.join("core/src/extra.rs"), "").unwrap();
    assert_ne!(digest(root), base, "a new core source leaves the pin");
    std::fs::remove_file(root.join("core/src/extra.rs")).unwrap();
    // A listed file that is gone is refused, not dropped
    std::fs::remove_file(root.join("guest-jet/Cargo.lock")).unwrap();
    assert!(jet_sources(root).is_err());
}
