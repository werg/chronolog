//! The files of this workspace the jet guest compiles, which the jet translator pin hashes
//! (`chronolog-wasi-prover translator`, `WASI_PROCESS_JET_TRANSLATOR`): the guest, its C runtime
//! and lockfile, and this crate's sources. Any change to one changes the pin, so a jet built from
//! other code is never trusted under an older pin, and a rebuild under the same pin reproduces
//! the same image. Native only: the guests never read files.

use crate::cas::hex;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use sha2::{Digest as _, Sha256};
use std::path::Path;

/// Per crate directory (relative to `proofs/wasi`): the files it compiles at its top, then the
/// directories it compiles whole. This crate's tests are not compiled into the guest.
pub const JET_SOURCES: &[(&str, &[&str], &[&str])] = &[
    ("guest-jet", &["build.rs", "Cargo.lock", "Cargo.toml"], &["runtime", "src"]),
    ("core", &["Cargo.toml"], &["src"]),
    ("../../rust/core/run-statement", &["Cargo.toml"], &["src"]),
];

/// Each compiled file under `wasi_root` (the `proofs/wasi` directory) with its SHA-256, sorted by
/// path. A listed file or directory that is missing is an error, not an empty set.
pub fn jet_sources(wasi_root: &Path) -> Result<Vec<(String, String)>, String> {
    let mut files = Vec::new();
    for (dir, tops, trees) in JET_SOURCES {
        for top in *tops {
            push(wasi_root, &format!("{dir}/{top}"), &mut files)?;
        }
        for tree in *trees {
            walk(wasi_root, &format!("{dir}/{tree}"), &mut files)?;
        }
    }
    files.sort();
    Ok(files)
}

fn push(root: &Path, rel: &str, files: &mut Vec<(String, String)>) -> Result<(), String> {
    let bytes = std::fs::read(root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
    files.push((String::from(rel), hex(&Sha256::digest(&bytes))));
    Ok(())
}

fn walk(root: &Path, rel: &str, files: &mut Vec<(String, String)>) -> Result<(), String> {
    let entries = std::fs::read_dir(root.join(rel)).map_err(|e| format!("{rel}: {e}"))?;
    for entry in entries {
        let name = entry.map_err(|e| format!("{rel}: {e}"))?.file_name();
        let name = name.into_string().map_err(|n| format!("{rel}: a file name that is not UTF-8: {n:?}"))?;
        let child = format!("{rel}/{name}");
        if root.join(&child).is_dir() {
            walk(root, &child, files)?;
        } else {
            push(root, &child, files)?;
        }
    }
    Ok(())
}

/// `sha256:` over the JSON list `[[path, sha256], …]` (no spaces), as the TypeScript check
/// (`wasi-process-jet-sources.test.ts`) recomputes it against `WASI_PROCESS_JET_SOURCES`.
pub fn jet_sources_digest(files: &[(String, String)]) -> Result<String, String> {
    let mut text = String::from("[");
    for (i, (path, hash)) in files.iter().enumerate() {
        if path.chars().any(|c| c == '"' || c == '\\' || c.is_control()) {
            return Err(format!("{path}: a path JSON would escape"));
        }
        if i > 0 {
            text.push(',');
        }
        text.push_str(&format!("[\"{path}\",\"{hash}\"]"));
    }
    text.push(']');
    Ok(format!("sha256:{}", hex(&Sha256::digest(text.as_bytes()))))
}
