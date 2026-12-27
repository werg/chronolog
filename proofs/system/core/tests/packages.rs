//! A proof reads the packages that the statement names, and nothing else: whatever else a prover gives is refused, or has another name.
use chronolog_wasi_proof_core::cas::{cas_node_hash, cas_ref};
use chronolog_wasi_proof_core::content::{CasNode, Hash};
use chronolog_wasi_proof_core::{reference, request, statement::Invocation, vfs::parse_cas_ref};

/// The shared case `package-files`: the packages `tool` with a library, `files` and `run`.
fn case() -> (Invocation, Vec<u8>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("../../system/cases.json")).unwrap()).unwrap();
    let case = cases.as_array().unwrap().iter().find(|c| c["name"] == "package-files").unwrap();
    request::read(&case["input"].to_string(), &dir).unwrap()
}
fn package(inv: &Invocation, name: &str) -> Hash {
    parse_cas_ref(&inv.packages.iter().find(|(n, _)| n == name).unwrap().1).unwrap()
}
fn node(inv: &Invocation, hash: &Hash) -> CasNode {
    let (_, node) = inv.drive.nodes.iter().find(|(h, _)| *h == hash).unwrap();
    CasNode { bytes: node.bytes.clone(), links: node.links.clone() }
}
/// The node of the file that has this text.
fn text(inv: &Invocation, text: &str) -> Hash {
    *inv.drive.nodes.iter().find(|(_, node)| node.bytes == text.as_bytes()).unwrap().0
}
/// The run once `change` has been made, and once it looks at these paths alone.
fn run(paths: &[&str], change: impl FnOnce(&mut Invocation)) -> Result<(String, Vec<u8>), String> {
    let (mut inv, module) = case();
    inv.args = std::iter::once("look").chain(paths.iter().copied()).map(String::from).collect();
    change(&mut inv);
    // Through the bytes that a guest gets
    let (inv, module) = Invocation::decode(&inv.encode(&module)).unwrap();
    reference::run(inv, &module).map(|f| (f.result.stdout.clone(), f.journal))
}
fn refused(paths: &[&str], change: impl FnOnce(&mut Invocation), why: &str) {
    let said = run(paths, change).expect_err("a refusal");
    assert!(said.contains(why), "{said}");
}
/// The package `name` with `from` in its node replaced by `to`, which is as long, as another package.
fn changed(inv: &Invocation, name: &str, from: &[u8], to: &[u8]) -> CasNode {
    let mut node = node(inv, &package(inv, name));
    let at = node.bytes.windows(from.len()).position(|w| w == from).unwrap();
    node.bytes[at..at + to.len()].copy_from_slice(to);
    node
}
/// `node` as what the statement names under `name`.
fn named(inv: &mut Invocation, name: &str, node: CasNode) {
    let hash = cas_node_hash(&node.bytes, &node.links);
    inv.drive.nodes.insert(hash, node);
    inv.packages.iter_mut().find(|(n, _)| n == name).unwrap().1 = cas_ref(&hash);
}

const NOTE: &[&str] = &["r/pkg/tool/share/note"];

#[test]
fn the_packages_of_the_statement_are_read() {
    assert_eq!(run(NOTE, |_| {}).unwrap().0, "0 a note\n\n");
    // Nothing is asked for that the run doesn't look at
    let few = run(NOTE, |inv| {
        let keep = [package(inv, "tool"), text(inv, "a note\n")];
        let nodes: Vec<(Hash, CasNode)> = keep.iter().map(|h| (*h, node(inv, h))).collect();
        inv.drive.nodes = Default::default();
        nodes.into_iter().for_each(|(h, n)| inv.drive.nodes.insert(h, n));
    });
    assert_eq!(few.unwrap(), run(NOTE, |_| {}).unwrap());
}

#[test]
fn a_file_has_the_bytes_that_its_package_names() {
    let note = |inv: &Invocation| text(inv, "a note\n");
    refused(NOTE, |inv| { let at = note(inv); inv.drive.nodes.insert(at, CasNode { bytes: b"a lie.\n".to_vec(), links: vec![] }) }, "WITNESS_FORGED");
    // A file of another package
    refused(NOTE, |inv| { let (at, other) = (note(inv), node(inv, &text(inv, "in a tree\n"))); inv.drive.nodes.insert(at, other) }, "WITNESS_FORGED");
}

#[test]
fn a_file_that_is_there_cannot_be_said_to_be_missing() {
    for hidden in [|inv: &Invocation| text(inv, "a note\n"), |inv: &Invocation| package(inv, "tool")] {
        refused(NOTE, |inv| {
            let gone = hidden(inv);
            let rest: Vec<(Hash, CasNode)> = inv.drive.nodes.iter().filter(|(h, _)| **h != gone).map(|(h, n)| (*h, CasNode { bytes: n.bytes.clone(), links: n.links.clone() })).collect();
            inv.drive.nodes = Default::default();
            rest.into_iter().for_each(|(h, n)| inv.drive.nodes.insert(h, n));
        }, "WITNESS_MISSING");
    }
    // Its package's node without it
    refused(NOTE, |inv| { let (at, other) = (package(inv, "tool"), changed(inv, "tool", b"share/note", b"share/gone")); inv.drive.nodes.insert(at, other) }, "WITNESS_FORGED");
}

#[test]
fn a_library_is_the_one_that_its_package_names() {
    let own = &["r/pkg/tool/lib/own.txt"];
    assert_eq!(run(own, |_| {}).unwrap().0, "0 the library's\n\n");
    // The tree of another package in its place, by that hash and by its own
    let library = |inv: &Invocation| *inv.drive.nodes.iter().find(|(_, n)| n.bytes.windows(5).any(|w| w == b"sub/x") && n.bytes.windows(17).any(|w| w == b"chronolog-tree/v1")).unwrap().0;
    refused(own, |inv| { let (at, other) = (library(inv), node(inv, &package(inv, "files"))); inv.drive.nodes.insert(at, other) }, "WITNESS_FORGED");
    refused(own, |inv| {
        let (from, to) = (cas_ref(&library(inv)), cas_ref(&package(inv, "files")));
        let other = changed(inv, "tool", from.as_bytes(), to.as_bytes());
        named(inv, "tool", other);
    }, "package_form");
}

#[test]
fn a_package_names_only_what_is_in_it() {
    // A file that its links leave out, and paths that lead elsewhere
    refused(NOTE, |inv| { let mut other = node(inv, &package(inv, "tool")); let gone = text(inv, "a note\n"); other.links.retain(|l| *l != gone); named(inv, "tool", other) }, "package_form");
    for path in [b"../re/note", b"share//ote", b"/hare/note", b"share\\note", b"share/./no"] {
        refused(NOTE, |inv| { let other = changed(inv, "tool", b"share/note", path); named(inv, "tool", other) }, "package_form");
    }
}

#[test]
fn another_version_of_a_package_makes_another_run() {
    let other = run(NOTE, |inv| { let other = changed(inv, "tool", b"share/note", b"share/nota"); named(inv, "tool", other) }).unwrap();
    assert_eq!(other.0, "44 \n");
    assert_ne!(other.1, run(NOTE, |_| {}).unwrap().1);
    // Also where the run sees no difference
    let same = run(NOTE, |inv| { let other = changed(inv, "tool", b"share/deep/er", b"share/deep/es"); named(inv, "tool", other) }).unwrap();
    assert_eq!(same.0, "0 a note\n\n");
    assert_ne!(same.1, run(NOTE, |_| {}).unwrap().1);
}
