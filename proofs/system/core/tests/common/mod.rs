//! A shared case, run by the reference with what a prover may change in it.
#![allow(dead_code)]
use chronolog_wasi_proof_core::content::{CasNode, Hash};
use chronolog_wasi_proof_core::{reference, request, statement::Invocation, vfs::parse_cas_ref};

/// The shared case `name`.
pub fn case(name: &str) -> (Invocation, Vec<u8>) {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../wasi/fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("../../system/cases.json")).unwrap()).unwrap();
    let case = cases.as_array().unwrap().iter().find(|c| c["name"] == name).unwrap();
    request::read(&case["input"].to_string(), &dir).unwrap()
}
pub fn package(inv: &Invocation, name: &str) -> Hash {
    parse_cas_ref(&inv.packages.iter().find(|(n, _)| n == name).unwrap().1).unwrap()
}
pub fn node(inv: &Invocation, hash: &Hash) -> CasNode {
    let (_, node) = inv.drive.nodes.iter().find(|(h, _)| *h == hash).unwrap();
    CasNode { bytes: node.bytes.clone(), links: node.links.clone() }
}
/// The node of the file that has this text.
pub fn text(inv: &Invocation, text: &str) -> Hash {
    *inv.drive.nodes.iter().find(|(_, node)| node.bytes == text.as_bytes()).unwrap().0
}
/// The run of the case `name` that looks at these paths alone, once `change` has been made: what it printed, and its journal.
pub fn run(name: &str, paths: &[&str], change: impl FnOnce(&mut Invocation)) -> Result<(String, Vec<u8>), String> {
    let (mut inv, module) = case(name);
    inv.args = std::iter::once("look").chain(paths.iter().copied()).map(String::from).collect();
    change(&mut inv);
    // Through the bytes that a guest gets
    let (inv, module) = Invocation::decode(&inv.encode(&module)).unwrap();
    reference::run(inv, &module).map(|f| (String::from_utf8_lossy(&f.result.stdout.bytes).into_owned(), f.journal))
}
pub fn refused(name: &str, paths: &[&str], change: impl FnOnce(&mut Invocation), why: &str) {
    let said = run(name, paths, change).expect_err("a refusal");
    assert!(said.contains(why), "{said}");
}
/// Without the node `gone`.
pub fn without(inv: &mut Invocation, gone: &Hash) {
    let rest: Vec<(Hash, CasNode)> = inv.drive.nodes.iter().filter(|(h, _)| *h != gone).map(|(h, _)| (*h, node(inv, h))).collect();
    inv.drive.nodes = Default::default();
    rest.into_iter().for_each(|(h, n)| inv.drive.nodes.insert(h, n));
}
