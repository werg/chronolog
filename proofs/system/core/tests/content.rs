//! Content that a run asks for by hash (`cas_get`, `cas_put`, and `spawn` of a reference): it gets what it has heard of and no more. What it
//! has heard of follows from the statement and from what it read, so a prover can neither keep a hash from it nor tell it one.
use chronolog_wasi_proof_core::cas::{cas_node_hash, cas_ref, hex};
use chronolog_wasi_proof_core::content::CasNode;
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::vfs::parse_hex32;

mod common;
use common::{case, node, refused, run, text, without};

const FILE: &str = "kept by reference\n";

/// Its own arguments: none of the tests changes what a run is asked.
fn args(name: &str) -> Vec<String> {
    case(name).0.args
}
fn told(name: &str) -> (String, Vec<u8>) {
    run(name, &refs(&args(name)), |_| {}).unwrap()
}
fn refs(args: &[String]) -> Vec<&str> {
    args[1..].iter().map(String::as_str).collect()
}

#[test]
fn a_run_cannot_be_told_that_it_does_not_know_what_it_knows() {
    for name in ["content-argument", "content-environment", "content-answer", "content-answer-described", "content-answer-authored", "content-own-links"] {
        let (args, honest) = (args(name), told(name));
        assert!(honest.0.contains(FILE), "{name}");
        // Without the content there is no proof, and no answer that it isn't known
        refused(name, &refs(&args), |inv| { let at = text(inv, FILE); without(inv, &at) }, "WITNESS_MISSING");
    }
    // An answer that doesn't name it is another answer
    let name = "content-answer";
    let (said, journal) = run(name, &refs(&args(name)), |inv| inv.answers[0].1 = Json::Object(vec![("value".into(), Json::Null)])).unwrap();
    assert!(!said.contains(FILE));
    assert_ne!(journal, told(name).1);
    // Nor can a node be given without its links
    let name = "content-links";
    refused(name, &refs(&args(name)), |inv| {
        let at = parse_hex32(&args(name)[2][args(name)[2].len() - 64..]).unwrap();
        let bytes = node(inv, &at).bytes;
        inv.drive.nodes.insert(at, CasNode { bytes, links: vec![] });
    }, "WITNESS_FORGED");
}

#[test]
fn a_run_cannot_be_told_what_it_has_not_heard_of() {
    let hash = cas_node_hash(FILE.as_bytes(), &[]);
    for name in ["content-unknown", "content-unstated-input", "content-environment-name", "content-answer-not-described", "content-answer-too-long"] {
        let (args, honest) = (args(name), told(name));
        assert!(args.iter().any(|arg| arg.contains(&hex(&hash))) && honest.0.contains("-3\n") && !honest.0.contains(FILE), "{name}: {args:?} {honest:?}");
        // That the prover gives the content changes nothing
        let given = run(name, &refs(&args), |inv| inv.drive.nodes.insert(hash, CasNode { bytes: FILE.as_bytes().to_vec(), links: vec![] })).unwrap();
        assert_eq!(given, honest, "{name}");
    }
    // The drive's root and the input by reference: the witness has the first anyway
    for name in ["content-drive-root", "content-stdin"] {
        assert!(told(name).0.starts_with("-3\n"), "{name}");
    }
    // A node that says that it links to it is another node
    let name = "content-package";
    refused(name, &refs(&args(name)), |inv| { let at = text(inv, "no package\n"); inv.drive.nodes.insert(at, CasNode { bytes: b"no package\n".to_vec(), links: vec![hash] }) }, "WITNESS_FORGED");
    // An environment that names it is another run
    let name = "content-unknown";
    let other = run(name, &refs(&args(name)), |inv| {
        inv.env.push(("NOTE".into(), cas_ref(&hash)));
        inv.drive.nodes.insert(hash, CasNode { bytes: FILE.as_bytes().to_vec(), links: vec![] });
    }).unwrap();
    assert!(other.0.contains(FILE));
    assert_ne!(other.1, told(name).1);
}

#[test]
fn content_has_the_bytes_that_its_hash_names() {
    for name in ["content-argument", "content-answer"] {
        refused(name, &refs(&args(name)), |inv| { let at = text(inv, FILE); inv.drive.nodes.insert(at, CasNode { bytes: b"kept by preference".to_vec(), links: vec![] }) }, "WITNESS_FORGED");
    }
    // Its own too
    let name = "content-own";
    refused(name, &refs(&args(name)), |inv| { let at = text(inv, "mine"); inv.drive.nodes.insert(at, CasNode { bytes: b"thine".to_vec(), links: vec![] }) }, "WITNESS_FORGED");
}

/// The recorder refuses it too, which says nothing about a prover that goes its own way.
#[test]
fn a_program_of_no_package_is_not_started_without_a_word() {
    let name = "spawn-program";
    let other = cas_ref(&cas_node_hash(FILE.as_bytes(), &[]));
    let request = format!("s:{{\"program\":\"{other}\",\"args\":[\"tool\"]}}");
    refused(name, &[&request, &other], |_| {}, "is no package of the run");
    // It has not heard of this one, whatever is said
    let (said, _) = run(name, &[&request], |_| {}).unwrap();
    assert_eq!(said, "{\"ok\":false,\"code\":\"proc:unknown_package\"}\n");
}
