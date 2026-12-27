//! What the guest does not prove of a drive's files is named in its refusal: a file whose entry names no content
//! (never read as an empty one), and an output that is too large with all of them by reference.
use chronolog_wasi_proof_core::cas::{blob_dag_hash, cas_node_hash, cas_ref, hex};
use chronolog_wasi_proof_core::content::{CasNode, Nodes, Stored};
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::json::Json;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{DriveWitness, Vfs, VfsEntry};
use std::rc::Rc;

mod common;
use common::{refused, run, text, without};

fn open(size: i64) -> Result<Option<u64>, Stop> {
    let mut drive = DriveWitness { mounted: true, ..Default::default() };
    let entry = VfsEntry { kind: "file".into(), size: Some(size), ..Default::default() };
    drive.entries.insert("/f".into(), Some(entry));
    Ok(Vfs::new(drive, Vec::new(), false, 0).open_stored("/mnt/f")?.map(|file| file.len()))
}

#[test]
fn a_file_whose_entry_names_no_content_is_not_proved() {
    assert!(matches!(open(4), Err(Stop::Unsupported(what)) if what.starts_with("drive_entry ")));
    assert_eq!(open(0), Ok(None));
}

fn write(files: usize, last: &[u8]) -> Vec<Json> {
    let mut drive = DriveWitness { mounted: true, ..Default::default() };
    drive.entries.insert("/".into(), Some(VfsEntry { kind: "dir".into(), ..Default::default() }));
    let names: Vec<String> = (0..files).map(|n| format!("/f{n}")).collect();
    for name in &names {
        drive.entries.insert(name.clone(), None);
    }
    let mut vfs = Vfs::new(drive, Vec::new(), false, 0);
    for name in &names {
        assert_eq!(vfs.write_file(&format!("/mnt{name}"), Vec::new()), Ok(0));
    }
    assert_eq!(vfs.write_file(&format!("/mnt{}", names[files - 1]), last.to_vec()), Ok(0));
    vfs.staged_commands(false).unwrap()
}

#[test]
fn more_files_than_the_runtime_records_one_by_one_are_one_tree() {
    assert_eq!(write(64, b"").len(), 64);
    let many = write(65, b"");
    assert_eq!(many.iter().map(|c| c.get("command").unwrap().as_str().unwrap()).collect::<Vec<_>>(), ["writeTree"]);
}

/// Nobody made this reference from the bytes: the file is as the run found it.
#[test]
fn a_file_that_the_run_did_not_change_keeps_its_reference() {
    let mut nodes = Nodes::default();
    let page = CasNode { bytes: vec![7; 4096], links: vec![] };
    let page_hash = cas_node_hash(&page.bytes, &[]);
    let manifest = CasNode { bytes: format!("{{\"byteLength\":3,\"depth\":0,\"pageSize\":4096,\"treeRoot\":\"{}\",\"v\":1}}", hex(&page_hash)).into_bytes(), links: vec![page_hash] };
    let paged = cas_node_hash(&manifest.bytes, &manifest.links);
    // One leaf of more than 64 KiB is a blob too, and not the one that these bytes are stored as
    let leaf = CasNode { bytes: vec![1; 70_000], links: vec![] };
    let blob = cas_node_hash(&leaf.bytes, &[]);
    assert_ne!(blob, blob_dag_hash(&leaf.bytes));
    for (hash, node) in [(page_hash, page), (paged, manifest), (blob, leaf)] {
        nodes.insert(hash, node);
    }
    let nodes = Rc::new(nodes);
    let mut vfs = Vfs::new(DriveWitness::default(), Vec::new(), false, 0);
    vfs.write_file_shared("/mnt/a", Stored::pages(&nodes, &cas_ref(&paged), None).unwrap().into(), true, None).unwrap();
    vfs.write_file_shared("/mnt/b", Stored::blob(&nodes, blob).unwrap().into(), true, None).unwrap();
    let said = Json::Array(vfs.staged_commands(true).unwrap()).canonical_string();
    assert!(said.contains(&format!("\"pageRoot\":\"{}\"", cas_ref(&paged))) && said.contains(&format!("\"casRef\":\"{}\"", cas_ref(&blob))), "{said}");
}

#[test]
fn an_output_that_is_too_large_by_reference_is_not_proved() {
    // The files that the case makes and deletes are in its witness: as directories, a command for each stays
    refused("many-deletes", &["x0000a/", "d4509a/"], |_| {}, "large_output (more than 64 KiB");
    let output = |args: &[&str]| run("much-output", args, |_| {});
    assert!(output(&["b9990", "b9990", "b9990", "b9990"]).is_ok());
    assert!(output(&["b9990", "b9990", "b9990", "b9990", "e9990"]).is_ok());
    refused("much-output", &["b9990", "b9990", "b9990", "b9990", "b9990"], |_| {}, "large_output (more than 4 MiB");
}

/// A reference is of the bytes that the run has: one other byte in one file is another tree.
#[test]
fn an_output_by_reference_is_of_its_bytes() {
    assert_eq!(write(65, b"b"), write(65, b"b"));
    assert_ne!(write(65, b"b"), write(65, b"c"));
}

/// The shared case `drive-blobs`: files stored by reference and one in pages, with times that a program gave them.
const BLOB: &[&str] = &["r/mnt/blob"];
const TIME: &[&str] = &["t/mnt/blob"];
fn entry<'a>(inv: &'a mut Invocation, path: &str) -> &'a mut VfsEntry {
    inv.drive.entries.get_mut(path).unwrap().as_mut().unwrap()
}

#[test]
fn a_file_stored_by_reference_has_the_bytes_that_its_entry_names() {
    let name = "drive-blobs";
    let (said, journal) = run(name, BLOB, |_| {}).unwrap();
    assert_eq!(said, "0 by reference\n\n");
    let forged = CasNode { bytes: b"by preference".to_vec(), links: vec![] };
    refused(name, BLOB, |inv| { let at = text(inv, "by reference\n"); inv.drive.nodes.insert(at, forged) }, "WITNESS_FORGED");
    refused(name, BLOB, |inv| { let at = text(inv, "by reference\n"); without(inv, &at) }, "WITNESS_MISSING");
    // Another file of that length: it is read, and the run has another name
    let other = run(name, BLOB, |inv| {
        let node = CasNode { bytes: b"by preferenc\n".to_vec(), links: vec![] };
        let hash = cas_node_hash(&node.bytes, &node.links);
        inv.drive.nodes.insert(hash, node);
        entry(inv, "/blob").blob = Some(cas_ref(&hash));
    }).unwrap();
    assert_eq!(other.0, "0 by preferenc\n\n");
    assert_ne!(other.1, journal);
    // An entry has its content from its pages where it names both, and says nothing of the other
    let both = run(name, &["r/mnt/paged"], |inv| entry(inv, "/paged").blob = Some("cas://sha256:00".into())).unwrap();
    assert_eq!(both, run(name, &["r/mnt/paged"], |_| {}).unwrap());
}

#[test]
fn a_file_has_the_time_that_its_entry_names() {
    let name = "drive-blobs";
    let with = |time: Option<&str>| run(name, TIME, |inv| entry(inv, "/blob").mtime_ns = time.map(String::from)).unwrap();
    let told = with(Some("1234567890123456789"));
    assert_eq!(told, run(name, TIME, |_| {}).unwrap());
    assert_eq!(told.0, "0 1234567890123456789 \n");
    // The operation's time, where there is none or it is no number. Each is another run
    let others = [with(Some("1234567890123456788")), with(None), with(Some("")), with(Some("+1")), with(Some("12345678901234567890"))];
    assert_eq!(others[0].0, "0 1234567890123456788 \n");
    assert!(others[1..].iter().all(|o| o.0 == "0 1600000000001000000 \n"));
    let names: std::collections::BTreeSet<&Vec<u8>> = others.iter().chain([&told]).map(|o| &o.1).collect();
    assert_eq!(names.len(), 6);
}
