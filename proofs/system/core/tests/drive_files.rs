//! What the guest does not prove of a drive's files is named in its refusal: a file whose entry names no content
//! (never read as an empty one), and more changed files than the runtime records one by one.
use chronolog_wasi_proof_core::cas::{cas_node_hash, cas_ref};
use chronolog_wasi_proof_core::content::CasNode;
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::statement::Invocation;
use chronolog_wasi_proof_core::vfs::{DriveWitness, Vfs, VfsEntry};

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

fn write(files: usize) -> Result<usize, Stop> {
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
    vfs.staged_commands().map(|commands| commands.len())
}

#[test]
fn more_files_than_the_runtime_records_one_by_one_are_not_proved() {
    assert_eq!(write(64), Ok(64));
    assert!(matches!(write(65), Err(Stop::Unsupported(what)) if what.starts_with("large_output ")));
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
