//! A drive file the guest has no pages for is named in its refusal, never read as an empty one.
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::vfs::{DriveWitness, Vfs, VfsEntry};

fn open(size: i64) -> Result<Option<Vec<u8>>, Stop> {
    let mut drive = DriveWitness { mounted: true, ..Default::default() };
    let entry = VfsEntry { kind: "file".into(), size: Some(size), ..Default::default() };
    drive.entries.insert("/f".into(), Some(entry));
    Vfs::new(drive, Vec::new(), false, 0).open_committed("/mnt/f")
}

#[test]
fn a_file_that_is_not_in_pages_is_not_proved() {
    assert!(matches!(open(4), Err(Stop::Unsupported(what)) if what.starts_with("file_by_reference ")));
    assert_eq!(open(0), Ok(None));
}
