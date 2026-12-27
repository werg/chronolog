//! What the guest does not prove of a drive's files is named in its refusal: a file it has no pages for
//! (never read as an empty one), and more changed files than the runtime records one by one.
use chronolog_wasi_proof_core::host::Stop;
use chronolog_wasi_proof_core::vfs::{DriveWitness, Vfs, VfsEntry};

fn open(size: i64) -> Result<Option<u64>, Stop> {
    let mut drive = DriveWitness { mounted: true, ..Default::default() };
    let entry = VfsEntry { kind: "file".into(), size: Some(size), ..Default::default() };
    drive.entries.insert("/f".into(), Some(entry));
    Ok(Vfs::new(drive, Vec::new(), false, 0).open_stored("/mnt/f")?.map(|file| file.len()))
}

#[test]
fn a_file_that_is_not_in_pages_is_not_proved() {
    assert!(matches!(open(4), Err(Stop::Unsupported(what)) if what.starts_with("file_by_reference ")));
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
