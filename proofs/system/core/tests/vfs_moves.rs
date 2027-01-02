//! The shared vector of drive moves (`fixtures/vfs-moves.json`): the proof host's file namespace
//! answers each op, stages the commands and records the reads the one-shot runtime does
//! (`wasi-proc-v3-drive-moves.test.ts` runs the same vector on `DemandVfs`).

use chronolog_wasi_proof_core::json::{parse, Json};
use chronolog_wasi_proof_core::vfs::{DriveWitness, NodeKind, Vfs, VfsEntry};
use std::collections::BTreeMap;

const VECTOR: &str = include_str!("../../fixtures/vfs-moves.json");

fn items(v: &Json) -> &[Json] {
    match v {
        Json::Array(items) => items,
        _ => panic!("not an array"),
    }
}

fn fields(v: &Json) -> &[(String, Json)] {
    match v {
        Json::Object(fields) => fields,
        _ => panic!("not an object"),
    }
}

fn entry(v: &Json) -> Option<VfsEntry> {
    if *v == Json::Null {
        return None;
    }
    let int = |k: &str| v.get(k).and_then(Json::as_int);
    let text = |k: &str| v.get(k).and_then(Json::as_str).map(String::from);
    Some(VfsEntry {
        kind: text("kind").unwrap(),
        ino: int("ino"),
        version: int("version"),
        mode: int("mode"),
        size: int("size"),
        page_root: text("pageRoot"),
        page_size: int("pageSize"),
        target: text("target"),
        updated_at_ms: int("updatedAtMs"),
        ..Default::default()
    })
}

fn kind_name(kind: NodeKind) -> &'static str {
    match kind {
        NodeKind::File => "file",
        NodeKind::Dir => "dir",
        NodeKind::Symlink => "symlink",
        NodeKind::Device => "device",
    }
}

/// Runs one case: each op's answer, then the staged commands and the read set, as JSON.
fn run(case: &Json) -> (Vec<Json>, Json, Json) {
    let expect = case.get("expect").unwrap();
    let witness = expect.get("witness").unwrap();
    let mut drive = DriveWitness { mounted: *case.get("drive").unwrap() != Json::Null, ..Default::default() };
    for (path, e) in fields(witness.get("entries").unwrap()) {
        drive.entries.insert(path.clone(), entry(e));
    }
    for (path, names) in fields(witness.get("dirs").unwrap()) {
        drive.dirs.insert(path.clone(), items(names).iter().map(|n| String::from(n.as_str().unwrap())).collect());
    }
    let mut vfs = Vfs::new(drive, Vec::new(), 0);
    vfs.enable_posix();
    let mut results = Vec::new();
    for op in items(case.get("ops").unwrap()) {
        let args: Vec<&str> = items(op).iter().map(|a| a.as_str().unwrap()).collect();
        // A stop is an answer too: the runtime throws there
        let code = |rc: Result<u32, _>| rc.map(|rc| Json::Int(i64::from(rc))).unwrap_or_else(|_| Json::Str(String::from("stopped")));
        results.push(match args[0] {
            "mkdir" => code(vfs.mkdir(args[1], 0o755)),
            "write" => code(vfs.write_file(args[1], args[2].as_bytes().to_vec())),
            "rename" => code(vfs.rename(args[1], args[2])),
            "unlink" => code(vfs.unlink(args[1], false)),
            "rmdir" => code(vfs.unlink(args[1], true)),
            "stat" => match vfs.stat(args[1]) {
                Ok(Some(st)) => Json::Str(String::from(kind_name(st.kind))),
                Ok(None) => Json::Null,
                Err(_) => Json::Str(String::from("stopped")),
            },
            "readdir" => match vfs.readdir(args[1]) {
                Ok(Some(list)) => Json::Array(list.into_iter().map(|item| Json::Str(item.name)).collect()),
                Ok(None) => Json::Null,
                Err(_) => Json::Str(String::from("stopped")),
            },
            other => panic!("unknown op {other}"),
        });
    }
    let commands = vfs.staged_commands(false).map(Json::Array).unwrap_or(Json::Null);
    let str_or_null = |v: &Option<String>| v.as_ref().map(|s| Json::Str(s.clone())).unwrap_or(Json::Null);
    let entries: BTreeMap<_, _> = vfs.read_entries.iter().map(|(k, v)| (k.clone(), str_or_null(v))).collect();
    let dirs: BTreeMap<_, _> = vfs.read_dirs.iter().map(|(k, v)| (k.clone(), Json::Str(v.clone()))).collect();
    let reads = Json::Object(vec![
        (String::from("entries"), Json::Object(entries.into_iter().collect())),
        (String::from("dirs"), Json::Object(dirs.into_iter().collect())),
    ]);
    (results, commands, reads)
}

#[test]
fn drive_moves_match_the_one_shot_runtime() {
    let vector = parse(VECTOR).unwrap();
    let cases = items(vector.get("cases").unwrap());
    assert!(cases.len() > 1);
    for case in cases {
        let expect = case.get("expect").unwrap();
        let (results, commands, reads) = run(case);
        assert_eq!(Json::Array(results).canonical_string(), expect.get("results").unwrap().canonical_string());
        assert_eq!(commands.canonical_string(), expect.get("commands").unwrap().canonical_string());
        assert_eq!(reads.canonical_string(), expect.get("reads").unwrap().canonical_string());
    }
}
