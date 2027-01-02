//! Verifies Part 3.2: the reference engine stops at exact `quantum_fuel` boundaries,
//! produces canonical `HostProcessState` at every step (with files, `/tmp`, `random_get`,
//! stdout/stderr), and agrees identically with single-shot `reference::run` over whole jobs.

use chronolog_wasi_proof_core::{
    reference,
    state_format::ProcessState,
    statement::{Invocation, Outcome},
};

const MULTI_STEP_WITH_FILES_WAT: &str = r#"(module
  (import "wasi_snapshot_preview1" "fd_write" (func $write (param i32 i32 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "path_open" (func $open (param i32 i32 i32 i32 i32 i64 i64 i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "fd_close" (func $close (param i32) (result i32)))
  (import "wasi_snapshot_preview1" "random_get" (func $rng (param i32 i32) (result i32)))
  (import "wasi_snapshot_preview1" "proc_exit" (func $exit (param i32)))
  (memory (export "memory") 2)
  (data (i32.const 64) "step\n")
  (data (i32.const 128) "tmp/hello.txt")
  (data (i32.const 192) "saved-data!")
  (func (export "_start")
    (local $i i32)
    (local $fd i32)
    ;; Open /tmp/hello.txt for create+write (dirfd=3, oflags=1 creat|8 trunc = 9, rights=0x42)
    (drop (call $open (i32.const 3) (i32.const 0) (i32.const 128) (i32.const 13) (i32.const 9) (i64.const 66) (i64.const 66) (i32.const 0) (i32.const 256)))
    (local.set $fd (i32.load (i32.const 256)))
    ;; Write to /tmp/hello.txt
    (i32.store (i32.const 0) (i32.const 192))
    (i32.store (i32.const 4) (i32.const 11))
    (drop (call $write (local.get $fd) (i32.const 0) (i32.const 1) (i32.const 8)))
    ;; Advance RNG
    (drop (call $rng (i32.const 300) (i32.const 8)))
    ;; Loop long enough to cross several quantum boundaries while writing stdout
    (loop $L
      (if (i32.eqz (i32.rem_u (local.get $i) (i32.const 500)))
        (then
          (i32.store (i32.const 0) (i32.const 64))
          (i32.store (i32.const 4) (i32.const 5))
          (drop (call $write (i32.const 1) (i32.const 0) (i32.const 1) (i32.const 8)))
        )
      )
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $L (i32.lt_u (local.get $i) (i32.const 2500)))
    )
    (drop (call $close (local.get $fd)))
    (call $exit (i32.const 0))
  )
)"#;

#[test]
fn reference_slices_match_whole_run_with_files_and_tmp() {
    let wasm = wat::parse_str(MULTI_STEP_WITH_FILES_WAT).expect("wat");
    let inv = || Invocation {
        args: vec!["prog".into()],
        time_ms: 1_765_584_000_000,
        intent_id: "11".repeat(32),
        max_fuel: 2_000_000,
        max_memory_bytes: 1 << 20,
        ..Default::default()
    };

    let whole = reference::run(inv(), &wasm).expect("whole run");
    assert!(matches!(whole.result.outcome, Outcome::Exit(0)));

    let slices = reference::run_slices(inv(), &wasm, 20_000, false).expect("sliced run");
    assert!(slices.len() >= 3, "expected >= 3 slices, got {}", slices.len());

    // Concatenated stdout, total fuel, and final outcome match whole run identically
    let total_stdout: Vec<u8> = slices.iter().flat_map(|s| s.stdout.iter().copied()).collect();
    let total_stderr: Vec<u8> = slices.iter().flat_map(|s| s.stderr.iter().copied()).collect();
    let total_fuel: u64 = slices.iter().map(|s| s.fuel).sum();
    assert_eq!(total_stdout, whole.result.stdout.bytes);
    assert_eq!(total_stderr, whole.result.stderr.bytes);
    assert_eq!(total_fuel, whole.result.fuel_used);
    assert_eq!(slices.last().unwrap().exit_code, Some(0));
    assert!(!slices.last().unwrap().suspended);

    // Every suspended slice has a valid canonical HostProcessState capturing open fds, /tmp, and rng_counter
    let mut prev_name = None;
    for s in &slices[..slices.len() - 1] {
        assert!(s.suspended);
        let host = s.host_state.as_ref().expect("host state");
        assert!(host.tmp_root.is_some(), "expected /tmp root captured in slice {}", s.index);
        assert!(host.rng_counter > 0, "expected rng_counter captured in slice {}", s.index);
        assert!(host.open_fds.iter().any(|f| f.path == "/tmp/hello.txt"), "expected open /tmp/hello.txt fd");
        let ps = ProcessState {
            salt: [0; 32],
            slices: s.index,
            fuel: s.fuel,
            memory_bytes: s.memory_bytes,
            memory_name: [s.index as u8; 32],
            frames: vec![],
            globals: vec![],
            host: host.clone(),
        };
        let enc = ps.encode();
        assert_eq!(ProcessState::decode(&enc).expect("decode"), ps);
        if let Some(prev) = prev_name {
            assert_ne!(prev, ps.name(), "consecutive slice states must differ");
        }
        prev_name = Some(ps.name());
    }
}

#[test]
fn host_state_restore_round_trips_and_refuses_tampering() {
    use chronolog_wasi_proof_core::cas::blob_dag_hash;
    use chronolog_wasi_proof_core::host::{HostRestoreData, Launch, Process, Shared, TmpNodeKind, TMP_FIRST_INO};
    use chronolog_wasi_proof_core::shared_maps::{ProcessMaps, SharedMap, SharedTarget};
    use chronolog_wasi_proof_core::state_format::{HostProcessState, SignalsState};
    use chronolog_wasi_proof_core::vfs::{NodeKind, OverlayNode};

    let mut sh = Shared::default();
    sh.set_limit(1_000_000);
    sh.vfs.tmp_next_ino = Some(TMP_FIRST_INO + 1);
    let mut proc = Process::root(&mut sh, Launch { args: vec!["p".into()], env: vec![] }, b"unread-bytes".to_vec());
    // A saved state is a job's, which takes the lowest free descriptor
    proc.runs_in_slices(&mut sh);
    sh.wrote_before(proc.sink, [123, 45]);
    sh.vfs.tmp_nodes.insert("/hello.txt".into(), OverlayNode {
        kind: NodeKind::File,
        ino: TMP_FIRST_INO,
        mode: 0o600,
        bytes: b"tmp-secret".to_vec().into(),
        base: false,
        target: None,
        updated_at_ms: 0,
        mtime_ns: Some(42),
        unset: false,
        program: false,
        phase: None,
    });
    sh.vfs.mnt_overlay.insert("/work.txt".into(), OverlayNode {
        kind: NodeKind::File,
        ino: 88,
        mode: 0o644,
        bytes: b"mnt-payload".to_vec().into(),
        base: false,
        target: None,
        updated_at_ms: 0,
        mtime_ns: None,
        unset: true,
        program: false,
        phase: Some(0),
    });
    sh.vfs.mnt_deleted.insert("/gone.txt".into());

    // Add a file-backed shared memory mapping on an open descriptor to verify fd_to_desc restoration
    let mapped_desc = sh.open_file_for_test("/mnt/work.txt", b"mnt-payload".to_vec());
    proc.insert_fd_for_test(5, mapped_desc);
    let mut pm = ProcessMaps::default();
    pm.maps.insert(65536, SharedMap {
        addr: 65536,
        len: 4096,
        prot: 3,
        offset: 0,
        target: SharedTarget::File { desc: mapped_desc, file_id: mapped_desc },
        writable: true,
        region: 1,
        behind: None,
    });
    sh.insert_maps_for_test(1, pm);

    let state = proc.snapshot_host_state(&sh, None).expect("snapshot");
    assert_eq!(state.mappings.len(), 1);
    assert_eq!(state.mappings[0].shared_fd, 5);
    let mut state_with_sig = state.clone();
    state_with_sig.signals = Some(SignalsState {
        caught: 1 << 1,
        ignored: 1 << 2,
        blocked: vec![(1, 1 << 3)],
        pending: vec![2],
    });
    let data = proc.snapshot_restore_data(&sh);
    let data_bytes = data.encode();
    let decoded_data = HostRestoreData::decode(&data_bytes).expect("decode restore data");
    assert_eq!(decoded_data, data);

    // Restore into a fresh Shared + Process (whose internal sh2.descs indices differ from sh.descs!)
    let mut sh2 = Shared::default();
    sh2.set_limit(1_000_000);
    // Shift sh2.descs by inserting a dummy descriptor so internal indices cannot accidentally match
    let _dummy = sh2.open_file_for_test("/mnt/dummy", b"dummy".to_vec());
    let mut proc2 = Process::root(&mut sh2, Launch { args: vec!["p".into()], env: vec![] }, vec![]);
    proc2.runs_in_slices(&mut sh2);
    proc2.restore_host_state(&mut sh2, &state_with_sig, &decoded_data).expect("restore");
    let state2 = proc2.snapshot_host_state(&sh2, None).expect("snapshot after restore");
    assert_eq!(state2.encode(), state_with_sig.encode());
    assert_eq!(state2.digest(), state_with_sig.digest());
    // Verify the restored mapping points to the NEW descriptor for fd 5, NOT the old raw index!
    let restored_desc = proc2.get_fd_for_test(5).expect("fd 5 restored");
    assert_ne!(restored_desc, mapped_desc);
    assert_eq!(sh2.mapping_file_desc_for_test(1, 65536), Some(restored_desc));

    // Tampering with a content blob must be refused
    let mut bad_blob = decoded_data.clone();
    let key = blob_dag_hash(b"mnt-payload");
    bad_blob.blobs.get_mut(&key).unwrap()[0] ^= 1;
    let err = proc2.restore_host_state(&mut sh2, &state_with_sig, &bad_blob).unwrap_err();
    assert_eq!(err, "content_blob_hash_mismatch");

    // Tampering with a /tmp node must be refused
    let mut bad_tmp = decoded_data.clone();
    let hello = bad_tmp.tmp_nodes.iter_mut().find(|n| n.path == "/hello.txt").unwrap();
    hello.node = TmpNodeKind::File { bytes: b"tmp-secreT".to_vec(), mode: Some(0o600) };
    let err = proc2.restore_host_state(&mut sh2, &state_with_sig, &bad_tmp).unwrap_err();
    assert_eq!(err, "tmp_root_mismatch");

    // Unsupported fields (e.g. locks, poll_since) must be refused by name, never silently ignored
    let mut with_locks = state_with_sig.clone();
    with_locks.locks.push((5, true));
    assert_eq!(proc2.restore_host_state(&mut sh2, &with_locks, &decoded_data).unwrap_err(), "unsupported_locks_state");
    let mut with_poll = state_with_sig.clone();
    with_poll.poll_since = Some(100);
    assert_eq!(proc2.restore_host_state(&mut sh2, &with_poll, &decoded_data).unwrap_err(), "unsupported_poll_since_state");

    // HostProcessState binary round-trip
    let enc = state_with_sig.encode();
    assert_eq!(HostProcessState::decode(&enc).unwrap(), state_with_sig);
}

/// Of `/tmp` a prover can bring only what the root in the state's name says.
#[test]
fn nothing_of_tmp_is_the_provers_to_choose() {
    use chronolog_wasi_proof_core::host::{HostRestoreData, Launch, Process, Shared, TmpNodeKind, TMP_FIRST_INO};
    use chronolog_wasi_proof_core::vfs::mode_of;

    let fresh = || {
        let mut sh = Shared::default();
        sh.set_limit(1_000_000);
        sh.vfs.tmp_next_ino = Some(TMP_FIRST_INO);
        let mut proc = Process::root(&mut sh, Launch { args: vec!["p".into()], env: vec![] }, vec![]);
        proc.runs_in_slices(&mut sh);
        (sh, proc)
    };

    // A file was made and removed: no root says so, and the runtime counts from the first inode again
    let (mut sh, proc) = fresh();
    sh.vfs.tmp_next_ino = Some(TMP_FIRST_INO + 7);
    let empty = proc.snapshot_host_state(&sh, None).expect("snapshot");
    assert_eq!(empty.tmp_root, None);
    let data = proc.snapshot_restore_data(&sh);
    assert_eq!(data.tmp_next_ino, TMP_FIRST_INO);
    let (mut sh, mut proc) = fresh();
    proc.restore_host_state(&mut sh, &empty, &data).expect("restore");
    assert_eq!(sh.vfs.tmp_next_ino, Some(TMP_FIRST_INO));
    let chosen = HostRestoreData { tmp_next_ino: TMP_FIRST_INO + 7, ..data };
    assert_eq!(proc.restore_host_state(&mut sh, &empty, &chosen).unwrap_err(), "tmp_next_ino_unbound");

    // Files that nobody gave a mode, one of them a program; a folder; a link
    let program = wat::parse_str(r#"(module (func (export "_start")))"#).expect("wat");
    let (mut sh, proc) = fresh();
    sh.vfs.write_file_shared("/tmp/plain", b"text".to_vec().into(), false, None).expect("write");
    sh.vfs.write_file_shared("/tmp/tool", program.into(), false, None).expect("write");
    sh.vfs.mkdir("/tmp/dir", 0o700).expect("mkdir");
    sh.vfs.symlink("plain", "/tmp/link").expect("symlink");
    let state = proc.snapshot_host_state(&sh, None).expect("snapshot");
    let data = HostRestoreData::decode(&proc.snapshot_restore_data(&sh).encode()).expect("decode");
    let (mut sh2, mut proc2) = fresh();
    proc2.restore_host_state(&mut sh2, &state, &data).expect("restore");
    for (path, mode) in [("/plain", 0o644), ("/tool", 0o755), ("/dir", 0o700), ("/link", 0o777)] {
        assert_eq!(mode_of(&sh.vfs.tmp_nodes[path]), mode, "{path}");
        assert_eq!(mode_of(&sh2.vfs.tmp_nodes[path]), mode, "{path} restored");
    }
    assert_eq!(proc2.snapshot_host_state(&sh2, None).expect("snapshot").digest(), state.digest());

    // Every field that can be said otherwise is refused
    let mut told = Vec::new();
    for i in 0..data.tmp_nodes.len() {
        let with = |f: &dyn Fn(&mut chronolog_wasi_proof_core::host::TmpNodeSnapshot)| {
            let mut other = data.clone();
            f(&mut other.tmp_nodes[i]);
            other
        };
        told.push(with(&|n| n.ino += 100));
        told.push(with(&|n| n.mtime_ns += 1));
        told.push(with(&|n| {
            n.node = match n.node.clone() {
                TmpNodeKind::File { bytes, .. } => TmpNodeKind::File { bytes, mode: Some(0o600) },
                TmpNodeKind::Dir { mode } => TmpNodeKind::Dir { mode: mode ^ 1 },
                TmpNodeKind::Symlink { target } => TmpNodeKind::Symlink { target: target + "x" },
            }
        }));
    }
    told.push(HostRestoreData { tmp_next_ino: data.tmp_next_ino + 1, ..data.clone() });
    for other in told {
        assert_eq!(proc2.restore_host_state(&mut sh2, &state, &other).unwrap_err(), "tmp_root_mismatch");
    }
}
