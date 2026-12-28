//! Runs a Wasm module through `reference::run_slices` and prints each suspended slice's
//! `HostProcessState::encode()` hex and `tmp_root` hex as JSON, for byte-for-byte parity tests
//! against TypeScript `executeWasiProcV3` + `encodeCheckpointProcessState`.

use std::collections::BTreeMap;
use std::io::Read;
use chronolog_wasi_proof_core::{
    cas::{cas_node_hash, cas_ref},
    content::CasNode,
    reference,
    statement::Invocation,
};

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn cbor_head(out: &mut Vec<u8>, major: u8, n: usize) {
    let hi = major << 5;
    if n < 24 {
        out.push(hi | n as u8);
    } else if n <= 0xff {
        out.push(hi | 24);
        out.push(n as u8);
    } else if n <= 0xffff {
        out.push(hi | 25);
        out.extend_from_slice(&(n as u16).to_be_bytes());
    } else {
        out.push(hi | 26);
        out.extend_from_slice(&(n as u32).to_be_bytes());
    }
}

fn cbor_text(out: &mut Vec<u8>, s: &str) {
    cbor_head(out, 3, s.len());
    out.extend_from_slice(s.as_bytes());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let quantum: u64 = args.get(1).expect("quantum").parse().expect("u64");
    let max_fuel: u64 = args.get(2).expect("max_fuel").parse().expect("u64");
    let max_mem: u64 = args.get(3).expect("max_mem").parse().expect("u64");
    let stdin_str = args.get(4).cloned().unwrap_or_default();
    let mut env: Vec<(String, String)> = Vec::new();
    let mut pkg_files: BTreeMap<String, BTreeMap<String, Vec<u8>>> = BTreeMap::new();
    let mut posix = false;
    let mut i = 5;
    while i < args.len() {
        match args[i].as_str() {
            "--posix" => {
                posix = true;
                i += 1;
            }
            "--env" => {
                let kv = args.get(i + 1).expect("--env K=V");
                let (k, v) = kv.split_once('=').expect("K=V");
                env.push((k.to_string(), v.to_string()));
                i += 2;
            }
            "--pkg-file" => {
                let spec = args.get(i + 1).expect("--pkg-file pkg:rel=path");
                let (lhs, fs_path) = spec.split_once('=').expect("pkg:rel=path");
                let (pkg, rel) = lhs.split_once(':').expect("pkg:rel");
                let bytes = std::fs::read(fs_path).expect("read pkg file");
                pkg_files.entry(pkg.to_string()).or_default().insert(rel.to_string(), bytes);
                i += 2;
            }
            other => panic!("unknown arg: {other}"),
        }
    }
    let mut wasm = Vec::new();
    std::io::stdin().read_to_end(&mut wasm).expect("read wasm");
    let mut inv = Invocation {
        args: vec!["prog".into()],
        env,
        stdin: stdin_str.into_bytes(),
        time_ms: 0,
        intent_id: "parity".into(),
        max_fuel,
        max_memory_bytes: max_mem,
        processes: posix.then(|| "posix-processes-v1".into()),
        ..Default::default()
    };
    for (pkg_name, files) in pkg_files {
        let mut entries: Vec<(String, String)> = Vec::new();
        let mut links: Vec<[u8; 32]> = Vec::new();
        for (rel, bytes) in files {
            assert!(bytes.len() <= 65_536, "slice_state_dump expects <= 64KiB pkg files");
            let h = cas_node_hash(&bytes, &[]);
            inv.drive.nodes.insert(h, CasNode { bytes, links: vec![] });
            entries.push((rel, cas_ref(&h)));
            links.push(h);
        }
        // RFC 8949 canonical CBOR key order: length first, then lexicographic
        entries.sort_by(|(a, _), (b, _)| a.len().cmp(&b.len()).then_with(|| a.cmp(b)));
        links.sort();
        links.dedup();
        let mut cbor = Vec::new();
        cbor_head(&mut cbor, 5, 2);
        cbor_text(&mut cbor, "format");
        cbor_text(&mut cbor, "chronolog-tree/v1");
        cbor_text(&mut cbor, "entries");
        cbor_head(&mut cbor, 5, entries.len());
        for (k, v) in &entries {
            cbor_text(&mut cbor, k);
            cbor_text(&mut cbor, v);
        }
        let tree_hash = cas_node_hash(&cbor, &links);
        inv.drive.nodes.insert(tree_hash, CasNode { bytes: cbor, links });
        inv.packages.push((pkg_name, cas_ref(&tree_hash)));
    }
    let slices = reference::run_slices(inv, &wasm, quantum).expect("run_slices");
    let mut items = Vec::new();
    for s in slices {
        let host_hex = s.host_state.as_ref().map(|h| hex(&h.encode()));
        let tmp_hex = s.host_state.as_ref().and_then(|h| h.tmp_root.map(|r| hex(&r)));
        items.push(format!(
            "{{\"index\":{},\"fuel\":{},\"suspended\":{},\"exitCode\":{},\"stdoutHex\":\"{}\",\"hostHex\":{},\"tmpRoot\":{}}}",
            s.index,
            s.fuel,
            s.suspended,
            s.exit_code.map_or("null".to_string(), |c| c.to_string()),
            hex(&s.stdout),
            host_hex.map_or("null".to_string(), |h| format!("\"{h}\"")),
            tmp_hex.map_or("null".to_string(), |h| format!("\"{h}\"")),
        ));
    }
    println!("[{}]", items.join(","));
}
