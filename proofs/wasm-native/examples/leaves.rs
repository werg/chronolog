use chronolog_wasi_proof_core::{cas::blob_dag_hash, request};
use chronolog_wasm_native::{lower, machine::Runs, stated};
fn main() {
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../wasi/fixtures");
    let cases: serde_json::Value = serde_json::from_slice(&std::fs::read(dir.join("cases.json")).unwrap()).unwrap();
    for name in std::env::args().skip(1) {
        let case = cases.as_array().unwrap().iter().find(|c| c["name"] == name.as_str()).unwrap();
        let (mut of, module) = request::read(&case["input"].to_string(), &dir).unwrap();
        let others: Vec<Vec<u8>> = of.executables.iter().map(|e| e.module.clone()).collect();
        let program = stated::process(&module, &others.iter().map(|m| &m[..]).collect::<Vec<_>>()).unwrap();
        for e in &mut of.executables { e.module = blob_dag_hash(&e.module).to_vec(); }
        let run = program.run(&lower::request(&of.encode(&blob_dag_hash(&module))), 1 << 28).unwrap();
        let said = lower::output(&run.shown, 0);
        let hex = |b: &[u8]| b.iter().map(|b| format!("{b:02x}")).collect::<String>();
        if said.len() == 16 {
            let n = |i: usize| u64::from_le_bytes(said[i..i + 8].try_into().unwrap());
            let r = chronolog_wasm_compiler::exec::run(request::read(&case["input"].to_string(), &dir).unwrap().0, &module).unwrap().result;
            println!("{name}: fuel {} and {}, instructions {} and {}", n(0), r.fuel_used, n(8), r.wasm_ops);
            continue;
        }
        if said.windows(7).any(|w| w == b"--err--") {
            let r = chronolog_wasm_compiler::exec::run(request::read(&case["input"].to_string(), &dir).unwrap().0, &module).unwrap().result;
            println!("{name}:\n{}\nREFERENCE {:?} {}\n{}\n--err--\n{}", String::from_utf8_lossy(&said), r.outcome, r.fuel_used, r.stdout, r.stderr);
            continue;
        }
        println!("{name}: {} bytes", said.len());
        let want = case["leaves"].to_string();
        for (i, l) in said.chunks(32).enumerate() { if !want.contains(&hex(l)) { println!("  field {i} differs"); } }
    }
}
