use chronolog_wasi_proof_core::{cas::blob_dag_hash, statement::Invocation};
use chronolog_wasm_compiler::exec;
use chronolog_wasm_native::{lower, machine::Runs, stated};
fn main() {
    for path in std::env::args().skip(1) {
        let wasm = wat::parse_file(&path).unwrap();
        let inv = || Invocation { cwd: "/tmp".into(), args: vec!["prog".into()], max_fuel: 50000000, max_memory_bytes: 1 << 24, intent_id: "42".repeat(32), time_ms: 1765584000000, processes: std::env::var("RULES").ok(), ..Default::default() };
        let done = exec::run(inv(), &wasm).unwrap();
        println!("{path}: reference {:?} fuel {}", done.result.outcome, done.result.fuel_used);
        let program = stated::process(&wasm, &[]).unwrap();
        let c = chronolog_wasm_compiler::compile_module(&wasm, 1 << 24, false, chronolog_wasm_compiler::TargetArch::PortableIr).unwrap();
        println!("{:?}", c.funcs.last().unwrap().ops);
        println!("others {} {:?}", 1, program.guest.as_ref().unwrap().lines.len());
        for (i, l) in program.guest.as_ref().unwrap().lines.iter().enumerate() { println!("{i} {:?} a{} d{} b{} next {} {:x?} f{}", l.class, l.a, l.d, l.b, l.next, l.c, l.fuel); }
        let run = program.run(&lower::request(&inv().encode(&blob_dag_hash(&wasm))), 1 << 24).unwrap();
        println!("{}", String::from_utf8_lossy(&lower::output(&run.shown, 0)));
    }
}
