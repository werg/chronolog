//! What every module is lowered to, for comparing two versions of the lowering.
use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_native::lower;
use sha2::{Digest, Sha256};
fn main() {
    for f in std::env::args().skip(1) {
        let m = compile_module(
            &std::fs::read(&f).unwrap(),
            1 << 32,
            false,
            TargetArch::PortableIr,
        );
        let t = std::time::Instant::now();
        let out = match m {
            Err(e) => format!("{e:?}"),
            Ok(m) => match lower::lower(&m) {
                Err(e) => e,
                Ok(p) => {
                    let p = p.first;
                    let all = format!("{:?}", (&p.lines, &p.globals, &p.image, p.table_len));
                    format!("{} lines {:x?}", p.lines.len(), &Sha256::digest(all)[..8])
                }
            },
        };
        eprintln!("{f} {:?}", t.elapsed());
        println!(
            "{} {}",
            f.rsplit('/').next().unwrap(),
            out.chars().take(100).collect::<String>()
        );
    }
}
