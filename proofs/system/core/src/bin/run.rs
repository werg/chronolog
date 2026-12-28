//! `run <request.json>`: the name of a run, as the reference states it, or why it is refused. `--output`: what came of it.

use chronolog_wasi_proof_core::{cas::hex, reference, request};

fn main() -> Result<(), String> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let path = std::path::Path::new(args.first().ok_or("run <request.json> [--output]")?);
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let (inv, module) = request::read(&text, path.parent().unwrap_or(path))?;
    let finished = reference::run(inv, &module)?;
    if args.iter().any(|a| a == "--output") {
        println!("{}", finished.output());
    } else {
        println!("{}", hex(&finished.stated.names.run));
    }
    Ok(())
}
