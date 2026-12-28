//! `file_hash <module.wasm>..`: a line of JSON for each module, with its hash and that of its open file ([`chronolog_wasm_native::opened`]). A device that can't lower a module itself takes the pair from a list
//! that anybody can make again. There is one form of a program, whether a run begins with it or starts it, and there are two of a library: for programs without
//! exceptions and for those with them.

use chronolog_wasm_native::opened::{file_of, forms, hash_of, module_hash};

fn main() {
    let hex = |hash: [u8; 32]| hash.map(|b| format!("{b:02x}")).concat();
    let mut all = true;
    for path in std::env::args().skip(1) {
        let module = std::fs::read(&path).unwrap_or_else(|e| panic!("{path}: {e}"));
        for &exceptions in forms(&module) {
            match file_of(&module, exceptions) {
                Ok(file) => {
                    let [module, hash] = [module_hash(&module), hash_of(&file)].map(hex);
                    let bytes = file.len();
                    println!("{}", serde_json::json!({ "module": module, "file": hash, "bytes": bytes, "exceptions": exceptions }));
                }
                Err(e) => {
                    eprintln!("{path}: {e}");
                    all = false;
                }
            }
        }
    }
    std::process::exit(!all as i32);
}
