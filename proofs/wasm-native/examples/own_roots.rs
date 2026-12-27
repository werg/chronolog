//! Writes `own.roots`: what a check knows our own modules by. After any change to them, to the lowering or to a line's tuple.

fn main() {
    let all = chronolog_wasm_native::stated::own_roots().expect("modules of our own");
    std::fs::write(concat!(env!("CARGO_MANIFEST_DIR"), "/own.roots"), &all).expect("written");
    print!("{all}");
}
