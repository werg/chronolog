//! Takes over how the reference runs a job: its scheduler's loop, turns, ends and starts, word for word. Only what an instance is differs here.

use std::{env, fs, path::Path};

const FROM: &str = "\nstruct CoreSpawner {";
const TO: &str = "\n/// Execute an invocation via";

fn main() {
    let reference = "../../../system/compiler/src/exec.rs";
    println!("cargo::rerun-if-changed={reference}");
    let text = fs::read_to_string(reference).expect("the reference");
    let once = |mark: &str| {
        let mut places = text.match_indices(mark).map(|(at, _)| at);
        let at = places.next().unwrap_or_else(|| panic!("the reference has no {mark:?} any more"));
        assert!(places.next().is_none(), "the reference has {mark:?} twice");
        at
    };
    let job = &text[once(FROM)..once(TO)];
    let out = Path::new(&env::var("OUT_DIR").unwrap()).join("job.rs");
    fs::write(out, job).expect("a place for it");
}
