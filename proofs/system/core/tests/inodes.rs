//! The inodes of what a run makes on the drive. A whole run counts them up, as `wasi-proc-v3.ts` does; only a job that runs in slices chooses them by its
//! operation's id (`wasi-proc-v3-quantum.ts`, which the slices of `proofs/wasm-native/tests/driven.wat` are compared with).
use chronolog_wasi_proof_core::reference;

mod common;

#[test]
fn a_whole_run_counts_the_inodes_of_what_it_makes() {
    let (mut inv, _) = common::case("drive-cat");
    inv.args = vec![String::from("job")];
    inv.drive = Default::default();
    let module = wat::parse_str(include_str!("../../../wasm-native/tests/driven.wat")).unwrap();
    let ran = reference::run(inv, &module).unwrap();
    // What the runtime's one-shot engine prints for this program
    assert_eq!(
        String::from_utf8_lossy(&ran.result.stdout.bytes),
        "00000000000f4240 00000000000f4240 00000000000f4240 00000000000f4241 00000000000f4240 00000000000f4241 00000000000f4242 00000000000f4243 00000000000f4243 00000000000f4241 "
    );
}
