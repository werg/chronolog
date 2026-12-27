//! What the guest does not prove of a program it is given, by name, and the bounds next to it.
use chronolog_wasi_proof_core::admission::admit;
use chronolog_wasi_proof_core::host::Stop;

fn leb(mut n: usize) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 0x7f) as u8;
        n >>= 7;
        if n == 0 {
            out.push(byte);
            return out;
        }
        out.push(byte | 0x80);
    }
}
fn section(id: u8, body: &[u8]) -> Vec<u8> {
    [&[id][..], &leb(body.len()), body].concat()
}
/// A module of one function type `() -> ()`, `sections` and a `_start` with this body.
fn module(before: &[Vec<u8>], start: u8, body: &[u8]) -> Vec<u8> {
    let mut out = b"\0asm\x01\0\0\0".to_vec();
    out.extend(section(1, &[1, 0x60, 0, 0]));
    out.extend(before.iter().filter(|s| s[0] == 2).flatten());
    out.extend(section(3, &[1, 0]));
    out.extend(before.iter().filter(|s| s[0] != 2).flatten());
    out.extend(section(7, &[&[1, 6][..], b"_start", &[0, start]].concat()));
    out.extend(section(10, &[&[1][..], &leb(body.len()), body].concat()));
    out
}
/// `locals` locals and `blocks` empty blocks.
fn body(locals: usize, blocks: usize) -> Vec<u8> {
    [&[1][..], &leb(locals), &[0x7f], &[0x02, 0x40, 0x0b].repeat(blocks), &[0x0b]].concat()
}
fn refusal(bytes: &[u8]) -> Option<Stop> {
    admit(bytes, 1 << 20).err()
}

#[test]
fn a_function_that_may_take_an_engine_too_much_memory_is_not_proved() {
    assert_eq!(refusal(&module(&[], 0, &body(40_000, 100))), None);
    assert_eq!(refusal(&module(&[], 0, &body(40_000, 500))), Some(Stop::Unsupported("module_too_complex".into())));
}

#[test]
fn dynamic_linking_admission_admits_valid_dl_and_rejects_forbidden_env() {
    // A forbidden `env.f` import is rejected (not a known dynamic-linking host function).
    let import = |module: &[u8], field: &[u8], ty_idx: u8| {
        section(2, &[&[1, module.len() as u8][..], module, &[field.len() as u8], field, &[0, ty_idx]].concat())
    };
    assert_eq!(refusal(&module(&[import(b"env", b"f", 0)], 1, &body(0, 0))), Some(Stop::ModuleRejected));
    assert_eq!(refusal(&module(&[import(b"other", b"f", 0)], 1, &body(0, 0))), Some(Stop::ModuleRejected));

    // Valid dynamic main: imports `env.dlopen (i32, i32) -> i32`, exports `memory`, `__indirect_function_table`, `_start`.
    let mut valid_dyn = b"\0asm\x01\0\0\0".to_vec();
    valid_dyn.extend(section(1, &[2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]));
    valid_dyn.extend(import(b"env", b"dlopen", 0));
    valid_dyn.extend(section(3, &[1, 1]));
    valid_dyn.extend(section(4, &[1, 0x70, 0, 1]));
    valid_dyn.extend(section(5, &[1, 0, 1]));
    let mut exports = vec![3u8];
    exports.extend(&[6]); exports.extend(b"_start"); exports.extend(&[0, 1]);
    exports.extend(&[6]); exports.extend(b"memory"); exports.extend(&[2, 0]);
    exports.extend(&[25]); exports.extend(b"__indirect_function_table"); exports.extend(&[1, 0]);
    valid_dyn.extend(section(7, &exports));
    valid_dyn.extend(section(10, &[&[1][..], &leb(body(0, 0).len()), &body(0, 0)].concat()));
    let admitted = admit(&valid_dyn, 1 << 20).expect("valid dynamic main must be admitted");
    assert!(admitted.dynamic);

    // Dynamic main missing `__indirect_function_table` export is rejected.
    let mut missing_table = b"\0asm\x01\0\0\0".to_vec();
    missing_table.extend(section(1, &[2, 0x60, 2, 0x7f, 0x7f, 1, 0x7f, 0x60, 0, 0]));
    missing_table.extend(import(b"env", b"dlopen", 0));
    missing_table.extend(section(3, &[1, 1]));
    missing_table.extend(section(5, &[1, 0, 1]));
    let mut exp2 = vec![2u8];
    exp2.extend(&[6]); exp2.extend(b"_start"); exp2.extend(&[0, 1]);
    exp2.extend(&[6]); exp2.extend(b"memory"); exp2.extend(&[2, 0]);
    missing_table.extend(section(7, &exp2));
    missing_table.extend(section(10, &[&[1][..], &leb(body(0, 0).len()), &body(0, 0)].concat()));
    assert_eq!(refusal(&missing_table), Some(Stop::ModuleRejected));

    // Malformed dylink.0 side module is strictly refused by `admit_side_module`.
    assert!(chronolog_wasi_proof_core::dylink::admit_side_module(b"not-wasm", 1 << 20).is_err());
    assert!(chronolog_wasi_proof_core::dylink::admit_side_module(&valid_dyn, 1 << 20).is_err());
}

#[test]
fn a_module_that_only_some_engines_know_is_not_proved_to_be_refused() {
    // The second global starts with the value of the first
    let globals = section(6, &[2, 0x7f, 0, 0x41, 1, 0x0b, 0x7f, 0, 0x23, 0, 0x0b]);
    assert_eq!(refusal(&module(&[globals], 0, &body(0, 0))), Some(Stop::Unsupported("wasm_features".into())));
    // One with an unknown global is no module anywhere
    let unknown = section(6, &[1, 0x7f, 0, 0x23, 7, 0x0b]);
    assert_eq!(refusal(&module(&[unknown], 0, &body(0, 0))), Some(Stop::ModuleRejected));
}

#[test]
fn a_start_with_a_floating_point_number_is_not_proved() {
    // `_start` takes one value of this type
    let start = |ty: u8| {
        let mut bytes = module(&[], 0, &body(0, 0));
        bytes.splice(8..14, section(1, &[1, 0x60, 1, ty, 0]));
        refusal(&bytes)
    };
    assert_eq!(start(0x7f), None);
    assert_eq!(start(0x7e), Some(Stop::ModuleRejected));
    for float in [0x7d, 0x7c] {
        assert_eq!(start(float), Some(Stop::Unsupported("start_float".into())));
    }
}

#[test]
fn segments_fit_up_to_the_last_byte() {
    let memory = section(5, &[1, 1, 1, 1]);
    let with_data = |at: &[u8]| {
        let mut bytes = module(std::slice::from_ref(&memory), 0, &body(0, 0));
        bytes.extend(section(11, &[&[1, 0, 0x41][..], at, &[0x0b, 2, 1, 2]].concat()));
        admit(&bytes, 1 << 20).map(|p| p.segments_fit)
    };
    // 65,534 and 65,535 as signed LEB128
    assert_eq!(with_data(&[0xfe, 0xff, 0x03]), Ok(true));
    assert_eq!(with_data(&[0xff, 0xff, 0x03]), Ok(false));
}
