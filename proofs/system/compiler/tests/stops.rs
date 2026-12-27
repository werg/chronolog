//! Where a program can stop, and what its frames hold there, compared with the runtime (`bench/pausing/frames.ts --fixture` writes `stops.txt`).
//!
//! `STOPS_OF=<folder>` compares all programs in there as well, as the same script writes them for thousands of random ones and for real ones.
use chronolog_wasm_compiler::{TargetArch, compile_module, ir::Op};
use chronolog_wasm_compiler::stops::{Callee, Kind, stops};

fn base64(text: &str) -> Vec<u8> {
    let digit = |b: u8| match b {
        b'A'..=b'Z' => b - b'A',
        b'a'..=b'z' => b - b'a' + 26,
        b'0'..=b'9' => b - b'0' + 52,
        b'+' => 62,
        _ => 63,
    };
    let text = text.trim_end_matches('=').as_bytes();
    let groups = text.chunks(4).flat_map(|c| {
        let bits = c
            .iter()
            .enumerate()
            .map(|(i, b)| u32::from(digit(*b)) << (18 - 6 * i));
        let bits = bits.sum::<u32>().to_be_bytes();
        bits[1..c.len()].to_vec()
    });
    groups.collect()
}

fn compare(name: &str, module: &[u8], runtime: &str) {
    let ours = stops(module).expect(name).to_string();
    for (at, (ours, runtime)) in ours.lines().zip(runtime.lines()).enumerate() {
        assert_eq!(ours, runtime, "{name}, line {at}");
    }
    assert_eq!(ours.len(), runtime.len(), "{name}");
}

/// The programs of `STOPS_OF`, with what the runtime says of each.
fn each_of_the_folder(mut each: impl FnMut(&str, &[u8], &str)) {
    let Ok(folder) = std::env::var("STOPS_OF") else {
        return;
    };
    for file in std::fs::read_dir(folder).expect("the folder") {
        let path = file.expect("a file").path();
        if path.extension().is_some_and(|e| e == "wasm") {
            let runtime = std::fs::read_to_string(path.with_extension("frames"));
            let module = std::fs::read(&path).expect("a program");
            each(
                &path.to_string_lossy(),
                &module,
                &runtime.expect("what the runtime says"),
            );
        }
    }
}

#[test]
fn has_every_stop_and_frame_that_the_runtime_has() {
    let (mut programs, mut rest) = (0, include_str!("stops.txt"));
    while let Some(after) = rest.strip_prefix("= ") {
        let (head, body) = after.split_once('\n').expect("a program's line");
        let (name, module) = head.split_once(' ').expect("a name and a program");
        let end = body.find("\n= ").map_or(body.len(), |n| n + 1);
        compare(name, &base64(module), &body[..end]);
        (programs, rest) = (programs + 1, &body[end..]);
    }
    assert!(programs > 40 && rest.is_empty(), "{programs}");
    let mut more = 0;
    each_of_the_folder(|name, module, runtime| {
        compare(name, module, runtime);
        more += 1;
    });
    println!("{more} programs more");
}

#[test]
fn says_where_in_the_code_a_site_is() {
    let text = "(module (func $loops (loop $l (br $l))) (func (export \"_start\") (local i32) (drop (i32.add (local.get 0) (block (result i32) (call $loops) (local.get 0))))))";
    let module = wat::parse_str(text).expect("a module");
    let found = stops(&module).expect("its stops");
    let [inner, outer] = &found.functions[..2] else {
        panic!("two functions")
    };
    let head = inner
        .sites
        .iter()
        .find(|s| s.number == 1)
        .expect("the loop");
    assert_eq!(
        (head.kind, module[head.at.expect("a place")]),
        (Kind::Between, 0x03)
    );
    let call = outer
        .sites
        .iter()
        .find(|s| s.number == 1)
        .expect("the call");
    assert_eq!(module[call.at.expect("a place")], 0x10);
    assert_eq!(
        (call.kind, call.callee),
        (Kind::Call, Some(Callee::Function(0)))
    );
    // The local is read again, and its first copy waits under the call
    assert_eq!(
        (call.locals.len(), call.operands.len(), call.size()),
        (1, 1, 16)
    );
}

/// Whoever writes lines finds a site by where it is in the module.
#[test]
fn the_compiled_program_has_a_place_for_every_site() {
    let (mut compiled, mut loops, mut calls) = (0, 0, 0);
    let mut check = |name: &str, module: &[u8]| {
        let program = match compile_module(module, 1 << 30, false, TargetArch::PortableIr) {
            Ok(program) => program,
            Err(why) => return println!("{name}: {why:?}"),
        };
        compiled += 1;
        let stops = stops(module).expect(name);
        for (f, stops) in program.funcs.iter().zip(&stops.functions) {
            assert!(f.places.is_sorted(), "{name}");
            for site in stops.sites.iter().filter(|s| s.number > 0) {
                let at = site.at.expect("a place") as u32;
                let (op, _) = f.places.iter().find(|p| p.1 == at).expect(name);
                match (site.kind, &f.ops[*op as usize]) {
                    (Kind::Between, Op::ChargeFuel(_)) => loops += 1,
                    // What lies under the call has its slots after the locals, and the arguments come next
                    (
                        Kind::Call,
                        Op::CallDirect { arg_base, .. } | Op::CallIndirect { arg_base, .. },
                    ) => {
                        let locals = f.param_count as usize + f.local_types.len();
                        assert_eq!(*arg_base as usize, locals + site.operands.len(), "{name}");
                        calls += 1;
                    }
                    (kind, op) => panic!("{name}: {kind:?} at {op:?}"),
                }
            }
        }
    };
    for line in include_str!("stops.txt").lines() {
        if let Some((name, module)) = line.strip_prefix("= ").and_then(|l| l.split_once(' ')) {
            check(name, &base64(module));
        }
    }
    each_of_the_folder(|name, module, _| check(name, module));
    println!("{compiled} programs, {loops} loops, {calls} calls");
    assert!(
        compiled > 20 && loops > 3 && calls > 15,
        "{compiled} {loops} {calls}"
    );
}
