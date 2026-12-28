//! The open file of a program says the same as its lowering, wherever the program lies in a run, and takes no other bytes for it.

use std::collections::BTreeMap;

use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_native::{
    lower::{
        self, Links,
        open::{CHUNK, Cells, Head, Lines, Used},
        program::{LINE_BITS, Unit},
    },
    opened::file_of_unit,
    used::{self, Opened},
};

fn everything(name: &str, module: &[u8]) -> bool {
    // Some of the fixtures are there because the rules refuse them
    let Ok(m) = compile_module(module, 1 << 32, false, TargetArch::PortableIr) else {
        println!("{name}: not a module by the rules");
        return false;
    };
    let Ok(unit) = lower::beside(&m, 2) else {
        println!("{name}: not lowered");
        return false;
    };
    let bytes = file_of_unit(&unit, 2).unwrap();
    // The same file wherever the module lies
    let far = lower::beside(&m, 77).unwrap();
    assert!(bytes == file_of_unit(&far, 77).unwrap(), "{name}");

    let head = Head::read(&bytes[..Head::len(&bytes).unwrap() * CHUNK]).unwrap();
    assert_eq!(head.total() as usize * CHUNK, bytes.len(), "{name}");
    let [first, lines, cells] = head.chunks;
    println!(
        "{name}: {} lines, {:.1} bytes for each, {cells} chunks of cells",
        head.lines,
        (lines as usize * CHUNK) as f64 / head.lines as f64
    );
    // All chunks of lines and cells, with all lines
    let all: Vec<Used> = (first..first + lines + cells)
        .map(|chunk| {
            let of_lines = chunk < first + lines;
            let count = of_lines.then(|| Lines::read(&bytes[chunk as usize * CHUNK..][..CHUNK]).unwrap().count as usize);
            let mut bits = vec![0; count.unwrap_or(0).div_ceil(8)];
            (0..count.unwrap_or(0)).for_each(|i| bits[i / 8] |= 1 << (i % 8));
            Used { chunk, lines: bits }
        })
        .collect();
    for (unit, n) in [(unit, 2), (far, 77)] {
        // What a verifier has without lines and cells
        let bare = Unit {
            lines: vec![],
            globals: vec![0; unit.globals.len()],
            image: vec![],
            missing: vec![],
            thread: None,
            links: unit.links.as_ref().map(|_| Links::default()),
            ..unit.clone()
        };
        let outline = lower::outline(&head, n);
        assert_eq!(format!("{outline:?}"), format!("{bare:?}"), "{name}");
        let opened = Opened::of(&bytes, &all).unwrap();
        let listed = used::listed(&[(opened, n)], vec![all.clone()]).unwrap();
        let own = n << LINE_BITS;
        assert_eq!(unit.first_line(), own, "{name}");
        assert!(listed.lines.iter().copied().eq((own..).zip(unit.lines.iter().copied())), "{name}");
        // No cell that the chunks don't speak for, and no gap between them
        assert!(listed.closed.is_empty(), "{name}: {:?}", listed.closed);
        let cells: BTreeMap<u64, u64> = listed.cells.iter().copied().collect();
        assert_eq!(cells.len(), listed.cells.len(), "{name}");
        assert!(cells == unit.cells().collect::<BTreeMap<_, _>>(), "{name}");
    }
    true
}

/// `OPEN_FILES`: other modules to compare, by their paths.
#[test]
fn a_file_says_what_the_lowering_does() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let of = std::env::var("OPEN_FILES").unwrap_or_default();
    let mut paths: Vec<_> = of.split_whitespace().map(Into::into).collect();
    for dir in ["../system/fixtures", "../../packages/peer-session/wasm"] {
        let all = std::fs::read_dir(here.join(dir))
            .unwrap()
            .map(|f| f.unwrap().path());
        paths.extend(all.filter(|p| p.extension().is_some_and(|e| e == "wasm")));
    }
    let mut compared = 0;
    for path in paths {
        let name = path.file_name().unwrap().to_str().unwrap();
        compared += everything(name, &std::fs::read(&path).unwrap()) as u32;
    }
    assert!(compared > 10);
    // Branches by floats, a table and globals
    let text = r#"(module (memory (export "memory") 1 2) (global $g (mut i32) (i32.const 7)) (global $h (mut f64) (f64.const 2.5))
        (table 3 funcref) (elem (i32.const 1) $f $_start) (data (i32.const 65529) "abcdefg") (data (i32.const 9) "x")
        (func $f (param f64 f64) (result i32) (if (result i32) (f64.lt (local.get 0) (local.get 1)) (then (i32.const 1)) (else (global.get $g))))
        (func $_start (export "_start") (global.set $g (call_indirect (param f64 f64) (result i32) (global.get $h) (f64.const 3) (i32.const 1)))))"#;
    assert!(everything("text", &wat::parse_str(text).unwrap()));
}

/// Whoever gives the checker other bytes than a file's has given it nothing: it may refuse them, and does nothing else.
#[test]
fn any_bytes_can_be_read() {
    use rand::{Rng, SeedableRng, rngs::StdRng};
    let mut rng = StdRng::seed_from_u64(5);
    let mut taken = 0;
    for n in 0..20_000 {
        let mut chunk = [0; CHUNK];
        rng.fill_bytes(&mut chunk);
        // Near to what is right, for some
        if n % 2 == 0 {
            chunk[..12].copy_from_slice(&[2, 0, 3, 0, 1, 0, 0, 0, 0, 1, 0, 0]);
            chunk[12..18].copy_from_slice(&[n as u8, 0, 0, 0, (n >> 8) as u8 & 63, 0]);
        } else {
            chunk[..8].copy_from_slice(&[9, 0, 0, 0, 3, 0, 0, 0]);
        }
        if let Ok(lines) = Lines::read(&chunk) {
            taken += lines.at(1 << LINE_BITS).take_while(Result::is_ok).count();
        }
        if let Ok(cells) = Cells::read(&chunk) {
            taken += cells.values().is_ok() as usize;
        }
        let _ = Head::read(&chunk);
    }
    assert!(taken > 0);
}
