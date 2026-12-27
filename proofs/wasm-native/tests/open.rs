//! The open file of a program says the same as its lowering, wherever the program lies in a run, and takes no other bytes for it.

use std::collections::BTreeMap;

use chronolog_wasm_compiler::{TargetArch, compile_module};
use chronolog_wasm_native::lower::{
    self, At, Role,
    open::{CHUNK, Cells, Head, Kind, Lines, Place, file},
    program::{Unit, memory_of},
};

fn everything(name: &str, module: &[u8]) -> bool {
    // Some of the fixtures are there because the rules refuse them
    let Ok(m) = compile_module(module, 1 << 32, false, TargetArch::PortableIr) else {
        println!("{name}: not a module by the rules");
        return false;
    };
    let Ok(first) = lower::unit(&m, Role::Run) else {
        println!("{name}: not lowered");
        return false;
    };
    let facts: Vec<u64> = (0..300).collect();
    let bytes = file(&first, &facts);
    let head = Head::read(&bytes[..Head::len(&bytes).unwrap() * CHUNK]).unwrap();
    assert_eq!(head.facts, facts, "{name}");
    assert_eq!(head.total() as usize * CHUNK, bytes.len(), "{name}");
    let chunks: Vec<_> = bytes.chunks(CHUNK).collect();
    let (_, rest) = chunks.split_at(head.chunks[0] as usize);
    let (lines, cells) = rest.split_at(head.chunks[1] as usize);
    println!(
        "{name}: {} lines, {:.1} bytes for each, {} chunks of cells",
        head.lines,
        (lines.len() * CHUNK) as f64 / head.lines as f64,
        cells.len()
    );
    let beside = At {
        number: 77,
        line: 3_000_001,
        entries: 0,
    };
    let all = [
        (first, At::default()),
        (lower::beside(&m, beside).unwrap(), beside),
    ];
    for (unit, at) in all {
        let place = unit.place();
        // What a verifier has without lines and cells
        let bare = Unit {
            lines: vec![],
            globals: vec![0; unit.globals.len()],
            image: vec![],
            entries: vec![],
            missing: vec![],
            ..unit.clone()
        };
        let outline = lower::outline(&head, at);
        assert_eq!(format!("{outline:?}"), format!("{bare:?}"), "{name}");
        same_lines(name, &unit, &place, lines);
        same_cells(name, &unit, &place, &head, cells);
    }
    true
}
fn same_lines(name: &str, unit: &Unit, place: &Place, chunks: &[&[u8]]) {
    let all = chunks
        .iter()
        .flat_map(|c| Lines::read(c).unwrap().at(place));
    let mut n = 0;
    for (got, (line, i)) in all.zip((unit.first_line..).zip(&unit.lines)) {
        assert_eq!(got, Ok((line, *i)), "{name}");
        n += 1;
    }
    assert_eq!(n, unit.lines.len(), "{name}");
    let count: usize = chunks
        .iter()
        .map(|c| Lines::read(c).unwrap().count as usize)
        .sum();
    assert_eq!(count, n, "{name}");
}
fn same_cells(name: &str, unit: &Unit, place: &Place, head: &Head, chunks: &[&[u8]]) {
    let of_memory = head.globals[0] as u64;
    let mut all = BTreeMap::new();
    let mut ends: BTreeMap<u8, u32> = BTreeMap::new();
    for chunk in chunks {
        let chunk = Cells::read(chunk).unwrap();
        // No gap between those of a kind
        let end = ends.entry(chunk.kind as u8).or_default();
        assert_eq!(*end, chunk.from, "{name}");
        *end = chunk.to;
        let first = chunk.kind.first(of_memory, place);
        let within = first + chunk.from as u64..first + chunk.to as u64;
        for (at, v) in chunk.at(of_memory, place).unwrap() {
            assert!(within.contains(&at), "{name}");
            assert_eq!(all.insert(at, v), None, "{name}");
        }
    }
    assert!(
        all.into_iter().eq(unit.cells().collect::<BTreeMap<_, _>>()),
        "{name}"
    );
    let end = |kind: Kind| ends.get(&(kind as u8)).copied().unwrap_or(0) as u64;
    assert_eq!(end(Kind::Memory), unit.memory_pages as u64 * 8192, "{name}");
    assert_eq!(end(Kind::Table), unit.table_len, "{name}");
    assert_eq!(Kind::Memory.first(of_memory, place), memory_of(unit.who));
}

/// `OPEN_FILES`: other modules to compare, by their paths.
#[test]
fn a_file_says_what_the_lowering_does() {
    let here = std::path::Path::new(env!("CARGO_MANIFEST_DIR"));
    let of = std::env::var("OPEN_FILES").unwrap_or_default();
    let mut paths: Vec<_> = of.split_whitespace().map(Into::into).collect();
    for dir in ["../wasi/fixtures", "../../packages/peer-session/wasm"] {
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
    let place = Place {
        first_line: 1 << 20,
        who: lower::who(1),
        globals: 1 << 40,
        memory: 1 << 41,
        table: 1 << 42,
    };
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
            taken += lines.at(&place).take_while(Result::is_ok).count();
        }
        if let Ok(cells) = Cells::read(&chunk) {
            taken += cells.at(1, &place).is_ok() as usize;
        }
        let _ = Head::read(&chunk);
    }
    assert!(taken > 0);
}
