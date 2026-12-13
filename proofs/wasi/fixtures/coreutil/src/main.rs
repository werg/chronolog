//! `sum [--fail N] [--sort]`: count stdin lines/words/bytes, hash it with the host's
//! `chronolog_proc.sha256`, optionally sort lines, echo `$GREETING`, exit with N.
use std::io::{Read, Write};

#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn sha256(ptr: *const u8, len: u32, out: *mut u8) -> u32;
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let mut input = Vec::new();
    std::io::stdin().read_to_end(&mut input).unwrap();
    let text = String::from_utf8_lossy(&input);
    let mut out = std::io::stdout().lock();
    let mut hex = [0u8; 64];
    let n = unsafe { sha256(input.as_ptr(), input.len() as u32, hex.as_mut_ptr()) };
    writeln!(out, "{} {} {} {}", text.lines().count(), text.split_whitespace().count(), input.len(), std::str::from_utf8(&hex[..n as usize]).unwrap()).unwrap();
    if args.iter().any(|a| a == "--sort") {
        let mut lines: Vec<&str> = text.lines().collect();
        lines.sort();
        for l in lines {
            writeln!(out, "{l}").unwrap();
        }
    }
    if let Ok(g) = std::env::var("GREETING") {
        writeln!(out, "greeting={g} cwd={}", std::env::var("PWD").unwrap_or_default()).unwrap();
    }
    let mut x: u64 = 0x9e3779b97f4a7c15;
    for b in &input {
        x = (x ^ u64::from(*b)).wrapping_mul(0x100000001b3).rotate_left(5);
    }
    let f = (x % 1000) as f64 / 7.0;
    writeln!(out, "mix={x:016x} f={:.4} sqrt={:.6}", f, f.sqrt()).unwrap();
    eprintln!("args={}", args.len());
    if let Some(i) = args.iter().position(|a| a == "--fail") {
        std::process::exit(args[i + 1].parse().unwrap());
    }
}
