//! The compiler as a program: it reads files and writes one, and asks for nothing else, so that a run of it is a derivation (docs/SECRET_PROGRAMS.md §6).

use chronolog_secret_compiler::bits::{to_bits, Adder};
use chronolog_secret_compiler::check::{check, Label};
use chronolog_secret_compiler::keyed::to_keyed;
use chronolog_secret_compiler::mixed::to_mixed;
use chronolog_secret_compiler::{compile, reason, Circuit, Limits, Module, Shape};
use std::process::ExitCode;

const USAGE: &str = "secret-compiler check MODULE ENTRY
secret-compiler compile MODULE ENTRY CIRCUIT --secret u64*16,u32 --output u64 [--public FILE]
secret-compiler cost CIRCUIT
secret-compiler mixed CIRCUIT FILE
secret-compiler keyed CIRCUIT FILE
secret-compiler bristol CIRCUIT FILE [few|flat]
secret-compiler run CIRCUIT [NUMBER ...]";

fn read(path: &str) -> Result<Vec<u8>, String> {
    std::fs::read(path).map_err(|e| format!("{path}: {e}"))
}
fn write(path: &str, bytes: &[u8]) -> Result<(), String> {
    std::fs::write(path, bytes).map_err(|e| format!("{path}: {e}"))
}
/// `u64*16,u32`
fn widths(text: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    for part in text.split(',').filter(|p| !p.is_empty()) {
        let (kind, n) = part.split_once('*').unwrap_or((part, "1"));
        let width = match kind {
            "u8" => 8,
            "u16" => 16,
            "u32" | "i32" => 32,
            "u64" | "i64" => 64,
            _ => return Err(format!("no kind of number: {kind}")),
        };
        let n: usize = n.parse().map_err(|_| format!("not a count: {n}"))?;
        out.extend(std::iter::repeat_n(width, n));
    }
    Ok(out)
}
fn circuit(path: &str) -> Result<Circuit, String> {
    Circuit::decode(&read(path)?).map_err(|e| format!("{path}: {e}"))
}

fn run(args: &[String]) -> Result<bool, String> {
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    match args[..] {
        ["check", module, entry] => {
            let module = Module::read(&read(module)?, Limits::default().memory).map_err(|e| e.to_string())?;
            let found = check(&module, entry).map_err(|e| e.to_string())?;
            for f in &found {
                let sure = if f.label == Label::Hidden { "refused" } else { "depends on the run" };
                println!("{sure}: {}: {}", f.at, reason(f.why));
            }
            let bad = found.iter().any(|f| f.label == Label::Hidden);
            if found.is_empty() {
                println!("nothing hidden steers it, whatever the shape");
            }
            Ok(!bad)
        }
        ["compile", module, entry, to, ref options @ ..] => {
            let mut shape = Shape { entry: entry.into(), public: Vec::new(), secret: Vec::new(), output: Vec::new() };
            for option in options.chunks(2) {
                match *option {
                    ["--secret", kinds] => shape.secret = widths(kinds)?,
                    ["--output", kinds] => shape.output = widths(kinds)?,
                    ["--public", file] => shape.public = read(file)?,
                    _ => return Err(USAGE.into()),
                }
            }
            let circuit = compile(&read(module)?, &shape, Limits::default()).map_err(|e| e.to_string())?;
            write(to, &circuit.encode())?;
            Ok(true)
        }
        ["cost", from] => {
            let circuit = circuit(from)?;
            println!("{} inputs, {} lines, {} outputs", circuit.inputs.len(), circuit.lines.len(), circuit.outputs.len());
            for adder in [Adder::Few, Adder::Flat] {
                let cost = to_bits(&circuit, adder)?.cost();
                println!("{adder:?}: {} ANDs, {} rounds, {} gates", cost.ands, cost.rounds, cost.gates);
            }
            let cost = to_mixed(&circuit)?.cost();
            println!("mixed: {} bits of products, {} bits split, {} bits joined, {} layers", cost.product_bits, cost.split_bits, cost.join_bits, cost.layers);
            let cost = to_keyed(&circuit)?.cost();
            println!("keyed: {} gates, {} bootstrappings, {} layers", cost.gates, cost.turns, cost.layers);
            Ok(true)
        }
        ["mixed", from, to] => {
            write(to, &to_mixed(&circuit(from)?)?.encode())?;
            Ok(true)
        }
        ["keyed", from, to] => {
            write(to, &to_keyed(&circuit(from)?)?.encode())?;
            Ok(true)
        }
        ["bristol", from, to, ref how @ ..] => {
            let adder = match how {
                [] | ["flat"] => Adder::Flat,
                ["few"] => Adder::Few,
                _ => return Err(USAGE.into()),
            };
            write(to, to_bits(&circuit(from)?, adder)?.bristol()?.as_bytes())?;
            Ok(true)
        }
        ["run", from, ref numbers @ ..] => {
            let inputs = numbers.iter().map(|n| n.parse().map_err(|_| format!("not a number: {n}"))).collect::<Result<Vec<u64>, String>>()?;
            for n in circuit(from)?.eval(&inputs)? {
                println!("{n}");
            }
            Ok(true)
        }
        _ => Err(USAGE.into()),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    match run(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(2),
        Err(why) => {
            eprintln!("{why}");
            ExitCode::FAILURE
        }
    }
}
