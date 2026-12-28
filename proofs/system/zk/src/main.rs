//! `zk`: checks the proof of a run inside the Chronolog OS (wasm32-wasip1).
//!
//! ```text
//! zk verify <bundle.json|-> [--place <hex>] [--trust <hex>] [--print | --json]
//! ```
//!
//! The bundle is a certificate with its blobs (`wasiProcessProofBundle`), of a Wasm-native proof (docs/WASM_NATIVE_PROOFS.md). Every blob is checked against its reference, the fields
//! that the run opens against its name (docs/RUN_STATEMENT.md), and the proof by the runtime's pinned checker, which reads the program itself.
//!
//! `--place`: what you take a proof for, in the bytes of that field. Without it only a run that is for nothing in particular passes.
//! `--trust`: what a hidden program is known by, once you have checked that it is of the program that the run names. The proof of a run doesn't show that.
use chronolog_run_statement::{Digest as Hash, Field, OpenRun, FIELDS, PROCESS_RULES};
use chronolog_wasi_proof_core::{
    cas::{blob_dag_hash, cas_ref, hex},
    json::Json,
    view::{program_ref, view},
};
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{io::Read, process::ExitCode};

const USAGE: &str = "usage: zk verify <bundle.json|-> [--place <hex>] [--trust <hex>] [--print | --json]";

fn sha(parts: &[&[u8]]) -> Hash {
    parts.iter().fold(Sha256::new(), |all, part| all.chain_update(part)).finalize().into()
}

fn base64(text: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(text.len() * 3 / 4);
    let (mut acc, mut bits) = (0u32, 0);
    for c in text.trim_end_matches('=').bytes() {
        let value = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return None,
        };
        acc = acc << 6 | u32::from(value);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    Some(out)
}

fn hash_of(text: &str) -> Option<Hash> {
    let mut out = [0; 32];
    if text.len() != 64 || !text.bytes().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    for (byte, at) in out.iter_mut().zip((0..64).step_by(2)) {
        *byte = u8::from_str_radix(&text[at..at + 2], 16).ok()?;
    }
    Some(out)
}

/// What checks the proof of a run with this name.
enum By<'a> {
    Module(&'a [u8]),
    Hidden(Hash),
}

#[cfg(target_arch = "wasm32")]
#[link(wasm_import_module = "chronolog_proc")]
extern "C" {
    fn zk_verify(proof: *const u8, proof_len: u32, run: *const u8, run_len: u32, image: *const u8) -> i32;
    fn zk_verify_module(proof: *const u8, proof_len: u32, run: *const u8, run_len: u32, module: *const u8, module_len: u32) -> i32;
}

/// The runtime's pinned checker, for a fixed charge: 1 is a yes.
#[cfg(target_arch = "wasm32")]
fn holds(proof: &[u8], run: &Hash, by: By) -> bool {
    let (at, len) = (proof.as_ptr(), proof.len() as u32);
    1 == unsafe {
        match by {
            By::Module(module) => zk_verify_module(at, len, run.as_ptr(), 32, module.as_ptr(), module.len() as u32),
            By::Hidden(known_by) => zk_verify(at, len, run.as_ptr(), 32, known_by.as_ptr()),
        }
    }
}
/// Elsewhere there is no checker, and so no yes.
#[cfg(not(target_arch = "wasm32"))]
fn holds(_: &[u8], _: &Hash, by: By) -> bool {
    match by {
        By::Module(module) => module.is_empty() && false,
        By::Hidden(known_by) => known_by.is_empty(),
    }
}

/// What the check takes beside the one module of a run: the list of a batch, all modules, or what a hidden program is known by (`packages/materializer/src/zk-verify-of.ts`).
fn form_of(list: &[u8], modules: &[(bool, Vec<u8>)], known_by: Option<&Hash>) -> Vec<u8> {
    let number = |n: usize| (n as u32).to_le_bytes();
    let mut out = [b"chronolog-zk-of/v1\0".as_slice(), &number(list.len()), list, &number(modules.len())].concat();
    for (exceptions, module) in modules {
        out.push(u8::from(*exceptions));
        out.extend(number(module.len()));
        out.extend(module);
    }
    out.extend(known_by.into_iter().flatten());
    out
}

/// The bytes that `reference` names, if the bundle has them and they are these.
fn blob(bundle: &Value, reference: &str) -> Result<Vec<u8>, String> {
    let bytes = bundle["blobs"][reference].as_str().and_then(base64).ok_or_else(|| format!("the bundle lacks {reference}"))?;
    let actual = cas_ref(&blob_dag_hash(&bytes));
    (actual == reference).then_some(bytes).ok_or_else(|| format!("{reference} does not match its bytes ({actual})"))
}

/// The run that a certificate shows, if it went by today's rules and is for `place`.
fn shown_run<'a>(bytes: &'a [u8], place: Option<&str>) -> Result<OpenRun<'a>, String> {
    let run = OpenRun::read(sha, bytes).ok_or("the certificate opens something that isn't of its run")?;
    if run.field(Field::Rules) != Some(PROCESS_RULES.as_bytes()) {
        return Err("the run went by other rules than those of today, or doesn't say by which".into());
    }
    match (run.field(Field::Place).map(hex), place) {
        (None, _) => Err("the certificate doesn't say what the proof is for".into()),
        (Some(of), None) if !of.is_empty() => Err(format!("pass --place with what you take a proof for; this one says {of}")),
        (Some(of), place) if of != place.unwrap_or("") => Err("the proof is for something else (--place)".into()),
        _ => Ok(run),
    }
}

fn verify(bundle: &Value, args: &[String]) -> Result<(), String> {
    let flag = |name: &str| args.iter().position(|a| a == name).map(|i| args.get(i + 1).map_or("", String::as_str));
    let (certificate, has) = (&bundle["certificate"], |name: &str| args.iter().any(|a| a == name));
    if certificate["format"] != "chronolog-wasi-process-proof/v3" {
        return Err("not a chronolog-wasi-process-proof/v3 bundle".into());
    }
    let proof = &certificate["proof"];
    if proof["profile"] != "wasm-native/v1" {
        return Err("the proof is of another kind than wasm-native/v1".into());
    }
    let bytes = blob(bundle, certificate["runRef"].as_str().ok_or("the certificate names no run")?)?;
    let run = shown_run(&bytes, flag("--place"))?;
    let receipt = blob(bundle, proof["receiptRef"].as_str().ok_or("the certificate names no proof")?)?;
    let list = match proof["batchRef"].as_str() {
        Some(reference) => blob(bundle, reference)?,
        None => Vec::new(),
    };
    let module;
    let by = match proof["engine"].as_str() {
        Some("program") => {
            // By what the run says, and not by what is said of it
            let program = blob(bundle, &run.field(Field::Program).and_then(program_ref).ok_or("the run does not say by which program it is")?)?;
            let others = match &proof["modules"] {
                Value::Null => &[][..],
                Value::Array(all) => &all[..],
                _ => return Err("the certificate's modules are no list".into()),
            };
            module = if others.is_empty() && list.is_empty() {
                program
            } else {
                let mut all = vec![(false, program)];
                for one in others {
                    let reference = one["module"].as_str().ok_or("the certificate's modules are no list")?;
                    all.push((one["exceptions"] == true, blob(bundle, reference)?));
                }
                form_of(&list, &all, None)
            };
            By::Module(&module)
        }
        Some("hidden-program") => {
            let image = proof["image"].as_str().unwrap_or("?");
            let trusted = flag("--trust").filter(|trusted| *trusted == image);
            let known_by = trusted.and_then(hash_of).ok_or_else(|| format!("the program is hidden: pass --trust {image} once you know that this is of the program that the run names"))?;
            if list.is_empty() {
                By::Hidden(known_by)
            } else {
                module = form_of(&list, &[], Some(&known_by));
                By::Module(&module)
            }
        }
        _ => return Err("the proof is by something that zk doesn't know".into()),
    };
    if !holds(&receipt, &run.names.run, by) {
        return Err("the proof does not hold".into());
    }

    let mut opened = Vec::new();
    for field in FIELDS {
        if let Some(bytes) = run.field(field) {
            opened.push((field, view(field, bytes).ok_or_else(|| format!("{} has another form", field.name()))?));
        }
    }
    let name = hex(&run.names.run);
    // One line for a program: which run it is, what the proof is for, and each field that is open
    if has("--json") {
        let fields = opened.into_iter().map(|(field, value)| (field.name().into(), value)).collect();
        let place = Json::Str(run.field(Field::Place).map(hex).unwrap_or_default());
        println!("{}", Json::Object(vec![("run".into(), Json::Str(name)), ("place".into(), place), ("opened".into(), Json::Object(fields))]).canonical_string());
        return Ok(());
    }
    println!("verified {name}");
    for (field, value) in &opened {
        println!("opened {} {}", field.name(), value.canonical_string());
    }
    if has("--print") {
        let stream = |field| run.field(field).map(String::from_utf8_lossy).ok_or("the certificate doesn't open the output");
        print!("{}", stream(Field::Stdout)?);
        eprint!("{}", stream(Field::Stderr)?);
    }
    Ok(())
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let (Some("verify"), Some(path)) = (args.first().map(String::as_str), args.get(1).filter(|a| *a == "-" || !a.starts_with("--"))) else {
        eprintln!("{USAGE}");
        return ExitCode::from(2);
    };
    let mut bytes = Vec::new();
    let read = if path == "-" { std::io::stdin().read_to_end(&mut bytes).map(|_| ()) } else { std::fs::read(path).map(|b| bytes = b) };
    let checked = read.map_err(|_| format!("cannot read {path}")).and_then(|()| {
        let bundle = serde_json::from_slice(&bytes).map_err(|_| "not JSON")?;
        verify(&bundle, &args[2..])
    });
    match checked {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => {
            eprintln!("zk: {why}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chronolog_run_statement::{hand_over, leaves};

    #[test]
    fn a_certificate_shows_by_which_rules_the_run_went_and_what_it_is_for() {
        let salt = [0x11u8; 32];
        let shown = |open: &[Field], rules: &'static str| {
            let value = |f: Field| -> &[u8] {
                match f {
                    Field::Rules => rules.as_bytes(),
                    Field::Place => b"here",
                    _ => b"",
                }
            };
            let all = leaves(sha, &salt, value);
            hand_over(sha, &salt, &all, |f| open.contains(&f).then(|| value(f)))
        };
        let why = |open: &[Field], rules, place| shown_run(&shown(open, rules), place).err().unwrap_or_default();
        let both = [Field::Rules, Field::Place];
        assert_eq!(why(&both, PROCESS_RULES, Some("68657265")), "");
        assert_eq!(why(&both, PROCESS_RULES, Some("68657266")), "the proof is for something else (--place)");
        assert_eq!(why(&both, PROCESS_RULES, None), "pass --place with what you take a proof for; this one says 68657265");
        assert_eq!(why(&[Field::Rules], PROCESS_RULES, Some("68657265")), "the certificate doesn't say what the proof is for");
        let other = "the run went by other rules than those of today, or doesn't say by which";
        assert_eq!(why(&both, "wasi-proc-v3", Some("68657265")), other);
        assert_eq!(why(&[Field::Place], PROCESS_RULES, Some("68657265")), other);
        let mut changed = shown(&both, PROCESS_RULES);
        *changed.last_mut().unwrap() ^= 1;
        assert!(shown_run(&changed, Some("68657265")).is_err());
    }
}
