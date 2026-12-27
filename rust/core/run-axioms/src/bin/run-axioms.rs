//! Says of a run by a hidden program that axioms hold which everybody sees (docs/HIDDEN_CODE.md). Its arguments are in the open: `run-axioms <axioms>`, or for a
//! topic whose state and program are both hidden, `private-state <author> <words> <axioms>`.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use chronolog_run_axioms::{
    axioms::{all_hold, Values},
    json::{parse, Json},
    run::SealedRun,
};
use chronolog_run_statement::{Field, FIELDS};
use chronolog_sealed_guest::state::{commit, hex, Reader, FORMAT};

fn json(bytes: &[u8]) -> Result<Json, &'static str> {
    core::str::from_utf8(bytes).ok().and_then(|text| parse(text).ok()).ok_or("run-axioms:json")
}
fn answer(args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let mut r = Reader(input);
    let run = SealedRun::read(&mut r).ok_or("run-axioms:run")?;
    // By the reference image alone: another one is that of one program, and nobody knows this one
    if !run.proven(None) {
        return Err("run-axioms:proof");
    }
    if !run.exited() {
        return Err("run-axioms:outcome");
    }
    let mut values: Values = Vec::new();
    let (axioms, of_topic) = match args {
        [name, axioms] if name == b"run-axioms" => (axioms, false),
        [name, author, words, axioms] if name == b"private-state" => {
            values.push(("author", Json::Str(String::from_utf8(author.clone()).map_err(|_| "run-axioms:args")?)));
            values.push(("words", json(words)?));
            (axioms, true)
        }
        _ => return Err("run-axioms:args"),
    };
    for field in FIELDS {
        // The two streams of the program are its own to fill, and what isn't opened can't be spoken of
        let Some(bytes) = run.field(field) else { continue };
        values.push(match field {
            Field::Stderr => continue,
            Field::Input => ("input", json(bytes)?),
            Field::Stdout => ("output", json(bytes)?),
            _ => (field.name(), run.json(field).ok_or("run-axioms:json")?),
        });
    }
    if !all_hold(&values, &json(axioms)?) {
        return Err("run-axioms:axiom");
    }
    let at = |field: &str, name: &str| values.iter().find(|(f, _)| *f == field).and_then(|(_, v)| v.get(name)).map(Json::canonical_string);
    let says = at("output", "says").unwrap_or_else(|| "null".into());
    if !of_topic {
        if !run.alone() {
            return Err("run-axioms:given");
        }
        let run_is = hex(&run.name());
        return r.0.is_empty().then(|| format!("{{\"format\":\"chronolog-run-axioms/v1\",\"run\":\"{run_is}\",\"says\":{says}}}\n").into_bytes()).ok_or("run-axioms:input");
    }
    let mut keys = || Some((r.hash()?, r.hash()?, r.hash().filter(|_| r.0.is_empty())?));
    let (key, next_key, code_key) = keys().ok_or("run-axioms:input")?;
    let (was, is) = at("input", "state").zip(at("output", "state")).ok_or("run-axioms:state")?;
    let code = run.code(&code_key).ok_or("run-axioms:code")?;
    let (was, is) = (hex(&commit(&key, was.as_bytes())), hex(&commit(&next_key, is.as_bytes())));
    Ok(format!("{{\"format\":\"{FORMAT}\",\"was\":\"{was}\",\"is\":\"{is}\",\"code\":\"{}\",\"says\":{says}}}\n", hex(&code)).into_bytes())
}
chronolog_sealed_guest::start!(answer);
