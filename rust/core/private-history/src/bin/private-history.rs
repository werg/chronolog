//! One proof of all that a private topic did so far (docs/PRIVATE_STATE.md): `private-history <rules>`.
//!
//! It checks the proof of the history before, if there is one, and those of the next steps, and says to which commitment they lead. Its own proof has them all in it, and is as
//! large as one. The rules are in the open: what the steps' proofs are for, the program that they are by, and the commitment that the topic began with.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::{format, string::String, vec::Vec};
use chronolog_run_axioms::{
    json::{parse, Json},
    run::SealedRun,
};
use chronolog_sealed_guest::state::{from_hex, hex, Hash, Reader, FORMAT};
use sha2::{Digest, Sha256};

const HISTORY: &str = "chronolog-private-history/v1";
const NAMES: [&str; 7] = ["axioms", "code", "from", "image", "own", "program", "purpose"];

fn json(bytes: &[u8]) -> Option<Json> {
    parse(core::str::from_utf8(bytes).ok()?).ok()
}
fn text<'a>(of: &'a Json, name: &str) -> Option<&'a str> {
    of.get(name)?.as_str()
}
fn array(items: Vec<&str>) -> Vec<u8> {
    Json::Array(items.into_iter().map(|s| Json::Str(s.into())).collect()).canonical_string().into_bytes()
}

fn history(args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bad = "private-history:rules";
    let rules_text = match args {
        [name, rules] if name == b"private-history" => core::str::from_utf8(rules).map_err(|_| bad)?,
        _ => return Err(bad),
    };
    let rules = parse(rules_text).map_err(|_| bad)?;
    let Json::Object(names) = &rules else { return Err(bad) };
    // A rule that this program doesn't know would seem to be kept
    if rules.canonical_string() != rules_text || !names.iter().all(|(name, _)| NAMES.contains(&name.as_str())) {
        return Err(bad);
    }
    let named = |name: &str| rules.get(name).map(|v| v.as_str().and_then(from_hex).ok_or(bad)).transpose();
    let (purpose, from) = named("purpose")?.zip(named("from")?).ok_or(bad)?;
    let (image, own, code) = (named("image")?, named("own")?, named("code")?);
    let program = Json::Str(text(&rules, "program").ok_or(bad)?.into()).canonical_string();
    let axioms = rules.get("axioms").map(Json::canonical_string);
    if code.is_some() != axioms.is_some() {
        return Err(bad);
    }

    let mut r = Reader(input);
    let (mut now, mut steps, mut words, mut by) = (from, 0, [0; 32], None);
    if r.number().ok_or("private-history:input")? == 1 {
        let of = "private-history:earlier";
        let run = SealedRun::read(&mut r).filter(SealedRun::exited).ok_or(of)?;
        if !run.proven(own.as_ref()) {
            return Err("private-history:proof");
        }
        // By the same rules, all of them
        if run.field("args") != Some(&array(alloc::vec!["private-history", rules_text])) {
            return Err(of);
        }
        // No program knows its own hash. So each says by which program all histories before it were made, and has seen that to be one: whoever sees that it is this one too knows all
        let module = run.field("module").and_then(json).and_then(|m| m.as_str().map(String::from)).ok_or(of)?;
        let said = run.field("stdout").and_then(json).ok_or(of)?;
        let read = || {
            let before = match said.get("by")? {
                Json::Null => true,
                other => other.as_str()? == module,
            };
            (before && text(&said, "format")? == HISTORY).then_some(())?;
            Some((from_hex(text(&said, "now")?)?, said.get("steps")?.as_int()?, from_hex(text(&said, "words")?)?))
        };
        (now, steps, words) = read().ok_or(of)?;
        by = Some(module);
    }
    for _ in 0..r.number().ok_or("private-history:input")? {
        let of = "private-history:step";
        let run = SealedRun::read(&mut r).filter(SealedRun::exited).ok_or(of)?;
        if !run.proven(image.as_ref()) {
            return Err("private-history:proof");
        }
        if run.purpose != purpose || run.field("module") != Some(program.as_bytes()) {
            return Err(of);
        }
        let (args, stdout) = run.field("args").zip(run.field("stdout")).ok_or(of)?;
        let (asked, said) = json(args).zip(json(stdout)).ok_or(of)?;
        let Json::Array(asked) = asked else { return Err(of) };
        let by_rules = match (&asked[..], &axioms) {
            ([name, _, _], None) => name.as_str() == Some("private-state"),
            ([name, _, _, held], Some(axioms)) => name.as_str() == Some("private-state") && held.as_str() == Some(axioms),
            _ => false,
        };
        let commitment = |name: &str| text(&said, name).and_then(from_hex);
        if !by_rules || text(&said, "format") != Some(FORMAT) || commitment("code") != code {
            return Err(of);
        }
        let (was, is) = commitment("was").zip(commitment("is")).ok_or(of)?;
        if was != now {
            return Err("private-history:broken");
        }
        now = is;
        steps += 1;
        // Who took which step with which public words, and what it said: whoever is told can check it
        let says = said.get("says").map_or_else(|| "null".into(), Json::canonical_string);
        let [asked, says]: [Hash; 2] = [args, says.as_bytes()].map(|part| Sha256::digest(part).into());
        words = Sha256::new().chain_update(words).chain_update(asked).chain_update(says).finalize().into();
    }
    if !r.0.is_empty() || steps == 0 {
        return Err("private-history:input");
    }
    let by = by.map_or(Json::Null, Json::Str).canonical_string();
    Ok(format!("{{\"format\":\"{HISTORY}\",\"by\":{by},\"now\":\"{}\",\"steps\":{steps},\"words\":\"{}\"}}\n", hex(&now), hex(&words)).into_bytes())
}
chronolog_sealed_guest::start!(history);
