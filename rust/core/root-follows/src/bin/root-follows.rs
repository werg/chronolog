//! That one root of a log follows from another, as far as a private topic goes (docs/PRIVATE_STATE.md, "From one root to another").
//!
//! Its input has the topic's commitment under both roots, the program that is bound there, and the one proof of all steps between (`private-history`). It says which roots these are,
//! by which rules the steps were made, and the topic's name only if its owner wants that. So of the later root nobody has to be believed that the topic was changed by its rules.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
extern crate alloc;
use alloc::{format, string::String, vec, vec::Vec};
use chronolog_run_axioms::{
    json::{parse, Json},
    run::SealedRun,
};
use chronolog_run_statement::Field;
use chronolog_sealed_guest::state::{from_hex, hex, Hash, Reader};
use chronolog_shown::{
    value::{self, Item, Value},
    Found, Row,
};
use sha2::{Digest, Sha256};

const FORMAT: &str = "chronolog-root-follows/v1";
const HISTORY: &str = "chronolog-private-history/v1";
const PROGRAM: &str = "chronolog/bind/v3";

fn text(s: &str) -> String {
    Json::Str(s.into()).canonical_string()
}
fn sha(bytes: &[u8]) -> Hash {
    Sha256::digest(bytes).into()
}

/// What a root has of the topic: its commitment, and the hash of the program that runs it.
fn at<'r>(rows: &'r [Row], topic: &str) -> Option<(Hash, &'r [u8])> {
    let is = |row: &Row, path: &[&str]| {
        value::read(&row.path).and_then(|p| {
            Some(
                p.list()?
                    .iter()
                    .map(Item::text)
                    .eq(path.iter().map(|s| Some(*s))),
            )
        }) == Some(true)
    };
    let bytes = |row: &'r Row| match &row.found {
        Found::Value(v) => value::read(v)?.bytes(),
        _ => None,
    };
    let [head, bound] = rows else { return None };
    let Found::Value(now) = &head.found else {
        return None;
    };
    let program = is(bound, &["program", topic]).then(|| bytes(bound))??;
    is(head, &["topic", topic, "head"]).then_some((value::read(now)?.hex()?, program))
}

/// A value of the kernel as canonical JSON has it. None for bytes, and for numbers that aren't whole.
fn json(item: &Item) -> Option<Json> {
    Some(match &item.value {
        Value::Null => Json::Null,
        Value::Bool(b) => Json::Bool(*b),
        Value::Number(_) => Json::Int(item.count()? as i64),
        Value::Below => {
            let (_, n, _) = chronolog_tree::cbor::head(item.raw, 0).ok()?;
            Json::Int(-1 - i64::try_from(n).ok().filter(|n| *n < 1 << 53)?)
        }
        Value::Text(t) => Json::Str((*t).into()),
        Value::List(all) => Json::Array(all.iter().map(json).collect::<Option<_>>()?),
        Value::Map(all) => Json::Object(
            all.iter()
                .map(|(name, v)| Some((String::from(*name), json(v)?)))
                .collect::<Option<_>>()?,
        ),
        Value::Bytes(_) => return None,
    })
}

fn follows(args: &[Vec<u8>], input: &[u8]) -> Result<Vec<u8>, &'static str> {
    let bad = "root-follows:input";
    if args.len() != 1 || args[0] != b"root-follows" {
        return Err(bad);
    }
    let mut r = Reader(input);
    let mut read = || {
        Some((
            r.hash()?,
            core::str::from_utf8(r.value()?).ok()?,
            r.number()?,
            r.value()?,
            r.value()?,
            r.value()?,
        ))
    };
    let (log, topic, names, bound, from, to) = read().ok_or(bad)?;
    let rows = |part: &[u8]| {
        chronolog_shown::under_root(&value::read(part).ok_or(bad)?).map_err(|_| "root-follows:root")
    };
    let ((root, before), (next, after)) = (rows(from)?, rows(to)?);
    let ((was, program), (is, still)) = at(&before, topic)
        .zip(at(&after, topic))
        .ok_or("root-follows:topic")?;
    // The rules are what the log has bound there, before and after
    if program != sha(bound) || still != program {
        return Err("root-follows:program");
    }
    let whole = value::read(bound).ok_or("root-follows:program")?;
    let [name, reducer, _export, _imports, _builtins, _interpreter, config] =
        whole.items().ok_or("root-follows:program")?;
    let (Some(PROGRAM), Some(reducer), Some(config)) = (name.text(), reducer.text(), json(config))
    else {
        return Err("root-follows:program");
    };

    let of = "root-follows:history";
    let run = SealedRun::read(&mut r)
        .filter(SealedRun::exited)
        .ok_or(of)?;
    if !r.0.is_empty() {
        return Err(bad);
    }
    let said = run
        .field(Field::Stdout)
        .and_then(|b| parse(core::str::from_utf8(b).ok()?).ok())
        .ok_or(of)?;
    let (Some(Json::Array(asked)), Some(history)) = (run.json(Field::Args), run.program()) else {
        return Err(of);
    };
    let rules = match &asked[..] {
        [name, rules] if name.as_str() == Some("private-history") => {
            rules.as_str().and_then(|t| parse(t).ok()).ok_or(of)?
        }
        _ => return Err(of),
    };
    let own = rules
        .get("own")
        .map(|v| v.as_str().and_then(from_hex).ok_or(of))
        .transpose()?;
    if !run.proven(own.as_ref()) {
        return Err("root-follows:proof");
    }
    // Another program could say anything. Which one it was, whoever reads this has to see, and that the parts before were by the same
    if said.get("format").and_then(Json::as_str) != Some(HISTORY)
        || !said
            .get("by")
            .is_some_and(|by| *by == Json::Null || by.as_str() == Some(&history))
    {
        return Err(of);
    }
    let hash = |of: &Json, name: &str| of.get(name).and_then(Json::as_str).and_then(from_hex);
    let place = format!(
        "[\"chronolog/private-state/v1\",\"{}\",{}]",
        hex(&log),
        text(topic)
    );
    if hash(&rules, "place") != Some(sha(place.as_bytes())) {
        return Err(of);
    }
    if ["program", "image", "code", "axioms"].iter().any(|name| {
        rules.get(name).map(Json::canonical_string) != config.get(name).map(Json::canonical_string)
    }) {
        return Err("root-follows:rules");
    }
    if hash(&rules, "from") != Some(was) || hash(&said, "now") != Some(is) {
        return Err("root-follows:broken");
    }
    let (steps, words) = said
        .get("steps")
        .and_then(Json::as_int)
        .zip(hash(&said, "words"))
        .ok_or(of)?;
    // The history went by the first four. The laws are said as they are bound: nobody looked at them, and whoever reads this has to know that there are some
    let kept = ["program", "image", "code", "axioms", "laws", "keeper"]
        .iter()
        .filter_map(|name| Some((String::from(*name), config.get(name)?.clone())))
        .collect();
    let string = |s: String| Json::Str(s);
    let out = vec![
        ("format", string(FORMAT.into())),
        ("log", string(hex(&log))),
        ("from", string(hex(&root))),
        ("to", string(hex(&next))),
        (
            "topic",
            if names == 1 {
                string(topic.into())
            } else {
                Json::Null
            },
        ),
        ("reducer", string(reducer.into())),
        ("rules", Json::Object(kept)),
        ("history", string(history)),
        ("own", own.map_or(Json::Null, |own| string(hex(&own)))),
        ("steps", Json::Int(steps)),
        ("words", string(hex(&words))),
    ];
    Ok(
        (Json::Object(out.into_iter().map(|(name, v)| (name.into(), v)).collect())
            .canonical_string()
            + "\n")
            .into_bytes(),
    )
}
chronolog_sealed_guest::start!(follows);
