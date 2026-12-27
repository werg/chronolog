//! The fields of a run (docs/RUN_STATEMENT.md) as JSON, for whoever reads them: `zk verify --json`, and programs that check other runs. A run is known by its bytes and never by this.
use crate::json::{decode_utf8, parse, Json};
use alloc::{format, string::String, vec::Vec};
use chronolog_run_statement::{Field, SLICE};

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}
fn object(entries: Vec<(&str, Json)>) -> Json {
    Json::Object(entries.into_iter().map(|(name, v)| (name.into(), v)).collect())
}
fn number(bytes: &[u8]) -> Option<Json> {
    i64::try_from(u64::from_le_bytes(bytes.try_into().ok()?)).ok().map(Json::Int)
}
/// Two numbers, by these names.
fn pair(bytes: &[u8], [a, b]: [&str; 2]) -> Option<Json> {
    (bytes.len() == 16).then_some(())?;
    Some(object(alloc::vec![(a, number(&bytes[..8])?), (b, number(&bytes[8..])?)]))
}
/// Texts with a zero after each.
fn texts(bytes: &[u8]) -> Option<Vec<&str>> {
    if bytes.is_empty() {
        return Some(Vec::new());
    }
    bytes.strip_suffix(&[0])?.split(|b| *b == 0).map(decode_utf8).collect()
}

pub fn program_ref(program: &[u8]) -> Option<String> {
    (program.len() == 32).then(|| format!("cas:sha256-{}", hex(program)))
}

/// None: the bytes are no such field, or have something in them that JSON can't say.
pub fn view(field: Field, bytes: &[u8]) -> Option<Json> {
    let text = |bytes| decode_utf8(bytes).map(|t| Json::Str(t.into()));
    Some(match field {
        Field::Program => Json::Str(program_ref(bytes)?),
        Field::Rules | Field::Stdout | Field::Stderr => text(bytes)?,
        Field::Args => Json::Array(texts(bytes)?.into_iter().map(|t| Json::Str(t.into())).collect()),
        Field::Input | Field::Place | Field::State => Json::Str(hex(bytes)),
        Field::Environment => {
            let time = number(bytes.get(..8)?)?;
            let all = texts(&bytes[8..])?;
            let [id, folder, variables @ ..] = &all[..] else { return None };
            let variables = variables.iter().map(|v| v.split_once('=').map(|(name, value)| (name, Json::Str(value.into())))).collect::<Option<_>>()?;
            object(alloc::vec![("timeMs", time), ("id", Json::Str((*id).into())), ("folder", Json::Str((*folder).into())), ("variables", object(variables))])
        }
        Field::Grants | Field::Effects | Field::Reads if bytes.is_empty() => Json::Object(Vec::new()),
        Field::Grants | Field::Effects | Field::Reads => parse(decode_utf8(bytes)?).ok()?,
        Field::Limits => pair(bytes, ["fuel", "memory"])?,
        Field::Fuel => pair(bytes, ["all", "instructions"])?,
        Field::Outcome => {
            let [end, code @ .., signal] = <[u8; 6]>::try_from(bytes).ok()?;
            let slice = end & SLICE != 0;
            let ends = ["exit", "signal", "trapped", "fuel_exhausted", "stack_exhausted", "module_rejected", "deadlock", "suspended"];
            let end = ends[..if slice { 8 } else { 7 }].get(usize::from(end & !SLICE))?;
            let mut all = alloc::vec![("end", Json::Str((*end).into())), ("code", Json::Int(i32::from_le_bytes(code).into())), ("signal", Json::Int(signal.into()))];
            if slice {
                // Only a part of a job, from whatever state it began
                all.push(("slice", Json::Bool(true)));
            }
            object(all)
        }
        Field::Given => {
            bytes.len().is_multiple_of(64).then_some(())?;
            Json::Array(bytes.chunks(64).map(|g| object(alloc::vec![("image", Json::Str(hex(&g[..32]))), ("journal", Json::Str(hex(&g[32..])))])).collect())
        }
    })
}
