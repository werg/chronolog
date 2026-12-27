//! What has to be so of a run whose program nobody sees (docs/HIDDEN_CODE.md): a list of axioms in JSON, which everybody sees.
//!
//! A path begins with the name of a value that is given, and goes on with names, numbers of places, or `"*"` for all there are. An axiom about something that isn't
//! there does not hold, and neither does one that nobody knows.
use crate::json::Json;
use alloc::{string::String, vec::Vec};

/// The values that axioms are about, by name.
pub type Values = Vec<(&'static str, Json)>;

fn pick<'a>(values: &'a Values, path: &Json) -> Option<Vec<&'a Json>> {
    let Json::Array(steps) = path else { return None };
    let (first, more) = steps.split_first()?;
    let mut now = alloc::vec![&values.iter().find(|(name, _)| Some(*name) == first.as_str())?.1];
    for step in more {
        let mut next = Vec::new();
        for value in now {
            match (step, value) {
                (Json::Str(s), Json::Array(items)) if s == "*" => next.extend(items),
                (Json::Str(s), Json::Object(entries)) if s == "*" => next.extend(entries.iter().map(|(_, v)| v)),
                (Json::Str(name), Json::Object(_)) => next.push(value.get(name)?),
                (Json::Int(at), Json::Array(items)) => next.push(items.get(usize::try_from(*at).ok()?)?),
                _ => return None,
            }
        }
        now = next;
    }
    Some(now)
}

/// A whole number, or one written in a text as amounts are.
fn whole(value: &Json) -> Option<i128> {
    match value {
        Json::Int(n) => Some(*n as i128),
        Json::Str(s) if s.len() <= 38 => s.parse().ok().filter(|n: &i128| alloc::format!("{n}") == *s),
        _ => None,
    }
}
fn sum(values: &Values, paths: &Json) -> Option<i128> {
    let Json::Array(paths) = paths else { return None };
    let mut all = 0i128;
    for path in paths {
        for value in pick(values, path)? {
            all = all.checked_add(whole(value)?)?;
        }
    }
    Some(all)
}
fn one<'a>(values: &'a Values, path: &Json) -> Option<&'a Json> {
    match pick(values, path)?[..] {
        [value] => Some(value),
        _ => None,
    }
}
fn same(a: &Json, b: &Json) -> bool {
    a.canonical_string() == b.canonical_string()
}
fn names(list: &Json) -> Option<Vec<&str>> {
    let Json::Array(items) = list else { return None };
    items.iter().map(Json::as_str).collect()
}

fn holds(values: &Values, axiom: &Json) -> Option<bool> {
    let Json::Array(parts) = axiom else { return None };
    let (name, parts) = parts.split_first()?;
    Some(match (name.as_str()?, parts) {
        // Two values are the same
        ("same", [a, b]) => same(one(values, a)?, one(values, b)?),
        // Each value is one of these
        ("in", [path, Json::Array(list)]) => pick(values, path)?.iter().all(|v| list.iter().any(|l| same(v, l))),
        // Each is a whole number and no less, and no more, than these. Null: no limit
        ("between", [path, min, max]) => {
            let limit = |of: &Json| if *of == Json::Null { Some(None) } else { whole(of).map(Some) };
            let (min, max) = (limit(min)?, limit(max)?);
            pick(values, path)?.into_iter().all(|v| whole(v).is_some_and(|n| min.is_none_or(|m| m <= n) && max.is_none_or(|m| n <= m)))
        }
        // All at the first paths together, against all at the others
        ("sum", [a, how, b]) => {
            let (a, b) = (sum(values, a)?, sum(values, b)?);
            match how.as_str()? {
                "=" => a == b,
                "<=" => a <= b,
                _ => return None,
            }
        }
        // Each is an object that has no names but these
        ("names", [path, list]) => {
            let list = names(list)?;
            pick(values, path)?.iter().all(|v| matches!(v, Json::Object(entries) if entries.iter().all(|(k, _)| list.contains(&k.as_str()))))
        }
        // Two objects are the same but for what stands under these names
        ("changes", [a, b, list]) => {
            let (Json::Object(a), Json::Object(b), list) = (one(values, a)?, one(values, b)?, names(list)?) else { return Some(false) };
            let within = |x: &Vec<(String, Json)>, y: &Vec<(String, Json)>| {
                x.iter().all(|(k, v)| list.contains(&k.as_str()) || y.iter().any(|(l, w)| k == l && same(v, w)))
            };
            within(a, b) && within(b, a)
        }
        _ => return None,
    })
}

/// Whether every axiom of a list holds. An empty list says nothing, and that is refused too.
pub fn all_hold(values: &Values, axioms: &Json) -> bool {
    matches!(axioms, Json::Array(list) if !list.is_empty() && list.iter().all(|a| holds(values, a) == Some(true)))
}
