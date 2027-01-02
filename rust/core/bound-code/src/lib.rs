//! What may be known of the program that a log runs (docs/HIDDEN_CODE.md).
//!
//! It reads a question that its owner keeps: the proof of the binding (docs/SHOWN.md §8), the bytes that the binding's hash is of, and the module if something is
//! said of its code. It answers with what the owner chose to say, or with a refusal. In a sealed process proof the question stays hidden and the answer is opened.
#![no_std]
extern crate alloc;

// Content addresses, as the proof guest computes them
#[path = "../../../../proofs/system/core/src/cas.rs"]
#[allow(dead_code)]
mod cas;
mod module;
#[cfg(test)]
mod tests;

use alloc::{format, string::String, vec::Vec};
use cas::hex;
use chronolog_shown::{
    value::{self, Item},
    Found, Row,
};
use chronolog_tree::Kind;
use sha2::{Digest, Sha256};

pub const ASK: &str = "chronolog/bound-code-ask/v1";
pub const ANSWER: &str = "chronolog-bound-code/v1";
const PROGRAM: &str = "chronolog/bind/v3";
type Hash = [u8; 32];

/// Why nothing is said. The names are for whoever asks. An answer never has one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Refused {
    Form,
    /// The proof of the binding does not hold, or this build does not check signatures.
    Proof,
    /// The log is none of those it is said to be among.
    Log,
    /// The rows are not those of this topic's binding and of every rule on the way to it.
    Topic,
    /// The bytes are not those of the program that is bound.
    Program,
    /// It ran something else at the time since when it is said to be the same.
    Changed,
    /// The module is not the bound one, or something that is claimed of it isn't so.
    Claim,
}
impl Refused {
    pub fn code(self) -> &'static str {
        match self {
            Refused::Form => "bound-code:form",
            Refused::Proof => "bound-code:proof",
            Refused::Log => "bound-code:log",
            Refused::Topic => "bound-code:topic",
            Refused::Program => "bound-code:program",
            Refused::Changed => "bound-code:changed",
            Refused::Claim => "bound-code:claim",
        }
    }
}

/// What a binding has bound, from the bytes that its `programHash` is of.
struct Program<'a> {
    module: &'a str,
    imports: Vec<(&'a str, &'a str)>,
    builtins: Vec<(&'a str, &'a str)>,
    interpreter: &'a str,
}

fn pairs<'a>(item: &Item<'a>) -> Option<Vec<(&'a str, &'a str)>> {
    item.list()?
        .iter()
        .map(|pair| {
            let [name, what] = pair.items()?;
            Some((text(name)?, text(what)?))
        })
        .collect()
}
fn text<'a>(item: &Item<'a>) -> Option<&'a str> {
    match item.value {
        value::Value::Text(t) => Some(t),
        _ => None,
    }
}
fn bytes<'a>(item: &Item<'a>) -> Option<&'a [u8]> {
    match item.value {
        value::Value::Bytes(b) => Some(b),
        _ => None,
    }
}
fn hash(item: &Item) -> Option<Hash> {
    bytes(item)?.try_into().ok()
}
fn texts<'a>(item: &Item<'a>) -> Option<Vec<&'a str>> {
    item.list()?.iter().map(text).collect()
}

fn program(bytes: &[u8]) -> Option<Program<'_>> {
    let whole = value::read(bytes)?;
    let [name, module, _export, imports, builtins, interpreter, _config] = whole.items()?;
    if text(name)? != PROGRAM {
        return None;
    }
    Some(Program {
        module: text(module)?,
        imports: pairs(imports)?,
        builtins: pairs(builtins)?,
        interpreter: text(interpreter)?,
    })
}

fn json(text: &str) -> String {
    let mut out = String::from("\"");
    for c in text.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}
fn json_list(items: impl Iterator<Item = String>) -> String {
    format!("[{}]", items.collect::<Vec<_>>().join(","))
}

/// `encodeURIComponent`, by which the authority names its rows.
fn segment(text: &str) -> String {
    let mut out = String::new();
    for b in text.bytes() {
        if b.is_ascii_alphanumeric() || b"-_.!~*'()".contains(&b) {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

/// The value that stands at a row, if it is one that stands by itself.
fn plain(found: &Found) -> Option<Item<'_>> {
    match found {
        Found::Value(v) => value::read(v),
        _ => None,
    }
}

enum Step<'s> {
    Name(&'s str),
    Number(u64),
}
/// The rows, read one after the other. Each has to be the one that is asked for next, or there is no answer: so nothing is left out and nothing unasked comes along.
struct Shown<'r>(core::slice::Iter<'r, Row>);
impl<'r> Shown<'r> {
    /// What stands in the register `row`, at the path `inside` it.
    fn next(&mut self, row: &str, inside: &[Step]) -> Option<&'r Found> {
        let shown = self.0.next()?;
        let path = value::read(&shown.path)?;
        let [registers, of, steps @ ..] = path.list()? else { return None };
        let same = |(item, step): (&Item, &Step)| match step {
            Step::Name(name) => item.text() == Some(*name),
            Step::Number(n) => item.count() == Some(*n),
        };
        (text(registers)? == "registers" && text(of)? == row && steps.len() == inside.len() && steps.iter().zip(inside).all(same)).then_some(&shown.found)
    }
    fn text(&mut self, row: &str, inside: &[Step]) -> Option<&'r str> {
        text(&plain(self.next(row, inside)?)?)
    }
    /// How many a list has, or none if nothing stands there.
    fn list(&mut self, row: &str, inside: &[Step]) -> Option<Option<u64>> {
        match self.next(row, inside)? {
            Found::Nothing => Some(None),
            Found::Container(Kind::List, n) => Some(Some(*n)),
            _ => None,
        }
    }
}

/// The name that binds `topic` with others like it in its domain (`templateOf` in packages/canonical/src/topic-names.ts).
fn template(topic: &str, domain: &str) -> Option<String> {
    let parts: Vec<&str> = topic.split('/').collect();
    let kept = if domain == "/" { 1 } else { domain.split('/').count() };
    let plain = |part: &&str| (1..=64).contains(&part.len()) && *part != "." && *part != ".." && part.bytes().all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b));
    (parts.len() > kept && topic.len() <= 512 && parts.iter().all(plain)).then(|| format!("{}{}", parts[..kept].join("/"), "/*".repeat(parts.len() - kept)))
}
/// Every place whose rules hold for `topic`, from `/` down and each once: all topics, each topic above it with what begins below that, its template, and itself.
fn places(topic: &str, domain: &str) -> Vec<String> {
    let mut all: Vec<String> = alloc::vec!["/".into()];
    if topic == "/" {
        return all;
    }
    let mut put = |place: String| {
        if !all.contains(&place) {
            all.push(place)
        }
    };
    put("*".into());
    for (at, _) in topic.match_indices('/') {
        put(String::from(&topic[..at]));
        put(format!("{}/*", &topic[..at]));
    }
    if let Some(family) = template(topic, domain) {
        put(family)
    }
    put(topic.into());
    all
}

/// Whether the rule at `row` lets nobody put another program there: it has no ways, holds back `rebind`, `bind` or every word (`*`), and not just giving them to somebody (`to`).
fn seals(shown: &mut Shown, row: &str) -> Option<bool> {
    if shown.list(row, &[Step::Name("ways")])?? > 0 || *shown.next(row, &[Step::Name("to")])? != Found::Nothing {
        return Some(false);
    }
    // The words are in ascending order, so none after this one needs to be shown
    for n in 0.. {
        let word = match shown.next(row, &[Step::Name("may"), Step::Number(n)])? {
            Found::Nothing => return Some(false),
            found => text(&plain(found)?)?,
        };
        if matches!(word, "*" | "bind" | "rebind") {
            return Some(true);
        }
        if word > "rebind" {
            return Some(false);
        }
    }
    None
}
/// Whether a rule seals the binding of `topic` (docs/SHOWN.md §8). The rows have to be those of every place on the way and of all rules that are named there.
fn sealed(shown: &mut Shown, topic: &str, domain: &str) -> Option<bool> {
    let mut any = false;
    for place in places(topic, domain) {
        let at = format!("m/ruleAt/{}", segment(&place));
        for n in 0..shown.list(&at, &[])?.unwrap_or(0) {
            let id = shown.text(&at, &[Step::Number(n)])?;
            any |= seals(shown, &format!("m/rules/{}", segment(id)))?;
        }
    }
    Some(any)
}

/// What the rows say of the binding of `topic`: the hash of its program, since when, and whether it is sealed.
fn binding<'r>(rows: &'r [Row], topic: &str) -> Option<(&'r str, u64, bool)> {
    let (named, rest) = rows.split_first()?;
    let path = value::read(&named.path)?;
    let [registers, row, topics, at] = path.items()?;
    let row = text(row)?;
    if text(registers)? != "registers" || !row.starts_with("m/bindings/") || text(topics)? != "topics" || at.count().is_none() || text(&plain(&named.found)?)? != topic {
        return None;
    }
    let mut shown = Shown(rest.iter());
    let hash = shown.text(row, &[Step::Name("programHash")])?;
    let domain = shown.text(row, &[Step::Name("domain")])?;
    shown.next(row, &[Step::Name("revision")])?;
    let since = plain(shown.next(row, &[Step::Name("sinceMs")])?)?.count()?;
    let sealed = sealed(&mut shown, topic, domain)?;
    shown.0.next().is_none().then_some((hash, since, sealed))
}

/// The answer to `ask`, as JSON, or why there is none.
pub fn answer(ask: &[u8]) -> Result<String, Refused> {
    let whole = value::read(ask).ok_or(Refused::Form)?;
    let [name, shown, bound, among, topic, says_topic, since, links, claims, module] = whole.items().ok_or(Refused::Form)?;
    let (topic, bound) = (text(topic).ok_or(Refused::Form)?, bytes(bound).ok_or(Refused::Form)?);
    if text(name) != Some(ASK) {
        return Err(Refused::Form);
    }
    // Whose word it is: that of one log among these, or the root, for which the checker has the word
    let (under, rows) = match among.is_null() {
        true => {
            let [part, _keys] = shown.items().ok_or(Refused::Form)?;
            let (root, rows) = chronolog_shown::under_root(part).map_err(|_| Refused::Proof)?;
            (format!("{{\"root\":\"{}\"}}", hex(&root)), rows)
        }
        false => signed(shown.raw, &among.list().and_then(|l| l.iter().map(hash).collect::<Option<Vec<Hash>>>()).ok_or(Refused::Form)?)?,
    };

    let (program_hash, since_ms, sealed) = binding(&rows, topic).ok_or(Refused::Topic)?;
    if hex(&Sha256::digest(bound)) != program_hash {
        return Err(Refused::Program);
    }
    let program = program(bound).ok_or(Refused::Program)?;
    let same_since = since.or_null(Item::count).ok_or(Refused::Form)?;
    if same_since.is_some_and(|at| since_ms > at) {
        return Err(Refused::Changed);
    }

    // The leaf of `program` that a hidden run of this module has, under the key that opens it there (docs/RUN_STATEMENT.md)
    let keys: Vec<Hash> = links.list().and_then(|l| l.iter().map(hash).collect()).ok_or(Refused::Form)?;
    let named = module::hash_of(program.module).ok_or(Refused::Program)?;
    let sha = |parts: &[&[u8]]| -> Hash { parts.iter().fold(Sha256::new(), |all, part| all.chain_update(part)).finalize().into() };
    let links = json_list(keys.iter().map(|key| format!("\"{}\"", hex(&chronolog_run_statement::leaf(sha, key, chronolog_run_statement::Field::Program, &named)))));

    let code = match module.or_null(bytes).ok_or(Refused::Form)? {
        None => None,
        Some(code) if module::reference(code) == program.module => Some(module::read(code).ok_or(Refused::Claim)?),
        Some(_) => return Err(Refused::Claim),
    };
    let mut said = Vec::new();
    for claim in claims.list().ok_or(Refused::Form)? {
        let [name, of] = claim.items().ok_or(Refused::Form)?;
        said.push(claimed(text(name).ok_or(Refused::Form)?, of, &program, code.as_ref())?);
    }
    Ok(format!(
        "{{\"format\":\"{ANSWER}\",\"under\":{under},\"topic\":{},\"unchangedSinceMs\":{},\"sealed\":{sealed},\"programs\":{links},\"claims\":{}}}",
        if says_topic.bool().ok_or(Refused::Form)? { json(topic) } else { String::from("null") },
        same_since.map_or(String::from("null"), |at| format!("{at}")),
        json_list(said.into_iter()),
    ))
}

/// One claim, if it is so: everything that it says stands in the answer, so whoever reads it sees how much was claimed.
fn claimed(name: &str, of: &Item, program: &Program, code: Option<&module::Module>) -> Result<String, Refused> {
    let within = |has: Vec<&str>| -> Result<String, Refused> {
        let may = texts(of).ok_or(Refused::Form)?;
        if has.iter().all(|one| may.contains(one)) { Ok(json_list(may.iter().map(|m| json(m)))) } else { Err(Refused::Claim) }
    };
    let value = match name {
        // What the sandbox gives the program besides its own state: no more than these
        "builtins-within" => within(program.builtins.iter().flat_map(|(name, what)| [*name, *what]).collect())?,
        // The other modules it loads
        "imports-within" => within(program.imports.iter().map(|(_, what)| *what).collect())?,
        "interpreter" => match text(of) {
            Some(which) if which == program.interpreter => json(which),
            _ => return Err(Refused::Claim),
        },
        // Of the module's own bytes: the functions of the host that it can call at all, and how much memory it can have
        "wasm-imports-within" => {
            let code = code.ok_or(Refused::Claim)?;
            let names: Vec<String> = code.imports.iter().map(|(module, name)| format!("{module}.{name}")).collect();
            within(names.iter().map(String::as_str).collect())?
        }
        "wasm-memory-pages" => match (of.count(), code.ok_or(Refused::Claim)?.most_pages) {
            (Some(most), Some(has)) if has <= most => format!("{most}"),
            _ => return Err(Refused::Claim),
        },
        _ => return Err(Refused::Form),
    };
    Ok(format!("[{},{value}]", json(name)))
}

/// The rows that the signers of one of `logs` signed. This build has no signatures.
#[cfg(not(feature = "signatures"))]
fn signed(_: &[u8], _: &[Hash]) -> Result<(String, Vec<Row>), Refused> {
    Err(Refused::Proof)
}
#[cfg(feature = "signatures")]
fn signed(shown: &[u8], logs: &[Hash]) -> Result<(String, Vec<Row>), Refused> {
    let taken = chronolog_shown::take(shown, None, None, &verify_signature).map_err(|_| Refused::Proof)?;
    match (&taken.of, &taken.by) {
        (chronolog_shown::Source::Log(of), Some(by)) if of.domain == "authority" && logs.contains(&of.log) => {
            Ok((format!("{{\"logs\":{},\"throughMs\":{}}}", json_list(logs.iter().map(|l| format!("\"{}\"", hex(l)))), by.through_ms), taken.rows))
        }
        _ => Err(Refused::Log),
    }
}
#[cfg(feature = "signatures")]
fn verify_signature(key: &[u8], message: &[u8], signature: &[u8]) -> bool {
    use ml_dsa::{EncodedSignature, EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
    let (Ok(key), Ok(signature)) = (EncodedVerifyingKey::<MlDsa65>::try_from(key), EncodedSignature::<MlDsa65>::try_from(signature)) else { return false };
    let key = VerifyingKey::<MlDsa65>::decode(&key);
    Signature::<MlDsa65>::decode(&signature).is_some_and(|s| key.verify_with_context(message, chronolog_shown::SIGNATURE_CONTEXT, &s))
}
