//! Sequence statements over v3 page facts (`SignedFact`, docs/PAGE_OBSERVATIONS.md). Same split as
//! the v2 guests: an authentication receipt checks every ML-DSA-65 signature and commits to the
//! batch; a projection receipt recomputes the same fact ids from the same bytes (no signature
//! checks), orders them as authored `(authorTime, factId)` and evaluates a public program.
//! No state supplied by the prover is ever a starting point.
pub mod mldsa65;
mod shared;
use chronolog_sequence_core::{hash, snapshot_commitment, Expr};
use shared::{boolean as as_boolean, decode as decode_canonical, eval as evaluate, integer as as_integer, name as is_name, safe as checked, scalar as is_scalar, MAX_SAFE as MAX_SAFE_INTEGER};
use mldsa65::{StatementEntry, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_cbor::Value as Cbor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub type Result<T> = std::result::Result<T, String>;
/// The prover reads this witness (`proofs/common/producer.rs`).
pub type Witness = PageWitness;
pub const MAX_FACTS: usize = 256;
pub const MAX_BATCHES: usize = 16;
const MAX_PAYLOAD_BYTES: usize = 131072;
const MAX_PARTS: usize = 64;
const MAX_AUTHORS: usize = 128;
const MAX_TALLY_GROUPS: usize = 64;
/// Facts one replay run covers (`PAGE_OBSERVATION_MAX_FACTS`): a receiver's own CPU, not a prover's.
pub const REPLAY_MAX_FACTS: usize = 8192;

/// What one run may cover. The guests run under `PROOF`; the replay form under `REPLAY`.
#[derive(Clone, Copy)]
struct Limits {
    facts: usize,
    journal: usize,
    work: usize,
}
const PROOF: Limits = Limits { facts: MAX_FACTS, journal: 32768, work: 1_000_000 };
const REPLAY: Limits = Limits { facts: REPLAY_MAX_FACTS, journal: 1 << 20, work: 32_000_000 };
const SIGNATURE_BYTES: usize = mldsa65::SIGNATURE_BYTES;
const KEY_BYTES: usize = mldsa65::PUBLIC_KEY_BYTES;
/// Signature checks per committed digest (`SignatureStatement`) when a batch names none: one ML-DSA
/// circuit proof each, once the checks move behind that circuit (docs/VERIFIABLE_SHARING.md, Tier Z).
/// 13 fills the circuit's Keccak trace (about 200 permutations per check, 24 rows each: 95% of 2¹⁶
/// rows; 16 would need 2¹⁷). A prover with less memory picks a smaller chunk per batch (`PageBatch::chunk`).
pub const SIGNATURE_CHUNK: usize = 13;
/// The largest chunk: the circuit pins a verifying key for every size in `1..=MAX_SIGNATURE_CHUNK`.
pub const MAX_SIGNATURE_CHUNK: usize = 16;
fn default_chunk() -> u32 {
    SIGNATURE_CHUNK as u32
}

/// One signed page fact: the signed payload (`encodeUnsignedFactPayload`) and its signature.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageFact {
    #[serde(with = "serde_bytes")]
    pub payload: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageBatch {
    #[serde(with = "serde_bytes")]
    pub salt: Vec<u8>,
    /// Signature checks per committed digest, `1..=MAX_SIGNATURE_CHUNK`: the prover's choice (the
    /// journal commits it), sized to the memory of whoever proves the circuit.
    #[serde(default = "default_chunk")]
    pub chunk: u32,
    pub facts: Vec<PageFact>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PageWitness {
    pub mode: String,
    /// The page log id every fact must target (`genesisLogId`).
    pub source: String,
    /// The label every fact must carry: the observed domain's (`public`, `default` or a key group).
    pub label: String,
    pub batches: Vec<PageBatch>,
    /// JSON program as a string, so the zkVM wire format carries no untyped values.
    pub program: String,
    #[serde(with = "serde_bytes")]
    pub snapshot_salt: Vec<u8>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct PageAuthentication {
    pub format: String,
    pub source: String,
    pub label: String,
    pub commitment: String,
    pub coverage: Vec<String>,
    pub signatures: SignatureStatement,
}
/// What a batch's signature checks state, in witness order: `count` checks, one digest
/// (`mldsa65::chunk_digests`, hex) per `chunk` of them. Both guests commit it, so the projection
/// pins exactly the checks an authentication receipt (or, later, an ML-DSA circuit proof) made.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignatureStatement {
    pub chunk: u32,
    pub count: u32,
    pub digests: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PageProjection {
    pub format: String,
    pub source: String,
    pub label: String,
    pub authentication: Vec<PageAuthentication>,
    pub coverage: Vec<String>,
    pub program: PageProgram,
    pub output: Value,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PageProgram {
    pub profile: PageProfile,
    /// Only facts by these authors (SHA-256 of the ML-DSA-65 key, 64 hex, ascending) make rows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,
    pub filter: Expr,
    /// Keep only the last selected row (authored order) per value of this expression.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub distinct: Option<Expr>,
    pub output: PageOutput,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Expr>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum PageProfile {
    /// Command parts of authenticated facts. NOT a claim that the page's programs accepted them.
    #[serde(rename = "signed-updates")]
    SignedUpdates,
    /// The bounded records fold (`put` / `remove`) of one topic's command parts.
    #[serde(rename = "records")]
    Records { topic: String },
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum PageOutput {
    #[serde(rename = "count")]
    Count,
    #[serde(rename = "any")]
    Any,
    #[serde(rename = "all")]
    All,
    #[serde(rename = "sum")]
    Sum { value: Expr },
    #[serde(rename = "min")]
    Min { value: Expr },
    #[serde(rename = "max")]
    Max { value: Expr },
    #[serde(rename = "last")]
    Last { value: Expr },
    /// Selected rows counted per value of `key` (a string): `{ value: count }`.
    #[serde(rename = "tally")]
    Tally { key: Expr },
    /// Salted commitment to ALL records (records profile only).
    #[serde(rename = "snapshot")]
    Snapshot,
}

struct Fact {
    id: String,
    /// SHA-256 of the author's key, 64 hex.
    author: String,
    time: i64,
    command_id: Option<String>,
    commands: Vec<(String, String, Value)>,
}

fn need(ok: bool, code: &str) -> Result<()> {
    if ok { Ok(()) } else { Err(code.into()) }
}
fn hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn text_of(v: &Cbor) -> Result<&str> {
    if let Cbor::Text(s) = v { Ok(s) } else { Err("text_required".into()) }
}
fn bytes_of(v: &Cbor) -> Result<&[u8]> {
    if let Cbor::Bytes(b) = v { Ok(b) } else { Err("bytes_required".into()) }
}
fn fields(v: &Cbor) -> Result<BTreeMap<&str, &Cbor>> {
    let Cbor::Map(m) = v else { return Err("map_required".into()) };
    let mut out = BTreeMap::new();
    for (k, v) in m {
        out.insert(text_of(k)?, v);
    }
    Ok(out)
}
fn only(m: &BTreeMap<&str, &Cbor>, allowed: &[&str], required: &[&str]) -> Result<()> {
    need(m.keys().all(|k| allowed.contains(k)) && required.iter().all(|k| m.contains_key(k)), "unsupported_fact_fields")
}
/// Kernel CBOR writes a non-integer number as `{"$f64": text}`; this profile admits integers only.
fn integers_only(v: &Cbor, depth: usize) -> Result<()> {
    need(depth <= 16, "payload_limit")?;
    match v {
        Cbor::Map(m) => {
            need(!(m.len() == 1 && m.contains_key(&Cbor::Text("$f64".into()))), "unsupported_number")?;
            for v in m.values() { integers_only(v, depth + 1)?; }
            Ok(())
        }
        Cbor::Array(a) => { for v in a { integers_only(v, depth + 1)?; } Ok(()) }
        _ => Ok(()),
    }
}
fn sha256_hex(parts: &[&[u8]]) -> String {
    let mut h = Sha256::new();
    for p in parts { h.update(p); }
    hex::encode(h.finalize())
}

/// The domain prefix of a signed fact message: ML-DSA-65 signs `FACT_DOMAIN ‖ payload`.
pub const FACT_DOMAIN: &[u8] = b"chronolog/fact/v1";
/// The FIPS 204 context string of every fact signature.
pub const SIGNATURE_CONTEXT: &[u8] = b"chronolog/ML-DSA-65/v1";

/// One signature a batch's facts carry, after the fact parsed: the whole input of the signature
/// step. `verify_signatures` is the only place a signature is checked, so a split proof can commit
/// these checks and prove them in another circuit without touching the rest of the statement.
#[derive(Clone, Debug)]
pub struct SignatureCheck<'a> {
    /// The encoded ML-DSA-65 key (`KEY_BYTES`); the fact's `author` is its SHA-256.
    pub key: Vec<u8>,
    /// The signed payload; the message is `FACT_DOMAIN ‖ payload`, under `SIGNATURE_CONTEXT`.
    pub payload: &'a [u8],
    /// `SIGNATURE_BYTES`; the fact id is SHA-256 of `payload ‖ signature`.
    pub signature: &'a [u8],
}

/// Decoded verifying keys by encoded key: decoding expands the matrix `A` from `rho`, about a third
/// of one verification, so an author's later facts in the run skip it.
const MAX_CACHED_KEYS: usize = 64;

/// The statement entry of each check, in order: `tr ‖ µ ‖ SHAKE256(sig)`, µ over
/// `FACT_DOMAIN ‖ payload` under `SIGNATURE_CONTEXT`. No signature is checked here.
pub fn signature_entries(checks: &[SignatureCheck]) -> Result<Vec<StatementEntry>> {
    let mut trs: BTreeMap<&[u8], [u8; 64]> = BTreeMap::new();
    checks
        .iter()
        .map(|c| {
            let tr = *trs.entry(c.key.as_slice()).or_insert_with(|| mldsa65::h64(&[&c.key]));
            let mu = mldsa65::message_representative(&tr, SIGNATURE_CONTEXT, &[FACT_DOMAIN, c.payload]).ok_or("signature_context")?;
            Ok(mldsa65::statement_entry(&tr, &mu, c.signature))
        })
        .collect()
}

/// The digests a batch commits for its entries (`chunk` checks each, the last chunk shorter).
pub fn signature_statement(entries: &[StatementEntry], chunk: usize) -> SignatureStatement {
    SignatureStatement {
        chunk: chunk as u32,
        count: entries.len() as u32,
        digests: mldsa65::chunk_digests(entries, chunk).iter().map(hex::encode).collect(),
    }
}

/// Check every signature against its entry's µ, in order; the first refused one fails the run. The
/// only place a signature is checked: an ML-DSA circuit over the committed entries replaces it.
pub fn verify_signatures(checks: &[SignatureCheck], entries: &[StatementEntry]) -> Result<()> {
    need(checks.len() == entries.len(), "signature_entries")?;
    let mut keys: BTreeMap<&[u8], VerifyingKey> = BTreeMap::new();
    for (c, e) in checks.iter().zip(entries) {
        let decode = || VerifyingKey::decode(&c.key).ok_or_else(|| "author_length".to_string());
        let decoded;
        let public = match keys.get(c.key.as_slice()) {
            Some(k) => k,
            None if keys.len() < MAX_CACHED_KEYS => keys.entry(c.key.as_slice()).or_insert(decode()?),
            None => {
                decoded = decode()?;
                &decoded
            }
        };
        need(public.tr[..] == e[..64], "signature_entries")?;
        need(public.verify_mu(e[64..128].try_into().unwrap(), c.signature), "invalid_signature")?;
    }
    Ok(())
}

/// Parse and check one fact's payload; its signature is left to `verify_signatures`.
fn parse_fact<'a>(f: &'a PageFact, source: &str, label: &str) -> Result<(Fact, SignatureCheck<'a>)> {
    need(f.payload.len() <= MAX_PAYLOAD_BYTES, "payload_limit")?;
    need(f.signature.len() == SIGNATURE_BYTES, "signature_length")?;
    let c = decode_canonical(&f.payload)?;
    let m = fields(&c)?;
    only(&m, &["v", "author", "authorTime", "target", "label", "parts", "epoch", "crossLinks", "nonce", "commandId", "assumes", "content"],
        &["v", "author", "authorTime", "target", "label", "parts"])?;
    need(m["v"] == &Cbor::Integer(1), "unsupported_fact_version")?;
    let key = bytes_of(m["author"])?;
    need(key.len() == KEY_BYTES, "author_length")?;
    let time = match m["authorTime"] {
        Cbor::Null => 0,
        Cbor::Integer(n) if (0..=MAX_SAFE_INTEGER as i128).contains(n) => *n as i64,
        _ => return Err("author_time_range".into()),
    };
    // `log` this log, or `family` with this log as the family's root: both admit the fact to it
    let target = fields(m["target"])?;
    match text_of(target.get("kind").ok_or("unsupported_target")?)? {
        "log" => {
            only(&target, &["kind", "logId"], &["kind", "logId"])?;
            need(text_of(target["logId"])? == source, "source_mismatch")?;
        }
        "family" => {
            only(&target, &["kind", "rootLogId"], &["kind", "rootLogId"])?;
            need(text_of(target["rootLogId"])? == source, "source_mismatch")?;
        }
        _ => return Err("unsupported_target".into()),
    }
    need(text_of(m["label"])? == label, "label_mismatch")?;
    if let Some(e) = m.get("epoch") { need(matches!(e, Cbor::Integer(n) if *n >= 0), "epoch_invalid")?; }
    if let Some(n) = m.get("nonce") { bytes_of(n)?; }
    let command_id = match m.get("commandId") {
        Some(v) => {
            let s = text_of(v)?;
            need(!s.is_empty() && s.len() <= 128, "command_id_invalid")?;
            Some(s.to_string())
        }
        None => None,
    };
    let Cbor::Array(parts) = m["parts"] else { return Err("parts_required".into()) };
    need(!parts.is_empty() && parts.len() <= MAX_PARTS, "part_limit")?;
    let mut commands = Vec::new();
    let mut budget = 4096;
    for part in parts {
        let p = fields(part)?;
        if text_of(p.get("kind").ok_or("part_kind")?)? != "command" {
            continue;
        }
        only(&p, &["kind", "topic", "command", "input", "gasLimit", "maxFeePerGas"], &["kind", "topic", "command", "input"])?;
        let topic = text_of(p["topic"])?;
        let command = text_of(p["command"])?;
        need(!topic.is_empty() && topic.len() <= 256 && !command.is_empty() && command.len() <= 128, "command_limit")?;
        integers_only(p["input"], 0)?;
        commands.push((topic.to_string(), command.to_string(), shared::json_value(p["input"], 0, &mut budget)?));
    }
    let fact = Fact {
        // `computeFactId`: SHA-256 of the signed payload and the signature
        id: sha256_hex(&[&f.payload, &f.signature]),
        author: sha256_hex(&[key]),
        time,
        command_id,
        commands,
    };
    Ok((fact, SignatureCheck { key: key.to_vec(), payload: &f.payload, signature: &f.signature }))
}

fn authored(facts: &mut [Fact]) {
    facts.sort_by(|a, b| a.time.cmp(&b.time).then(a.id.cmp(&b.id)));
}

fn batch(b: &PageBatch, source: &str, label: &str, authenticate: bool, limits: Limits) -> Result<(PageAuthentication, Vec<Fact>)> {
    need(b.salt.len() == 32 && b.facts.len() <= limits.facts, "batch_limit")?;
    need((1..=MAX_SIGNATURE_CHUNK as u32).contains(&b.chunk), "signature_chunk")?;
    let (mut facts, checks): (Vec<_>, Vec<_>) = b.facts.iter().map(|f| parse_fact(f, source, label)).collect::<Result<Vec<_>>>()?.into_iter().unzip();
    let entries = signature_entries(&checks)?;
    if authenticate {
        verify_signatures(&checks, &entries)?;
    }
    authored(&mut facts);
    let mut coverage = BTreeSet::new();
    for f in &facts {
        need(coverage.insert(f.id.clone()), "duplicate_fact")?;
    }
    let ordered: Vec<_> = facts.iter().map(|f| &f.id).collect();
    let commitment = hash(
        "chronolog/page-batch/v1",
        &serde_cbor::to_vec(&(source, label, &serde_bytes::Bytes::new(&b.salt), ordered)).map_err(|_| "commitment_encoding")?,
    );
    Ok((
        PageAuthentication {
            format: "chronolog-page-auth/v2".into(),
            source: source.into(),
            label: label.into(),
            commitment,
            coverage: coverage.into_iter().collect(),
            signatures: signature_statement(&entries, b.chunk as usize),
        },
        facts,
    ))
}

/// The records fold of `topic`: `put {key, value}` and `remove {key}`, as the v2 records profile.
/// A retried request (same author and `commandId`) applies once.
fn records(facts: &[&Fact], topic: &str) -> Value {
    let mut state = serde_json::Map::new();
    let mut requests = BTreeSet::new();
    for f in facts {
        if let Some(id) = &f.command_id {
            if !requests.insert((&f.author, id)) {
                continue;
            }
        }
        for (t, command, input) in &f.commands {
            if t != topic {
                continue;
            }
            let Some(p) = input.as_object() else { continue };
            let Some(k) = p.get("key").and_then(Value::as_str).filter(|s| is_name(s)) else { continue };
            match command.as_str() {
                "remove" if p.len() == 1 => {
                    state.remove(k);
                }
                "put" if p.len() == 2 => {
                    let Some(v) = p.get("value").and_then(Value::as_object) else { continue };
                    if v.len() > 16
                        || v.iter().any(|(k, v)| !is_name(k) || !is_scalar(v) || v.as_str().is_some_and(|s| s.len() > 128))
                        || (!state.contains_key(k) && state.len() >= 256)
                    {
                        continue;
                    }
                    state.insert(k.into(), Value::Object(v.clone()));
                }
                _ => {}
            }
        }
    }
    Value::Object(state)
}

fn validate_program(program: &PageProgram) -> Result<()> {
    let mut nodes = 128;
    shared::validate_expr(&program.filter, 0, &mut nodes)?;
    if let Some(e) = &program.distinct { shared::validate_expr(e, 0, &mut nodes)?; }
    match &program.output {
        PageOutput::Sum { value } | PageOutput::Min { value } | PageOutput::Max { value } | PageOutput::Last { value } => shared::validate_expr(value, 0, &mut nodes)?,
        PageOutput::Tally { key } => shared::validate_expr(key, 0, &mut nodes)?,
        _ => {}
    }
    if let Some(e) = &program.result { shared::validate_expr(e, 0, &mut nodes)?; }
    if let PageProfile::Records { topic } = &program.profile {
        need(!topic.is_empty() && topic.len() <= 256, "topic_limit")?;
    }
    if let Some(authors) = &program.authors {
        need(authors.len() <= MAX_AUTHORS && authors.iter().all(|a| hex64(a)) && authors.windows(2).all(|p| p[0] < p[1]), "authors_invalid")?;
    }
    Ok(())
}

/// `authenticate`: check every signature in the same run (the replay form); the projection guest
/// leaves that to the authentication receipts it links.
fn project(w: &PageWitness, authenticate: bool, limits: Limits) -> Result<PageProjection> {
    need(w.program.len() <= 16384, "program_bytes_limit")?;
    let program: PageProgram = serde_json::from_str(&w.program).map_err(|_| "program_encoding")?;
    validate_program(&program)?;
    let mut authentication = Vec::new();
    let mut facts = Vec::new();
    let mut coverage = BTreeSet::new();
    for b in &w.batches {
        let (a, mut items) = batch(b, &w.source, &w.label, authenticate, limits)?;
        for id in &a.coverage {
            need(coverage.insert(id.clone()), "overlapping_batches")?;
        }
        authentication.push(a);
        facts.append(&mut items);
    }
    need(facts.len() <= limits.facts, "fact_limit")?;
    authentication.sort_by(|a, b| a.commitment.cmp(&b.commitment));
    need(authentication.windows(2).all(|p| p[0].commitment != p[1].commitment), "duplicate_batch")?;
    authored(&mut facts);
    let coverage: Vec<_> = coverage.into_iter().collect();
    // Facts by other authors stay in coverage and make no rows: an ineligible write changes nothing
    let eligible: Vec<&Fact> = facts.iter().filter(|f| program.authors.as_ref().map_or(true, |a| a.binary_search(&f.author).is_ok())).collect();
    let mut state = Value::Null;
    let rows: Vec<Value> = match &program.profile {
        PageProfile::SignedUpdates => eligible
            .iter()
            .flat_map(|f| {
                f.commands.iter().enumerate().map(move |(i, (topic, command, input))| {
                    json!({"id": f.id, "author": f.author, "time": f.time, "commandId": f.command_id, "part": i,
                        "topic": topic, "command": command, "input": input})
                })
            })
            .collect(),
        PageProfile::Records { topic } => {
            state = records(&eligible, topic);
            state.as_object().unwrap().iter().map(|(k, v)| json!({"key": k, "value": v})).collect()
        }
    };
    let mut budget = limits.work;
    let mut matched = Vec::new();
    for row in &rows {
        if as_boolean(evaluate(&program.filter, row, &mut budget)?)? {
            matched.push(row);
        }
    }
    let selected: Vec<&Value> = match &program.distinct {
        None => matched.clone(),
        Some(e) => {
            let mut keys = Vec::with_capacity(matched.len());
            let mut last = BTreeMap::new();
            for (i, row) in matched.iter().enumerate() {
                let k = evaluate(e, row, &mut budget)?;
                need(is_scalar(&k), "scalar_required")?;
                let k = serde_json::to_string(&k).map_err(|_| "distinct_encoding")?;
                last.insert(k.clone(), i);
                keys.push(k);
            }
            matched.iter().enumerate().filter(|(i, _)| last[&keys[*i]] == *i).map(|(_, r)| *r).collect()
        }
    };
    let output = if matches!(program.output, PageOutput::Snapshot) {
        need(
            program.result.is_none() && program.distinct.is_none() && matches!(program.profile, PageProfile::Records { .. })
                && program.filter == Expr::Literal { value: json!(true) },
            "snapshot_requires_complete_state",
        )?;
        json!({"commitment": snapshot_commitment(&w.source, &coverage, &state, &w.snapshot_salt)?})
    } else {
        need(w.snapshot_salt.is_empty(), "unused_snapshot_salt")?;
        let mut result = Value::Null;
        let mut tally: BTreeMap<String, i64> = BTreeMap::new();
        for row in &selected {
            match &program.output {
                PageOutput::Sum { value } => {
                    let n = as_integer(evaluate(value, row, &mut budget)?)?;
                    result = checked(result.as_i64().unwrap_or(0).checked_add(n))?;
                }
                PageOutput::Min { value } | PageOutput::Max { value } => {
                    let n = as_integer(evaluate(value, row, &mut budget)?)?;
                    result = json!(match result.as_i64() {
                        None => n,
                        Some(old) => if matches!(program.output, PageOutput::Min { .. }) { old.min(n) } else { old.max(n) },
                    });
                }
                PageOutput::Last { value } => {
                    result = evaluate(value, row, &mut budget)?;
                    need(is_scalar(&result), "scalar_output_required")?;
                }
                PageOutput::Tally { key } => {
                    let k = evaluate(key, row, &mut budget)?;
                    let k = k.as_str().filter(|s| s.len() <= 128).ok_or("tally_key_invalid")?.to_string();
                    let n = tally.entry(k).or_insert(0);
                    *n += 1;
                    need(tally.len() <= MAX_TALLY_GROUPS, "tally_limit")?;
                }
                _ => {}
            }
        }
        match &program.output {
            PageOutput::Count => json!(selected.len()),
            PageOutput::Any => json!(!selected.is_empty()),
            PageOutput::All => json!(matched.len() == rows.len()),
            PageOutput::Sum { .. } if selected.is_empty() => json!(0),
            PageOutput::Tally { .. } => json!(tally),
            _ => result,
        }
    };
    let output = if let Some(e) = &program.result {
        let v = evaluate(e, &json!({"value": output, "count": selected.len(), "total": rows.len()}), &mut 128)?;
        need(is_scalar(&v), "scalar_output_required")?;
        v
    } else {
        output
    };
    Ok(PageProjection {
        format: "chronolog-page-projection/v2".into(),
        source: w.source.clone(),
        label: w.label.clone(),
        authentication,
        coverage,
        program,
        output,
    })
}

fn check_shape(w: &PageWitness) -> Result<()> {
    need(!w.batches.is_empty() && w.batches.len() <= MAX_BATCHES, "batch_count")?;
    need(hex64(&w.source), "source_invalid")?;
    need(w.label == "public" || w.label == "default" || hex64(&w.label), "label_invalid")
}
fn journal<T: Serialize>(v: &T, limits: Limits) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(|_| "journal_encoding")?;
    need(b.len() <= limits.journal, "journal_limit")?;
    Ok(b)
}
/// Separate guest entrypoints keep signature verification out of the projection image.
pub fn authenticate(w: &PageWitness) -> Result<Vec<u8>> {
    check_shape(w)?;
    need(w.mode == "authenticate" && w.batches.len() == 1 && w.program.is_empty() && w.snapshot_salt.is_empty(), "authentication_shape")?;
    journal(&batch(&w.batches[0], &w.source, &w.label, true, PROOF)?.0, PROOF)
}
pub fn projection(w: &PageWitness) -> Result<Vec<u8>> {
    check_shape(w)?;
    need(w.mode == "project", "projection_shape")?;
    journal(&project(w, false, PROOF)?, PROOF)
}
/// The replay form (docs/VERIFIABLE_SHARING.md, Tier R): the projection guest's statement, with
/// every signature checked in the same run, over up to `REPLAY_MAX_FACTS` facts. A receiver runs it
/// itself (`rust/page-replay`, wasm); its journal is the one `projection` would commit.
pub fn replay_projection(w: &PageWitness) -> Result<Vec<u8>> {
    check_shape(w)?;
    need(w.mode == "replay", "replay_shape")?;
    journal(&project(w, true, REPLAY)?, REPLAY)
}
pub fn replay(w: &PageWitness) -> Result<Vec<u8>> {
    match w.mode.as_str() {
        "authenticate" => authenticate(w),
        "project" => projection(w),
        _ => Err("mode_unsupported".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name: &str) -> PageWitness {
        serde_json::from_str(match name {
            "auth" => include_str!("../../fixtures/page-authenticate.json"),
            _ => include_str!("../../fixtures/page-tally.json"),
        })
        .unwrap()
    }
    fn result(w: &PageWitness) -> PageProjection {
        serde_json::from_slice(&replay(w).unwrap()).unwrap()
    }
    fn change_program(w: &mut PageWitness, mutate: impl FnOnce(&mut PageProgram)) {
        let mut p: PageProgram = serde_json::from_str(&w.program).unwrap();
        mutate(&mut p);
        w.program = serde_json::to_string(&p).unwrap();
    }
    #[test]
    fn signed_facts_authenticate_and_link_to_the_tally() {
        let a: PageAuthentication = serde_json::from_slice(&replay(&fixture("auth")).unwrap()).unwrap();
        let p = result(&fixture("tally"));
        assert_eq!(p.authentication, vec![a.clone()]);
        assert_eq!(p.coverage, a.coverage);
        let expected: Value = serde_json::from_str(include_str!("../../fixtures/page-tally.expected.json")).unwrap();
        assert_eq!(p.output, expected);
    }
    #[test]
    fn the_batch_names_its_signature_chunk_within_the_circuit_sizes() {
        let auth = |w: &PageWitness| serde_json::from_slice::<PageAuthentication>(&replay(w).unwrap()).unwrap().signatures;
        let w = fixture("auth");
        let n = w.batches[0].facts.len() as u32;
        assert_eq!(w.batches[0].chunk as usize, SIGNATURE_CHUNK);
        assert_eq!((auth(&w).chunk, auth(&w).count, auth(&w).digests.len()), (SIGNATURE_CHUNK as u32, n, 1));
        let mut one = w.clone();
        one.batches[0].chunk = 1;
        let s = auth(&one);
        assert_eq!((s.chunk, s.digests.len()), (1, n as usize));
        // The same checks in other chunks: other digests, the same coverage
        assert_ne!(s.digests[0], auth(&w).digests[0]);
        for chunk in [0, MAX_SIGNATURE_CHUNK as u32 + 1] {
            let mut bad = w.clone();
            bad.batches[0].chunk = chunk;
            assert_eq!(replay(&bad).unwrap_err(), "signature_chunk");
        }
    }
    #[test]
    fn the_replay_form_states_what_the_projection_guest_commits_and_checks_signatures() {
        let mut w = fixture("tally");
        let proved = replay(&w).unwrap();
        w.mode = "replay".into();
        assert_eq!(replay_projection(&w).unwrap(), proved);
        // The projection guest leaves signatures to the authentication receipts; the replay form cannot
        w.batches[0].facts[0].signature[7] ^= 1;
        assert_eq!(replay_projection(&w).unwrap_err(), "invalid_signature");
        let mut w = fixture("tally");
        assert_eq!(replay_projection(&w).unwrap_err(), "replay_shape");
        w.mode = "replay".into();
        assert_eq!(replay(&w).unwrap_err(), "mode_unsupported");
    }
    #[test]
    fn altered_signature_source_or_label_fail() {
        let mut w = fixture("auth");
        w.batches[0].facts[0].signature[7] ^= 1;
        assert_eq!(replay(&w).unwrap_err(), "invalid_signature");
        let mut w = fixture("auth");
        w.source = "00".repeat(32);
        assert_eq!(replay(&w).unwrap_err(), "source_mismatch");
        let mut w = fixture("tally");
        w.label = "default".into();
        assert_eq!(replay(&w).unwrap_err(), "label_mismatch");
    }
    #[test]
    fn changed_signature_bytes_change_the_fact_id_and_break_the_link() {
        let w = fixture("tally");
        let p = result(&w);
        let mut changed = w.clone();
        changed.batches[0].facts[0].signature[7] ^= 1;
        assert_ne!(result(&changed).authentication, p.authentication);
    }
    #[test]
    fn distinct_keeps_each_authors_last_ballot() {
        let mut w = fixture("tally");
        change_program(&mut w, |p| p.distinct = None);
        let all = result(&w).output;
        let last = result(&fixture("tally")).output;
        let total = |v: &Value| v.as_object().unwrap().values().map(|n| n.as_i64().unwrap()).sum::<i64>();
        assert!(total(&all) > total(&last));
    }
    #[test]
    fn authors_exclude_facts_without_hiding_them_from_coverage() {
        let mut w = fixture("tally");
        change_program(&mut w, |p| p.authors = Some(vec!["00".repeat(32)]));
        let p = result(&w);
        assert_eq!(p.output, json!({}));
        assert_eq!(p.coverage, result(&fixture("tally")).coverage);
    }
    #[test]
    fn duplicate_facts_overlapping_batches_and_bad_programs_fail() {
        let mut w = fixture("tally");
        w.batches.push(w.batches[0].clone());
        assert_eq!(replay(&w).unwrap_err(), "overlapping_batches");
        let mut w = fixture("auth");
        let dup = w.batches[0].facts[0].clone();
        w.batches[0].facts.push(dup);
        assert_eq!(replay(&w).unwrap_err(), "duplicate_fact");
        let mut w = fixture("tally");
        change_program(&mut w, |p| p.authors = Some(vec!["b".repeat(64), "a".repeat(64)]));
        assert_eq!(replay(&w).unwrap_err(), "authors_invalid");
        let mut w = fixture("tally");
        change_program(&mut w, |p| p.output = PageOutput::Snapshot);
        assert_eq!(replay(&w).unwrap_err(), "snapshot_requires_complete_state");
    }
    #[test]
    fn records_profile_folds_puts_and_removes() {
        let mut w = fixture("tally");
        change_program(&mut w, |p| {
            p.profile = PageProfile::Records { topic: "ballots".into() };
            p.filter = Expr::Literal { value: json!(true) };
            p.distinct = None;
            p.output = PageOutput::Count;
        });
        // Ballots are not records commands: the fold has no records
        assert_eq!(result(&w).output, json!(0));
    }
}
