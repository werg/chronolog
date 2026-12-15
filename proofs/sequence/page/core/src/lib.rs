//! Sequence statements over v3 page facts (`SignedFact`, docs/PAGE_OBSERVATIONS.md). Same split as
//! the v2 guests: an authentication receipt checks every ML-DSA-65 signature and commits to the
//! batch; a projection receipt recomputes the same fact ids from the same bytes (no signature
//! checks), orders them as authored `(authorTime, factId)` and evaluates a public program.
//! No state supplied by the prover is ever a starting point.
//!
//! A family command written in another log of the source's fork family enters the source as an
//! import (docs/FORKS.md): a public, log-targeted fact whose one part carries the original signed
//! command. It folds at the import's place, as its author's command, once per log. Which family the
//! source belongs to and when it was created come from its genesis node, checked against `source`.
pub mod mldsa65;
mod shared;
use chronolog_mldsa_plan::{chunk_plan, Caps};
use shared::{hash, snapshot_commitment, Expr, boolean as as_boolean, decode as decode_canonical, eval as evaluate, integer as as_integer, name as is_name, safe as checked, scalar as is_scalar, MAX_SAFE as MAX_SAFE_INTEGER};
use mldsa65::{StatementEntry, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_cbor::Value as Cbor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::borrow::Cow;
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
/// The ML-DSA circuit's caps a batch's checks are cut by when it names none (`PageBatch::caps`):
/// `zk`, whose proofs fit in 4 GB, for hidden data.
fn default_caps() -> String {
    "zk".into()
}
fn caps_of(name: &str) -> Result<Caps> {
    match name {
        "zk" => Ok(Caps::ZK),
        "public" => Ok(Caps::PUBLIC),
        _ => Err("signature_caps".into()),
    }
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
    /// Which caps of the ML-DSA circuit cut the checks into chunks (`zk` or `public`, see
    /// `chronolog_mldsa_plan::Caps`): the prover's choice, committed in the journal.
    #[serde(default = "default_caps")]
    pub caps: String,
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
    /// The source's genesis node (`encodeKernelCbor(genesis)`), checked against `source` by the
    /// genesis hash rule (`genesisLogId`). Only a family fact naming a copy as its home and an import
    /// need it (`genesis_required`): it names the source's family and its creation time. Without it
    /// the source is judged as a family root.
    #[serde(default, with = "serde_bytes")]
    pub genesis: Vec<u8>,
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
    /// The caps the plan was cut with (`zk` or `public`).
    pub caps: String,
    pub count: u32,
    /// `chunk_plan` over the entries sorted (`tr ‖ µ ‖ SHAKE256(sig)`): consecutive chunks in that order.
    pub chunks: Vec<SignatureChunk>,
    /// One `mldsa65::chunk_digest` per chunk.
    pub digests: Vec<String>,
}
/// One chunk of a batch's signature checks: one ML-DSA circuit proof of `len` checks, in the
/// single-key shape when all of them are under one key.
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SignatureChunk {
    pub len: u32,
    #[serde(rename = "singleKey")]
    pub single_key: bool,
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
    /// Only facts by these authors (SHA-256 of the ML-DSA-65 key, 64 hex, ascending) make rows. An
    /// import's author is the imported command's.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub authors: Option<Vec<String>>,
    /// Only imports by these importers (as `authors`) make rows: the keys the receiver takes as
    /// members writing the program's topics. Absent, `authors` stands for it (any key without either).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub importers: Option<Vec<String>>,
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
    /// SHA-256 of the author's key, 64 hex. An import's is the imported command's author.
    author: String,
    /// The fact's own author time: an import folds at its own place, not at its command's.
    time: i64,
    command_id: Option<String>,
    commands: Vec<(String, String, Value)>,
    /// Taken as itself through a `family` target: only in its home, so never also imported here.
    family: bool,
    import: Option<Import>,
}

/// The family command an import carries (`SettledCommand.imported`).
struct Import {
    /// The imported fact's id: a log applies it once, however many imports carry it.
    id: String,
    /// SHA-256 of the importer's key.
    importer: String,
    /// The imported fact's own author time.
    time: i64,
}

/// What the source's genesis says about its fork family (`familyRootOf`, `familyAdmission`).
struct Family {
    root: String,
    /// `createdAtMs`: a log never imports a command dated before it.
    created: i64,
}

/// A fact's target: this log, or the fork family rooted at `root`, written in `home` (absent: the root).
enum Target<'a> {
    Log(&'a str),
    Family { root: &'a str, home: Option<&'a str> },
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
/// The domain prefix of a batch root's signed message: `FACT_BATCH_DOMAIN ‖ u32be(count) ‖ root`
/// (`fact-batch.ts`).
pub const FACT_BATCH_DOMAIN: &[u8] = b"chronolog/fact-batch/v1";
/// Facts one batch signature covers at most, and the path a fact carries at most.
const MAX_FACT_BATCH: usize = 1024;
const MAX_BATCH_PATH: usize = 10;

fn tree_node(left: &[u8], right: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

/// The signed message of a fact's `signature` field, after its domain: a plain signature signs the
/// payload; a batch proof `[1, count, index, path, signature]` (canonical CBOR, `fact-batch.ts`)
/// signs `u32be(count) ‖ root`, the root its RFC 6962 path takes the payload's leaf to. Returns the
/// domain, the message after it and the ML-DSA-65 signature.
fn fact_signature<'a>(payload: &'a [u8], field: &'a [u8]) -> Result<(&'static [u8], Cow<'a, [u8]>, Cow<'a, [u8]>)> {
    if field.len() == SIGNATURE_BYTES {
        return Ok((FACT_DOMAIN, Cow::Borrowed(payload), Cow::Borrowed(field)));
    }
    need(field.len() < SIGNATURE_BYTES + 32 + 34 * MAX_BATCH_PATH, "signature_length")?;
    let Ok(Cbor::Array(a)) = decode_canonical(field) else { return Err("signature_length".into()) };
    let [Cbor::Integer(1), Cbor::Integer(count), Cbor::Integer(index), Cbor::Array(path), Cbor::Bytes(signature)] = a.as_slice() else {
        return Err("signature_length".into());
    };
    need((2..=MAX_FACT_BATCH as i128).contains(count) && (0..*count).contains(index), "batch_proof_invalid")?;
    need(signature.len() == SIGNATURE_BYTES && path.len() <= MAX_BATCH_PATH, "signature_length")?;
    let mut leaf = Sha256::new();
    leaf.update([0u8]);
    leaf.update(FACT_DOMAIN);
    leaf.update(payload);
    let mut r: [u8; 32] = leaf.finalize().into();
    // RFC 9162 §2.1.3.2
    let (mut fn_, mut sn) = (*index as u64, (*count - 1) as u64);
    for p in path {
        let Cbor::Bytes(p) = p else { return Err("batch_proof_invalid".into()) };
        need(p.len() == 32 && sn != 0, "batch_proof_invalid")?;
        if fn_ & 1 == 1 || fn_ == sn {
            r = tree_node(p, &r);
            while fn_ & 1 == 0 && fn_ != 0 {
                fn_ >>= 1;
                sn >>= 1;
            }
        } else {
            r = tree_node(&r, p);
        }
        fn_ >>= 1;
        sn >>= 1;
    }
    need(sn == 0, "batch_proof_invalid")?;
    let mut message = (*count as u32).to_be_bytes().to_vec();
    message.extend_from_slice(&r);
    Ok((FACT_BATCH_DOMAIN, Cow::Owned(message), Cow::Owned(signature.clone())))
}

/// One signature a batch's facts carry, after the fact parsed: the whole input of the signature
/// step. `verify_signatures` is the only place a signature is checked, so a split proof can commit
/// these checks and prove them in another circuit without touching the rest of the statement.
#[derive(Clone, Debug)]
pub struct SignatureCheck<'a> {
    /// The encoded ML-DSA-65 key (`KEY_BYTES`); the fact's `author` is its SHA-256.
    pub key: Vec<u8>,
    /// `FACT_DOMAIN`, or `FACT_BATCH_DOMAIN` for a batch-signed fact.
    pub domain: &'static [u8],
    /// The signed message after `domain`, under `SIGNATURE_CONTEXT`: a fact's payload (an imported
    /// fact's rebuilt from the import, `encodeUnsignedFactPayload`), or a batch's count and root.
    pub payload: Cow<'a, [u8]>,
    /// `SIGNATURE_BYTES`: the fact's signature, or its batch root's. The fact id is SHA-256 of the
    /// payload and the whole `signature` field.
    pub signature: Cow<'a, [u8]>,
}

/// Decoded verifying keys by encoded key: decoding expands the matrix `A` from `rho`, about a third
/// of one verification, so an author's later facts in the run skip it.
const MAX_CACHED_KEYS: usize = 64;

/// The statement entry of each check, in order: `tr ‖ µ ‖ SHAKE256(sig)`, µ over
/// `domain ‖ payload` under `SIGNATURE_CONTEXT`. No signature is checked here.
pub fn signature_entries(checks: &[SignatureCheck]) -> Result<Vec<StatementEntry>> {
    let mut trs: BTreeMap<&[u8], [u8; 64]> = BTreeMap::new();
    checks
        .iter()
        .map(|c| {
            let tr = *trs.entry(c.key.as_slice()).or_insert_with(|| mldsa65::h64(&[&c.key]));
            let mu = mldsa65::message_representative(&tr, SIGNATURE_CONTEXT, &[c.domain, &c.payload]).ok_or("signature_context")?;
            Ok(mldsa65::statement_entry(&tr, &mu, &c.signature))
        })
        .collect()
}

/// What a batch commits for its entries: sorted (by `tr` first, so each author's checks form one
/// run; then by µ and the signature digest, so witness order never matters), cut by the circuit's
/// canonical plan (`chunk_plan`, the circuit's prover cuts the same), and one digest per chunk.
pub fn signature_statement(entries: &[StatementEntry], caps: &str) -> Result<SignatureStatement> {
    let caps_value = caps_of(caps)?;
    let mut sorted: Vec<&StatementEntry> = entries.iter().collect();
    sorted.sort();
    let trs: Vec<[u8; 64]> = sorted.iter().map(|e| e[..64].try_into().unwrap()).collect();
    let plan = chunk_plan(&trs, caps_value);
    let sorted: Vec<StatementEntry> = sorted.into_iter().copied().collect();
    Ok(SignatureStatement {
        caps: caps.into(),
        count: entries.len() as u32,
        chunks: plan.iter().map(|c| SignatureChunk { len: c.len as u32, single_key: c.single_key }).collect(),
        digests: plan.iter().map(|c| hex::encode(mldsa65::chunk_digest(&sorted[c.start..c.start + c.len]))).collect(),
    })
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
        need(public.verify_mu(e[64..128].try_into().unwrap(), &c.signature), "invalid_signature")?;
    }
    Ok(())
}

/// The fields of a signed fact payload (or of an imported fact, its signature taken out), checked
/// for shape: the caller judges its target and label.
struct Body<'a> {
    key: &'a [u8],
    time: i64,
    target: Target<'a>,
    label: &'a str,
    command_id: Option<String>,
    parts: &'a [Cbor],
    m: BTreeMap<&'a str, &'a Cbor>,
}

/// `signed`: the fields of a signed fact (an imported one), its `signature` among them.
fn body(c: &Cbor, signed: bool) -> Result<Body<'_>> {
    let m = fields(c)?;
    const FIELDS: [&str; 13] = ["v", "author", "authorTime", "target", "label", "parts", "epoch", "crossLinks", "nonce", "commandId", "assumes", "content", "signature"];
    only(&m, &FIELDS[..if signed { 13 } else { 12 }], &["v", "author", "authorTime", "target", "label", "parts"][..])?;
    if signed { need(m.contains_key("signature"), "import_invalid")?; }
    need(m["v"] == &Cbor::Integer(1), "unsupported_fact_version")?;
    let key = bytes_of(m["author"])?;
    need(key.len() == KEY_BYTES, "author_length")?;
    let time = match m["authorTime"] {
        Cbor::Null => 0,
        Cbor::Integer(n) if (0..=MAX_SAFE_INTEGER as i128).contains(n) => *n as i64,
        _ => return Err("author_time_range".into()),
    };
    let t = fields(m["target"])?;
    let target = match text_of(t.get("kind").ok_or("unsupported_target")?)? {
        "log" => {
            only(&t, &["kind", "logId"], &["kind", "logId"])?;
            Target::Log(text_of(t["logId"])?)
        }
        "family" => {
            only(&t, &["kind", "rootLogId", "logId"], &["kind", "rootLogId"])?;
            let root = text_of(t["rootLogId"])?;
            let home = t.get("logId").map(|v| text_of(v)).transpose()?;
            // One form per home: the root's own commands name no `logId`
            need(home != Some(root), "unsupported_target")?;
            Target::Family { root, home }
        }
        _ => return Err("unsupported_target".into()),
    };
    let label = text_of(m["label"])?;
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
    Ok(Body { key, time, target, label, command_id, parts, m })
}

fn part_kind(part: &Cbor) -> Result<&str> {
    text_of(fields(part)?.get("kind").ok_or("part_kind")?)
}

/// The command parts, in order; other parts are skipped.
fn commands(parts: &[Cbor]) -> Result<Vec<(String, String, Value)>> {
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
    Ok(commands)
}

/// The source's family, from its genesis node (`familyRootOf`): the node must hash to `source`
/// (`genesisLogId`: SHA-256 of `chronolog/genesis/v3:` and the node's kernel CBOR without `logId`).
fn family_of(genesis: &[u8], source: &str) -> Result<Option<Family>> {
    if genesis.is_empty() {
        return Ok(None);
    }
    let Cbor::Map(mut m) = decode_canonical(genesis)? else { return Err("genesis_invalid".into()) };
    if let Some(id) = m.remove(&Cbor::Text("logId".into())) {
        need(text_of(&id)? == source, "genesis_mismatch")?;
    }
    let node = Cbor::Map(m);
    let bytes = serde_cbor::to_vec(&node).map_err(|_| "genesis_invalid")?;
    need(sha256_hex(&[b"chronolog/genesis/v3:", &bytes]) == source, "genesis_mismatch")?;
    let g = fields(&node)?;
    let created = match g.get("createdAtMs") {
        Some(Cbor::Integer(n)) if (0..=MAX_SAFE_INTEGER as i128).contains(n) => *n as i64,
        _ => return Err("genesis_invalid".into()),
    };
    let root = match g.get("origin") {
        None => source.to_string(),
        Some(origin) => {
            let o = fields(origin)?;
            let named = |k: &str| o.get(k).copied().filter(|v| **v != Cbor::Null);
            match named("familyRootLogId").or_else(|| named("parentLogId")) {
                Some(v) => text_of(v)?.to_string(),
                None => source.to_string(),
            }
        }
    };
    need(hex64(&root), "genesis_invalid")?;
    Ok(Some(Family { root, created }))
}

/// Whether the source takes a fact as itself (`targetMatchesLog`): its own log, or its family when
/// the source is the command's home (the copy its target names, else the root).
fn admit(target: &Target, source: &str, family: Option<&Family>) -> Result<()> {
    match (target, family) {
        (Target::Log(id), _) => need(*id == source, "source_mismatch"),
        (Target::Family { home: Some(_), .. }, None) => Err("genesis_required".into()),
        (Target::Family { root, home: None }, None) => need(*root == source, "source_mismatch"),
        (Target::Family { root, home }, Some(f)) => {
            need(*root == f.root, "source_mismatch")?;
            need(home.unwrap_or(root) == source, "family_not_home")
        }
    }
}

/// An import's one part: the family fact it carries, as its author signed it (`validateImportPart`,
/// `familyAdmission`). Returns the imported fact's body, its payload and its signature.
fn imported<'a>(outer: &Body, part: &'a Cbor, source: &str, family: Option<&Family>) -> Result<(Body<'a>, Vec<u8>, &'a [u8])> {
    // The only part of a public, log-targeted fact that names nothing but the imported fact
    need(outer.parts.len() == 1 && matches!(outer.target, Target::Log(_)) && outer.label == "public", "import_invalid")?;
    need(["assumes", "content", "commandId", "crossLinks", "epoch"].iter().all(|k| !outer.m.contains_key(k)), "import_invalid")?;
    let p = fields(part)?;
    need(p.len() == 2 && p.contains_key("fact"), "import_invalid")?;
    // No other field (an outer notice header) and no import in an import
    let b = body(p["fact"], true).map_err(|e| if e == "unsupported_fact_fields" { "import_invalid".to_string() } else { e })?;
    let signature = bytes_of(b.m["signature"])?;
    // Its signed payload: the same fields without the signature (an empty `crossLinks` is no part
    // of a payload, `encodeUnsignedFactPayload`), canonical as the import's payload is
    let Cbor::Map(inner) = p["fact"] else { return Err("import_invalid".into()) };
    let mut unsigned = inner.clone();
    unsigned.remove(&Cbor::Text("signature".into()));
    if unsigned.get(&Cbor::Text("crossLinks".into())) == Some(&Cbor::Array(vec![])) {
        unsigned.remove(&Cbor::Text("crossLinks".into()));
    }
    let payload = serde_cbor::to_vec(&Cbor::Map(unsigned)).map_err(|_| "import_invalid")?;
    // Only public family facts of command parts are imported
    need(b.label == "public" && matches!(b.target, Target::Family { .. }), "import_invalid")?;
    for part in b.parts {
        need(part_kind(part)? == "command", "import_invalid")?;
    }
    let family = family.ok_or("genesis_required")?;
    let Target::Family { root, home } = b.target else { unreachable!() };
    need(root == family.root, "import_target")?;
    need(home.unwrap_or(root) != source, "import_own")?;
    need(b.time >= family.created, "import_before_genesis")?;
    Ok((b, payload, signature))
}

/// Parse and check one fact's payload; its signatures (an import's and the imported fact's) are
/// left to `verify_signatures`.
fn parse_fact<'a>(f: &'a PageFact, source: &str, label: &str, family: Option<&Family>) -> Result<(Fact, Vec<SignatureCheck<'a>>)> {
    need(f.payload.len() <= MAX_PAYLOAD_BYTES, "payload_limit")?;
    let c = decode_canonical(&f.payload)?;
    let b = body(&c, false)?;
    admit(&b.target, source, family)?;
    need(b.label == label, "label_mismatch")?;
    // `computeFactId`: SHA-256 of the signed payload and the signature
    let id = sha256_hex(&[&f.payload, &f.signature]);
    let (domain, payload, signature) = fact_signature(&f.payload, &f.signature)?;
    let mut checks = vec![SignatureCheck { key: b.key.to_vec(), domain, payload, signature }];
    let import = b.parts.iter().map(part_kind).collect::<Result<Vec<_>>>()?.into_iter().any(|k| k == "import");
    let fact = if import {
        let (inner, payload, signature) = imported(&b, &b.parts[0], source, family)?;
        let fact = Fact {
            id,
            author: sha256_hex(&[inner.key]),
            time: b.time,
            command_id: inner.command_id.clone(),
            commands: commands(inner.parts)?,
            family: false,
            import: Some(Import { id: sha256_hex(&[&payload, signature]), importer: sha256_hex(&[b.key]), time: inner.time }),
        };
        // An import vouches for no one: the imported fact holds by its own author's signature
        let (domain, message, root_signature) = fact_signature(&payload, signature)?;
        checks.push(SignatureCheck { key: inner.key.to_vec(), domain, payload: Cow::Owned(message.into_owned()), signature: Cow::Owned(root_signature.into_owned()) });
        fact
    } else {
        Fact {
            id,
            author: sha256_hex(&[b.key]),
            time: b.time,
            command_id: b.command_id.clone(),
            commands: commands(b.parts)?,
            family: matches!(b.target, Target::Family { .. }),
            import: None,
        }
    };
    Ok((fact, checks))
}

fn authored(facts: &mut [Fact]) {
    facts.sort_by(|a, b| a.time.cmp(&b.time).then(a.id.cmp(&b.id)));
}

fn batch(b: &PageBatch, source: &str, label: &str, family: Option<&Family>, authenticate: bool, limits: Limits) -> Result<(PageAuthentication, Vec<Fact>)> {
    need(b.salt.len() == 32 && b.facts.len() <= limits.facts, "batch_limit")?;
    caps_of(&b.caps)?;
    let (mut facts, checks): (Vec<_>, Vec<Vec<_>>) = b.facts.iter().map(|f| parse_fact(f, source, label, family)).collect::<Result<Vec<_>>>()?.into_iter().unzip();
    // A batch states at most as many signature checks as it may hold facts: an import is two. Facts
    // of one signed batch share their root's check: it is stated, and checked, once
    let mut stated = BTreeSet::new();
    let checks: Vec<SignatureCheck> = checks
        .into_iter()
        .flatten()
        .filter(|c| stated.insert((c.key.clone(), c.domain, c.payload.to_vec(), c.signature.to_vec())))
        .collect();
    need(checks.len() <= limits.facts, "batch_limit")?;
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
            signatures: signature_statement(&entries, &b.caps)?,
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
    for authors in [&program.authors, &program.importers].into_iter().flatten() {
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
    let family = family_of(&w.genesis, &w.source)?;
    let mut authentication = Vec::new();
    let mut facts = Vec::new();
    let mut coverage = BTreeSet::new();
    for b in &w.batches {
        let (a, mut items) = batch(b, &w.source, &w.label, family.as_ref(), authenticate, limits)?;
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
    // Facts by other authors stay in coverage and make no rows: an ineligible write changes nothing.
    // A family command applies once per log: taken as itself only in its home, which never imports
    // it (`import_own`), elsewhere by its first import (`DomainFoldState.imported`), in authored
    // order, whose importer may write it and whose author is eligible; any later import of it makes
    // no rows
    let listed = |list: Option<&Vec<String>>, key: &String| list.map_or(true, |a| a.binary_search(key).is_ok());
    let importers = program.importers.as_ref().or(program.authors.as_ref());
    let mut imported = BTreeSet::new();
    let mut eligible: Vec<&Fact> = Vec::new();
    for f in &facts {
        if !listed(program.authors.as_ref(), &f.author) {
            continue;
        }
        match &f.import {
            Some(i) => {
                if !listed(importers, &i.importer) || !imported.insert(&i.id) {
                    continue;
                }
            }
            None => {
                if f.family && imported.contains(&f.id) {
                    continue;
                }
            }
        }
        eligible.push(f);
    }
    let mut state = Value::Null;
    let rows: Vec<Value> = match &program.profile {
        PageProfile::SignedUpdates => eligible
            .iter()
            .flat_map(|f| {
                f.commands.iter().enumerate().map(move |(i, (topic, command, input))| {
                    let mut row = json!({"id": f.id, "author": f.author, "time": f.time, "commandId": f.command_id, "part": i,
                        "topic": topic, "command": command, "input": input});
                    // An import's row names the command it carries and who imported it
                    if let Some(m) = &f.import {
                        row["imported"] = json!({"id": m.id, "importer": m.importer, "time": m.time});
                    }
                    row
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
    let family = family_of(&w.genesis, &w.source)?;
    journal(&batch(&w.batches[0], &w.source, &w.label, family.as_ref(), true, PROOF)?.0, PROOF)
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
    /// The rules moved from the v2 core keep its bytes: the vectors are computed independently
    /// (SHA-256 of `u32be len ‖ domain ‖ 0 ‖ bytes`; the snapshot over compact sorted-key JSON).
    #[test]
    fn shared_rules_keep_the_v2_bytes() {
        assert_eq!(hash("chronolog/test", b"abc"), "ce645f5ce78c55e20cd51c5d5f2c0e91f5e45ac0cedb8128e100a65c2485bc4e");
        let state = json!({"b": 1, "a": [true, null, "x"]});
        let coverage = vec!["c1".to_string(), "c2".to_string()];
        assert_eq!(snapshot_commitment(&"ab".repeat(32), &coverage, &state, &[7; 32]).unwrap(), "97cc77c19be33a22c8bc751b4258233f34f63abbcb32dbd1bca0c127529e83ff");
        assert_eq!(snapshot_commitment("x", &coverage, &state, &[7; 31]).unwrap_err(), "snapshot_salt_length");
        let text = r#"{"op":"and","args":[{"op":"eq","left":{"op":"field","path":["topic"]},"right":{"op":"literal","value":"ballots"}},{"op":"not","arg":{"op":"exists","path":["x"]}}]}"#;
        let e: Expr = serde_json::from_str(text).unwrap();
        assert_eq!(serde_json::to_string(&e).unwrap(), text);
        assert!(serde_json::from_str::<Expr>(r#"{"op":"field","path":[],"extra":1}"#).is_err());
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
    fn signatures_are_committed_in_the_circuits_canonical_chunks() {
        let auth = |w: &PageWitness| serde_json::from_slice::<PageAuthentication>(&replay(w).unwrap()).unwrap().signatures;
        let w = fixture("auth");
        let n = w.batches[0].facts.len() as u32;
        assert_eq!(w.batches[0].caps, "zk");
        let zk = auth(&w);
        assert_eq!((zk.caps.as_str(), zk.count), ("zk", n));
        assert_eq!(zk.chunks.iter().map(|c| c.len).sum::<u32>(), n);
        assert_eq!(zk.chunks.len(), zk.digests.len());
        // Recomputed from the entries: sorted by key, cut by the plan, one digest per chunk
        let keys: Vec<Vec<u8>> = w.batches[0].facts.iter().map(|f| parse_fact(f, &w.source, &w.label, None).unwrap().1[0].key.clone()).collect();
        let checks: Vec<SignatureCheck> = w.batches[0].facts.iter().flat_map(|f| parse_fact(f, &w.source, &w.label, None).unwrap().1).collect();
        let mut entries = signature_entries(&checks).unwrap();
        entries.sort();
        let trs: Vec<[u8; 64]> = entries.iter().map(|e| e[..64].try_into().unwrap()).collect();
        let plan = chunk_plan(&trs, Caps::ZK);
        assert_eq!(zk.digests, plan.iter().map(|c| hex::encode(mldsa65::chunk_digest(&entries[c.start..c.start + c.len]))).collect::<Vec<_>>());
        // The fixture's ballots are one voter's: one single-key chunk
        assert!(keys.iter().all(|k| k == &keys[0]));
        assert_eq!(zk.chunks, vec![SignatureChunk { len: n, single_key: n > 1 }]);
        // Witness order does not change the statement
        let mut swapped = w.clone();
        swapped.batches[0].facts.reverse();
        assert_eq!(auth(&swapped).digests, zk.digests);
        let mut public = w.clone();
        public.batches[0].caps = "public".into();
        assert_eq!(auth(&public).caps, "public");
        let mut bad = w.clone();
        bad.batches[0].caps = "big".into();
        assert_eq!(replay(&bad).unwrap_err(), "signature_caps");
    }
    #[test]
    fn distinct_authors_pack_into_all_distinct_chunks_of_the_cap() {
        // Entries under four keys, one check each: zk packs three, then one
        let entries: Vec<StatementEntry> = (0u8..4).map(|k| { let mut e = [0u8; 192]; e[..64].fill(4 - k); e[64] = k; e }).collect();
        let s = signature_statement(&entries, "zk").unwrap();
        assert_eq!(s.chunks, vec![SignatureChunk { len: 3, single_key: false }, SignatureChunk { len: 1, single_key: false }]);
        let mut sorted = entries.clone();
        sorted.sort();
        assert_eq!(s.digests[0], hex::encode(mldsa65::chunk_digest(&sorted[..3])));
        assert_eq!(signature_statement(&entries, "public").unwrap().chunks, vec![SignatureChunk { len: 4, single_key: false }]);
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
        // A witness with its source's genesis fails the genesis hash first; without one, the facts' target
        let mut w = fixture("auth");
        w.source = "00".repeat(32);
        assert_eq!(replay(&w).unwrap_err(), if w.genesis.is_empty() { "source_mismatch" } else { "genesis_mismatch" });
        w.genesis.clear();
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
    /// Imports as the TypeScript reference states them (`packages/verify/src/page-sequence-reference.ts`,
    /// written by `page-sequence-differential.test.ts`): signed facts, programs and outcomes.
    #[derive(Deserialize)]
    struct Vectors {
        #[serde(rename = "genesisNodes")]
        genesis_nodes: Vec<GenesisNode>,
        facts: BTreeMap<String, HexFact>,
        cases: Vec<Vector>,
    }
    #[derive(Deserialize)]
    struct GenesisNode {
        source: String,
        genesis: String,
    }
    #[derive(Deserialize)]
    struct HexFact {
        payload: String,
        signature: String,
    }
    #[derive(Deserialize)]
    struct Vector {
        name: String,
        source: String,
        label: String,
        program: Value,
        genesis: String,
        facts: Vec<String>,
        expected: Value,
    }
    fn vectors() -> Vectors {
        serde_json::from_str(include_str!("../tests/fixtures/page-imports.json")).unwrap()
    }
    fn vector<'a>(v: &'a Vectors, name: &str) -> &'a Vector {
        v.cases.iter().find(|c| c.name == name).unwrap()
    }
    fn witness_of(v: &Vectors, c: &Vector, mode: &str) -> PageWitness {
        let facts = c.facts.iter().map(|id| PageFact { payload: hex::decode(&v.facts[id].payload).unwrap(), signature: hex::decode(&v.facts[id].signature).unwrap() }).collect();
        PageWitness {
            mode: mode.into(),
            source: c.source.clone(),
            label: c.label.clone(),
            batches: vec![PageBatch { salt: vec![0; 32], caps: "zk".into(), facts }],
            program: if mode == "authenticate" { String::new() } else { c.program.to_string() },
            snapshot_salt: vec![],
            genesis: hex::decode(&c.genesis).unwrap(),
        }
    }
    fn statement(w: &PageWitness) -> Value {
        match replay_projection(w) {
            Ok(j) => {
                let p: PageProjection = serde_json::from_slice(&j).unwrap();
                json!({"coverage": p.coverage, "output": p.output})
            }
            Err(code) => json!({ "refused": code }),
        }
    }
    #[test]
    fn imported_commands_fold_as_the_reference_states() {
        let v = vectors();
        assert_eq!(v.cases.len(), 26);
        for c in &v.cases {
            let w = witness_of(&v, c, "replay");
            assert_eq!(statement(&w), c.expected, "{}", c.name);
            // The projection guest states the same journal (it leaves signatures to authentication)
            if c.expected.get("refused").is_none() {
                assert_eq!(projection(&witness_of(&v, c, "project")).unwrap(), replay_projection(&w).unwrap(), "{}", c.name);
            }
        }
        // A real page's genesis node reads as a family root
        for n in &v.genesis_nodes {
            let f = family_of(&hex::decode(&n.genesis).unwrap(), &n.source).unwrap().unwrap();
            assert_eq!(f.root, n.source);
        }
    }
    #[test]
    fn a_command_held_as_itself_is_never_imported_again() {
        let v = vectors();
        // A hand-signed import of a family command the source took as itself: the root's and a copy's
        for name in ["held as itself, then imported", "held as itself, then imported, copy"] {
            let c = vector(&v, name);
            let w = witness_of(&v, c, "replay");
            assert_eq!(statement(&w), json!({"refused": "import_own"}), "{name}");
            // The command alone is the source's own, stated as itself
            let mut alone = w.clone();
            alone.batches[0].facts.truncate(1);
            let p: PageProjection = serde_json::from_slice(&replay_projection(&alone).unwrap()).unwrap();
            assert_eq!(p.output, json!({"own": 1}), "{name}");
        }
    }
    #[test]
    fn an_import_is_two_signature_checks() {
        let v = vectors();
        let c = vector(&v, "merged back");
        let a: PageAuthentication = serde_json::from_slice(&authenticate(&witness_of(&v, c, "authenticate")).unwrap()).unwrap();
        assert_eq!((a.coverage.len(), a.signatures.count), (2, 3));
        // The authentication guest checks the imported command's signature too
        let forged = vector(&v, "forged command");
        assert_eq!(authenticate(&witness_of(&v, forged, "authenticate")).unwrap_err(), "invalid_signature");
        let p: PageProjection = serde_json::from_slice(&projection(&witness_of(&v, c, "project")).unwrap()).unwrap();
        assert_eq!(p.authentication, vec![a]);
    }
    #[test]
    fn a_signed_batch_is_one_signature_check_and_each_fact_holds_alone() {
        let v = vectors();
        let c = vector(&v, "batch-signed");
        let w = witness_of(&v, c, "authenticate");
        // Author 0's three facts share one root signature; author 1's lone fact is signed plainly
        let a: PageAuthentication = serde_json::from_slice(&authenticate(&w).unwrap()).unwrap();
        assert_eq!((a.coverage.len(), a.signatures.count), (4, 2));
        // Each fact of the batch verifies alone, under its own id
        for f in &w.batches[0].facts[..3] {
            assert!(f.signature.len() > SIGNATURE_BYTES);
            let mut alone = w.clone();
            alone.batches[0].facts = vec![f.clone()];
            let a: PageAuthentication = serde_json::from_slice(&authenticate(&alone).unwrap()).unwrap();
            assert_eq!((a.coverage, a.signatures.count), (vec![sha256_hex(&[&f.payload, &f.signature])], 1));
        }
        // Imported commands of one batch: one check for the root, one per import
        let imported = vector(&v, "batch-signed, imported");
        let a: PageAuthentication = serde_json::from_slice(&authenticate(&witness_of(&v, imported, "authenticate")).unwrap()).unwrap();
        assert_eq!((a.coverage.len(), a.signatures.count), (2, 3));
        // Another fact's payload under a fact's proof, a proof's index, count or path changed, a
        // proof in other bytes: refused
        let f = &w.batches[0].facts[0];
        let Cbor::Array(proof) = decode_canonical(&f.signature).unwrap() else { panic!() };
        let refused = |signature: Vec<u8>, payload: &[u8]| {
            let mut x = w.clone();
            x.batches[0].facts = vec![PageFact { payload: payload.to_vec(), signature }];
            authenticate(&x).unwrap_err()
        };
        assert_eq!(refused(f.signature.clone(), &w.batches[0].facts[1].payload), "invalid_signature");
        let with = |i: usize, value: Cbor| {
            let mut p = proof.clone();
            p[i] = value;
            serde_cbor::to_vec(&Cbor::Array(p)).unwrap()
        };
        assert_eq!(refused(with(2, Cbor::Integer(1)), &f.payload), "invalid_signature");
        assert_eq!(refused(with(1, Cbor::Integer(4)), &f.payload), "invalid_signature");
        assert_eq!(refused(with(1, Cbor::Integer(1)), &f.payload), "batch_proof_invalid");
        assert_eq!(refused(with(3, Cbor::Array(vec![])), &f.payload), "batch_proof_invalid");
        assert_eq!(refused(with(0, Cbor::Integer(2)), &f.payload), "signature_length");
        let mut loose = f.signature.clone();
        loose.splice(2..3, [0x18, loose[2]]);
        assert_eq!(refused(loose, &f.payload), "signature_length");
    }
    #[test]
    fn the_genesis_node_must_be_the_sources() {
        let v = vectors();
        let c = vector(&v, "merged back");
        let mut w = witness_of(&v, c, "replay");
        assert_eq!(statement(&w), c.expected);
        w.genesis = hex::decode(&vector(&v, "copy").genesis).unwrap();
        assert_eq!(statement(&w), json!({"refused": "genesis_mismatch"}));
        // Another body under this log's id
        let Cbor::Map(mut m) = decode_canonical(&hex::decode(&c.genesis).unwrap()).unwrap() else { panic!() };
        m.insert(Cbor::Text("createdAtMs".into()), Cbor::Integer(0));
        w.genesis = serde_cbor::to_vec(&Cbor::Map(m)).unwrap();
        assert_eq!(statement(&w), json!({"refused": "genesis_mismatch"}));
        w.genesis = vec![];
        assert_eq!(statement(&w), json!({"refused": "genesis_required"}));
    }
    #[test]
    fn importers_default_to_authors() {
        let v = vectors();
        let c = vector(&v, "merged back");
        let w = witness_of(&v, c, "replay");
        let facts: Vec<Fact> = w.batches[0].facts.iter().map(|f| parse_fact(f, &w.source, &w.label, family_of(&w.genesis, &w.source).unwrap().as_ref()).unwrap().0).collect();
        let (own, import) = (&facts[0], facts.iter().find_map(|f| f.import.as_ref().map(|i| (f, i))).unwrap());
        assert_eq!(import.1.importer, own.author);
        let run = |authors: Vec<&String>, importers: Option<Vec<&String>>| {
            let mut w = w.clone();
            change_program(&mut w, |p| {
                let sorted = |mut l: Vec<&String>| { l.sort(); l.dedup(); l.into_iter().cloned().collect::<Vec<_>>() };
                p.authors = Some(sorted(authors));
                p.importers = importers.map(sorted);
            });
            result(&{ let mut w = w; w.mode = "project".into(); w }).output
        };
        // The imported command's author and its importer both listed: it counts
        assert_eq!(run(vec![&own.author, &import.0.author], None), json!({"yes": 1, "no": 1}));
        // Its importer not taken: the command makes no row, its author's own writes still do
        assert_eq!(run(vec![&import.0.author], None), json!({}));
        assert_eq!(run(vec![&own.author, &import.0.author], Some(vec![&import.0.author])), json!({"yes": 1}));
        assert_eq!(run(vec![&import.0.author], Some(vec![&own.author])), json!({"no": 1}));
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
