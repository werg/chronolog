//! Sequence-first ZK statements. Authentication and computation have separate reusable receipts.
//! No state supplied by a prover is ever a starting point for materialization.
use ml_dsa::{EncodedVerifyingKey, MlDsa65, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use serde_cbor::Value as Cbor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub mod native_authority;

pub type Result<T> = std::result::Result<T, String>;
pub const MAX_OPS: usize = 256;
pub const MAX_BATCHES: usize = 16;
const MAX_BYTES: usize = 131072;
const MAX_SAFE: i64 = 9007199254740991;
const TEMPLATE: &[u8] = include_bytes!("../../fixtures/template-genesis.cbor");

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SignedOperation {
    #[serde(with = "serde_bytes")]
    pub core: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub signature: Vec<u8>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Batch {
    #[serde(with = "serde_bytes")]
    pub salt: Vec<u8>,
    pub operations: Vec<SignedOperation>,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Witness {
    pub mode: String,
    #[serde(with = "serde_bytes")]
    pub genesis: Vec<u8>,
    pub batches: Vec<Batch>,
    /// JSON program is a string so the zkVM wire deserializer has no untyped values.
    pub program: String,
    #[serde(with = "serde_bytes")]
    pub snapshot_salt: Vec<u8>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Authentication {
    pub format: String,
    pub source: String,
    pub commitment: String,
    pub coverage: Vec<String>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Projection {
    pub format: String,
    pub source: String,
    pub authentication: Vec<Authentication>,
    pub coverage: Vec<String>,
    pub program: Program,
    pub output: Value,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Program {
    pub profile: Profile,
    pub filter: Expr,
    pub output: Output,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub result: Option<Expr>,
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Profile {
    #[serde(rename = "authority")]
    Authority { query: native_authority::Query },
    /// Authentic authored updates, NOT claims of acceptance by the source reducers.
    #[serde(rename = "signed-updates")]
    SignedUpdates,
    #[serde(rename = "records")]
    Records,

}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "op", deny_unknown_fields)]
pub enum Expr {
    #[serde(rename = "literal")]
    Literal { value: Value },
    #[serde(rename = "field")]
    Field { path: Vec<String> },
    #[serde(rename = "eq")]
    Eq { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "lt")]
    Lt { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "le")]
    Le { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "add")]
    Add { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "sub")]
    Sub { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "mul")]
    Mul { left: Box<Expr>, right: Box<Expr> },
    #[serde(rename = "and")]
    And { args: Vec<Expr> },
    #[serde(rename = "or")]
    Or { args: Vec<Expr> },
    #[serde(rename = "not")]
    Not { arg: Box<Expr> },
    #[serde(rename = "contains")]
    Contains { text: Box<Expr>, part: Box<Expr> },
    #[serde(rename = "exists")]
    Exists { path: Vec<String> },
}
#[derive(Clone, Debug, Deserialize, Serialize, PartialEq)]
#[serde(tag = "kind", deny_unknown_fields)]
pub enum Output {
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
    /// Salted commitment to ALL materialized records, not a filtered subset.
    #[serde(rename = "snapshot")]
    Snapshot,
}
#[derive(Clone)]
struct Op {
    id: String,
    author: String,
    time: i64,
    handle: String,
    updates: Vec<(String, Value)>,
    #[cfg(feature = "external-preimages")]
    core: Vec<u8>,
}
fn need(ok: bool, code: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
fn map(v: &Cbor) -> Result<&BTreeMap<Cbor, Cbor>> {
    if let Cbor::Map(m) = v {
        Ok(m)
    } else {
        Err("map_required".into())
    }
}
fn at(v: &Cbor, key: i128) -> Result<&Cbor> {
    map(v)?
        .get(&Cbor::Integer(key))
        .ok_or("missing_field".into())
}
fn field<'a>(v: &'a Cbor, key: &str) -> Result<&'a Cbor> {
    map(v)?
        .get(&Cbor::Text(key.into()))
        .ok_or("missing_field".into())
}
fn bytes(v: &Cbor) -> Result<&[u8]> {
    if let Cbor::Bytes(b) = v {
        Ok(b)
    } else {
        Err("bytes_required".into())
    }
}
fn text(v: &Cbor) -> Result<&str> {
    if let Cbor::Text(s) = v {
        Ok(s)
    } else {
        Err("text_required".into())
    }
}
fn array(v: &Cbor) -> Result<&Vec<Cbor>> {
    if let Cbor::Array(a) = v {
        Ok(a)
    } else {
        Err("array_required".into())
    }
}
fn num(v: &Cbor) -> Result<i128> {
    if let Cbor::Integer(n) = v {
        Ok(*n)
    } else {
        Err("integer_required".into())
    }
}
fn decode(b: &[u8]) -> Result<Cbor> {
    need(b.len() <= MAX_BYTES, "cbor_limit")?;
    let v: Cbor = serde_cbor::from_slice(b).map_err(|_| "invalid_cbor")?;
    need(
        serde_cbor::to_vec(&v).map_err(|_| "invalid_cbor")? == b,
        "noncanonical_cbor",
    )?;
    Ok(v)
}
pub fn hash(domain: &str, b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    h.update([0]);
    h.update(b);
    hex::encode(h.finalize())
}
fn key(s: &str, len: usize) -> bool {
    s.len() == len * 2
        && s.bytes()
            .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
}
fn scalar(v: &Value) -> bool {
    v.is_null()
        || v.is_boolean()
        || v.as_i64()
            .is_some_and(|n| (-MAX_SAFE..=MAX_SAFE).contains(&n))
        || v.as_str()
            .is_some_and(|s| s.len() <= 8192 && s.bytes().all(|c| (32..=126).contains(&c)))
}
fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
fn json_value(v: &Cbor, depth: usize, budget: &mut usize) -> Result<Value> {
    need(depth <= 16 && *budget > 0, "payload_limit")?;
    *budget -= 1;
    Ok(match v {
        Cbor::Null => Value::Null,
        Cbor::Bool(b) => json!(b),
        Cbor::Integer(n) => {
            need(
                (-MAX_SAFE as i128..=MAX_SAFE as i128).contains(n),
                "integer_range",
            )?;
            json!(*n as i64)
        }
        Cbor::Text(s) => {
            need(s.len() <= 8192, "string_limit")?;
            json!(s)
        }
        Cbor::Array(a) => Value::Array(
            a.iter()
                .map(|x| json_value(x, depth + 1, budget))
                .collect::<Result<_>>()?,
        ),
        Cbor::Map(m) => {
            let mut out = serde_json::Map::new();
            for (k, v) in m {
                out.insert(text(k)?.to_string(), json_value(v, depth + 1, budget)?);
            }
            Value::Object(out)
        }
        _ => return Err("unsupported_json_value".into()),
    })
}
fn parse_operation(s: &SignedOperation, source: &str, authenticate: bool) -> Result<Op> {
    let c = decode(&s.core)?;
    need(
        map(&c)?.len() == 8 && (0..8).all(|n| map(&c).unwrap().contains_key(&Cbor::Integer(n))),
        "unsupported_operation_fields",
    )?;
    need(
        num(at(&c, 0)?)? == 1 && num(at(&c, 6)?)? == 0,
        "unsupported_operation",
    )?;
    need(hex::encode(bytes(at(&c, 1)?)?) == source, "source_mismatch")?;
    let author = bytes(at(&c, 2)?)?;
    need(author.len() == 1952, "author_length")?;
    if authenticate {
        need(s.signature.len() == 3309, "signature_length")?;
        let public = VerifyingKey::<MlDsa65>::decode(
            &EncodedVerifyingKey::<MlDsa65>::try_from(author).map_err(|_| "author_length")?,
        );
        let sig = Signature::<MlDsa65>::try_from(s.signature.as_slice())
            .map_err(|_| "signature_encoding")?;
        let mut message = b"chronolog/op/v1\0".to_vec();
        message.extend(&s.core);
        need(
            public.verify_with_context(&message, b"chronolog/ML-DSA-65/v1", &sig),
            "invalid_signature",
        )?;
    } else {
        need(s.signature.is_empty(), "projection_must_omit_signatures")?;
    }
    let handle = text(at(&c, 3)?)?;
    need(
        !handle.is_empty()
            && handle.len() <= 256
            && handle.bytes().all(|c| (32..=126).contains(&c)),
        "handle_limit",
    )?;
    let time = num(at(&c, 4)?)?;
    need((0..=MAX_SAFE as i128).contains(&time), "timestamp_range")?;
    need(
        (16..=64).contains(&bytes(at(&c, 5)?)?.len()),
        "nonce_length",
    )?;
    let mut updates = Vec::new();
    let mut budget = 4096;
    for update in array(at(&c, 7)?)? {
        let u = array(update)?;
        need(u.len() == 2, "update_shape")?;
        let topic = text(&u[0])?;
        need(!topic.is_empty() && topic.len() <= 256, "topic_limit")?;
        updates.push((topic.into(), json_value(&u[1], 0, &mut budget)?));
    }
    need(!updates.is_empty() && updates.len() <= 16, "update_limit")?;
    Ok(Op {
        id: hash("chronolog/op/v1", &s.core),
        author: hex::encode(author),
        time: time as i64,
        handle: handle.into(),
        updates,
        #[cfg(feature = "external-preimages")]
        core: s.core.clone(),
    })
}
fn batch(b: &Batch, source: &str, authenticate: bool) -> Result<(Authentication, Vec<Op>)> {
    need(
        b.salt.len() == 32 && b.operations.len() <= MAX_OPS,
        "batch_limit",
    )?;
    let mut ops = b
        .operations
        .iter()
        .map(|s| parse_operation(s, source, authenticate))
        .collect::<Result<Vec<_>>>()?;
    ops.sort_by(|a, b| {
        a.time
            .cmp(&b.time)
            .then(a.author.cmp(&b.author))
            .then(a.id.cmp(&b.id))
    });
    let mut coverage = BTreeSet::new();
    for op in &ops {
        need(coverage.insert(op.id.clone()), "duplicate_operation")?;
    }
    let ordered: Vec<_> = ops.iter().map(|o| &o.id).collect();
    let commitment = hash(
        "chronolog/sequence-batch/v1",
        &serde_cbor::to_vec(&(source, &b.salt, ordered)).map_err(|_| "commitment_encoding")?,
    );
    Ok((
        Authentication {
            format: "chronolog-sequence-auth/v1".into(),
            source: source.into(),
            commitment,
            coverage: coverage.into_iter().collect(),
        },
        ops,
    ))
}
fn records(genesis: &[u8], ops: &[Op]) -> Result<Value> {
    let mut g = decode(genesis)?;
    need(
        map(field(at(&g, 2)?, "$admission")?)?.len() == 1,
        "unsupported_governance",
    )?;
    let writers = array(field(field(at(&g, 2)?, "$admission")?, "writers")?)?
        .iter()
        .map(|v| Ok(text(v)?.to_string()))
        .collect::<Result<Vec<_>>>()?;
    need(
        !writers.is_empty()
            && writers.len() <= 16
            && writers.iter().all(|w| key(w, 1952))
            && writers.windows(2).all(|p| p[0] < p[1]),
        "unsupported_governance",
    )?;
    need(bytes(at(&g, 4)?)?.len() == 16, "salt_length")?;
    if let Cbor::Map(m) = &mut g {
        m.insert(Cbor::Integer(4), Cbor::Bytes(vec![0; 16]));
        if let Some(Cbor::Map(topics)) = m.get_mut(&Cbor::Integer(2)) {
            topics.insert(
                Cbor::Text("$admission".into()),
                Cbor::Map(BTreeMap::from([(
                    Cbor::Text("writers".into()),
                    Cbor::Array(vec![Cbor::Text("00".repeat(1952))]),
                )])),
            );
        }
    }
    need(g == decode(TEMPLATE)?, "unsupported_records_genesis")?;
    let mut state = serde_json::Map::new();
    let mut handles = BTreeSet::new();
    for op in ops {
        need(
            writers.binary_search(&op.author).is_ok(),
            "contributor_ineligible",
        )?;
        need(
            op.updates.len() == 1 && op.updates[0].0 == "records",
            "unsupported_records_update",
        )?;
        // Rejected payloads still consume their idempotency handle and remain in coverage.
        if !handles.insert((&op.author, &op.handle)) {
            continue;
        }
        let p = &op.updates[0].1;
        let Some(p) = p.as_object() else { continue };
        let Some(k) = p.get("key").and_then(Value::as_str).filter(|s| name(s)) else {
            continue;
        };
        match p.get("action").and_then(Value::as_str) {
            Some("remove") if p.len() == 2 => {
                state.remove(k);
            }
            Some("put") if p.len() == 3 => {
                let Some(v) = p.get("value").and_then(Value::as_object) else {
                    continue;
                };
                if v.len() > 16
                    || v.iter().any(|(k, v)| {
                        !name(k) || !scalar(v) || v.as_str().is_some_and(|s| s.len() > 128)
                    })
                    || (!state.contains_key(k) && state.len() >= 256)
                {
                    continue;
                }
                state.insert(k.into(), Value::Object(v.clone()));
            }
            _ => {}
        }
    }
    Ok(Value::Object(state))
}
fn validate_expr(e: &Expr, depth: usize, budget: &mut usize) -> Result<()> {
    need(depth <= 16 && *budget > 0, "program_limit")?;
    *budget -= 1;
    let path = |p: &Vec<String>| {
        need(
            p.len() <= 16 && p.iter().all(|s| s.len() <= 256),
            "path_limit",
        )
    };
    match e {
        Expr::Literal { value } => need(scalar(value), "literal_type"),
        Expr::Field { path: p } | Expr::Exists { path: p } => path(p),
        Expr::And { args } | Expr::Or { args } => {
            need(args.len() <= 32, "operand_limit")?;
            for a in args {
                validate_expr(a, depth + 1, budget)?;
            }
            Ok(())
        }
        Expr::Not { arg } => validate_expr(arg, depth + 1, budget),
        Expr::Eq { left, right }
        | Expr::Lt { left, right }
        | Expr::Le { left, right }
        | Expr::Add { left, right }
        | Expr::Sub { left, right }
        | Expr::Mul { left, right }
        | Expr::Contains {
            text: left,
            part: right,
        } => {
            validate_expr(left, depth + 1, budget)?;
            validate_expr(right, depth + 1, budget)
        }
    }
}
fn lookup<'a>(row: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut r = row;
    for k in path {
        r = r.as_object()?.get(k)?;
    }
    Some(r)
}
fn integer(v: Value) -> Result<i64> {
    v.as_i64()
        .filter(|n| (-MAX_SAFE..=MAX_SAFE).contains(n))
        .ok_or("integer_required".into())
}
fn boolean(v: Value) -> Result<bool> {
    v.as_bool().ok_or("boolean_required".into())
}
fn safe(n: Option<i64>) -> Result<Value> {
    Ok(json!(n
        .filter(|n| (-MAX_SAFE..=MAX_SAFE).contains(n))
        .ok_or("integer_overflow")?))
}
fn eval(e: &Expr, row: &Value, budget: &mut usize) -> Result<Value> {
    need(*budget > 0, "query_work_limit")?;
    *budget -= 1;
    Ok(match e {
        Expr::Literal { value } => value.clone(),
        Expr::Field { path } => lookup(row, path).cloned().ok_or("field_missing")?,
        Expr::Exists { path } => json!(lookup(row, path).is_some()),
        Expr::Eq { left, right } => {
            let a = eval(left, row, budget)?;
            let b = eval(right, row, budget)?;
            need(scalar(&a) && scalar(&b), "scalar_required")?;
            json!(a == b)
        }
        Expr::Lt { left, right } => {
            json!(integer(eval(left, row, budget)?)? < integer(eval(right, row, budget)?)?)
        }
        Expr::Le { left, right } => {
            json!(integer(eval(left, row, budget)?)? <= integer(eval(right, row, budget)?)?)
        }
        Expr::Add { left, right } => safe(
            integer(eval(left, row, budget)?)?.checked_add(integer(eval(right, row, budget)?)?),
        )?,
        Expr::Sub { left, right } => safe(
            integer(eval(left, row, budget)?)?.checked_sub(integer(eval(right, row, budget)?)?),
        )?,
        Expr::Mul { left, right } => safe(
            integer(eval(left, row, budget)?)?.checked_mul(integer(eval(right, row, budget)?)?),
        )?,
        Expr::And { args } => {
            let mut b = true;
            for a in args {
                if !boolean(eval(a, row, budget)?)? {
                    b = false;
                    break;
                }
            }
            json!(b)
        }
        Expr::Or { args } => {
            let mut b = false;
            for a in args {
                if boolean(eval(a, row, budget)?)? {
                    b = true;
                    break;
                }
            }
            json!(b)
        }
        Expr::Not { arg } => json!(!boolean(eval(arg, row, budget)?)?),
        Expr::Contains { text, part } => {
            let a = eval(text, row, budget)?;
            let b = eval(part, row, budget)?;
            json!(a
                .as_str()
                .ok_or("text_required")?
                .contains(b.as_str().ok_or("text_required")?))
        }
    })
}
/// Public snapshot opening: canonical JSON uses lexicographic object keys and safe integers.
/// The snapshot is a records-topic projection, not a resumable TopicKernel execution checkpoint.
pub fn snapshot_commitment(
    source: &str,
    coverage: &[String],
    state: &Value,
    salt: &[u8],
) -> Result<String> {
    need(salt.len() == 32, "snapshot_salt_length")?;
    Ok(hash(
        "chronolog/sequence-snapshot/v1",
        &serde_json::to_vec(&(source, coverage, salt, state)).map_err(|_| "snapshot_encoding")?,
    ))
}
fn project(w: &Witness, source: &str) -> Result<Projection> {
    need(w.program.len() <= 16384, "program_bytes_limit")?;
    let program: Program = serde_json::from_str(&w.program).map_err(|_| "program_encoding")?;
    let mut nodes = 128;
    validate_expr(&program.filter, 0, &mut nodes)?;
    match &program.output {
        Output::Sum { value }
        | Output::Min { value }
        | Output::Max { value }
        | Output::Last { value } => validate_expr(value, 0, &mut nodes)?,
        _ => {}
    }
    if let Some(e) = &program.result {
        validate_expr(e, 0, &mut nodes)?;
    }
    let mut authentication = Vec::new();
    let mut ops = Vec::new();
    let mut coverage = BTreeSet::new();
    for b in &w.batches {
        let (a, mut items) = batch(b, source, false)?;
        for id in &a.coverage {
            need(coverage.insert(id.clone()), "overlapping_batches")?;
        }
        authentication.push(a);
        ops.append(&mut items);
    }
    need(ops.len() <= MAX_OPS, "operation_limit")?;
    authentication.sort_by(|a, b| a.commitment.cmp(&b.commitment));
    need(
        authentication
            .windows(2)
            .all(|p| p[0].commitment != p[1].commitment),
        "duplicate_batch",
    )?;
    ops.sort_by(|a, b| {
        a.time
            .cmp(&b.time)
            .then(a.author.cmp(&b.author))
            .then(a.id.cmp(&b.id))
    });
    let coverage: Vec<_> = coverage.into_iter().collect();
    let mut state = Value::Null;
    let rows:Vec<Value>=match &program.profile {
        Profile::Authority{query}=>{let (snapshot,value)=native_authority::project(&w.genesis,source,&ops,query)?;state=snapshot;vec![json!({"value":value})]},
        Profile::SignedUpdates=>ops.iter().flat_map(|o|o.updates.iter().enumerate().map(move |(i,(topic,input))|json!({"id":o.id,"author":o.author,"time":o.time,"handle":o.handle,"update":i,"topic":topic,"input":input}))).collect(),
        Profile::Records=>{state=records(&w.genesis,&ops)?;state.as_object().unwrap().iter().map(|(k,v)|json!({"key":k,"value":v})).collect()},

    };
    let mut selected = 0usize;
    let output = if matches!(program.output, Output::Snapshot) {
        need(
            program.result.is_none()
                && matches!(program.profile, Profile::Records | Profile::Authority{..})
                && program.filter == Expr::Literal { value: json!(true) },
            "snapshot_requires_complete_state",
        )?;
        json!({"commitment":snapshot_commitment(source,&coverage,&state,&w.snapshot_salt)?})
    } else {
        need(w.snapshot_salt.is_empty(), "unused_snapshot_salt")?;
        let mut budget = 1_000_000;
        let mut result = Value::Null;
        for row in &rows {
            if !boolean(eval(&program.filter, row, &mut budget)?)? {
                continue;
            }
            selected += 1;
            match &program.output {
                Output::Sum { value } => {
                    let n = integer(eval(value, row, &mut budget)?)?;
                    result = safe(result.as_i64().unwrap_or(0).checked_add(n))?;
                }
                Output::Min { value } | Output::Max { value } => {
                    let n = integer(eval(value, row, &mut budget)?)?;
                    let old = result.as_i64();
                    result = json!(match old {
                        None => n,
                        Some(old) =>
                            if matches!(program.output, Output::Min { .. }) {
                                old.min(n)
                            } else {
                                old.max(n)
                            },
                    });
                }
                Output::Last { value } => {
                    result = eval(value, row, &mut budget)?;
                    need(scalar(&result), "scalar_output_required")?;
                }
                _ => {}
            }
        }
        match &program.output {
            Output::Count => json!(selected),
            Output::Any => json!(selected > 0),
            Output::All => json!(selected == rows.len()),
            Output::Sum { .. } if selected == 0 => json!(0),
            _ => result,
        }
    };
    let output = if let Some(e) = &program.result {
        let v = eval(
            e,
            &json!({"value":output,"count":selected,"total":rows.len()}),
            &mut 128,
        )?;
        need(scalar(&v), "scalar_output_required")?;
        v
    } else {
        output
    };
    Ok(Projection {
        format: "chronolog-sequence-projection/v1".into(),
        source: source.into(),
        authentication,
        coverage,
        program,
        output,
    })
}
fn source(w: &Witness) -> Result<String> {
    need(
        !w.batches.is_empty() && w.batches.len() <= MAX_BATCHES,
        "batch_count",
    )?;
    let g = decode(&w.genesis)?;
    need(num(at(&g, 0)?)? == 1, "genesis_version")?;
    need(
        !map(&g)?.contains_key(&Cbor::Integer(5)),
        "branch_unsupported",
    )?;
    Ok(hash("chronolog/genesis/v1", &w.genesis))
}
fn journal<T: Serialize>(v: &T) -> Result<Vec<u8>> {
    let b = serde_json::to_vec(v).map_err(|_| "journal_encoding")?;
    need(b.len() <= 32768, "journal_limit")?;
    Ok(b)
}
/// Separate guest entrypoints keep signature verification out of the query image.
pub fn authenticate(w: &Witness) -> Result<Vec<u8>> {
    need(
        w.mode == "authenticate"
            && w.batches.len() == 1
            && w.program.is_empty()
            && w.snapshot_salt.is_empty(),
        "authentication_shape",
    )?;
    journal(&batch(&w.batches[0], &source(w)?, true)?.0)
}

/// Kept behind a separate guest feature so the private authentication image has
/// no external-representative code and query-profile changes cannot enter this API.
#[cfg(feature = "external-preimages")]
pub struct AuthenticationPreimage {
    pub id: String,
    pub author: String,
    pub core: Vec<u8>,
}
#[cfg(feature = "external-preimages")]
pub fn authentication_preimages(w: &Witness) -> Result<(Authentication, Vec<AuthenticationPreimage>)> {
    need(w.mode == "external" && w.batches.len() == 1 && w.program.is_empty() && w.snapshot_salt.is_empty(), "external_authentication_shape")?;
    let (authentication, operations) = batch(&w.batches[0], &source(w)?, false)?;
    Ok((authentication, operations.into_iter().map(|o| AuthenticationPreimage { id: o.id, author: o.author, core: o.core }).collect()))
}
pub fn projection(w: &Witness) -> Result<Vec<u8>> {
    need(w.mode == "project", "projection_shape")?;
    journal(&project(w, &source(w)?)?)
}
pub fn replay(w: &Witness) -> Result<Vec<u8>> {
    match w.mode.as_str() {
        "authenticate" => authenticate(w),
        "project" => projection(w),
        _ => Err("mode_unsupported".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn fixture(name: &str) -> Witness {
        serde_json::from_str(match name {
            "auth" => include_str!("../../fixtures/authenticate.json"),
            "snapshot" => include_str!("../../fixtures/snapshot.json"),
            _ => include_str!("../../fixtures/attribute.json"),
        })
        .unwrap()
    }
    fn result(w: &Witness) -> Projection {
        serde_json::from_slice(&replay(w).unwrap()).unwrap()
    }
    fn change_program(w: &mut Witness, mutate: impl FnOnce(&mut Program)) {
        let mut p: Program = serde_json::from_str(&w.program).unwrap();
        mutate(&mut p);
        w.program = serde_json::to_string(&p).unwrap();
    }
    #[test]
    fn actual_signed_authentication_and_attributes_bind_same_sequence() {
        let a: Authentication = serde_json::from_slice(&replay(&fixture("auth")).unwrap()).unwrap();
        let p = result(&fixture("attribute"));
        assert_eq!(p.output, json!(37));
        assert_eq!(p.authentication, vec![a]);
    }
    #[test]
    fn snapshot_is_replayed_from_empty_genesis_and_matches_independent_quickjs() {
        let w = fixture("snapshot");
        let p = result(&w);
        let state: Value =
            serde_json::from_str(include_str!("../../fixtures/expected-state.json")).unwrap();
        assert_eq!(
            p.output["commitment"],
            snapshot_commitment(&p.source, &p.coverage, &state, &w.snapshot_salt).unwrap()
        );
        assert_ne!(
            p.output["commitment"],
            snapshot_commitment(&p.source, &p.coverage, &json!({}), &w.snapshot_salt).unwrap()
        );
    }
    #[test]
    fn altered_signature_and_source_fail() {
        let mut w = fixture("auth");
        w.batches[0].operations[0].signature[0] ^= 1;
        assert!(replay(&w).is_err());
        let mut w = fixture("auth");
        w.genesis[20] ^= 1;
        assert!(replay(&w).is_err());
    }
    #[test]
    fn changed_salt_or_omission_changes_authentication_binding() {
        let w = fixture("attribute");
        let p = result(&w);
        let mut changed = w.clone();
        changed.batches[0].salt[0] ^= 1;
        assert_ne!(p.authentication, result(&changed).authentication);
        changed.batches[0].operations.clear();
        assert_ne!(p.coverage, result(&changed).coverage);
        assert_eq!(result(&changed).output, json!(0));
    }
    #[test]
    fn duplicate_operations_and_overlapping_batches_fail() {
        let mut w = fixture("attribute");
        w.batches.push(w.batches[0].clone());
        assert_eq!(replay(&w).unwrap_err(), "overlapping_batches");
        let mut w = fixture("auth");
        let duplicate = w.batches[0].operations[0].clone();
        w.batches[0].operations.push(duplicate);
        assert!(replay(&w).is_err());
    }
    #[test]
    fn unsupported_programs_and_nonboolean_filters_fail() {
        let mut w = fixture("attribute");
        w.program = r#"{"profile":{"kind":"anything"},"filter":{},"output":{}}"#.into();
        assert!(replay(&w).is_err());
        let mut w = fixture("attribute");
        change_program(&mut w, |p| p.filter = Expr::Literal { value: json!(37) });
        assert!(replay(&w).is_err());
        let mut w = fixture("attribute");
        change_program(&mut w, |p| p.filter = Expr::Literal { value: json!(1.5) });
        assert!(replay(&w).is_err());
    }
    #[test]
    fn overflow_and_missing_fields_are_errors_not_hidden_omissions() {
        let mut w = fixture("attribute");
        change_program(&mut w, |p| {
            p.output = Output::Sum {
                value: Expr::Add {
                    left: Box::new(Expr::Literal {
                        value: json!(MAX_SAFE),
                    }),
                    right: Box::new(Expr::Literal { value: json!(1) }),
                },
            }
        });
        assert_eq!(replay(&w).unwrap_err(), "integer_overflow");
        change_program(&mut w, |p| {
            p.filter = Expr::Field {
                path: vec!["absent".into()],
            }
        });
        assert_eq!(replay(&w).unwrap_err(), "field_missing");
    }
    #[test]
    fn snapshot_requires_all_records_and_the_records_profile() {
        let mut w = fixture("snapshot");
        change_program(&mut w, |p| {
            p.filter = Expr::Literal {
                value: json!(false),
            }
        });
        assert!(replay(&w).is_err());
        let mut w = fixture("snapshot");
        change_program(&mut w, |p| p.profile = Profile::SignedUpdates);
        assert!(replay(&w).is_err());
    }
    #[test]
    fn private_operation_and_genesis_shortcuts_fail() {
        let mut w = fixture("attribute");
        let mut core = decode(&w.batches[0].operations[0].core).unwrap();
        if let Cbor::Map(m) = &mut core {
            m.insert(Cbor::Integer(6), Cbor::Integer(1));
        }
        w.batches[0].operations[0].core = serde_cbor::to_vec(&core).unwrap();
        assert!(replay(&w).is_err());
        let mut w = fixture("attribute");
        let mut g = decode(&w.genesis).unwrap();
        if let Cbor::Map(m) = &mut g {
            m.insert(Cbor::Integer(5), Cbor::Null);
        }
        w.genesis = serde_cbor::to_vec(&g).unwrap();
        assert_eq!(replay(&w).unwrap_err(), "branch_unsupported");
    }
    #[test]
    fn resource_limits_reject_even_empty_collections() {
        let mut w = fixture("attribute");
        w.batches[0].operations.clear();
        change_program(&mut w, |p| {
            for _ in 0..20 {
                p.filter = Expr::Not {
                    arg: Box::new(p.filter.clone()),
                };
            }
        });
        assert!(replay(&w).is_err());
        let mut w = fixture("attribute");
        w.batches = vec![w.batches[0].clone(); 17];
        assert!(replay(&w).is_err());
    }
    #[test]
    fn signed_updates_do_not_claim_reducer_acceptance() {
        let mut w = fixture("attribute");
        change_program(&mut w, |p| {
            p.profile = Profile::SignedUpdates;
            p.output = Output::Count;
        });
        assert_eq!(result(&w).output, json!(1));
        assert_eq!(result(&w).program.profile, Profile::SignedUpdates);
    }
}
