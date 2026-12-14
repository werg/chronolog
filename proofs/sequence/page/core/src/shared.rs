//! The CBOR, expression, hash and snapshot rules page guests share with the page replay: what the
//! v2 sequence core defined (`hash`, `snapshot_commitment`, `Expr` and the CBOR helpers), moved
//! here byte for byte so the page core stands alone. The vectors in `lib.rs`
//! (`shared_rules_keep_the_v2_bytes`) pin the outputs the v2 core produced.
use serde::{Deserialize, Serialize};
use serde_cbor::Value as Cbor;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

pub type Result<T> = std::result::Result<T, String>;
const MAX_BYTES: usize = 131072;
pub const MAX_SAFE: i64 = 9007199254740991;
fn text(v: &Cbor) -> Result<&str> {
    if let Cbor::Text(s) = v {
        Ok(s)
    } else {
        Err("text_required".into())
    }
}
fn need(ok: bool, code: &str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(code.into())
    }
}
pub fn decode(b: &[u8]) -> Result<Cbor> {
    need(b.len() <= MAX_BYTES, "cbor_limit")?;
    let v: Cbor = serde_cbor::from_slice(b).map_err(|_| "invalid_cbor")?;
    need(
        serde_cbor::to_vec(&v).map_err(|_| "invalid_cbor")? == b,
        "noncanonical_cbor",
    )?;
    Ok(v)
}
pub fn scalar(v: &Value) -> bool {
    v.is_null()
        || v.is_boolean()
        || v.as_i64()
            .is_some_and(|n| (-MAX_SAFE..=MAX_SAFE).contains(&n))
        || v.as_str()
            .is_some_and(|s| s.len() <= 8192 && s.bytes().all(|c| (32..=126).contains(&c)))
}
pub fn name(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 64
        && s.bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'_' || c == b'-')
}
pub fn json_value(v: &Cbor, depth: usize, budget: &mut usize) -> Result<Value> {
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
pub fn validate_expr(e: &Expr, depth: usize, budget: &mut usize) -> Result<()> {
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
pub fn lookup<'a>(row: &'a Value, path: &[String]) -> Option<&'a Value> {
    let mut r = row;
    for k in path {
        r = r.as_object()?.get(k)?;
    }
    Some(r)
}
pub fn integer(v: Value) -> Result<i64> {
    v.as_i64()
        .filter(|n| (-MAX_SAFE..=MAX_SAFE).contains(n))
        .ok_or("integer_required".into())
}
pub fn boolean(v: Value) -> Result<bool> {
    v.as_bool().ok_or("boolean_required".into())
}
pub fn safe(n: Option<i64>) -> Result<Value> {
    Ok(json!(n
        .filter(|n| (-MAX_SAFE..=MAX_SAFE).contains(n))
        .ok_or("integer_overflow")?))
}
pub fn eval(e: &Expr, row: &Value, budget: &mut usize) -> Result<Value> {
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
pub fn hash(domain: &str, b: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    h.update([0]);
    h.update(b);
    hex::encode(h.finalize())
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
