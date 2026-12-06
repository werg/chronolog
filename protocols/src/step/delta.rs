//! Structural journal patches. Arrays retain their common prefix and suffix; only the replaced range is journaled;
//! unchanged blobs and transcript pages are never recopied into an append-only journal entry.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeMap;
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "camelCase", deny_unknown_fields)]
pub enum Change {
    Set {
        value: Value,
    },
    Splice {
        from: usize,
        remove: usize,
        values: Vec<Value>,
    },
}
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Delta {
    pub format: String,
    pub fields: BTreeMap<String, Change>,
}
pub fn between(before: &Value, after: &Value) -> Result<Delta, String> {
    let before = before.as_object().ok_or("journal object required")?;
    let after = after.as_object().ok_or("journal object required")?;
    if before.keys().ne(after.keys()) {
        return Err("journal schema changed within identity".into());
    }
    let mut fields = BTreeMap::new();
    for (key, next) in after {
        let old = &before[key];
        if old == next {
            continue;
        }
        let change = if let (Some(a), Some(b)) = (old.as_array(), next.as_array()) {
            let from = a.iter().zip(b).take_while(|(a, b)| a == b).count();
            let suffix = a[from..]
                .iter()
                .rev()
                .zip(b[from..].iter().rev())
                .take_while(|(a, b)| a == b)
                .count();
            Change::Splice {
                from,
                remove: a.len() - from - suffix,
                values: b[from..b.len() - suffix].to_vec(),
            }
        } else {
            Change::Set {
                value: next.clone(),
            }
        };
        fields.insert(key.clone(), change);
    }
    Ok(Delta {
        format: "chronolog-consensus-delta/v1".into(),
        fields,
    })
}
pub fn apply(before: &Value, delta: &Delta) -> Result<Value, String> {
    if delta.format != "chronolog-consensus-delta/v1" {
        return Err("journal delta format".into());
    }
    let mut next = before.as_object().ok_or("journal object required")?.clone();
    for (field, change) in &delta.fields {
        let old = next.get(field).ok_or("unknown journal field")?;
        let value = match change {
            Change::Set { value } => value.clone(),
            Change::Splice {
                from,
                remove,
                values,
            } => {
                let old = old.as_array().ok_or("journal splice type")?;
                if *from > old.len() || *remove > old.len() - *from {
                    return Err("journal splice gap".into());
                }
                let mut next = old[..*from].to_vec();
                next.extend(values.clone());
                next.extend_from_slice(&old[*from + *remove..]);
                json!(next)
            }
        };
        next.insert(field.clone(), value);
    }
    Ok(Value::Object(next))
}
