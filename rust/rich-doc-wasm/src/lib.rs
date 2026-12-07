//! Deterministic pure-WASM rich-document CRDT reducer package (§6.1, §12.1).
//! Supports LWW maps, RGA ordered rich text with inline marks, and PN counters,
//! with zero external imports, BTreeMap-only deterministic storage, and declared memory max.

use std::cell::RefCell;
use std::collections::BTreeMap;

thread_local! {
    static IN_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn doc_alloc_input(len: usize) -> *mut u8 {
    IN_BUF.with(|buf| {
        let mut b = buf.borrow_mut();
        b.clear();
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn doc_output_ptr() -> *const u8 {
    OUT_BUF.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn doc_output_len() -> usize {
    OUT_BUF.with(|buf| buf.borrow().len())
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Stamp {
    ts: i64,
    actor: String,
    op_id: String,
}

#[derive(Clone)]
struct RgaElem {
    id: String,
    after: String,
    stamp: Stamp,
    text: String,
    deleted: bool,
}

/// Apply newline-delimited CRDT ops deterministically (order-independent):
///   SET\t<ts>\t<actor>\t<opId>\t<key>\t<val>
///   INS\t<ts>\t<actor>\t<opId>\t<elemId>\t<afterId>\t<text>
///   DEL\t<elemId>
///   MARK\t<ts>\t<actor>\t<opId>\t<markId>\t<fromElem>\t<toElem>\t<kind>
///   CNT\t<actor>\t<opId>\t<key>\t<delta>
#[no_mangle]
pub extern "C" fn doc_reduce() -> i32 {
    let out = IN_BUF.with(|buf| {
        let b = buf.borrow();
        core::str::from_utf8(&b).ok().map(reduce_rich_doc)
    });
    match out {
        Some(res) => {
            OUT_BUF.with(|buf| *buf.borrow_mut() = res.into_bytes());
            0
        }
        None => -1,
    }
}

pub fn reduce_rich_doc(input: &str) -> String {
    let mut map_fields: BTreeMap<String, (Stamp, String)> = BTreeMap::new();
    let mut elements: BTreeMap<String, RgaElem> = BTreeMap::new();
    let mut tombstones: BTreeMap<String, bool> = BTreeMap::new();
    let mut marks: BTreeMap<String, (Stamp, String, String, String)> = BTreeMap::new();
    let mut counters: BTreeMap<String, BTreeMap<String, i64>> = BTreeMap::new();

    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let p: Vec<&str> = line.split('\t').collect();
        match p.first().copied() {
            Some("SET") if p.len() >= 6 => {
                let stamp = Stamp {
                    ts: p[1].parse().unwrap_or(0),
                    actor: p[2].to_string(),
                    op_id: p[3].to_string(),
                };
                let key = p[4].to_string();
                let val = p[5].to_string();
                match map_fields.get(&key) {
                    Some((cur, _)) if *cur >= stamp => {}
                    _ => {
                        map_fields.insert(key, (stamp, val));
                    }
                }
            }
            Some("INS") if p.len() >= 7 => {
                let stamp = Stamp {
                    ts: p[1].parse().unwrap_or(0),
                    actor: p[2].to_string(),
                    op_id: p[3].to_string(),
                };
                let id = p[4].to_string();
                elements.entry(id.clone()).or_insert(RgaElem {
                    id,
                    after: p[5].to_string(),
                    stamp,
                    text: p[6].to_string(),
                    deleted: false,
                });
            }
            Some("DEL") if p.len() >= 2 => {
                tombstones.insert(p[1].to_string(), true);
            }
            Some("MARK") if p.len() >= 8 => {
                let stamp = Stamp {
                    ts: p[1].parse().unwrap_or(0),
                    actor: p[2].to_string(),
                    op_id: p[3].to_string(),
                };
                let mark_id = p[4].to_string();
                match marks.get(&mark_id) {
                    Some((cur, _, _, _)) if *cur >= stamp => {}
                    _ => {
                        marks.insert(
                            mark_id,
                            (stamp, p[5].to_string(), p[6].to_string(), p[7].to_string()),
                        );
                    }
                }
            }
            Some("CNT") if p.len() >= 5 => {
                let key = p[3].to_string();
                let op_key = format!("{}:{}", p[1], p[2]);
                let delta: i64 = p[4].parse().unwrap_or(0);
                counters.entry(key).or_default().insert(op_key, delta);
            }
            _ => {}
        }
    }

    // Build deterministic RGA sequence (children sorted descending by Stamp so concurrent inserts converge!)
    let mut children: BTreeMap<String, Vec<RgaElem>> = BTreeMap::new();
    for (_, mut elem) in elements {
        if tombstones.contains_key(&elem.id) {
            elem.deleted = true;
        }
        children.entry(elem.after.clone()).or_default().push(elem);
    }
    for list in children.values_mut() {
        list.sort_by(|a, b| b.stamp.cmp(&a.stamp));
    }

    let mut text = String::new();
    let mut stack: Vec<String> = vec!["HEAD".to_string()];
    let mut visited: BTreeMap<String, bool> = BTreeMap::new();
    while let Some(parent) = stack.pop() {
        if let Some(kids) = children.get(&parent) {
            for kid in kids.iter().rev() {
                if visited.insert(kid.id.clone(), true).is_none() {
                    stack.push(kid.id.clone());
                }
            }
        }
        if parent != "HEAD" {
            // Find element text by searching children map
            for kids in children.values() {
                if let Some(e) = kids.iter().find(|k| k.id == parent) {
                    if !e.deleted {
                        text.push_str(&e.text);
                    }
                    break;
                }
            }
        }
    }

    let mut out = String::new();
    out.push_str("TEXT\t");
    out.push_str(&text);
    out.push('\n');
    for (k, (_, v)) in map_fields {
        out.push_str("MAP\t");
        out.push_str(&k);
        out.push('\t');
        out.push_str(&v);
        out.push('\n');
    }
    for (id, (_, f, t, kind)) in marks {
        out.push_str("MARK\t");
        out.push_str(&id);
        out.push('\t');
        out.push_str(&f);
        out.push('\t');
        out.push_str(&t);
        out.push('\t');
        out.push_str(&kind);
        out.push('\n');
    }
    for (k, ops) in counters {
        let sum: i64 = ops.values().sum();
        out.push_str("CNT\t");
        out.push_str(&k);
        out.push('\t');
        out.push_str(&sum.to_string());
        out.push('\n');
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn order_independent_rich_doc_convergence() {
        let ops_a = "\
INS\t10\talice\top1\te1\tHEAD\tHello 
INS\t20\tbob\top2\te2\te1\tWorld
SET\t10\talice\top3\ttitle\tDraft
SET\t25\tbob\top4\ttitle\tFinal
CNT\talice\top5\tlikes\t1
CNT\tbob\top6\tlikes\t2
";
        let ops_b = "\
CNT\tbob\top6\tlikes\t2
SET\t25\tbob\top4\ttitle\tFinal
INS\t20\tbob\top2\te2\te1\tWorld
SET\t10\talice\top3\ttitle\tDraft
INS\t10\talice\top1\te1\tHEAD\tHello 
CNT\talice\top5\tlikes\t1
";
        assert_eq!(reduce_rich_doc(ops_a), reduce_rich_doc(ops_b));
        assert!(reduce_rich_doc(ops_a).contains("TEXT\tHello World\n"));
        assert!(reduce_rich_doc(ops_a).contains("MAP\ttitle\tFinal\n"));
        assert!(reduce_rich_doc(ops_a).contains("CNT\tlikes\t3\n"));
    }
}
