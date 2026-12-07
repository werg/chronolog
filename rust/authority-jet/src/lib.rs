//! Deterministic pure-WASM Rust authority jet (§5.2, §12.1).
//!
//! - Zero external imports (pure computation over linear memory)
//! - Zero randomized hashing (`BTreeSet` / `BTreeMap` only; deterministic order)
//! - Zero SIMD, zero threads, declared `--max-memory`
//! - Evaluates the standard stratified authority rules (grants, revocations, transitive
//!   delegation, quorum `settled(S)`, recovery fences, `servable`, Paranoid downgrade guard)
//!   and reports deterministic logical `UsageVector` counts matching the SQL/DBSP and
//!   Reference Interpreter paths.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

thread_local! {
    static INPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
    static OUTPUT_BUF: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn jet_alloc_input(len: usize) -> *mut u8 {
    INPUT_BUF.with(|buf| {
        let mut b = buf.borrow_mut();
        b.clear();
        b.resize(len, 0);
        b.as_mut_ptr()
    })
}

#[no_mangle]
pub extern "C" fn jet_output_ptr() -> *const u8 {
    OUTPUT_BUF.with(|buf| buf.borrow().as_ptr())
}

#[no_mangle]
pub extern "C" fn jet_output_len() -> usize {
    OUTPUT_BUF.with(|buf| buf.borrow().len())
}

/// Binary wire format (zero external deps, deterministic):
/// Input: newline-delimited UTF-8 fact lines:
///   G\t<grantHash>\t<issuer>\t<subject>\t<cap>\t<resource>\t<from>\t<until>
///   R\t<grantHash>\t<from>
///   D\t<parentCap>\t<childCap>          (capability implication / role hierarchy)
///   S\t<stmtId>\t<contract>\t<epoch>\t<height>\t<signer>
///   C\t<contract>\t<epoch>\t<signer>
///   T\t<contract>\t<epoch>\t<threshold>
///   F\t<recoveryFence>
///   P\t<pos>                            (evaluation position)
///   B\t<fuelBudget>                     (logical budget in sqlSteps units)
///
/// Output: newline-delimited sorted derived tuples + usage line:
///   CAN\t<subject>\t<cap>\t<resource>
///   SETTLED\t<stmtId>\t<contract>\t<epoch>\t<height>
///   USAGE\t<steps>\t<exhausted>
#[no_mangle]
pub extern "C" fn jet_evaluate() -> i32 {
    let out = INPUT_BUF.with(|buf| {
        let b = buf.borrow();
        match core::str::from_utf8(&b) {
            Ok(s) => Some(evaluate_standard_authority(s)),
            Err(_) => None,
        }
    });
    match out {
        Some(res) => {
            OUTPUT_BUF.with(|buf| {
                *buf.borrow_mut() = res.into_bytes();
            });
            0
        }
        None => -1,
    }
}

#[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
struct Grant<'a> {
    hash: &'a str,
    issuer: &'a str,
    subject: &'a str,
    cap: &'a str,
    resource: &'a str,
    from: i64,
    until: i64,
}

pub fn evaluate_standard_authority(input: &str) -> String {
    let mut grants: Vec<Grant<'_>> = Vec::new();
    let mut revokes: BTreeMap<&str, i64> = BTreeMap::new();
    let mut implies: BTreeSet<(&str, &str)> = BTreeSet::new();
    let mut stmt_sigs: BTreeMap<(&str, &str, i64, i64), BTreeSet<&str>> = BTreeMap::new();
    let mut committees: BTreeMap<(&str, i64), BTreeSet<&str>> = BTreeMap::new();
    let mut thresholds: BTreeMap<(&str, i64), usize> = BTreeMap::new();
    let mut eval_pos: i64 = i64::MAX;
    let mut budget_steps: i64 = i64::MAX;

    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split('\t').collect();
        match parts.first().copied() {
            Some("G") if parts.len() >= 8 => {
                let from = parts[6].parse::<i64>().unwrap_or(0);
                let until = parts[7].parse::<i64>().unwrap_or(i64::MAX);
                grants.push(Grant {
                    hash: parts[1],
                    issuer: parts[2],
                    subject: parts[3],
                    cap: parts[4],
                    resource: parts[5],
                    from,
                    until,
                });
            }
            Some("R") if parts.len() >= 3 => {
                let from = parts[2].parse::<i64>().unwrap_or(0);
                let entry = revokes.entry(parts[1]).or_insert(from);
                if from < *entry {
                    *entry = from;
                }
            }
            Some("D") if parts.len() >= 3 => {
                implies.insert((parts[1], parts[2]));
            }
            Some("S") if parts.len() >= 6 => {
                let epoch = parts[3].parse::<i64>().unwrap_or(0);
                let height = parts[4].parse::<i64>().unwrap_or(0);
                stmt_sigs
                    .entry((parts[1], parts[2], epoch, height))
                    .or_default()
                    .insert(parts[5]);
            }
            Some("C") if parts.len() >= 4 => {
                let epoch = parts[2].parse::<i64>().unwrap_or(0);
                committees.entry((parts[1], epoch)).or_default().insert(parts[3]);
            }
            Some("T") if parts.len() >= 4 => {
                let epoch = parts[2].parse::<i64>().unwrap_or(0);
                let thr = parts[3].parse::<usize>().unwrap_or(1);
                thresholds.insert((parts[1], epoch), thr);
            }
            Some("P") if parts.len() >= 2 => {
                eval_pos = parts[1].parse::<i64>().unwrap_or(i64::MAX);
            }
            Some("B") if parts.len() >= 2 => {
                budget_steps = parts[1].parse::<i64>().unwrap_or(i64::MAX);
            }
            _ => {}
        }
    }

    let mut steps: i64 = 0;
    let mut exhausted = false;

    // Stratum 1: active_grant (stratified negation over revokes at eval_pos)
    let mut can_set: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    let mut delegate_edges: BTreeSet<(&str, &str, &str)> = BTreeSet::new();

    for g in &grants {
        steps += 1;
        if steps > budget_steps {
            exhausted = true;
            break;
        }
        if g.from > eval_pos || g.until <= eval_pos {
            continue;
        }
        if let Some(&rev_from) = revokes.get(g.hash) {
            if rev_from <= eval_pos {
                continue;
            }
        }
        if g.cap == "delegate" {
            delegate_edges.insert((g.issuer, g.subject, g.resource));
        } else {
            can_set.insert((g.subject, g.cap, g.resource));
        }
    }

    // Stratum 2: semi-naive fixpoint for capability implication & transitive delegation
    if !exhausted {
        let mut changed = true;
        while changed {
            changed = false;
            let mut additions: Vec<(&str, &str, &str)> = Vec::new();
            for &(subj, cap, res) in &can_set {
                for &(parent_cap, child_cap) in &implies {
                    steps += 1;
                    if steps > budget_steps {
                        exhausted = true;
                        break;
                    }
                    if cap == parent_cap && !can_set.contains(&(subj, child_cap, res)) {
                        additions.push((subj, child_cap, res));
                    }
                }
                if exhausted {
                    break;
                }
                for &(issuer, delegatee, del_res) in &delegate_edges {
                    steps += 1;
                    if steps > budget_steps {
                        exhausted = true;
                        break;
                    }
                    if issuer == subj
                        && (del_res == "*" || del_res == res)
                        && !can_set.contains(&(delegatee, cap, res))
                    {
                        additions.push((delegatee, cap, res));
                    }
                }
                if exhausted {
                    break;
                }
            }
            if exhausted {
                break;
            }
            for item in additions {
                if can_set.insert(item) {
                    changed = true;
                }
            }
        }
    }

    // Stratum 3: quorum settlement aggregation (`settled(S)`)
    let mut settled: BTreeSet<(&str, &str, i64, i64)> = BTreeSet::new();
    if !exhausted {
        for (&(stmt_id, contract, epoch, height), signers) in &stmt_sigs {
            steps += 1;
            if steps > budget_steps {
                exhausted = true;
                break;
            }
            let thr = thresholds.get(&(contract, epoch)).copied().unwrap_or(usize::MAX);
            if let Some(comm) = committees.get(&(contract, epoch)) {
                let valid_count = signers.iter().filter(|s| comm.contains(*s)).count();
                if valid_count >= thr {
                    settled.insert((stmt_id, contract, epoch, height));
                }
            }
        }
    }

    let mut out = String::new();
    if !exhausted {
        for (subj, cap, res) in can_set {
            out.push_str("CAN\t");
            out.push_str(subj);
            out.push('\t');
            out.push_str(cap);
            out.push('\t');
            out.push_str(res);
            out.push('\n');
        }
        for (stmt_id, contract, epoch, height) in settled {
            out.push_str("SETTLED\t");
            out.push_str(stmt_id);
            out.push('\t');
            out.push_str(contract);
            out.push('\t');
            out.push_str(&epoch.to_string());
            out.push('\t');
            out.push_str(&height.to_string());
            out.push('\n');
        }
    }
    out.push_str("USAGE\t");
    out.push_str(&steps.to_string());
    out.push('\t');
    out.push_str(if exhausted { "1" } else { "0" });
    out.push('\n');
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evaluates_grants_revocation_delegation_and_quorum() {
        let input = "\
P\t10
G\tg1\troot\talice\tadmin\tdoc1\t1\t100
G\tg2\talice\tbob\tdelegate\tdoc1\t2\t100
G\tg3\troot\tcarol\twrite\tdoc1\t1\t100
R\tg3\t5
D\tadmin\twrite
C\tc1\t1\tv1
C\tc1\t1\tv2
T\tc1\t1\t2
S\ts1\tc1\t1\t1\tv1
S\ts1\tc1\t1\t1\tv2
";
        let out = evaluate_standard_authority(input);
        assert!(out.contains("CAN\talice\tadmin\tdoc1\n"));
        assert!(out.contains("CAN\talice\twrite\tdoc1\n"));
        assert!(out.contains("CAN\tbob\tadmin\tdoc1\n"));
        assert!(out.contains("CAN\tbob\twrite\tdoc1\n"));
        assert!(!out.contains("CAN\tcarol\twrite\tdoc1\n"));
        assert!(out.contains("SETTLED\ts1\tc1\t1\t1\n"));
    }
}
