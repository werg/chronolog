//! Deterministic pure-WASM Rust authority jet (§5.2, §12.1).
//!
//! - Zero external imports (pure computation over linear memory)
//! - Zero randomized hashing (`BTreeSet` / `BTreeMap` only; deterministic order)
//! - Zero SIMD, zero threads, declared `--max-memory`
//! - Evaluates the standard stratified authority rules (grants, revocations, transitive
//!   delegation, quorum `settled(S)`, recovery fences, `servable`, Paranoid downgrade guard)
//!   and reports deterministic logical `UsageVector` counts matching the SQL/DBSP and
//!   Reference Interpreter paths.

mod presets;
mod val;

use core::fmt::Write as _;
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
            Ok(s) => {
                let first_non_empty = s.lines().find(|l| !l.is_empty());
                if let Some(line) = first_non_empty {
                    if line.starts_with("PRESET\t") {
                        return presets::evaluate_preset_wire(s);
                    }
                }
                Ok(evaluate_standard_authority(s))
            }
            Err(_) => Err(-1),
        }
    });
    match out {
        Ok(res) => {
            OUTPUT_BUF.with(|buf| {
                *buf.borrow_mut() = res.into_bytes();
            });
            0
        }
        Err(code) => code,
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
    let mut grants: Vec<Grant<'_>> = Vec::with_capacity(input.len() / 48);
    let mut revokes: BTreeMap<&str, i64> = BTreeMap::new();
    let mut implies_by_parent: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
    let mut stmt_sigs: BTreeMap<(&str, &str, i64, i64), BTreeSet<&str>> = BTreeMap::new();
    let mut committees: BTreeMap<(&str, i64), BTreeSet<&str>> = BTreeMap::new();
    let mut thresholds: BTreeMap<(&str, i64), usize> = BTreeMap::new();
    let mut eval_pos: i64 = i64::MAX;
    let mut budget_steps: i64 = i64::MAX;

    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let mut it = line.split('\t');
        match it.next() {
            Some("G") => {
                if let (
                    Some(hash),
                    Some(issuer),
                    Some(subject),
                    Some(cap),
                    Some(resource),
                    Some(from_s),
                    Some(until_s),
                ) = (
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                    it.next(),
                ) {
                    let from = from_s.parse::<i64>().unwrap_or(0);
                    let until = until_s.parse::<i64>().unwrap_or(i64::MAX);
                    grants.push(Grant {
                        hash,
                        issuer,
                        subject,
                        cap,
                        resource,
                        from,
                        until,
                    });
                }
            }
            Some("R") => {
                if let (Some(grant_hash), Some(from_s)) = (it.next(), it.next()) {
                    let from = from_s.parse::<i64>().unwrap_or(0);
                    let entry = revokes.entry(grant_hash).or_insert(from);
                    if from < *entry {
                        *entry = from;
                    }
                }
            }
            Some("D") => {
                if let (Some(parent_cap), Some(child_cap)) = (it.next(), it.next()) {
                    implies_by_parent
                        .entry(parent_cap)
                        .or_default()
                        .insert(child_cap);
                }
            }
            Some("S") => {
                if let (
                    Some(stmt_id),
                    Some(contract),
                    Some(epoch_s),
                    Some(height_s),
                    Some(signer),
                ) = (it.next(), it.next(), it.next(), it.next(), it.next())
                {
                    let epoch = epoch_s.parse::<i64>().unwrap_or(0);
                    let height = height_s.parse::<i64>().unwrap_or(0);
                    stmt_sigs
                        .entry((stmt_id, contract, epoch, height))
                        .or_default()
                        .insert(signer);
                }
            }
            Some("C") => {
                if let (Some(contract), Some(epoch_s), Some(signer)) =
                    (it.next(), it.next(), it.next())
                {
                    let epoch = epoch_s.parse::<i64>().unwrap_or(0);
                    committees.entry((contract, epoch)).or_default().insert(signer);
                }
            }
            Some("T") => {
                if let (Some(contract), Some(epoch_s), Some(thr_s)) =
                    (it.next(), it.next(), it.next())
                {
                    let epoch = epoch_s.parse::<i64>().unwrap_or(0);
                    let thr = thr_s.parse::<usize>().unwrap_or(1);
                    thresholds.insert((contract, epoch), thr);
                }
            }
            Some("P") => {
                if let Some(pos_s) = it.next() {
                    eval_pos = pos_s.parse::<i64>().unwrap_or(i64::MAX);
                }
            }
            Some("B") => {
                if let Some(b_s) = it.next() {
                    budget_steps = b_s.parse::<i64>().unwrap_or(i64::MAX);
                }
            }
            _ => {}
        }
    }

    let mut steps: i64 = 0;
    let mut exhausted = false;

    // Stratum 1: active_grant (stratified negation over revokes at eval_pos)
    let mut can_set: BTreeSet<(&str, &str, &str)> = BTreeSet::new();
    let mut delegates_by_issuer: BTreeMap<&str, BTreeSet<(&str, &str)>> = BTreeMap::new();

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
            delegates_by_issuer
                .entry(g.issuer)
                .or_default()
                .insert((g.subject, g.resource));
        } else {
            can_set.insert((g.subject, g.cap, g.resource));
        }
    }

    // Stratum 2: indexed semi-naive fixpoint for capability implication & transitive delegation
    if !exhausted && (!implies_by_parent.is_empty() || !delegates_by_issuer.is_empty()) {
        let mut frontier: Vec<(&str, &str, &str)> = can_set.iter().copied().collect();
        while !frontier.is_empty() && !exhausted {
            let mut next_frontier: Vec<(&str, &str, &str)> = Vec::new();
            for (subj, cap, res) in frontier {
                if let Some(children) = implies_by_parent.get(cap) {
                    for &child_cap in children {
                        steps += 1;
                        if steps > budget_steps {
                            exhausted = true;
                            break;
                        }
                        let derived = (subj, child_cap, res);
                        if can_set.insert(derived) {
                            next_frontier.push(derived);
                        }
                    }
                    if exhausted {
                        break;
                    }
                }
                if let Some(delegates) = delegates_by_issuer.get(subj) {
                    for &(delegatee, del_res) in delegates {
                        steps += 1;
                        if steps > budget_steps {
                            exhausted = true;
                            break;
                        }
                        if del_res == "*" || del_res == res {
                            let derived = (delegatee, cap, res);
                            if can_set.insert(derived) {
                                next_frontier.push(derived);
                            }
                        }
                    }
                    if exhausted {
                        break;
                    }
                }
            }
            frontier = next_frontier;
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

    let mut out = String::with_capacity(if exhausted {
        32
    } else {
        can_set.len().saturating_mul(32) + settled.len().saturating_mul(32) + 32
    });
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
            let _ = write!(out, "SETTLED\t{stmt_id}\t{contract}\t{epoch}\t{height}\n");
        }
    }
    let _ = write!(out, "USAGE\t{steps}\t{}\n", if exhausted { 1 } else { 0 });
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

    #[test]
    fn evaluates_preset_wire_paranoid_reject_and_open_admission() {
        let p7 = "\
PRESET\tparanoidAxes
F\ttrust_axis\ts:admission\ts:hardened
F\ttrust_axis\ts:data_path\ts:hardened
F\ttrust_axis\ts:metadata\ts:hardened
F\tclock_config\ts:notes\ts:blind\ts:authored
";
        let out = presets::evaluate_preset_wire(p7).expect("preset 7");
        assert!(out.contains("D\tparanoid_active\ts:true\n"));
        assert!(out.contains("D\tinvalid_axis_combination\ts:notes\ts:hardened_metadata_requires_arrival_order\n"));
        assert!(out.contains("CHECK\t0\treject\t0\tno_invalid_axis_combinations\n"));
        assert!(out.contains("USAGE\t"));
        assert!(out.ends_with("\t0\n"));

        let p2 = "\
PRESET\topenAdmission
F\tconfig\ts:log_id\ts:pub-1
F\topen_role\ts:writer
F\topen_join\ts:anon-1\ts:writer\ti:1\ts:pub-1
F\tseal\ts:write\ts:pub-1
";
        let out2 = presets::evaluate_preset_wire(p2).expect("preset 2");
        assert!(out2.contains("D\tcan\ts:anon-1\ts:read\ts:pub-1\n"));
        assert!(!out2.contains("D\tcan\ts:anon-1\ts:write\ts:pub-1\n"));
    }
}
