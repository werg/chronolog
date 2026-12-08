//! Native pure-WASM Rust evaluators for all 7 standard Chronolog authority presets
//! (`packages/datalog/src/presets.ts`).
//!
//! 100% deterministic (`BTreeMap`/`BTreeSet` only, zero external crates, zero host imports).
//! Uses unified `TSet = BTreeSet<Tuple>` / `TMap = BTreeMap<Tuple, TSet>` containers to keep
//! monomorphized WASM binary size minimal for Cloudflare Workers and browser bundles.

use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};

use crate::val::{
    decode_wire_val, encode_wire_val, escape_wire_str, max_vals, min_vals, sum_vals, FuelMeter, Val,
};

type Tuple = Vec<Val>;
type TSet = BTreeSet<Tuple>;
type TMap = BTreeMap<Tuple, TSet>;
type RelMap = BTreeMap<String, TSet>;

struct CheckOut {
    index: usize,
    mode: &'static str,
    label: &'static str,
    passed: bool,
}

struct PresetOutput {
    derived: RelMap,
    checks: Vec<CheckOut>,
}

impl PresetOutput {
    fn new() -> Self {
        Self {
            derived: BTreeMap::new(),
            checks: Vec::new(),
        }
    }

    fn insert(&mut self, rel: &str, tuple: Tuple) {
        self.derived
            .entry(rel.to_string())
            .or_default()
            .insert(tuple);
    }

    fn insert_set(&mut self, rel: &str, set: &TSet) {
        if !set.is_empty() {
            let entry = self.derived.entry(rel.to_string()).or_default();
            for t in set {
                entry.insert(t.clone());
            }
        }
    }
}

fn rel_iter<'a>(facts: &'a RelMap, name: &str) -> impl Iterator<Item = &'a Tuple> {
    facts.get(name).into_iter().flat_map(|s| s.iter())
}

fn config_vals<'a>(facts: &'a RelMap, key: &str) -> Vec<&'a Val> {
    let mut out = Vec::new();
    for t in rel_iter(facts, "config") {
        if t.len() == 2 && t[0].is_str(key) {
            out.push(&t[1]);
        }
    }
    out
}

fn config_has(facts: &RelMap, key: &str, val: &str) -> bool {
    rel_iter(facts, "config").any(|t| t.len() == 2 && t[0].is_str(key) && t[1].is_str(val))
}

fn config_has_key(facts: &RelMap, key: &str) -> bool {
    rel_iter(facts, "config").any(|t| t.len() == 2 && t[0].is_str(key))
}

fn insert_fact(facts: &mut RelMap, rel: &str, tuple: Tuple) {
    facts.entry(rel.to_string()).or_default().insert(tuple);
}

fn tmap_insert(map: &mut TMap, key: Tuple, val: Tuple) {
    map.entry(key).or_default().insert(val);
}

fn tset_has1(set: &TSet, a: &Val) -> bool {
    set.contains(&vec![a.clone()])
}

fn tset_has2(set: &TSet, a: &Val, b: &Val) -> bool {
    set.contains(&vec![a.clone(), b.clone()])
}

fn tset_has3(set: &TSet, a: &Val, b: &Val, c: &Val) -> bool {
    set.contains(&vec![a.clone(), b.clone(), c.clone()])
}

fn collect_col0(facts: &RelMap, rel: &str, arity: usize) -> TSet {
    let mut out = TSet::new();
    for t in rel_iter(facts, rel) {
        if t.len() == arity {
            out.insert(vec![t[0].clone()]);
        }
    }
    out
}

fn collect_exact(facts: &RelMap, rel: &str, arity: usize) -> TSet {
    let mut out = TSet::new();
    for t in rel_iter(facts, rel) {
        if t.len() == arity {
            out.insert(t.clone());
        }
    }
    out
}

fn index_binary(facts: &RelMap, rel: &str) -> TMap {
    let mut out = TMap::new();
    for t in rel_iter(facts, rel) {
        if t.len() == 2 {
            tmap_insert(&mut out, vec![t[0].clone()], vec![t[1].clone()]);
        }
    }
    out
}

fn transitive_role_closure(
    seed: TSet,
    role_implies: &TMap,
    meter: &mut FuelMeter,
) -> Result<TSet, ()> {
    let mut all = seed;
    let mut frontier: Vec<Tuple> = all.iter().cloned().collect();
    while !frontier.is_empty() {
        let mut next = Vec::new();
        for pair in frontier {
            let dev = &pair[0];
            let role = &pair[1];
            if let Some(children) = role_implies.get(&vec![role.clone()]) {
                for child_t in children {
                    meter.step()?;
                    let derived = vec![dev.clone(), child_t[0].clone()];
                    if all.insert(derived.clone()) {
                        next.push(derived);
                    }
                }
            }
        }
        frontier = next;
    }
    Ok(all)
}

/// Evaluates a preset wire request (`PRESET\t<name>\n...`).
/// Returns `Ok(wire_output)` or `Err(-2)` on unknown preset / malformed header.
pub fn evaluate_preset_wire(input: &str) -> Result<String, i32> {
    let mut preset_name: Option<&str> = None;
    let mut budget_steps: i64 = i64::MAX;
    let mut current_time: Option<i128> = None;
    let mut facts: RelMap = BTreeMap::new();

    for line in input.lines() {
        if line.is_empty() {
            continue;
        }
        let mut it = line.split('\t');
        match it.next() {
            Some("PRESET") => {
                if let Some(name) = it.next() {
                    preset_name = Some(name);
                }
            }
            Some("B") => {
                if let Some(b_s) = it.next() {
                    budget_steps = b_s.parse::<i64>().unwrap_or(i64::MAX);
                }
            }
            Some("T") => {
                if let Some(t_s) = it.next() {
                    if let Ok(t) = t_s.parse::<i128>() {
                        current_time = Some(t);
                    }
                }
            }
            Some("F") => {
                if let Some(rel) = it.next() {
                    let mut tuple = Vec::new();
                    let mut ok = true;
                    for tok in it {
                        match decode_wire_val(tok) {
                            Some(v) => tuple.push(v),
                            None => {
                                ok = false;
                                break;
                            }
                        }
                    }
                    if ok {
                        facts.entry(rel.to_string()).or_default().insert(tuple);
                    }
                }
            }
            _ => {}
        }
    }

    let Some(name) = preset_name else {
        return Err(-2);
    };

    let mut meter = FuelMeter::new(budget_steps);
    let eval_res = match name {
        "attestedAdmission" => eval_attested_admission(&mut facts, &mut meter),
        "openAdmission" => eval_open_admission(&mut facts, &mut meter),
        "multisigAdmission" => eval_multisig_admission(&mut facts, &mut meter),
        "settlementAndHistory" => eval_settlement_and_history(&facts, &mut meter),
        "publishingAndBuilders" => eval_publishing_and_builders(&facts, &mut meter),
        "fuelAndNotifications" => eval_fuel_and_notifications(&mut facts, current_time, &mut meter),
        "paranoidAxes" => eval_paranoid_axes(&facts, &mut meter),
        _ => return Err(-2),
    };

    let mut out = String::new();
    match eval_res {
        Ok(res) if !meter.exhausted => {
            for (rel, tuples) in &res.derived {
                for tuple in tuples {
                    out.push_str("D\t");
                    out.push_str(rel);
                    for v in tuple {
                        out.push('\t');
                        encode_wire_val(v, &mut out);
                    }
                    out.push('\n');
                }
            }
            for chk in &res.checks {
                let _ = write!(
                    out,
                    "CHECK\t{}\t{}\t{}\t",
                    chk.index,
                    chk.mode,
                    if chk.passed { 1 } else { 0 }
                );
                escape_wire_str(chk.label, &mut out);
                out.push('\n');
            }
            let _ = write!(out, "USAGE\t{}\t0\n", meter.steps);
        }
        _ => {
            let _ = write!(out, "USAGE\t{}\t1\n", meter.steps);
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 1: attestedAdmission
// ---------------------------------------------------------------------------

fn eval_attested_admission(facts: &mut RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    for (p, c) in [("owner", "admin"), ("admin", "writer"), ("writer", "reader")] {
        insert_fact(facts, "role_implies", vec![Val::s(p), Val::s(c)]);
    }
    for (r, a) in [
        ("owner", "admin"),
        ("admin", "bind"),
        ("admin", "admit"),
        ("writer", "write"),
        ("reader", "read"),
    ] {
        insert_fact(facts, "role_capability", vec![Val::s(r), Val::s(a)]);
    }

    let mut out = PresetOutput::new();

    let mut log_ids = TSet::new();
    for v in config_vals(facts, "log_id") {
        log_ids.insert(vec![v.clone()]);
    }
    let clock_sequenced = config_has(facts, "clock_mode", "sequenced");
    let authority_times: Vec<Val> = config_vals(facts, "authority_time")
        .into_iter()
        .cloned()
        .collect();
    let max_skews: Vec<Val> = config_vals(facts, "max_attestation_skew")
        .into_iter()
        .cloned()
        .collect();
    let default_self_admit_roles: Vec<Val> = config_vals(facts, "default_self_admit_role")
        .into_iter()
        .cloned()
        .collect();
    let mut downgrade_axes = TSet::new();
    for v in config_vals(facts, "downgrade_axis") {
        downgrade_axes.insert(vec![v.clone()]);
    }

    let trusted_issuers = collect_col0(facts, "trusted_issuer", 1);
    let owner_accounts = collect_col0(facts, "owner_account", 1);
    let revoked_devices = collect_col0(facts, "revoked_device", 1);
    let resource_items = collect_col0(facts, "resource_item", 1);
    let trust_axis_targets = collect_col0(facts, "trust_axis_target", 1);
    let invite_revoked_ids = collect_col0(facts, "invite_revoked", 2);

    let role_implies = index_binary(facts, "role_implies");
    let role_caps = index_binary(facts, "role_capability");
    let account_roles = index_binary(facts, "account_role");

    let mut account_role_known = TSet::new();
    for t in rel_iter(facts, "account_role") {
        if t.len() == 2 {
            meter.step()?;
            account_role_known.insert(vec![t[0].clone()]);
        }
    }
    out.insert_set("account_role_known", &account_role_known);

    let attests_ok = collect_exact(facts, "__attests", 2);
    let suite_check_ok = collect_exact(facts, "__suite_check", 6);
    let field_ok = collect_exact(facts, "__field", 3);

    // 1. join_requestable(Device, Account): a fresh attestation from a trusted issuer. It admits the
    // device (self_admitted) unless config("admission_mode", "approval") makes it a join request.
    let approval_mode = config_vals(facts, "admission_mode")
        .into_iter()
        .any(|v| matches!(v, Val::Str(s) if s == "approval"));
    let owner_grants: Vec<Val> = config_vals(facts, "owner_grant").into_iter().cloned().collect();
    let mut join_requestable = TSet::new();
    let mut self_admitted = TSet::new();
    if clock_sequenced {
        for t in rel_iter(facts, "join_attestation") {
            if t.len() != 7 {
                continue;
            }
            meter.step()?;
            let (dev, acct, issuer, payload, issued_at, expires, target_log) =
                (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5], &t[6]);
            if tset_has1(&revoked_devices, dev)
                || !tset_has1(&log_ids, target_log)
                || !tset_has1(&trusted_issuers, issuer)
                || !tset_has2(&attests_ok, issuer, payload)
            {
                continue;
            }
            let mut time_ok = false;
            for now in &authority_times {
                if !issued_at.le_ordered(now) || !now.le_ordered(expires) {
                    continue;
                }
                if let Some(delta) = now.sub(issued_at) {
                    for skew in &max_skews {
                        meter.step()?;
                        if delta.le_ordered(skew) {
                            time_ok = true;
                            break;
                        }
                    }
                }
                if time_ok {
                    break;
                }
            }
            if time_ok {
                join_requestable.insert(vec![dev.clone(), acct.clone()]);
                if !approval_mode {
                    self_admitted.insert(vec![dev.clone(), acct.clone()]);
                }
            }
        }
    }
    out.insert_set("join_requestable", &join_requestable);
    let mut owner_grant_set = TSet::new();
    if !owner_grants.is_empty() {
        owner_grant_set.insert(vec![Val::Str("owner_grant".to_string())]);
    }
    out.insert_set("owner_grant_set", &owner_grant_set);
    for t in rel_iter(facts, "settled_join") {
        if t.len() == 2 {
            meter.step()?;
            if !tset_has1(&revoked_devices, &t[0]) {
                self_admitted.insert(vec![t[0].clone(), t[1].clone()]);
            }
        }
    }
    out.insert_set("self_admitted", &self_admitted);

    // 3. recovered_device(NewDevice, Account)
    let guardians_by_acct = index_binary(facts, "guardian");
    let rec_thresholds = index_binary(facts, "recovery_threshold");
    let mut rec_approvals = TMap::new();
    for t in rel_iter(facts, "recovery_approval") {
        if t.len() == 3 {
            tmap_insert(
                &mut rec_approvals,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }
    let mut recovered_device = TSet::new();
    for t in rel_iter(facts, "recovery_request") {
        if t.len() != 3 {
            continue;
        }
        meter.step()?;
        let (new_dev, acct, target_log) = (&t[0], &t[1], &t[2]);
        if !tset_has1(&log_ids, target_log) || tset_has1(&revoked_devices, new_dev) {
            continue;
        }
        let Some(thresholds) = rec_thresholds.get(&vec![acct.clone()]) else {
            continue;
        };
        let mut valid_count: i128 = 0;
        if let (Some(approvers), Some(guardians)) = (
            rec_approvals.get(&vec![acct.clone(), new_dev.clone()]),
            guardians_by_acct.get(&vec![acct.clone()]),
        ) {
            for g in approvers {
                meter.step()?;
                if guardians.contains(g) && !revoked_devices.contains(g) {
                    valid_count += 1;
                }
            }
        }
        let cnt_val = Val::Int(valid_count);
        for thr in thresholds {
            meter.step()?;
            if cnt_val.ge_ordered(&thr[0]) {
                recovered_device.insert(vec![new_dev.clone(), acct.clone()]);
                break;
            }
        }
    }
    out.insert_set("recovered_device", &recovered_device);

    // 4. direct_role(Device, Role)
    let mut direct_role = TSet::new();
    for t in rel_iter(facts, "admitted") {
        if t.len() == 2 {
            meter.step()?;
            direct_role.insert(vec![t[0].clone(), t[1].clone()]);
        }
    }
    for sa in &self_admitted {
        let (dev, acct) = (&sa[0], &sa[1]);
        if let Some(roles) = account_roles.get(&vec![acct.clone()]) {
            for r in roles {
                meter.step()?;
                // The owner account's devices get the owner grant when one is set
                if matches!(&r[0], Val::Str(s) if s == "owner") && !owner_grants.is_empty() {
                    for g in &owner_grants {
                        meter.step()?;
                        direct_role.insert(vec![dev.clone(), g.clone()]);
                    }
                } else {
                    direct_role.insert(vec![dev.clone(), r[0].clone()]);
                }
            }
        }
        if !tset_has1(&account_role_known, acct) {
            for r in &default_self_admit_roles {
                meter.step()?;
                direct_role.insert(vec![dev.clone(), r.clone()]);
            }
        }
    }
    for rd in &recovered_device {
        let (dev, acct) = (&rd[0], &rd[1]);
        if let Some(roles) = account_roles.get(&vec![acct.clone()]) {
            for r in roles {
                meter.step()?;
                direct_role.insert(vec![dev.clone(), r[0].clone()]);
            }
        }
    }
    out.insert_set("direct_role", &direct_role);

    // issuer_role(Device, Role)
    let issuer_seed: TSet = direct_role
        .iter()
        .filter(|t| !tset_has1(&revoked_devices, &t[0]))
        .cloned()
        .collect();
    let issuer_role = transitive_role_closure(issuer_seed, &role_implies, meter)?;
    out.insert_set("issuer_role", &issuer_role);

    // issuer_can(Device, Action)
    let mut issuer_can = TSet::new();
    for ir in &issuer_role {
        if let Some(actions) = role_caps.get(&vec![ir[1].clone()]) {
            for act in actions {
                meter.step()?;
                issuer_can.insert(vec![ir[0].clone(), act[0].clone()]);
            }
        }
    }
    out.insert_set("issuer_can", &issuer_can);

    // invite_authorized(InviteId)
    let mut invite_authorized = TSet::new();
    let v_admin = Val::s("admin");
    let v_admit = Val::s("admit");
    for t in rel_iter(facts, "invite") {
        if t.len() != 6 {
            continue;
        }
        meter.step()?;
        let (inv_id, issuer, role) = (&t[0], &t[1], &t[2]);
        let is_admin = tset_has2(&issuer_can, issuer, &v_admin);
        let can_admit =
            !role.is_str("owner") && !role.is_str("admin") && tset_has2(&issuer_can, issuer, &v_admit);
        if is_admin || can_admit {
            invite_authorized.insert(vec![inv_id.clone()]);
        }
    }
    out.insert_set("invite_authorized", &invite_authorized);

    // 2. invite_admitted(Device, Role, InviteId, Rank)
    let mut redemptions_by_inv = TMap::new();
    for t in rel_iter(facts, "invite_redemption") {
        if t.len() == 4 {
            tmap_insert(
                &mut redemptions_by_inv,
                vec![t[0].clone()],
                vec![t[1].clone(), t[2].clone(), t[3].clone()],
            );
        }
    }

    // Partition pre-rank deduplicated bindings by InviteId.
    // Tuple ordering in partition:
    // [0:Pos, 1:FactId, 2:Device, 3:Expires, 4:InviteId, 5:LogId, 6:MaxUses, 7:Role, 8:TargetLog, 9:_Issuer]
    // Matches Reference Interpreter's (Pos, FactId) order + bindingCanonicalKey tie-break!
    let mut rank_partitions = TMap::new();
    for t in rel_iter(facts, "invite") {
        if t.len() != 6 {
            continue;
        }
        let (inv_id, issuer, role, max_uses, expires, target_log) =
            (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
        if !tset_has1(&invite_authorized, inv_id)
            || tset_has1(&invite_revoked_ids, inv_id)
            || !tset_has1(&log_ids, target_log)
        {
            continue;
        }
        if let Some(reds) = redemptions_by_inv.get(&vec![inv_id.clone()]) {
            for r in reds {
                meter.step()?;
                let (dev, pos, fact_id) = (&r[0], &r[1], &r[2]);
                if !pos.le_ordered(expires) || tset_has1(&revoked_devices, dev) {
                    continue;
                }
                tmap_insert(
                    &mut rank_partitions,
                    vec![inv_id.clone()],
                    vec![
                        pos.clone(),
                        fact_id.clone(),
                        dev.clone(),
                        expires.clone(),
                        inv_id.clone(),
                        target_log.clone(),
                        max_uses.clone(),
                        role.clone(),
                        target_log.clone(),
                        issuer.clone(),
                    ],
                );
            }
        }
    }

    let mut invite_admitted = TSet::new();
    for (_inv_key, cands) in rank_partitions {
        for (idx, cand) in cands.into_iter().enumerate() {
            meter.step()?;
            let rank = Val::Int((idx + 1) as i128);
            if rank.le_ordered(&cand[6]) {
                invite_admitted.insert(vec![cand[2].clone(), cand[7].clone(), cand[4].clone(), rank]);
            }
        }
    }
    out.insert_set("invite_admitted", &invite_admitted);

    // member_role(Device, Role)
    let mut member_role = direct_role;
    for ia in &invite_admitted {
        meter.step()?;
        member_role.insert(vec![ia[0].clone(), ia[1].clone()]);
    }
    out.insert_set("member_role", &member_role);

    // effective_role(Device, Role)
    let eff_seed: TSet = member_role
        .iter()
        .filter(|t| !tset_has1(&revoked_devices, &t[0]))
        .cloned()
        .collect();
    let effective_role = transitive_role_closure(eff_seed, &role_implies, meter)?;
    out.insert_set("effective_role", &effective_role);

    // 5. grant_authorized, valid_revoke, active_grant
    let mut grant_issuers = TMap::new();
    let mut grant_authorized = TSet::new();
    for t in rel_iter(facts, "grant") {
        if t.len() != 8 {
            continue;
        }
        meter.step()?;
        let (gh, issuer, action) = (&t[0], &t[1], &t[3]);
        tmap_insert(&mut grant_issuers, vec![gh.clone()], vec![issuer.clone()]);
        if tset_has2(&issuer_can, issuer, action) || tset_has2(&issuer_can, issuer, &v_admin) {
            grant_authorized.insert(vec![gh.clone()]);
        }
    }
    for t in rel_iter(facts, "scope_grant") {
        if t.len() != 8 {
            continue;
        }
        meter.step()?;
        let (gh, issuer) = (&t[0], &t[1]);
        tmap_insert(&mut grant_issuers, vec![gh.clone()], vec![issuer.clone()]);
        if tset_has2(&issuer_can, issuer, &v_admin) {
            grant_authorized.insert(vec![gh.clone()]);
        }
    }
    out.insert_set("grant_authorized", &grant_authorized);

    let mut valid_revoke = TSet::new();
    for t in rel_iter(facts, "revoke") {
        if t.len() != 3 {
            continue;
        }
        meter.step()?;
        let (gh, revoker) = (&t[0], &t[1]);
        let is_issuer = grant_issuers
            .get(&vec![gh.clone()])
            .map_or(false, |iss| tset_has1(iss, revoker));
        if is_issuer || tset_has2(&issuer_can, revoker, &v_admin) {
            valid_revoke.insert(vec![gh.clone()]);
        }
    }
    out.insert_set("valid_revoke", &valid_revoke);

    let mut active_grant = TSet::new();
    for rel_name in ["grant", "scope_grant"] {
        for t in rel_iter(facts, rel_name) {
            if t.len() != 8 {
                continue;
            }
            meter.step()?;
            let (gh, _issuer, subj, act, res, from, until, target_log) =
                (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5], &t[6], &t[7]);
            if !tset_has1(&grant_authorized, gh)
                || !tset_has1(&log_ids, target_log)
                || tset_has1(&valid_revoke, gh)
                || tset_has1(&revoked_devices, subj)
            {
                continue;
            }
            if authority_times
                .iter()
                .any(|now| from.le_ordered(now) && now.le_ordered(until))
            {
                active_grant.insert(vec![gh.clone(), subj.clone(), act.clone(), res.clone()]);
            }
        }
    }
    out.insert_set("active_grant", &active_grant);

    // 6. Rotation-on-removal
    let lockboxes = collect_exact(facts, "lockbox", 3);
    let mut rotations_by_group = TMap::new();
    for t in rel_iter(facts, "group_epoch_rotated") {
        if t.len() == 4 {
            tmap_insert(
                &mut rotations_by_group,
                vec![t[0].clone()],
                vec![t[1].clone(), t[2].clone(), t[3].clone()],
            );
        }
    }
    let mut removed_by_group = TMap::new();
    for t in rel_iter(facts, "member_removed") {
        if t.len() == 3 {
            tmap_insert(
                &mut removed_by_group,
                vec![t[0].clone()],
                vec![t[1].clone(), t[2].clone()],
            );
        }
    }

    let mut rotation_cleared = TSet::new();
    let v_mls = Val::s("mls_exclude");
    for (g_key, rem_list) in &removed_by_group {
        let Some(rot_list) = rotations_by_group.get(g_key) else {
            continue;
        };
        let group = &g_key[0];
        for rem in rem_list {
            let (dev, rem_epoch) = (&rem[0], &rem[1]);
            for rot in rot_list {
                meter.step()?;
                let (new_epoch, suite_hash, payload) = (&rot[0], &rot[1], &rot[2]);
                if !new_epoch.gt_ordered(rem_epoch) {
                    continue;
                }
                if suite_hash.is_str("treekem") {
                    if !tset_has3(&lockboxes, group, new_epoch, dev) {
                        rotation_cleared.insert(vec![group.clone(), dev.clone(), rem_epoch.clone()]);
                    }
                } else {
                    let probe = vec![
                        suite_hash.clone(),
                        v_mls.clone(),
                        group.clone(),
                        new_epoch.clone(),
                        dev.clone(),
                        payload.clone(),
                    ];
                    if suite_check_ok.contains(&probe) {
                        rotation_cleared.insert(vec![group.clone(), dev.clone(), rem_epoch.clone()]);
                    }
                }
            }
        }
    }
    out.insert_set("rotation_cleared", &rotation_cleared);

    let mut group_write_blocked = TSet::new();
    for t in rel_iter(facts, "group_write_attempt") {
        if t.len() != 2 {
            continue;
        }
        let (group, epoch) = (&t[0], &t[1]);
        if let Some(rem_list) = removed_by_group.get(&vec![group.clone()]) {
            for rem in rem_list {
                meter.step()?;
                let (dev, rem_epoch) = (&rem[0], &rem[1]);
                if epoch.le_ordered(rem_epoch) && !tset_has3(&rotation_cleared, group, dev, rem_epoch)
                {
                    group_write_blocked.insert(vec![group.clone(), epoch.clone()]);
                    break;
                }
            }
        }
    }
    out.insert_set("group_write_blocked", &group_write_blocked);

    for t in rel_iter(facts, "group_write_attempt") {
        if t.len() == 2 {
            meter.step()?;
            if !tset_has2(&group_write_blocked, &t[0], &t[1]) {
                out.insert("group_epoch_valid", vec![t[0].clone(), t[1].clone()]);
            }
        }
    }

    // 7. Unified can(Principal, Action, Resource)
    let valid_log_resources: Vec<Val> = resource_items
        .intersection(&log_ids)
        .map(|t| t[0].clone())
        .collect();
    if !valid_log_resources.is_empty() {
        for er in &effective_role {
            if let Some(actions) = role_caps.get(&vec![er[1].clone()]) {
                for act in actions {
                    for res in &valid_log_resources {
                        meter.step()?;
                        out.insert("can", vec![er[0].clone(), act[0].clone(), res.clone()]);
                    }
                }
            }
        }
    }
    for ag in &active_grant {
        meter.step()?;
        out.insert("can", vec![ag[1].clone(), ag[2].clone(), ag[3].clone()]);
    }

    // 8. Paranoid subject:'device' downgrade guard
    let valid_downgrade_axes: Vec<Val> = trust_axis_targets
        .intersection(&downgrade_axes)
        .map(|t| t[0].clone())
        .collect();
    if !valid_downgrade_axes.is_empty() {
        let v_subj = Val::s("subject");
        let v_dev = Val::s("device");
        let v_dg = Val::s("downgrade_axis");
        for t in rel_iter(facts, "device_attestation_record") {
            if t.len() != 3 {
                continue;
            }
            meter.step()?;
            let (dev, acct, rec) = (&t[0], &t[1], &t[2]);
            if !tset_has1(&owner_accounts, acct)
                || tset_has1(&revoked_devices, dev)
                || !tset_has2(&effective_role, dev, &v_admin)
                || !tset_has3(&field_ok, rec, &v_subj, &v_dev)
            {
                continue;
            }
            for axis in &valid_downgrade_axes {
                meter.step()?;
                out.insert("can", vec![dev.clone(), v_dg.clone(), axis.clone()]);
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 2: openAdmission
// ---------------------------------------------------------------------------

fn eval_open_admission(facts: &mut RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    for (p, c) in [("owner", "admin"), ("admin", "writer"), ("writer", "reader")] {
        insert_fact(facts, "role_implies", vec![Val::s(p), Val::s(c)]);
    }
    for (r, a) in [
        ("owner", "admin"),
        ("admin", "bind"),
        ("admin", "admit"),
        ("writer", "write"),
        ("reader", "read"),
    ] {
        insert_fact(facts, "role_capability", vec![Val::s(r), Val::s(a)]);
    }

    let mut out = PresetOutput::new();
    let mut log_ids = TSet::new();
    for v in config_vals(facts, "log_id") {
        log_ids.insert(vec![v.clone()]);
    }
    let open_roles = collect_col0(facts, "open_role", 1);
    let revoked_devices = collect_col0(facts, "revoked_device", 1);
    let seals = collect_exact(facts, "seal", 2);
    let role_implies = index_binary(facts, "role_implies");
    let role_caps = index_binary(facts, "role_capability");

    let mut direct_role = TSet::new();
    for t in rel_iter(facts, "admitted") {
        if t.len() == 2 {
            meter.step()?;
            direct_role.insert(vec![t[0].clone(), t[1].clone()]);
        }
    }
    for t in rel_iter(facts, "open_join") {
        if t.len() == 4 {
            meter.step()?;
            if tset_has1(&log_ids, &t[3]) && tset_has1(&open_roles, &t[1]) {
                direct_role.insert(vec![t[0].clone(), t[1].clone()]);
            }
        }
    }
    out.insert_set("direct_role", &direct_role);

    let member_seed: TSet = direct_role
        .iter()
        .filter(|t| !tset_has1(&revoked_devices, &t[0]))
        .cloned()
        .collect();
    let member_role = transitive_role_closure(member_seed, &role_implies, meter)?;
    out.insert_set("member_role", &member_role);

    let mut issuer_can = TSet::new();
    for mr in &member_role {
        if let Some(actions) = role_caps.get(&vec![mr[1].clone()]) {
            for act in actions {
                meter.step()?;
                issuer_can.insert(vec![mr[0].clone(), act[0].clone()]);
            }
        }
    }
    out.insert_set("issuer_can", &issuer_can);

    let v_admin = Val::s("admin");
    let mut grant_issuers = TMap::new();
    let mut grant_authorized = TSet::new();
    for t in rel_iter(facts, "grant") {
        if t.len() != 6 {
            continue;
        }
        meter.step()?;
        let (gh, issuer, action) = (&t[0], &t[1], &t[3]);
        tmap_insert(&mut grant_issuers, vec![gh.clone()], vec![issuer.clone()]);
        if tset_has2(&issuer_can, issuer, action) || tset_has2(&issuer_can, issuer, &v_admin) {
            grant_authorized.insert(vec![gh.clone()]);
        }
    }
    out.insert_set("grant_authorized", &grant_authorized);

    let mut valid_revoke = TSet::new();
    for t in rel_iter(facts, "revoke") {
        if t.len() != 2 {
            continue;
        }
        meter.step()?;
        let (gh, revoker) = (&t[0], &t[1]);
        let is_issuer = grant_issuers
            .get(&vec![gh.clone()])
            .map_or(false, |iss| tset_has1(iss, revoker));
        if is_issuer || tset_has2(&issuer_can, revoker, &v_admin) {
            valid_revoke.insert(vec![gh.clone()]);
        }
    }
    out.insert_set("valid_revoke", &valid_revoke);

    for ic in &issuer_can {
        for log_t in &log_ids {
            meter.step()?;
            if !tset_has2(&seals, &ic[1], &log_t[0]) {
                out.insert("can", vec![ic[0].clone(), ic[1].clone(), log_t[0].clone()]);
            }
        }
    }
    for t in rel_iter(facts, "grant") {
        if t.len() != 6 {
            continue;
        }
        meter.step()?;
        let (gh, _issuer, subj, act, res, target_log) =
            (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
        if tset_has1(&grant_authorized, gh)
            && tset_has1(&log_ids, target_log)
            && !tset_has1(&valid_revoke, gh)
            && !tset_has1(&revoked_devices, subj)
            && !tset_has2(&seals, act, res)
        {
            out.insert("can", vec![subj.clone(), act.clone(), res.clone()]);
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 3: multisigAdmission
// ---------------------------------------------------------------------------

fn eval_multisig_admission(facts: &mut RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    for (r, a) in [
        ("admin", "bind"),
        ("admin", "write"),
        ("admin", "read"),
        ("writer", "write"),
        ("writer", "read"),
        ("reader", "read"),
    ] {
        insert_fact(facts, "role_capability", vec![Val::s(r), Val::s(a)]);
    }

    let mut out = PresetOutput::new();
    let mut log_ids = TSet::new();
    for v in config_vals(facts, "log_id") {
        log_ids.insert(vec![v.clone()]);
    }
    let admit_thresholds: Vec<Val> = config_vals(facts, "admission_threshold")
        .into_iter()
        .cloned()
        .collect();
    let revoke_thresholds: Vec<Val> = config_vals(facts, "revocation_threshold")
        .into_iter()
        .cloned()
        .collect();

    let revoked_approvers = collect_col0(facts, "revoked_approver", 1);
    let mut active_approver = TSet::new();
    for t in rel_iter(facts, "approver") {
        if t.len() == 1 {
            meter.step()?;
            if !tset_has1(&revoked_approvers, &t[0]) {
                active_approver.insert(vec![t[0].clone()]);
            }
        }
    }
    out.insert_set("active_approver", &active_approver);

    let mut revoke_approvals = TMap::new();
    for t in rel_iter(facts, "revoke_approval") {
        if t.len() == 2 && tset_has1(&active_approver, &t[1]) {
            tmap_insert(&mut revoke_approvals, vec![t[0].clone()], vec![t[1].clone()]);
        }
    }
    let mut multisig_revoked = TSet::new();
    for t in rel_iter(facts, "revoke_proposal") {
        if t.len() != 1 {
            continue;
        }
        meter.step()?;
        let cnt = revoke_approvals
            .get(&vec![t[0].clone()])
            .map_or(0, |s| s.len()) as i128;
        let cnt_val = Val::Int(cnt);
        for thr in &revoke_thresholds {
            meter.step()?;
            if cnt_val.ge_ordered(thr) {
                multisig_revoked.insert(vec![t[0].clone()]);
                break;
            }
        }
    }
    out.insert_set("multisig_revoked", &multisig_revoked);

    let mut admit_approvals = TMap::new();
    for t in rel_iter(facts, "admit_approval") {
        if t.len() == 3 && tset_has1(&active_approver, &t[2]) {
            tmap_insert(
                &mut admit_approvals,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }
    let mut admitted = TSet::new();
    for t in rel_iter(facts, "admit_proposal") {
        if t.len() != 3 {
            continue;
        }
        meter.step()?;
        let (dev, role, target_log) = (&t[0], &t[1], &t[2]);
        if !tset_has1(&log_ids, target_log) || tset_has1(&multisig_revoked, dev) {
            continue;
        }
        let cnt = admit_approvals
            .get(&vec![dev.clone(), role.clone()])
            .map_or(0, |s| s.len()) as i128;
        let cnt_val = Val::Int(cnt);
        for thr in &admit_thresholds {
            meter.step()?;
            if cnt_val.ge_ordered(thr) {
                admitted.insert(vec![dev.clone(), role.clone()]);
                break;
            }
        }
    }
    out.insert_set("admitted", &admitted);

    let role_caps = index_binary(facts, "role_capability");
    for adm in &admitted {
        if let Some(actions) = role_caps.get(&vec![adm[1].clone()]) {
            for act in actions {
                for log_t in &log_ids {
                    meter.step()?;
                    out.insert("can", vec![adm[0].clone(), act[0].clone(), log_t[0].clone()]);
                }
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 4: settlementAndHistory
// ---------------------------------------------------------------------------

fn eval_settlement_and_history(facts: &RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    let mut out = PresetOutput::new();

    let clock_times: Vec<Val> = config_vals(facts, "clock_time")
        .into_iter()
        .cloned()
        .collect();

    let mut signs_by_stmt = TMap::new();
    for t in rel_iter(facts, "signs") {
        if t.len() == 2 {
            tmap_insert(&mut signs_by_stmt, vec![t[1].clone()], vec![t[0].clone()]);
        }
    }

    let mut committees = TMap::new();
    for t in rel_iter(facts, "committee") {
        if t.len() == 3 {
            tmap_insert(
                &mut committees,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }

    let mut thresholds = TMap::new();
    for t in rel_iter(facts, "threshold") {
        if t.len() == 3 {
            tmap_insert(
                &mut thresholds,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }

    let contract_kinds = collect_exact(facts, "contract_kind", 3);

    // 0. settled(S)
    let mut settled = TSet::new();
    for t in rel_iter(facts, "statement") {
        if t.len() != 4 {
            continue;
        }
        meter.step()?;
        let (s, contract, epoch) = (&t[0], &t[1], &t[2]);
        let ce_key = vec![contract.clone(), epoch.clone()];
        let Some(thrs) = thresholds.get(&ce_key) else {
            continue;
        };
        let mut valid_count: i128 = 0;
        if let (Some(signers), Some(comm)) = (signs_by_stmt.get(&vec![s.clone()]), committees.get(&ce_key)) {
            for signer in signers {
                meter.step()?;
                if comm.contains(signer) {
                    valid_count += 1;
                }
            }
        }
        let cnt_val = Val::Int(valid_count);
        for thr in thrs {
            meter.step()?;
            if cnt_val.ge_ordered(&thr[0]) {
                settled.insert(vec![s.clone()]);
                break;
            }
        }
    }
    out.insert_set("settled", &settled);

    // History admission (all 8 kinds)
    let domain_kinds = index_binary(facts, "domain_history_kind");
    let frontier_signers = index_binary(facts, "frontier_signer");
    let active_members = index_binary(facts, "active_member");
    let mq_thresholds = index_binary(facts, "member_quorum_threshold");
    let mut opt_proposals = TMap::new();
    for t in rel_iter(facts, "optimistic_proposal") {
        if t.len() == 4 {
            tmap_insert(
                &mut opt_proposals,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone(), t[3].clone()],
            );
        }
    }
    let valid_challenged = collect_col0(facts, "valid_challenge", 2);
    let anchor_proofs = index_binary(facts, "anchor_proof");
    let trusted_anchors = collect_col0(facts, "trusted_anchor", 1);
    let pinned_checkpoints = collect_exact(facts, "pinned_checkpoint", 3);
    let pinned_frontiers = collect_exact(facts, "pinned_frontier", 2);

    let k_open = Val::s("open");
    let k_sf = Val::s("signed-frontier");
    let k_tq = Val::s("threshold-quorum");
    let k_mq = Val::s("member-quorum");
    let k_opt = Val::s("optimistic-challenge");
    let k_ma = Val::s("merkle-anchor");
    let k_pc = Val::s("pinned-checkpoint");
    let k_pf = Val::s("pinnedFrontier");

    for t in rel_iter(facts, "candidate_item") {
        if t.len() != 4 {
            continue;
        }
        meter.step()?;
        let (domain, item_id, evidence, height) = (&t[0], &t[1], &t[2], &t[3]);
        let dom_key = vec![domain.clone()];
        let Some(kinds) = domain_kinds.get(&dom_key) else {
            continue;
        };
        let mut admitted = false;

        if tset_has1(kinds, &k_open) {
            admitted = true;
        }
        if !admitted && tset_has1(kinds, &k_sf) {
            if let (Some(fs), Some(signers)) =
                (frontier_signers.get(&dom_key), signs_by_stmt.get(&vec![evidence.clone()]))
            {
                if fs.iter().any(|s| signers.contains(s)) {
                    admitted = true;
                }
            }
        }
        if !admitted && tset_has1(kinds, &k_tq) && tset_has1(&settled, evidence) {
            admitted = true;
        }
        if !admitted && tset_has1(kinds, &k_mq) {
            if let Some(thrs) = mq_thresholds.get(&dom_key) {
                let mut valid_count: i128 = 0;
                if let (Some(members), Some(signers)) = (
                    active_members.get(&dom_key),
                    signs_by_stmt.get(&vec![evidence.clone()]),
                ) {
                    for s in signers {
                        meter.step()?;
                        if members.contains(s) {
                            valid_count += 1;
                        }
                    }
                }
                let cnt_val = Val::Int(valid_count);
                if thrs.iter().any(|m| cnt_val.ge_ordered(&m[0])) {
                    admitted = true;
                }
            }
        }
        if !admitted && tset_has1(kinds, &k_opt) && !tset_has1(&valid_challenged, evidence) {
            if let Some(props) = opt_proposals.get(&vec![domain.clone(), evidence.clone()]) {
                'opt: for prop in props {
                    if let Some(deadline) = prop[0].add(&prop[1]) {
                        for now in &clock_times {
                            meter.step()?;
                            if now.ge_ordered(&deadline) {
                                admitted = true;
                                break 'opt;
                            }
                        }
                    }
                }
            }
        }
        if !admitted && tset_has1(kinds, &k_ma) {
            if let Some(anchors) = anchor_proofs.get(&vec![evidence.clone()]) {
                if anchors.iter().any(|a| trusted_anchors.contains(a)) {
                    admitted = true;
                }
            }
        }
        if !admitted && tset_has1(kinds, &k_pc) && tset_has3(&pinned_checkpoints, domain, height, evidence) {
            admitted = true;
        }
        if !admitted && tset_has1(kinds, &k_pf) && tset_has2(&pinned_frontiers, domain, evidence) {
            admitted = true;
        }

        if admitted {
            out.insert("history_admitted", vec![domain.clone(), item_id.clone()]);
        }
    }

    // Active recovery signers
    let mut revoked_rec_signers = TSet::new();
    for t in rel_iter(facts, "revoked_recovery_signer") {
        if t.len() == 3 {
            revoked_rec_signers.insert(vec![t[0].clone(), t[1].clone()]);
        }
    }
    let mut active_rec_by_contract = TMap::new();
    for t in rel_iter(facts, "recovery_signer") {
        if t.len() == 2 {
            meter.step()?;
            if !tset_has2(&revoked_rec_signers, &t[0], &t[1]) {
                tmap_insert(&mut active_rec_by_contract, vec![t[0].clone()], vec![t[1].clone()]);
                out.insert("active_recovery_signer", vec![t[0].clone(), t[1].clone()]);
            }
        }
    }

    // Settled statement heights by (Contract, Epoch)
    let mut settled_heights_by_ce = TMap::new();
    for t in rel_iter(facts, "statement") {
        if t.len() == 4 && tset_has1(&settled, &t[0]) {
            tmap_insert(
                &mut settled_heights_by_ce,
                vec![t[1].clone(), t[2].clone()],
                vec![t[3].clone()],
            );
        }
    }

    // committee_certified_above(Contract, Epoch, AnchorHeight)
    let v_committee = Val::s("committee");
    let v_sequencer = Val::s("sequencer");
    let mut committee_certified_above = TSet::new();
    for t in rel_iter(facts, "takeover_proposal") {
        if t.len() != 6 {
            continue;
        }
        meter.step()?;
        let (contract, epoch, anchor_height) = (&t[1], &t[2], &t[4]);
        if !tset_has3(&contract_kinds, contract, epoch, &v_committee) {
            continue;
        }
        if let Some(heights) = settled_heights_by_ce.get(&vec![contract.clone(), epoch.clone()]) {
            if heights.iter().any(|ch| ch[0].gt_ordered(anchor_height)) {
                committee_certified_above.insert(vec![
                    contract.clone(),
                    epoch.clone(),
                    anchor_height.clone(),
                ]);
            }
        }
    }
    out.insert_set("committee_certified_above", &committee_certified_above);

    let fences = index_binary(facts, "recovery_fence");
    let mut takeover_thrs = TMap::new();
    for t in rel_iter(facts, "takeover_threshold") {
        if t.len() == 3 {
            tmap_insert(
                &mut takeover_thrs,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }
    let mut takeover_standbys = TMap::new();
    for t in rel_iter(facts, "takeover_standby") {
        if t.len() == 3 {
            tmap_insert(
                &mut takeover_standbys,
                vec![t[0].clone(), t[1].clone()],
                vec![t[2].clone()],
            );
        }
    }
    let timed_allowed = collect_exact(facts, "timed_takeover_allowed", 2);

    // valid_takeover_candidate
    let mut valid_candidates = TSet::new();
    for t in rel_iter(facts, "takeover_proposal") {
        if t.len() != 6 {
            continue;
        }
        meter.step()?;
        let (tk_id, contract, base_ep, new_ep, anchor_h, mode) =
            (&t[0], &t[1], &t[2], &t[3], &t[4], &t[5]);
        if !new_ep.gt_ordered(base_ep) {
            continue;
        }
        let fence_ok = fences
            .get(&vec![contract.clone()])
            .map_or(false, |fs| fs.iter().any(|fh| anchor_h.ge_ordered(&fh[0])));
        if !fence_ok {
            continue;
        }
        let ce_key = vec![contract.clone(), base_ep.clone()];
        if mode.is_str("governed") {
            if tset_has3(&committee_certified_above, contract, base_ep, anchor_h) {
                continue;
            }
            if let Some(thrs) = takeover_thrs.get(&ce_key) {
                let mut valid_count: i128 = 0;
                if let (Some(signers), Some(active_rec)) = (
                    signs_by_stmt.get(&vec![tk_id.clone()]),
                    active_rec_by_contract.get(&vec![contract.clone()]),
                ) {
                    for s in signers {
                        meter.step()?;
                        if active_rec.contains(s) {
                            valid_count += 1;
                        }
                    }
                }
                let cnt_val = Val::Int(valid_count);
                if thrs.iter().any(|m| cnt_val.ge_ordered(&m[0])) {
                    valid_candidates.insert(vec![
                        tk_id.clone(),
                        contract.clone(),
                        base_ep.clone(),
                        new_ep.clone(),
                        anchor_h.clone(),
                    ]);
                }
            }
        } else if mode.is_str("timed") {
            if !tset_has3(&contract_kinds, contract, base_ep, &v_sequencer)
                || !timed_allowed.contains(&ce_key)
            {
                continue;
            }
            if let (Some(standbys), Some(signers)) = (
                takeover_standbys.get(&ce_key),
                signs_by_stmt.get(&vec![tk_id.clone()]),
            ) {
                let ok = standbys.iter().any(|st| {
                    !tset_has2(&revoked_rec_signers, contract, &st[0]) && signers.contains(st)
                });
                if ok {
                    valid_candidates.insert(vec![
                        tk_id.clone(),
                        contract.clone(),
                        base_ep.clone(),
                        new_ep.clone(),
                        anchor_h.clone(),
                    ]);
                }
            }
        }
    }
    out.insert_set("valid_takeover_candidate", &valid_candidates);

    // takeover_conflict & has_takeover_conflict
    let mut cand_ids_by_ce = TMap::new();
    for cand in &valid_candidates {
        tmap_insert(
            &mut cand_ids_by_ce,
            vec![cand[1].clone(), cand[2].clone()],
            vec![cand[0].clone()],
        );
    }
    let mut has_conflict = TSet::new();
    for (ce, ids) in &cand_ids_by_ce {
        if ids.len() >= 2 {
            has_conflict.insert(ce.clone());
            for t1 in ids {
                for t2 in ids {
                    meter.step()?;
                    if t1 != t2 {
                        out.insert(
                            "takeover_conflict",
                            vec![ce[0].clone(), ce[1].clone(), t1[0].clone(), t2[0].clone()],
                        );
                    }
                }
            }
        }
    }
    out.insert_set("has_takeover_conflict", &has_conflict);

    // takeover_activated
    let mut activated_anchors = TMap::new();
    for cand in &valid_candidates {
        meter.step()?;
        let ce = vec![cand[1].clone(), cand[2].clone()];
        if !has_conflict.contains(&ce) {
            out.insert("takeover_activated", cand.clone());
            tmap_insert(&mut activated_anchors, ce, vec![cand[4].clone()]);
        }
    }

    // equivocation(Contract, Epoch, Height, S1, S2)
    let mut settled_stmts_by_ceh = TMap::new();
    for t in rel_iter(facts, "statement") {
        if t.len() == 4 && tset_has1(&settled, &t[0]) {
            tmap_insert(
                &mut settled_stmts_by_ceh,
                vec![t[1].clone(), t[2].clone(), t[3].clone()],
                vec![t[0].clone()],
            );
        }
    }
    for (ceh, stmts) in &settled_stmts_by_ceh {
        if stmts.len() >= 2 {
            for s1 in stmts {
                for s2 in stmts {
                    meter.step()?;
                    if s1 != s2 {
                        out.insert(
                            "equivocation",
                            vec![
                                ceh[0].clone(),
                                ceh[1].clone(),
                                ceh[2].clone(),
                                s1[0].clone(),
                                s2[0].clone(),
                            ],
                        );
                    }
                }
            }
        }
    }

    // superseded(Contract, OldEpoch, Height, S)
    for t in rel_iter(facts, "statement") {
        if t.len() != 4 {
            continue;
        }
        meter.step()?;
        let (s, contract, old_ep, height) = (&t[0], &t[1], &t[2], &t[3]);
        if let Some(anchors) = activated_anchors.get(&vec![contract.clone(), old_ep.clone()]) {
            if anchors.iter().any(|ah| height.gt_ordered(&ah[0])) {
                out.insert(
                    "superseded",
                    vec![contract.clone(), old_ep.clone(), height.clone(), s.clone()],
                );
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 5: publishingAndBuilders
// ---------------------------------------------------------------------------

fn eval_publishing_and_builders(facts: &RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    let mut out = PresetOutput::new();

    let default_branches: Vec<Val> = config_vals(facts, "default_branch")
        .into_iter()
        .cloned()
        .collect();
    let public_read_enabled = config_has(facts, "public_read_enabled", "true");
    let has_log_id = config_has_key(facts, "log_id");

    // active_release(Branch, Tree) via max(Height)
    let mut releases_by_branch = TMap::new();
    for t in rel_iter(facts, "release") {
        if t.len() == 3 {
            tmap_insert(
                &mut releases_by_branch,
                vec![t[0].clone()],
                vec![t[1].clone(), t[2].clone()],
            );
        }
    }
    let mut active_release = TSet::new();
    for (b_key, entries) in &releases_by_branch {
        meter.step()?;
        if let Some(max_h) = max_vals(entries.iter().map(|e| &e[1])) {
            for e in entries {
                meter.step()?;
                if e[1] == max_h {
                    active_release.insert(vec![b_key[0].clone(), e[0].clone()]);
                }
            }
        }
    }
    out.insert_set("active_release", &active_release);

    // has_explicit_route & resolved_branch via min(Priority)
    let mut routes_by_principal = TMap::new();
    let mut has_explicit_route = TSet::new();
    for t in rel_iter(facts, "route") {
        if t.len() == 3 {
            meter.step()?;
            has_explicit_route.insert(vec![t[0].clone()]);
            tmap_insert(
                &mut routes_by_principal,
                vec![t[0].clone()],
                vec![t[1].clone(), t[2].clone()],
            );
        }
    }
    out.insert_set("has_explicit_route", &has_explicit_route);

    for (p_key, entries) in &routes_by_principal {
        meter.step()?;
        if let Some(best_p) = min_vals(entries.iter().map(|e| &e[1])) {
            for e in entries {
                meter.step()?;
                if e[1] == best_p {
                    out.insert("resolved_branch", vec![p_key[0].clone(), e[0].clone()]);
                }
            }
        }
    }
    let visitors = collect_col0(facts, "visitor", 1);
    for v in &visitors {
        if !has_explicit_route.contains(v) {
            for db in &default_branches {
                meter.step()?;
                out.insert("resolved_branch", vec![v[0].clone(), db.clone()]);
            }
        }
    }

    // Builder sanctions & verified builds
    let mut guilty_verdicts = TSet::new();
    for t in rel_iter(facts, "challenge_verdict") {
        if t.len() == 3 && t[2].is_str("guilty") {
            guilty_verdicts.insert(vec![t[0].clone(), t[1].clone()]);
        }
    }
    let mut sanctioned_builder = TSet::new();
    for t in rel_iter(facts, "challenge") {
        if t.len() == 4 {
            meter.step()?;
            if tset_has2(&guilty_verdicts, &t[2], &t[1]) {
                sanctioned_builder.insert(vec![t[1].clone()]);
            }
        }
    }
    out.insert_set("sanctioned_builder", &sanctioned_builder);

    let mut active_builder = TSet::new();
    for t in rel_iter(facts, "trusted_builder") {
        if t.len() == 1 {
            meter.step()?;
            if !tset_has1(&sanctioned_builder, &t[0]) {
                active_builder.insert(vec![t[0].clone()]);
            }
        }
    }
    out.insert_set("active_builder", &active_builder);

    let derives_ok = collect_exact(facts, "__derives", 2);
    let mut verified_build = TSet::new();
    for t in rel_iter(facts, "claim") {
        if t.len() == 3 {
            meter.step()?;
            if tset_has1(&active_builder, &t[0]) && tset_has2(&derives_ok, &t[1], &t[2]) {
                verified_build.insert(vec![t[2].clone()]);
            }
        }
    }
    out.insert_set("verified_build", &verified_build);

    // servable(Branch, Tree)
    let require_verified = collect_col0(facts, "require_verified_build", 1);
    for ar in &active_release {
        meter.step()?;
        if tset_has1(&require_verified, &ar[0]) {
            if tset_has1(&verified_build, &ar[1]) {
                out.insert("servable", ar.clone());
            }
        } else {
            out.insert("servable", ar.clone());
        }
    }

    // can_read_branch(Principal, Branch)
    let log_members = collect_col0(facts, "log_member", 1);
    let branch_policies = collect_exact(facts, "branch_read_policy", 2);
    let hidden_branches = collect_col0(facts, "hidden_branch", 1);
    let branch_allows = collect_exact(facts, "branch_read_allow", 2);
    let v_all = Val::s("all");
    let v_members = Val::s("members");
    let v_restricted = Val::s("restricted");

    for t in rel_iter(facts, "branch_read_request") {
        if t.len() != 2 {
            continue;
        }
        meter.step()?;
        let (principal, branch) = (&t[0], &t[1]);
        let hidden = tset_has1(&hidden_branches, branch);
        let allow_all = !hidden
            && public_read_enabled
            && tset_has1(&visitors, principal)
            && tset_has2(&branch_policies, branch, &v_all);
        let allow_members = !hidden
            && has_log_id
            && tset_has1(&log_members, principal)
            && tset_has2(&branch_policies, branch, &v_members);
        let allow_restricted = tset_has2(&branch_policies, branch, &v_restricted)
            && tset_has2(&branch_allows, branch, principal);
        if allow_all || allow_members || allow_restricted {
            out.insert("can_read_branch", vec![principal.clone(), branch.clone()]);
        }
    }

    // retained_root(LogId, Root)
    let retain_auth = collect_exact(facts, "retain_authorized", 2);
    let retention_released = collect_exact(facts, "retention_released", 2);
    for t in rel_iter(facts, "retention") {
        if t.len() == 3 {
            meter.step()?;
            if tset_has2(&retain_auth, &t[1], &t[0]) && !tset_has2(&retention_released, &t[0], &t[2]) {
                out.insert("retained_root", vec![t[0].clone(), t[2].clone()]);
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 6: fuelAndNotifications
// ---------------------------------------------------------------------------

fn eval_fuel_and_notifications(
    facts: &mut RelMap,
    current_time: Option<i128>,
    meter: &mut FuelMeter,
) -> Result<PresetOutput, ()> {
    // Ingress windows come from config("ingress_window_ms", W); the fuel window is fixed at 60 s
    let ingress_windows: Vec<i128> = config_vals(facts, "ingress_window_ms")
        .into_iter()
        .filter_map(|v| match v {
            Val::Int(w) if *w > 0 => Some(*w),
            _ => None,
        })
        .collect();
    if let Some(now_ms) = current_time {
        let min_bucket = now_ms.div_euclid(60_000);
        if let Some(fu) = facts.get_mut("fuel_usage") {
            fu.retain(|t| {
                if let Some(Val::Int(ts)) = t.get(4) {
                    ts.div_euclid(60_000) >= min_bucket
                } else {
                    true
                }
            });
        }
        if let Some(ie) = facts.get_mut("ingress_event") {
            // Keep an event while it is in the current bucket of any ingress window
            let windows: Vec<i128> = if ingress_windows.is_empty() { vec![60_000] } else { ingress_windows.clone() };
            ie.retain(|t| {
                if let Some(Val::Int(ts)) = t.get(2) {
                    windows.iter().any(|w| ts.div_euclid(*w) >= now_ms.div_euclid(*w))
                } else {
                    true
                }
            });
        }
    }

    let mut out = PresetOutput::new();

    let mut clock_buckets = TSet::new();
    let mut ingress_clock_buckets = TSet::new();
    for now in config_vals(facts, "clock_time") {
        if let Some(b) = now.bucket(60_000) {
            clock_buckets.insert(vec![b]);
        }
        for w in &ingress_windows {
            if let Some(b) = now.bucket(*w) {
                ingress_clock_buckets.insert(vec![b]);
            }
        }
    }
    let rate_limits: Vec<Val> = config_vals(facts, "ingress_rate_limit")
        .into_iter()
        .cloned()
        .collect();
    let bad_notice_thresholds: Vec<Val> = config_vals(facts, "bad_notice_threshold")
        .into_iter()
        .cloned()
        .collect();
    let paranoid_metered = config_has(facts, "paranoid_fuel_metered", "true");
    let principal_active = collect_col0(facts, "principal_active", 1);

    // 1. fuel_usage_bucket(Principal, Topic, Bucket, FactId, Fuel)
    let mut fuel_usage_by_ptb = TMap::new();
    for t in rel_iter(facts, "fuel_usage") {
        if t.len() != 5 {
            continue;
        }
        meter.step()?;
        let (principal, topic, fact_id, fuel, time) = (&t[0], &t[1], &t[2], &t[3], &t[4]);
        if let Some(bucket) = time.bucket(60_000) {
            tmap_insert(
                &mut fuel_usage_by_ptb,
                vec![principal.clone(), topic.clone(), bucket.clone()],
                vec![fact_id.clone(), fuel.clone()],
            );
            out.insert(
                "fuel_usage_bucket",
                vec![
                    principal.clone(),
                    topic.clone(),
                    bucket,
                    fact_id.clone(),
                    fuel.clone(),
                ],
            );
        }
    }

    // fuel_quota_ok(Principal, Topic, Bucket)
    let quota_caps = index_binary(facts, "fuel_quota_cap");
    let mut fuel_quota_ok_pt = TSet::new();
    for t in rel_iter(facts, "fuel_request") {
        if t.len() != 2 {
            continue;
        }
        let (principal, topic) = (&t[0], &t[1]);
        if !tset_has1(&principal_active, principal) {
            continue;
        }
        let Some(caps) = quota_caps.get(&vec![topic.clone()]) else {
            continue;
        };
        for b_t in &clock_buckets {
            meter.step()?;
            let bucket = &b_t[0];
            let fuels: Vec<Val> = fuel_usage_by_ptb
                .get(&vec![principal.clone(), topic.clone(), bucket.clone()])
                .map(|entries| entries.iter().map(|e| e[1].clone()).collect())
                .unwrap_or_default();
            if let Some(total) = sum_vals(&fuels) {
                if caps.iter().any(|cap| total.le_ordered(&cap[0])) {
                    fuel_quota_ok_pt.insert(vec![principal.clone(), topic.clone()]);
                    out.insert(
                        "fuel_quota_ok",
                        vec![principal.clone(), topic.clone(), bucket.clone()],
                    );
                }
            }
        }
    }

    // 2. fuel_unmetered(Principal, Topic)
    if !paranoid_metered {
        for t in rel_iter(facts, "unmetered_allow") {
            if t.len() == 2 {
                meter.step()?;
                if tset_has1(&principal_active, &t[0]) {
                    out.insert("fuel_unmetered", vec![t[0].clone(), t[1].clone()]);
                }
            }
        }
    }

    // 3. fuel_budget(Principal, Topic, MaxFuel)
    let default_fuels = index_binary(facts, "topic_default_fuel");
    for pt in &fuel_quota_ok_pt {
        if let Some(max_fuels) = default_fuels.get(&vec![pt[1].clone()]) {
            for mf in max_fuels {
                meter.step()?;
                out.insert(
                    "fuel_budget",
                    vec![pt[0].clone(), pt[1].clone(), mf[0].clone()],
                );
            }
        }
    }

    // 4. prepaid_fuel_budget(FactId, Principal, Topic, Budget)
    let balances = index_binary(facts, "prepaid_balance");
    let per_fact_caps = index_binary(facts, "domain_per_fact_cap");
    for t in rel_iter(facts, "tx_gas_request") {
        if t.len() != 5 {
            continue;
        }
        let (fact_id, principal, topic, gas_limit, max_fee) =
            (&t[0], &t[1], &t[2], &t[3], &t[4]);
        let Some(cost) = gas_limit.mul(max_fee) else {
            continue;
        };
        let Some(bals) = balances.get(&vec![principal.clone()]) else {
            continue;
        };
        let Some(caps) = per_fact_caps.get(&vec![topic.clone()]) else {
            continue;
        };
        if !bals.iter().any(|b| b[0].ge_ordered(&cost)) {
            continue;
        }
        for cap in caps {
            meter.step()?;
            if let Some(budget) = gas_limit.min_val(&cap[0]) {
                out.insert(
                    "prepaid_fuel_budget",
                    vec![fact_id.clone(), principal.clone(), topic.clone(), budget],
                );
            }
        }
    }

    // 5. ingress_bucket_event & rate_allowed
    let mut ingress_events_by_pb = TMap::new();
    for t in rel_iter(facts, "ingress_event") {
        if t.len() != 3 {
            continue;
        }
        meter.step()?;
        let (principal, event_id, time) = (&t[0], &t[1], &t[2]);
        for w in &ingress_windows {
            if let Some(bucket) = time.bucket(*w) {
                tmap_insert(
                    &mut ingress_events_by_pb,
                    vec![principal.clone(), bucket.clone()],
                    vec![event_id.clone()],
                );
                out.insert(
                    "ingress_bucket_event",
                    vec![principal.clone(), bucket, event_id.clone()],
                );
            }
        }
    }

    let mut rate_allowed = TSet::new();
    for p_t in &principal_active {
        for b_t in &ingress_clock_buckets {
            meter.step()?;
            let key = vec![p_t[0].clone(), b_t[0].clone()];
            let cnt = ingress_events_by_pb.get(&key).map_or(0, |s| s.len()) as i128;
            let cnt_val = Val::Int(cnt);
            if rate_limits.iter().any(|rl| cnt_val.lt_ordered(rl)) {
                rate_allowed.insert(key);
            }
        }
    }
    out.insert_set("rate_allowed", &rate_allowed);

    // 6. confirmed_bad_notice, notify_revoked, can(Sender, "notify", Group)
    let label_holders = collect_exact(facts, "label_holder", 2);
    let mut confirms_by_gsf = TMap::new();
    for t in rel_iter(facts, "bad_notice_confirm") {
        if t.len() == 4 {
            tmap_insert(
                &mut confirms_by_gsf,
                vec![t[0].clone(), t[1].clone(), t[2].clone()],
                vec![t[3].clone()],
            );
        }
    }

    let mut confirmed_by_gs = TMap::new();
    for t in rel_iter(facts, "bad_notice") {
        if t.len() != 4 {
            continue;
        }
        meter.step()?;
        let (group, sender, fact_id, reporter) = (&t[0], &t[1], &t[2], &t[3]);
        if reporter == sender || !tset_has2(&label_holders, group, reporter) {
            continue;
        }
        if let Some(confirmers) =
            confirms_by_gsf.get(&vec![group.clone(), sender.clone(), fact_id.clone()])
        {
            let ok = confirmers.iter().any(|conf| {
                &conf[0] != sender
                    && &conf[0] != reporter
                    && tset_has2(&label_holders, group, &conf[0])
            });
            if ok {
                tmap_insert(
                    &mut confirmed_by_gs,
                    vec![group.clone(), sender.clone()],
                    vec![fact_id.clone()],
                );
                out.insert(
                    "confirmed_bad_notice",
                    vec![group.clone(), sender.clone(), fact_id.clone()],
                );
            }
        }
    }

    let mut notify_revoked = TSet::new();
    for gs in &label_holders {
        meter.step()?;
        let cnt = confirmed_by_gs.get(gs).map_or(0, |s| s.len()) as i128;
        let cnt_val = Val::Int(cnt);
        if bad_notice_thresholds.iter().any(|k| cnt_val.ge_ordered(k)) {
            notify_revoked.insert(gs.clone());
        }
    }
    out.insert_set("notify_revoked", &notify_revoked);

    let v_notify = Val::s("notify");
    for gs in &label_holders {
        if notify_revoked.contains(gs) {
            continue;
        }
        for b_t in &ingress_clock_buckets {
            meter.step()?;
            if tset_has2(&rate_allowed, &gs[1], &b_t[0]) {
                out.insert("can", vec![gs[1].clone(), v_notify.clone(), gs[0].clone()]);
                break;
            }
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------
// Preset 7: paranoidAxes
// ---------------------------------------------------------------------------

fn eval_paranoid_axes(facts: &RelMap, meter: &mut FuelMeter) -> Result<PresetOutput, ()> {
    let mut out = PresetOutput::new();

    let trust_axes = collect_exact(facts, "trust_axis", 2);
    let has_axis = |axis: &str, level: &str| tset_has2(&trust_axes, &Val::s(axis), &Val::s(level));

    let adm_default = has_axis("admission", "default");
    let adm_inter = has_axis("admission", "intermediate");
    let adm_hard = has_axis("admission", "hardened");
    let dp_default = has_axis("data_path", "default");
    let dp_hard = has_axis("data_path", "hardened");
    let md_default = has_axis("metadata", "default");
    let md_hard = has_axis("metadata", "hardened");

    meter.step()?;
    let t_true = vec![Val::s("true")];

    if adm_hard && dp_hard && md_hard {
        out.insert("paranoid_active", t_true.clone());
    }
    if adm_default {
        out.insert("self_admission_allowed", t_true.clone());
    }
    if adm_default || adm_inter {
        out.insert("passkey_keyring_allowed", t_true.clone());
    }
    if adm_hard {
        out.insert("member_cosign_required", t_true.clone());
    }
    if dp_default {
        out.insert("service_enforcement_allowed", t_true.clone());
        out.insert("hosted_mcp_allowed", t_true.clone());
        out.insert("service_roots_trusted", t_true.clone());
    }
    if md_default {
        out.insert("layer2_opaque_tags_allowed", t_true.clone());
        out.insert("public_branding_allowed", t_true.clone());
    }
    if md_hard {
        out.insert("outer_metadata_hidden", t_true.clone());
        out.insert("layer1_wakeups_only", t_true.clone());
    }

    // path_allowed(PathId)
    for t in rel_iter(facts, "path_spec") {
        if t.len() != 2 {
            continue;
        }
        meter.step()?;
        if t[1].is_str("cryptographic") || (t[1].is_str("service") && dp_default) {
            out.insert("path_allowed", vec![t[0].clone()]);
        }
    }

    // invalid_axis_combination(Domain, "hardened_metadata_requires_arrival_order")
    let mut has_invalid_combo = false;
    if md_hard {
        let v_reason = Val::s("hardened_metadata_requires_arrival_order");
        for t in rel_iter(facts, "clock_config") {
            if t.len() != 3 {
                continue;
            }
            meter.step()?;
            if t[1].is_str("blind") && !t[2].is_str("arrival") {
                has_invalid_combo = true;
                out.insert("invalid_axis_combination", vec![t[0].clone(), v_reason.clone()]);
            }
        }
    }

    // can_downgrade_axis(Actor, Axis)
    let revoked_devices = collect_col0(facts, "revoked_device", 1);
    let field_ok = collect_exact(facts, "__field", 3);
    let v_subj = Val::s("subject");
    let v_dev = Val::s("device");
    let v_hard = Val::s("hardened");
    let v_inter = Val::s("intermediate");

    let mut device_attested_actors = TSet::new();
    for t in rel_iter(facts, "owner_admin_attestation") {
        if t.len() == 2 {
            meter.step()?;
            if tset_has3(&field_ok, &t[1], &v_subj, &v_dev) {
                device_attested_actors.insert(vec![t[0].clone()]);
            }
        }
    }
    for t in rel_iter(facts, "downgrade_request") {
        if t.len() != 2 {
            continue;
        }
        meter.step()?;
        let (actor, axis) = (&t[0], &t[1]);
        if tset_has1(&revoked_devices, actor) || !tset_has1(&device_attested_actors, actor) {
            continue;
        }
        if tset_has2(&trust_axes, axis, &v_hard) || tset_has2(&trust_axes, axis, &v_inter) {
            out.insert("can_downgrade_axis", vec![actor.clone(), axis.clone()]);
        }
    }

    // reject "no_invalid_axis_combinations" if invalid_axis_combination(_, _);
    out.checks.push(CheckOut {
        index: 0,
        mode: "reject",
        label: "no_invalid_axis_combinations",
        passed: !has_invalid_combo,
    });

    Ok(out)
}
