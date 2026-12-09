//! General deterministic pure-WASM stratified Datalog evaluator.
//!
//! Replaces hardcoded Rust preset twins with one general engine that executes any
//! stratified Chronolog Datalog program (all 7 standard presets and custom programs)
//! using `BTreeMap`/`BTreeSet` only, zero external crates, and deterministic logical fuel.
//!
//! It runs the reference interpreter's algorithm (`reference.ts`, DATALOG_SPEC §6.2 / §7):
//! semi-naive strata (the delta atom joined first when its arguments are plain, earlier atoms
//! reading `total \ delta`, recursive strata seeded with their asserted facts) and hash-index
//! probes on the ground argument positions of every atom. Its step counter is the reference's
//! `sqlSteps`: one per tuple of a probed bucket (one per fully ground probe of a non-empty
//! relation), aggregate row and rule-level rank entry.

use core::cell::RefCell;
use core::fmt::Write as _;
use std::collections::{BTreeMap, BTreeSet};

use crate::val::{
    encode_canonical, encode_wire_val, escape_wire_str, has_refusal, max_vals, min_vals,
    needs_record_order, normalize_f64_bits, record_len, refuse, sum_vals, take_refusal, FuelMeter,
    Val, ERR_RECORD_ORDER, ERR_UNENCODABLE,
};

pub const MAGIC: &[u8; 5] = b"CDLG\x01";

#[derive(Clone, Copy, PartialEq, Eq)]
enum BinOp {
    Add,
    Sub,
    Mul,
    Div,
    Rem,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CmpOp {
    Eq,
    Ne,
    Lt,
    Le,
    Gt,
    Ge,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CallFn {
    MinVal,
    MaxVal,
    Len,
    Concat,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum AggOp {
    Count,
    Sum,
    Min,
    Max,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CheckMode {
    If,
    All,
    Reject,
}

#[derive(Clone)]
enum Expr {
    Var(u16),
    Wildcard,
    Lit(Val),
    Bin(BinOp, Box<Expr>, Box<Expr>),
    UnaryNeg(Box<Expr>),
    Bucket(Box<Expr>, Box<Expr>),
    Call(CallFn, Vec<Expr>),
    Tuple(Vec<Expr>),
}

#[derive(Clone)]
enum Lit {
    PosAtom {
        rel: u16,
        args: Vec<Expr>,
    },
    NegAtom {
        rel: u16,
        args: Vec<Expr>,
    },
    Compare {
        op: CmpOp,
        left: Expr,
        right: Expr,
    },
    Bind {
        var: u16,
        expr: Expr,
    },
    Aggregate {
        op: AggOp,
        targets: Vec<Expr>,
        bind_var: Option<u16>,
        compare: Option<(CmpOp, Expr)>,
        sub_body: Vec<Lit>,
    },
    Rank {
        key: Expr,
        order: Expr,
        rank_var: u16,
        sub_body: Option<Vec<Lit>>,
    },
}

struct Rule {
    num_vars: usize,
    head_rel: u16,
    head_args: Vec<Expr>,
    body: Vec<Lit>,
}

struct Stratum {
    recursive: bool,
    rel_ids: BTreeSet<u16>,
    rules: Vec<Rule>,
}

struct Check {
    index: u16,
    mode: CheckMode,
    label: String,
    num_vars: usize,
    body: Vec<Lit>,
}

struct RelDecl {
    name: String,
    is_derived: bool,
}

struct Program {
    rels: Vec<RelDecl>,
    ground_facts: Vec<(u16, Vec<Val>)>,
    strata: Vec<Stratum>,
    checks: Vec<Check>,
    budget_steps: i64,
    base_facts: Vec<(u16, Vec<Val>)>,
}

struct Reader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn take(&mut self, n: usize) -> Result<&'a [u8], i32> {
        if self.pos.saturating_add(n) > self.buf.len() {
            return Err(-2);
        }
        let s = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(s)
    }

    fn u8(&mut self) -> Result<u8, i32> {
        Ok(self.take(1)?[0])
    }

    fn u16(&mut self) -> Result<u16, i32> {
        let b = self.take(2)?;
        Ok(u16::from_le_bytes([b[0], b[1]]))
    }

    fn u32(&mut self) -> Result<u32, i32> {
        let b = self.take(4)?;
        Ok(u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
    }

    fn u64(&mut self) -> Result<u64, i32> {
        let b = self.take(8)?;
        Ok(u64::from_le_bytes([
            b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7],
        ]))
    }

    fn i64(&mut self) -> Result<i64, i32> {
        Ok(self.u64()? as i64)
    }

    fn i128(&mut self) -> Result<i128, i32> {
        let b = self.take(16)?;
        let mut arr = [0u8; 16];
        arr.copy_from_slice(b);
        Ok(i128::from_le_bytes(arr))
    }

    fn bytes(&mut self) -> Result<Vec<u8>, i32> {
        let len = self.u32()? as usize;
        Ok(self.take(len)?.to_vec())
    }

    fn string(&mut self) -> Result<String, i32> {
        let len = self.u32()? as usize;
        let raw = self.take(len)?;
        core::str::from_utf8(raw)
            .map(|s| s.to_string())
            .map_err(|_| -3)
    }

    fn val(&mut self) -> Result<Val, i32> {
        match self.u8()? {
            0 => Ok(Val::Null),
            1 => Ok(Val::Bool(self.u8()? != 0)),
            2 => Ok(Val::Int(self.i128()?)),
            3 => Ok(Val::Float(normalize_f64_bits(self.u64()?))),
            4 => Ok(Val::Str(self.string()?)),
            5 => Ok(Val::Bytes(self.bytes()?)),
            6 => Ok(Val::Record(self.bytes()?)),
            _ => Err(-4),
        }
    }

    fn cmp_op(&mut self) -> Result<CmpOp, i32> {
        match self.u8()? {
            0 => Ok(CmpOp::Eq),
            1 => Ok(CmpOp::Ne),
            2 => Ok(CmpOp::Lt),
            3 => Ok(CmpOp::Le),
            4 => Ok(CmpOp::Gt),
            5 => Ok(CmpOp::Ge),
            _ => Err(-5),
        }
    }

    fn expr(&mut self) -> Result<Expr, i32> {
        match self.u8()? {
            0 => Ok(Expr::Var(self.u16()?)),
            1 => Ok(Expr::Wildcard),
            2 => Ok(Expr::Lit(self.val()?)),
            3 => {
                let op = match self.u8()? {
                    0 => BinOp::Add,
                    1 => BinOp::Sub,
                    2 => BinOp::Mul,
                    3 => BinOp::Div,
                    4 => BinOp::Rem,
                    _ => return Err(-6),
                };
                let l = self.expr()?;
                let r = self.expr()?;
                Ok(Expr::Bin(op, Box::new(l), Box::new(r)))
            }
            4 => Ok(Expr::UnaryNeg(Box::new(self.expr()?))),
            5 => {
                let t = self.expr()?;
                let w = self.expr()?;
                Ok(Expr::Bucket(Box::new(t), Box::new(w)))
            }
            6 => {
                let f = match self.u8()? {
                    0 => CallFn::MinVal,
                    1 => CallFn::MaxVal,
                    2 => CallFn::Len,
                    3 => CallFn::Concat,
                    _ => return Err(-7),
                };
                let argc = self.u8()? as usize;
                let mut args = Vec::with_capacity(argc);
                for _ in 0..argc {
                    args.push(self.expr()?);
                }
                Ok(Expr::Call(f, args))
            }
            7 => {
                let len = self.u8()? as usize;
                let mut elems = Vec::with_capacity(len);
                for _ in 0..len {
                    elems.push(self.expr()?);
                }
                Ok(Expr::Tuple(elems))
            }
            _ => Err(-8),
        }
    }

    fn lit(&mut self) -> Result<Lit, i32> {
        match self.u8()? {
            0 => {
                let rel = self.u16()?;
                let arity = self.u8()? as usize;
                let mut args = Vec::with_capacity(arity);
                for _ in 0..arity {
                    args.push(self.expr()?);
                }
                Ok(Lit::PosAtom { rel, args })
            }
            1 => {
                let rel = self.u16()?;
                let arity = self.u8()? as usize;
                let mut args = Vec::with_capacity(arity);
                for _ in 0..arity {
                    args.push(self.expr()?);
                }
                Ok(Lit::NegAtom { rel, args })
            }
            2 => {
                let op = self.cmp_op()?;
                let left = self.expr()?;
                let right = self.expr()?;
                Ok(Lit::Compare { op, left, right })
            }
            3 => {
                let var = self.u16()?;
                let expr = self.expr()?;
                Ok(Lit::Bind { var, expr })
            }
            4 => {
                let op = match self.u8()? {
                    0 => AggOp::Count,
                    1 => AggOp::Sum,
                    2 => AggOp::Min,
                    3 => AggOp::Max,
                    _ => return Err(-9),
                };
                let tcount = self.u8()? as usize;
                let mut targets = Vec::with_capacity(tcount);
                for _ in 0..tcount {
                    targets.push(self.expr()?);
                }
                let bind_var = if self.u8()? != 0 {
                    Some(self.u16()?)
                } else {
                    None
                };
                let compare = if self.u8()? != 0 {
                    let cop = self.cmp_op()?;
                    let rhs = self.expr()?;
                    Some((cop, rhs))
                } else {
                    None
                };
                let scount = self.u16()? as usize;
                let mut sub_body = Vec::with_capacity(scount);
                for _ in 0..scount {
                    sub_body.push(self.lit()?);
                }
                Ok(Lit::Aggregate {
                    op,
                    targets,
                    bind_var,
                    compare,
                    sub_body,
                })
            }
            5 => {
                let key = self.expr()?;
                let order = self.expr()?;
                let rank_var = self.u16()?;
                let has_sub = self.u8()? != 0;
                let sub_body = if has_sub {
                    let scount = self.u16()? as usize;
                    let mut v = Vec::with_capacity(scount);
                    for _ in 0..scount {
                        v.push(self.lit()?);
                    }
                    Some(v)
                } else {
                    None
                };
                Ok(Lit::Rank {
                    key,
                    order,
                    rank_var,
                    sub_body,
                })
            }
            _ => Err(-10),
        }
    }

    fn fact_list(&mut self) -> Result<Vec<(u16, Vec<Val>)>, i32> {
        let count = self.u32()? as usize;
        let mut out = Vec::with_capacity(count);
        for _ in 0..count {
            let rel = self.u16()?;
            let arity = self.u8()? as usize;
            let mut tuple = Vec::with_capacity(arity);
            for _ in 0..arity {
                tuple.push(self.val()?);
            }
            out.push((rel, tuple));
        }
        Ok(out)
    }
}

fn decode_program(buf: &[u8]) -> Result<Program, i32> {
    let mut r = Reader::new(buf);
    if r.take(5)? != MAGIC {
        return Err(-1);
    }
    let num_rels = r.u16()? as usize;
    let mut rels = Vec::with_capacity(num_rels);
    for _ in 0..num_rels {
        let name = r.string()?;
        let is_derived = r.u8()? != 0;
        rels.push(RelDecl { name, is_derived });
    }
    let ground_facts = r.fact_list()?;
    let num_strata = r.u16()? as usize;
    let mut strata = Vec::with_capacity(num_strata);
    for _ in 0..num_strata {
        let recursive = r.u8()? != 0;
        let nsr = r.u16()? as usize;
        let mut rel_ids = BTreeSet::new();
        for _ in 0..nsr {
            rel_ids.insert(r.u16()?);
        }
        let nrules = r.u16()? as usize;
        let mut rules = Vec::with_capacity(nrules);
        for _ in 0..nrules {
            let num_vars = r.u16()? as usize;
            let head_rel = r.u16()?;
            let harity = r.u8()? as usize;
            let mut head_args = Vec::with_capacity(harity);
            for _ in 0..harity {
                head_args.push(r.expr()?);
            }
            let nbody = r.u16()? as usize;
            let mut body = Vec::with_capacity(nbody);
            for _ in 0..nbody {
                body.push(r.lit()?);
            }
            rules.push(Rule {
                num_vars,
                head_rel,
                head_args,
                body,
            });
        }
        strata.push(Stratum {
            recursive,
            rel_ids,
            rules,
        });
    }
    let num_checks = r.u16()? as usize;
    let mut checks = Vec::with_capacity(num_checks);
    for _ in 0..num_checks {
        let index = r.u16()?;
        let mode = match r.u8()? {
            0 => CheckMode::If,
            1 => CheckMode::All,
            2 => CheckMode::Reject,
            _ => return Err(-11),
        };
        let label = r.string()?;
        let num_vars = r.u16()? as usize;
        let nbody = r.u16()? as usize;
        let mut body = Vec::with_capacity(nbody);
        for _ in 0..nbody {
            body.push(r.lit()?);
        }
        checks.push(Check {
            index,
            mode,
            label,
            num_vars,
            body,
        });
    }
    let budget_steps = r.i64()?;
    let base_facts = r.fact_list()?;
    Ok(Program {
        rels,
        ground_facts,
        strata,
        checks,
        budget_steps,
        base_facts,
    })
}

type Env = Vec<Option<Val>>;
type Tuple = Vec<Val>;
/// `(arity, ground columns)` -> ground values -> the tuples holding them.
type Indexes = BTreeMap<(usize, Vec<usize>), BTreeMap<Tuple, Vec<Tuple>>>;

/// One relation: its tuples plus hash indexes on the column sets atoms probe, built on first use
/// and maintained on every insertion from then on.
#[derive(Default)]
struct Rel {
    set: BTreeSet<Tuple>,
    indexes: RefCell<Indexes>,
}

impl Rel {
    fn insert(&mut self, t: Tuple) -> bool {
        if self.set.contains(&t) {
            return false;
        }
        for ((arity, cols), index) in self.indexes.get_mut().iter_mut() {
            if t.len() == *arity {
                let key: Tuple = cols.iter().map(|&c| t[c].clone()).collect();
                index.entry(key).or_default().push(t.clone());
            }
        }
        self.set.insert(t);
        true
    }

    fn is_empty(&self) -> bool {
        self.set.is_empty()
    }
}

type RelStore = Vec<Rel>;

fn new_store(n: usize) -> RelStore {
    (0..n).map(|_| Rel::default()).collect()
}

fn is_plain(e: &Expr) -> bool {
    matches!(e, Expr::Var(_) | Expr::Wildcard | Expr::Lit(_))
}

/// Every match of `args` in `rel` (minus the tuples of `minus`) under `env`, exactly as
/// `matchAtomInRelation`: nothing for an empty relation; one step for a fully ground atom; otherwise
/// one step per tuple of the bucket the ground positions select (the whole relation when none is
/// ground), matching only the open positions.
fn probe(
    args: &[Expr],
    rel: &Rel,
    minus: Option<&Rel>,
    env: &[Option<Val>],
    meter: &mut FuelMeter,
    out: &mut Vec<Env>,
) -> Result<(), ()> {
    if rel.is_empty() {
        return Ok(());
    }
    let mut ground_cols = Vec::new();
    let mut ground_vals = Vec::new();
    let mut open = Vec::new();
    for (i, a) in args.iter().enumerate() {
        let v = match a {
            Expr::Wildcard => None,
            other => eval_expr(other, env),
        };
        match v {
            Some(v) => {
                ground_cols.push(i);
                ground_vals.push(v);
            }
            None => open.push(i),
        }
    }
    let excluded = |t: &Tuple| minus.is_some_and(|m| m.set.contains(t));
    if open.is_empty() {
        meter.step()?;
        if rel.set.contains(&ground_vals) && !excluded(&ground_vals) {
            out.push(env.to_vec());
        }
        return Ok(());
    }
    let mut visit = |t: &Tuple, meter: &mut FuelMeter| -> Result<(), ()> {
        meter.step()?;
        if t.len() != args.len() || excluded(t) {
            return Ok(());
        }
        let mut next = env.to_vec();
        for &i in &open {
            if !match_pattern(&args[i], &t[i], &mut next) {
                return Ok(());
            }
        }
        out.push(next);
        Ok(())
    };
    if ground_cols.is_empty() {
        for t in &rel.set {
            visit(t, meter)?;
        }
        return Ok(());
    }
    let key = (args.len(), ground_cols);
    if !rel.indexes.borrow().contains_key(&key) {
        let mut index: BTreeMap<Tuple, Vec<Tuple>> = BTreeMap::new();
        for t in rel.set.iter().filter(|t| t.len() == key.0) {
            let k: Tuple = key.1.iter().map(|&c| t[c].clone()).collect();
            index.entry(k).or_default().push(t.clone());
        }
        rel.indexes.borrow_mut().insert(key.clone(), index);
    }
    let indexes = rel.indexes.borrow();
    if let Some(bucket) = indexes.get(&key).and_then(|i| i.get(&ground_vals)) {
        for t in bucket {
            visit(t, meter)?;
        }
    }
    Ok(())
}

fn eval_expr(expr: &Expr, env: &[Option<Val>]) -> Option<Val> {
    match expr {
        Expr::Var(slot) => env.get(*slot as usize).and_then(|v| v.clone()),
        Expr::Wildcard => None,
        Expr::Lit(v) => Some(v.clone()),
        Expr::UnaryNeg(inner) => eval_expr(inner, env)?.neg(),
        Expr::Bin(op, l, r) => {
            let lv = eval_expr(l, env)?;
            let rv = eval_expr(r, env)?;
            match op {
                BinOp::Add => lv.add(&rv),
                BinOp::Sub => lv.sub(&rv),
                BinOp::Mul => lv.mul(&rv),
                BinOp::Div => lv.div(&rv),
                BinOp::Rem => lv.rem(&rv),
            }
        }
        Expr::Bucket(t, w) => {
            let tv = eval_expr(t, env)?;
            let wv = eval_expr(w, env)?;
            match wv {
                Val::Int(win) => tv.bucket(win),
                _ => None,
            }
        }
        Expr::Call(f, args) => {
            let mut vals = Vec::with_capacity(args.len());
            for a in args {
                vals.push(eval_expr(a, env)?);
            }
            match f {
                CallFn::MinVal => {
                    if vals.len() != 2 {
                        return None;
                    }
                    vals[0].min_val(&vals[1])
                }
                CallFn::MaxVal => {
                    if vals.len() != 2 {
                        return None;
                    }
                    vals[0].max_val(&vals[1])
                }
                CallFn::Len => {
                    if vals.len() != 1 {
                        return None;
                    }
                    match &vals[0] {
                        Val::Str(s) => Some(Val::Int(s.len() as i128)),
                        Val::Bytes(b) => Some(Val::Int(b.len() as i128)),
                        Val::Record(b) => record_len(b).map(Val::Int),
                        _ => None,
                    }
                }
                CallFn::Concat => {
                    let mut out = String::new();
                    for v in vals {
                        match v {
                            Val::Str(s) => out.push_str(&s),
                            _ => return None,
                        }
                    }
                    Some(Val::Str(out))
                }
            }
        }
        Expr::Tuple(elems) => {
            let mut vals = Vec::with_capacity(elems.len());
            for e in elems {
                vals.push(eval_expr(e, env)?);
            }
            Some(Val::Tuple(vals))
        }
    }
}

fn eval_cmp(op: CmpOp, l: &Val, r: &Val) -> bool {
    match op {
        CmpOp::Eq => l == r,
        CmpOp::Ne => l != r,
        CmpOp::Lt => l.lt_ordered(r),
        CmpOp::Le => l.le_ordered(r),
        CmpOp::Gt => l.gt_ordered(r),
        CmpOp::Ge => l.ge_ordered(r),
    }
}

fn match_pattern(pat: &Expr, val: &Val, env: &mut [Option<Val>]) -> bool {
    match pat {
        Expr::Wildcard => true,
        Expr::Var(slot) => {
            let idx = *slot as usize;
            if let Some(existing) = &env[idx] {
                existing == val
            } else {
                env[idx] = Some(val.clone());
                true
            }
        }
        other => match eval_expr(other, env) {
            Some(v) => &v == val,
            None => false,
        },
    }
}

fn expr_uses_var(expr: &Expr, var: u16) -> bool {
    match expr {
        Expr::Var(v) => *v == var,
        Expr::Wildcard | Expr::Lit(_) => false,
        Expr::UnaryNeg(e) => expr_uses_var(e, var),
        Expr::Bin(_, l, r) | Expr::Bucket(l, r) => expr_uses_var(l, var) || expr_uses_var(r, var),
        Expr::Call(_, args) | Expr::Tuple(args) => args.iter().any(|a| expr_uses_var(a, var)),
    }
}

fn lit_uses_var(lit: &Lit, var: u16) -> bool {
    match lit {
        Lit::PosAtom { args, .. } | Lit::NegAtom { args, .. } => {
            args.iter().any(|a| expr_uses_var(a, var))
        }
        Lit::Compare { left, right, .. } => expr_uses_var(left, var) || expr_uses_var(right, var),
        Lit::Bind { var: v, expr } => *v == var || expr_uses_var(expr, var),
        Lit::Aggregate {
            targets,
            bind_var,
            compare,
            sub_body,
            ..
        } => {
            *bind_var == Some(var)
                || targets.iter().any(|t| expr_uses_var(t, var))
                || compare.as_ref().is_some_and(|(_, e)| expr_uses_var(e, var))
                || sub_body.iter().any(|l| lit_uses_var(l, var))
        }
        Lit::Rank {
            key,
            order,
            rank_var,
            sub_body,
        } => {
            *rank_var == var
                || expr_uses_var(key, var)
                || expr_uses_var(order, var)
                || sub_body
                    .as_ref()
                    .is_some_and(|b| b.iter().any(|l| lit_uses_var(l, var)))
        }
    }
}

/// Order one rank partition exactly like `reference.ts`: by order value under the canonical total
/// order, ties broken by the canonical binding key. The host assigns variable slots in variable-name
/// order, and every candidate of one partition binds the same variables, so comparing the
/// concatenated canonical encodings of the bound slots equals comparing the reference's
/// `bindingCanonicalKey` (canonical encodings are prefix-free).
fn sort_rank_group(group: &mut Vec<(Val, Env)>) -> Result<(), ()> {
    let mut keyed = Vec::with_capacity(group.len());
    for (ov, env) in group.drain(..) {
        if needs_record_order(&ov) {
            refuse(ERR_RECORD_ORDER);
            return Err(());
        }
        let mut key = Vec::new();
        for v in env.iter().flatten() {
            if !encode_canonical(v, &mut key) {
                refuse(ERR_UNENCODABLE);
                return Err(());
            }
        }
        keyed.push((ov, key, env));
    }
    keyed.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    group.extend(keyed.into_iter().map(|(ov, _, env)| (ov, env)));
    Ok(())
}

fn eval_body(
    body: &[Lit],
    total: &RelStore,
    delta: Option<&RelStore>,
    delta_atom_pos: isize,
    initial: Vec<Env>,
    meter: &mut FuelMeter,
) -> Result<Vec<Env>, ()> {
    if let Some(rank_idx) = body
        .iter()
        .position(|l| matches!(l, Lit::Rank { sub_body: None, .. }))
    {
        if let Lit::Rank {
            key,
            order,
            rank_var,
            sub_body: None,
        } = &body[rank_idx]
        {
            let mut pre = Vec::new();
            let mut post = Vec::new();
            for (i, lit) in body.iter().enumerate() {
                if i == rank_idx {
                    continue;
                }
                if lit_uses_var(lit, *rank_var) {
                    post.push(lit.clone());
                } else {
                    pre.push(lit.clone());
                }
            }
            let pre_envs = eval_flat(&pre, total, delta, delta_atom_pos, initial, meter)?;
            let mut dedup: BTreeSet<Env> = BTreeSet::new();
            for e in pre_envs {
                dedup.insert(e);
            }
            let mut parts: BTreeMap<Val, Vec<(Val, Env)>> = BTreeMap::new();
            for e in dedup {
                if let (Some(kv), Some(ov)) = (eval_expr(key, &e), eval_expr(order, &e)) {
                    parts.entry(kv).or_default().push((ov, e));
                }
            }
            let mut ranked = Vec::new();
            for (_kv, mut group) in parts {
                sort_rank_group(&mut group)?;
                for (i, (_ov, mut e)) in group.into_iter().enumerate() {
                    meter.step()?;
                    let rv = Val::Int((i + 1) as i128);
                    let slot = *rank_var as usize;
                    match &e[slot] {
                        None => {
                            e[slot] = Some(rv);
                            ranked.push(e);
                        }
                        Some(ex) if ex == &rv => ranked.push(e),
                        _ => {}
                    }
                }
            }
            if post.is_empty() {
                return Ok(ranked);
            }
            return eval_flat(&post, total, None, -1, ranked, meter);
        }
    }

    eval_flat(body, total, delta, delta_atom_pos, initial, meter)
}

fn eval_flat(
    body: &[Lit],
    total: &RelStore,
    delta: Option<&RelStore>,
    delta_atom_pos: isize,
    mut envs: Vec<Env>,
    meter: &mut FuelMeter,
) -> Result<Vec<Env>, ()> {
    // Positive atoms carry their ordinal; a semi-naive delta atom with plain arguments joins first.
    let delta_index = if delta.is_some() { delta_atom_pos } else { -1 };
    let mut order: Vec<(usize, isize)> = Vec::with_capacity(body.len());
    let mut ordinal: isize = 0;
    for (i, lit) in body.iter().enumerate() {
        if let Lit::PosAtom { args, .. } = lit {
            if ordinal == delta_index && !order.is_empty() && args.iter().all(is_plain) {
                order.insert(0, (i, ordinal));
            } else {
                order.push((i, ordinal));
            }
            ordinal += 1;
        } else {
            order.push((i, -1));
        }
    }

    // A positive atom over an empty relation matches nothing, so neither does the body: no literal runs
    for &(lit_idx, atom_ordinal) in &order {
        if let Lit::PosAtom { rel, .. } = &body[lit_idx] {
            let set = match delta {
                Some(d) if atom_ordinal == delta_index => &d[*rel as usize],
                _ => &total[*rel as usize],
            };
            if set.is_empty() {
                return Ok(Vec::new());
            }
        }
    }

    for (lit_idx, atom_ordinal) in order {
        let lit = &body[lit_idx];
        if envs.is_empty() {
            return Ok(envs);
        }
        let mut next = Vec::new();
        match lit {
            Lit::PosAtom { rel, args } => {
                let rel_idx = *rel as usize;
                let (set, minus) = match delta {
                    Some(d) if atom_ordinal == delta_index => (&d[rel_idx], None),
                    Some(d) if atom_ordinal < delta_index => (&total[rel_idx], Some(&d[rel_idx])),
                    _ => (&total[rel_idx], None),
                };
                for env in &envs {
                    probe(args, set, minus, env, meter, &mut next)?;
                }
            }
            Lit::NegAtom { rel, args } => {
                let set = &total[*rel as usize];
                let mut matches = Vec::new();
                for env in envs {
                    matches.clear();
                    probe(args, set, None, &env, meter, &mut matches)?;
                    if matches.is_empty() {
                        next.push(env);
                    }
                }
            }
            Lit::Bind { var, expr } => {
                let slot = *var as usize;
                for mut env in envs {
                    if let Some(val) = eval_expr(expr, &env) {
                        match &env[slot] {
                            None => {
                                env[slot] = Some(val);
                                next.push(env);
                            }
                            Some(ex) if ex == &val => next.push(env),
                            _ => {}
                        }
                    }
                }
            }
            Lit::Compare { op, left, right } => {
                for mut env in envs {
                    if *op == CmpOp::Eq {
                        if let Expr::Var(slot) = left {
                            if env[*slot as usize].is_none() {
                                if let Some(rv) = eval_expr(right, &env) {
                                    env[*slot as usize] = Some(rv);
                                    next.push(env);
                                }
                                continue;
                            }
                        }
                        if let Expr::Var(slot) = right {
                            if env[*slot as usize].is_none() {
                                if let Some(lv) = eval_expr(left, &env) {
                                    env[*slot as usize] = Some(lv);
                                    next.push(env);
                                }
                                continue;
                            }
                        }
                    }
                    if let (Some(lv), Some(rv)) = (eval_expr(left, &env), eval_expr(right, &env)) {
                        if eval_cmp(*op, &lv, &rv) {
                            next.push(env);
                        }
                    }
                }
            }
            Lit::Aggregate {
                op,
                targets,
                bind_var,
                compare,
                sub_body,
            } => {
                for mut env in envs {
                    let sub_envs = eval_body(sub_body, total, None, -1, vec![env.clone()], meter)?;
                    let agg_val = match op {
                        AggOp::Count => {
                            let mut distinct: BTreeSet<Vec<Val>> = BTreeSet::new();
                            for se in &sub_envs {
                                meter.step()?;
                                let mut vals = Vec::with_capacity(targets.len());
                                let mut ok = true;
                                for t in targets {
                                    if let Some(v) = eval_expr(t, se) {
                                        vals.push(v);
                                    } else {
                                        ok = false;
                                        break;
                                    }
                                }
                                if ok {
                                    distinct.insert(vals);
                                }
                            }
                            Some(Val::Int(distinct.len() as i128))
                        }
                        AggOp::Sum | AggOp::Min | AggOp::Max => {
                            let mut seen: BTreeSet<Env> = BTreeSet::new();
                            let mut vals = Vec::new();
                            for se in sub_envs {
                                meter.step()?;
                                if seen.insert(se.clone()) {
                                    if let Some(v) = eval_expr(&targets[0], &se) {
                                        vals.push(v);
                                    }
                                }
                            }
                            match op {
                                AggOp::Sum => sum_vals(&vals),
                                AggOp::Min => min_vals(vals.iter()),
                                AggOp::Max => max_vals(vals.iter()),
                                AggOp::Count => unreachable!(),
                            }
                        }
                    };
                    let Some(agg_val) = agg_val else { continue };
                    if let Some(slot) = bind_var {
                        let idx = *slot as usize;
                        match &env[idx] {
                            None => {
                                env[idx] = Some(agg_val);
                                next.push(env);
                            }
                            Some(ex) if ex == &agg_val => next.push(env),
                            _ => {}
                        }
                    } else if let Some((cop, rhs)) = compare {
                        if let Some(rv) = eval_expr(rhs, &env) {
                            if eval_cmp(*cop, &agg_val, &rv) {
                                next.push(env);
                            }
                        }
                    }
                }
            }
            Lit::Rank {
                key,
                order,
                rank_var,
                sub_body: Some(sb),
            } => {
                let slot = *rank_var as usize;
                for env in envs {
                    let sub_envs = eval_body(sb, total, None, -1, vec![env], meter)?;
                    let mut parts: BTreeMap<Val, Vec<(Val, Env)>> = BTreeMap::new();
                    for se in sub_envs {
                        if let (Some(kv), Some(ov)) = (eval_expr(key, &se), eval_expr(order, &se)) {
                            parts.entry(kv).or_default().push((ov, se));
                        }
                    }
                    for (_kv, mut group) in parts {
                        sort_rank_group(&mut group)?;
                        for (i, (_ov, mut e)) in group.into_iter().enumerate() {
                            let rv = Val::Int((i + 1) as i128);
                            match &e[slot] {
                                None => {
                                    e[slot] = Some(rv);
                                    next.push(e);
                                }
                                Some(ex) if ex == &rv => next.push(e),
                                _ => {}
                            }
                        }
                    }
                }
            }
            Lit::Rank { sub_body: None, .. } => {}
        }
        envs = next;
    }
    Ok(envs)
}

fn fire_rule(
    rule: &Rule,
    total: &RelStore,
    delta: Option<&RelStore>,
    stratum_rels: &BTreeSet<u16>,
    out_delta: &mut RelStore,
    meter: &mut FuelMeter,
) -> Result<(), ()> {
    let hrel = rule.head_rel as usize;
    let init = vec![vec![None; rule.num_vars]];

    let emit = |envs: Vec<Env>, out_delta: &mut RelStore| {
        for env in envs {
            let mut tuple = Vec::with_capacity(rule.head_args.len());
            let mut ok = true;
            for arg in &rule.head_args {
                if let Some(v) = eval_expr(arg, &env) {
                    tuple.push(v);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok && !total[hrel].set.contains(&tuple) {
                out_delta[hrel].insert(tuple);
            }
        }
    };

    let Some(d) = delta else {
        let envs = eval_body(&rule.body, total, None, -1, init, meter)?;
        emit(envs, out_delta);
        return Ok(());
    };

    let mut atom_seq: isize = 0;
    for lit in &rule.body {
        if let Lit::PosAtom { rel, .. } = lit {
            let pos = atom_seq;
            atom_seq += 1;
            if stratum_rels.contains(rel) && !d[*rel as usize].is_empty() {
                let envs = eval_body(&rule.body, total, Some(d), pos, init.clone(), meter)?;
                emit(envs, out_delta);
            }
        }
    }
    Ok(())
}

fn eval_check(chk: &Check, total: &RelStore, meter: &mut FuelMeter) -> Result<bool, ()> {
    let init = vec![vec![None; chk.num_vars]];
    match chk.mode {
        CheckMode::If => Ok(!eval_body(&chk.body, total, None, -1, init, meter)?.is_empty()),
        CheckMode::Reject => Ok(eval_body(&chk.body, total, None, -1, init, meter)?.is_empty()),
        CheckMode::All => {
            let premises: Vec<Lit> = chk
                .body
                .iter()
                .filter(|l| matches!(l, Lit::PosAtom { .. }))
                .cloned()
                .collect();
            let constraints: Vec<Lit> = chk
                .body
                .iter()
                .filter(|l| !matches!(l, Lit::PosAtom { .. }))
                .cloned()
                .collect();
            if premises.is_empty() {
                return Ok(!eval_body(&constraints, total, None, -1, init, meter)?.is_empty());
            }
            let p_envs = eval_body(&premises, total, None, -1, init, meter)?;
            for pe in p_envs {
                let ok = eval_body(&constraints, total, None, -1, vec![pe], meter)?;
                if ok.is_empty() {
                    return Ok(false);
                }
            }
            Ok(true)
        }
    }
}

pub fn evaluate_program_bin(buf: &[u8]) -> Result<String, i32> {
    take_refusal();
    let prog = decode_program(buf)?;
    let num_rels = prog.rels.len();
    let mut total: RelStore = new_store(num_rels);
    // Asserted facts per relation: they seed the first delta of a recursive stratum (as in `evaluateStratum`)
    let mut asserted: Vec<BTreeSet<Tuple>> = vec![BTreeSet::new(); num_rels];
    let mut meter = FuelMeter::new(prog.budget_steps);

    for (rel, tuple) in prog.ground_facts.into_iter().chain(prog.base_facts) {
        if (rel as usize) < num_rels {
            asserted[rel as usize].insert(tuple.clone());
            total[rel as usize].insert(tuple);
        }
    }

    let mut check_results: Vec<(u16, CheckMode, bool, String)> = Vec::new();

    'eval: {
        for stratum in &prog.strata {
            if stratum.rules.is_empty() {
                continue;
            }
            let mut delta: RelStore = new_store(num_rels);
            for rule in &stratum.rules {
                if fire_rule(rule, &total, None, &stratum.rel_ids, &mut delta, &mut meter).is_err()
                {
                    break 'eval;
                }
            }

            let mut any_new = false;
            for &rid in &stratum.rel_ids {
                let r = rid as usize;
                if !delta[r].is_empty() {
                    any_new = true;
                    for t in &delta[r].set {
                        total[r].insert(t.clone());
                    }
                }
            }
            if stratum.recursive {
                for &rid in &stratum.rel_ids {
                    let r = rid as usize;
                    if !asserted[r].is_empty() {
                        any_new = true;
                        for t in &asserted[r] {
                            delta[r].insert(t.clone());
                        }
                    }
                }
            }

            // Atoms before the delta atom read `total \ delta` through the delta itself (no copy).
            while any_new {
                let mut next_delta: RelStore = new_store(num_rels);
                for rule in &stratum.rules {
                    if fire_rule(
                        rule,
                        &total,
                        Some(&delta),
                        &stratum.rel_ids,
                        &mut next_delta,
                        &mut meter,
                    )
                    .is_err()
                    {
                        break 'eval;
                    }
                }
                any_new = false;
                for &rid in &stratum.rel_ids {
                    let r = rid as usize;
                    if !next_delta[r].is_empty() {
                        any_new = true;
                        for t in &next_delta[r].set {
                            total[r].insert(t.clone());
                        }
                    }
                }
                delta = next_delta;
            }
        }

        for chk in &prog.checks {
            match eval_check(chk, &total, &mut meter) {
                Ok(passed) => check_results.push((chk.index, chk.mode, passed, chk.label.clone())),
                Err(()) => break 'eval,
            }
        }
    }

    // A refusal (i128 overflow, record ordering) wins over everything: never a silent divergence.
    if has_refusal() {
        return Err(take_refusal());
    }
    let mut out = String::new();
    if !meter.exhausted {
        for (rid, decl) in prog.rels.iter().enumerate() {
            if !decl.is_derived {
                continue;
            }
            for tuple in &total[rid].set {
                out.push_str("D\t");
                out.push_str(&decl.name);
                for v in tuple {
                    out.push('\t');
                    encode_wire_val(v, &mut out);
                }
                out.push('\n');
            }
        }
        for (idx, mode, passed, label) in check_results {
            let mode_s = match mode {
                CheckMode::If => "if",
                CheckMode::All => "all",
                CheckMode::Reject => "reject",
            };
            let _ = write!(
                out,
                "CHECK\t{idx}\t{mode_s}\t{}\t",
                if passed { 1 } else { 0 }
            );
            escape_wire_str(&label, &mut out);
            out.push('\n');
        }
    }
    let _ = writeln!(
        out,
        "USAGE\t{}\t{}",
        meter.steps,
        if meter.exhausted { 1 } else { 0 }
    );
    if has_refusal() {
        return Err(take_refusal());
    }
    Ok(out)
}
