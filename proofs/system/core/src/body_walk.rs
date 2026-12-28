//! Single authoritative body walker for pausing, page-check elimination, and tight metering
//! (`docs/OWN_PAUSING.md`, port of `packages/materializer/src/wasm-body-walk.ts`).
//!
//! One forward pass over the instructions plus a liveness fixpoint and float NaN-origin union-find;
//! produces identical stop sites, operand stacks, live local sets, fuel charges, NaN canonicalization
//! marks, and page-check eliminations as the TypeScript walker.

use alloc::collections::{BTreeMap, BTreeSet};
use alloc::format;
use alloc::vec;
use alloc::vec::Vec;

use crate::meter::{op_fuel, skip_immediates, Reader, Rejected, WASM_STRETCH_OVERRUN};
use crate::stops::Asks;

pub const I32: u8 = 0x7f;
pub const I64: u8 = 0x7e;
pub const F32: u8 = 0x7d;
pub const F64: u8 = 0x7c;
pub const V128: u8 = 0x7b;

/// NaN canonicalization lane format: 0=none, 1=f32, 2=f64, 3=f32x4, 4=f64x2.
pub const NAN_NONE: u8 = 0;
pub const NAN_F32: u8 = 1;
pub const NAN_F64: u8 = 2;
pub const NAN_F32X4: u8 = 3;
pub const NAN_F64X2: u8 = 4;

pub const PAGE_KNOWN: u8 = 1;
pub const PAGE_AT_LOCAL: u8 = 2;
pub const PAGE_ON_TOP: u8 = 3;
pub const PAGE_IN_SLOT: u8 = 4;
pub const PAGE_RANGE: u8 = 5;
pub const PAGE_PROVED: u8 = 8;

const COVERED: i64 = 4097;
const FAR: i64 = 1 << 30;
const MOST_FACTS: usize = 64;
const MOST_STRETCHES: usize = 4;
const MOST_FLOAT_VALUES: usize = 1 << 24;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FuncSig {
    pub params: Vec<u8>,
    pub results: Vec<u8>,
}

pub struct WalkModule<'a> {
    pub types: &'a [FuncSig],
    /// Type index of every function, imported ones first.
    pub functions: &'a [u32],
    pub globals: &'a [u8],
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PageKnowledge {
    Ordinary,
    Resumed,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PageCheckConfig {
    pub form: PageKnowledge,
    pub prove: bool,
}

#[derive(Clone, Debug, Default)]
pub struct BodySummary {
    pub locals: usize,
    pub loops: bool,
    pub indirect: bool,
    pub calls: Vec<u32>,
    pub instructions: usize,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StopSite {
    pub number: u32,
    pub at: i32,
    pub results: Vec<u8>,
    pub operands: Vec<u8>,
    pub live: Vec<u32>,
    pub unclean: Vec<(u32, u8)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RegionPlace {
    pub at: i32,
    pub site_index: Option<usize>,
    pub first: u32,
    pub last: u32,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WalkRegion {
    pub at: i32,
    pub places: Vec<RegionPlace>,
    pub base: usize,
    pub params: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct PageChecks {
    pub how: Vec<u8>,
    pub local: Vec<i32>,
    pub offset: Vec<i32>,
}

#[derive(Clone, Debug)]
pub struct BodyWalk {
    pub params: usize,
    pub locals: Vec<u8>,
    pub count: usize,
    pub ops: Vec<u8>,
    pub subs: Vec<u8>,
    pub start: Vec<u32>,
    pub immediate: Vec<i32>,
    pub dead: Vec<u8>,
    pub charge: Vec<u32>,
    pub entry_charge: u32,
    pub canonical: Vec<u8>,
    pub clean_local_get: Vec<u8>,
    pub base: Vec<u32>,
    pub kept: BTreeMap<usize, Vec<bool>>,
    pub results: BTreeMap<usize, Vec<u8>>,
    pub regions: BTreeMap<i32, WalkRegion>,
    pub sites: Vec<StopSite>,
    pub pages: Option<PageChecks>,
    pub else_of: BTreeMap<i32, i32>,
}

fn rej<T>(reason: &str) -> Result<T, Rejected> {
    Err(Rejected(reason.into()))
}

fn numeric(t: u8) -> Result<u8, Rejected> {
    if matches!(t, I32 | I64 | F32 | F64 | V128) {
        Ok(t)
    } else {
        rej("reference_or_vector_value")
    }
}

pub fn numeric_signature(op: u8) -> (usize, u8, u8) {
    if op == 0x45 { return (1, I32, I32); }
    if op <= 0x4f { return (2, I32, I32); }
    if op == 0x50 { return (1, I64, I32); }
    if op <= 0x5a { return (2, I64, I32); }
    if op <= 0x60 { return (2, F32, I32); }
    if op <= 0x66 { return (2, F64, I32); }
    if op <= 0x69 { return (1, I32, I32); }
    if op <= 0x78 { return (2, I32, I32); }
    if op <= 0x7b { return (1, I64, I64); }
    if op <= 0x8a { return (2, I64, I64); }
    if op <= 0x91 { return (1, F32, F32); }
    if op <= 0x98 { return (2, F32, F32); }
    if op <= 0x9f { return (1, F64, F64); }
    if op <= 0xa6 { return (2, F64, F64); }
    match op {
        0xa7 => (1, I64, I32),
        0xa8 | 0xa9 => (1, F32, I32),
        0xaa | 0xab => (1, F64, I32),
        0xac | 0xad => (1, I32, I64),
        0xae | 0xaf => (1, F32, I64),
        0xb0 | 0xb1 => (1, F64, I64),
        0xb2 | 0xb3 => (1, I32, F32),
        0xb4 | 0xb5 => (1, I64, F32),
        0xb6 => (1, F64, F32),
        0xb7 | 0xb8 => (1, I32, F64),
        0xb9 | 0xba => (1, I64, F64),
        0xbb => (1, F32, F64),
        0xbc => (1, F32, I32),
        0xbd => (1, F64, I64),
        0xbe => (1, I32, F32),
        0xbf => (1, I64, F64),
        0xc0 | 0xc1 => (1, I32, I32),
        _ => (1, I64, I64),
    }
}

fn load_type(op: u8) -> u8 {
    match op {
        0x28 => I32,
        0x29 => I64,
        0x2a => F32,
        0x2b => F64,
        0x2c..=0x2f => I32,
        _ => I64,
    }
}

pub fn access_bytes(op: u8) -> u8 {
    match op {
        0x28 | 0x2a | 0x34 | 0x35 | 0x36 | 0x38 | 0x3e => 4,
        0x29 | 0x2b | 0x37 | 0x39 => 8,
        0x2c | 0x2d | 0x30 | 0x31 | 0x3a | 0x3c => 1,
        0x2e | 0x2f | 0x32 | 0x33 | 0x3b | 0x3d => 2,
        _ => 0,
    }
}

pub fn nan_result(op: u8) -> u8 {
    if (0x8d..=0x97).contains(&op) || op == 0xb6 {
        F32
    } else if (0x9b..=0xa5).contains(&op) || op == 0xbb {
        F64
    } else {
        0
    }
}

pub fn simd_nan(sub: u8) -> u8 {
    match sub {
        0x5e | 0x67..=0x6a | 0xe3..=0xe9 => NAN_F32X4,
        0x5f | 0x74 | 0x75 | 0x7a | 0x94 | 0xef..=0xf5 => NAN_F64X2,
        _ => NAN_NONE,
    }
}

pub fn simd_fuel(sub: u8) -> u32 {
    match sub {
        0x62 | 0xd5 => 3,
        0x0e | 0x9c..=0x9f | 0xba | 0xbc..=0xbf | 0xdc..=0xdf | 0xe3 | 0xe7..=0xe9 | 0xef | 0xf3..=0xf5 => 2,
        _ => 1,
    }
}

pub fn simd_mem_bytes(sub: u8) -> u8 {
    match sub {
        0x00 | 0x0b => 16,
        0x01..=0x06 | 0x0a | 0x57 | 0x5b | 0x5d => 8,
        0x09 | 0x56 | 0x5a | 0x5c => 4,
        0x08 | 0x55 | 0x59 => 2,
        0x07 | 0x54 | 0x58 => 1,
        _ => 0,
    }
}

pub fn is_simd_store(sub: u8) -> bool {
    sub == 0x0b || (0x58..=0x5b).contains(&sub)
}

pub fn simd_sig(sub: u8) -> (&'static [u8], &'static [u8]) {
    const NONE: &[u8] = &[];
    const T_I32: &[u8] = &[I32];
    const T_I64: &[u8] = &[I64];
    const T_F32: &[u8] = &[F32];
    const T_F64: &[u8] = &[F64];
    const T_V: &[u8] = &[V128];
    const T_VV: &[u8] = &[V128, V128];
    const T_VVV: &[u8] = &[V128, V128, V128];
    const T_IV: &[u8] = &[I32, V128];
    const T_VI: &[u8] = &[V128, I32];
    const T_VL: &[u8] = &[V128, I64];
    const T_VF32: &[u8] = &[V128, F32];
    const T_VF64: &[u8] = &[V128, F64];
    match sub {
        0x00..=0x0a | 0x0f..=0x11 | 0x5c..=0x5d => (T_I32, T_V),
        0x0b | 0x58..=0x5b => (T_IV, NONE),
        0x0c => (NONE, T_V),
        0x0d..=0x0e | 0x23..=0x4c | 0x4e..=0x51 | 0x65..=0x66 | 0x6e..=0x73 | 0x76..=0x79 | 0x7b
        | 0x82 | 0x85..=0x86 | 0x8e..=0x93 | 0x95..=0x99 | 0x9b..=0x9f | 0xae | 0xb1 | 0xb5..=0xba
        | 0xbc..=0xbf | 0xce | 0xd1 | 0xd5..=0xdf | 0xe4..=0xeb | 0xf0..=0xf7 => (T_VV, T_V),
        0x12 => (T_I64, T_V),
        0x13 => (T_F32, T_V),
        0x14 => (T_F64, T_V),
        0x15..=0x16 | 0x18..=0x19 | 0x1b | 0x53 | 0x63..=0x64 | 0x83..=0x84 | 0xa3..=0xa4 | 0xc3..=0xc4 => (T_V, T_I32),
        0x17 | 0x1a | 0x1c | 0x6b..=0x6d | 0x8b..=0x8d | 0xab..=0xad | 0xcb..=0xcd => (T_VI, T_V),
        0x1d => (T_V, T_I64),
        0x1e => (T_VL, T_V),
        0x1f => (T_V, T_F32),
        0x20 => (T_VF32, T_V),
        0x21 => (T_V, T_F64),
        0x22 => (T_VF64, T_V),
        0x52 => (T_VVV, T_V),
        0x54..=0x57 => (T_IV, T_V),
        _ => (T_V, T_V),
    }
}

pub fn nan_kind_of(op: u8, sub: u8) -> u8 {
    if op == 0xfd {
        return simd_nan(sub);
    }
    match nan_result(op) {
        F32 => NAN_F32,
        F64 => NAN_F64,
        _ => NAN_NONE,
    }
}

fn simd_takes_any_nan(sub: u8, kind: u8) -> bool {
    if kind == NAN_F32X4 {
        simd_nan(sub) == NAN_F32X4 || (0x41..=0x46).contains(&sub) || sub == 0x5f || sub == 0xf8 || sub == 0xf9
    } else {
        simd_nan(sub) == NAN_F64X2 || (0x47..=0x4c).contains(&sub) || sub == 0x5e || sub == 0xfc || sub == 0xfd
    }
}

fn takes_any_nan_kind(consumer_op: u8, consumer_sub: u8, kind: u8) -> bool {
    if kind == NAN_NONE || consumer_op == 0x1a {
        return true;
    }
    match kind {
        NAN_F32 => {
            nan_result(consumer_op) == F32
                || consumer_op == 0xbb
                || (0x5b..=0x60).contains(&consumer_op)
                || (0xa8..=0xa9).contains(&consumer_op)
                || (0xae..=0xaf).contains(&consumer_op)
                || (consumer_op == 0xfc && matches!(consumer_sub, 0 | 1 | 4 | 5))
        }
        NAN_F64 => {
            nan_result(consumer_op) == F64
                || consumer_op == 0xb6
                || (0x61..=0x66).contains(&consumer_op)
                || (0xaa..=0xab).contains(&consumer_op)
                || (0xb0..=0xb1).contains(&consumer_op)
                || (consumer_op == 0xfc && matches!(consumer_sub, 2 | 3 | 6 | 7))
        }
        NAN_F32X4 | NAN_F64X2 => consumer_op == 0xfd && simd_takes_any_nan(consumer_sub, kind),
        _ => false,
    }
}

pub fn can_trap(op: u8, sub: u8) -> bool {
    (0x28..=0x3e).contains(&op)
        || (0x6d..=0x70).contains(&op)
        || (0x7f..=0x82).contains(&op)
        || (0xa8..=0xab).contains(&op)
        || (0xae..=0xb1).contains(&op)
        || matches!(op, 0x00 | 0x11 | 0x40)
        || (op == 0xfc && sub >= 8)
        || (op == 0xfd && simd_mem_bytes(sub) > 0)
}

pub fn summarize_body(body: &[u8]) -> Result<BodySummary, Rejected> {
    let mut r = Reader::new(body);
    let mut locals = 0usize;
    let groups = r.u32()?;
    for _ in 0..groups {
        let n = r.u32()? as usize;
        let t = r.byte()?;
        locals += n * if t == V128 { 4 } else { 1 };
    }
    let mut loops = false;
    let mut indirect = false;
    let mut instructions = 0usize;
    let mut calls = Vec::new();
    while !r.done() {
        let op = r.byte()?;
        instructions += 1;
        if op == 0x10 {
            calls.push(r.u32()?);
            continue;
        }
        if op == 0x03 {
            loops = true;
        } else if op == 0x11 {
            indirect = true;
        }
        skip_immediates(&mut r, op)?;
    }
    Ok(BodySummary { locals, loops, indirect, calls, instructions })
}

struct FloatLabel {
    id: u32,
    is_loop: bool,
    join: Option<Vec<i32>>,
    before: Option<Vec<i32>>,
}

struct FloatValues {
    count: usize,
    place: Vec<i32>,
    held: Vec<i32>,
    parent: Vec<usize>,
    from: Vec<Option<Vec<usize>>>,
    kinds: Vec<i8>,
    used: Vec<bool>,
    apart: bool,
    owner: Vec<u32>,
    blocks: u32,
    labels: Vec<FloatLabel>,
}

impl FloatValues {
    fn new(locals: &[u8], params: usize, size: usize) -> Self {
        let mut place = vec![-1i32; locals.len()];
        let mut count = 0usize;
        for (l, &t) in locals.iter().enumerate() {
            if matches!(t, F32 | F64 | V128) {
                place[l] = count as i32;
                count += 1;
            }
        }
        let apart = count.saturating_mul(size) <= MOST_FLOAT_VALUES;
        let mut fv = Self {
            count,
            place,
            held: vec![0; count],
            parent: Vec::new(),
            from: Vec::new(),
            kinds: Vec::new(),
            used: Vec::new(),
            apart,
            owner: Vec::new(),
            blocks: 1,
            labels: Vec::new(),
        };
        for l in 0..locals.len() {
            if fv.has(l) {
                let id = fv.value(if l < params { -1 } else { 0 }, None, 0);
                let p = fv.place[l] as usize;
                fv.held[p] = id as i32;
            }
        }
        let id = fv.blocks;
        fv.blocks += 1;
        fv.labels.push(FloatLabel { id, is_loop: false, join: None, before: None });
        fv
    }

    fn has(&self, local: usize) -> bool {
        self.place[local] >= 0
    }
    fn value(&mut self, kind: i8, from: Option<Vec<usize>>, owner: u32) -> usize {
        let idx = self.kinds.len();
        self.parent.push(idx);
        self.from.push(from);
        self.owner.push(owner);
        self.used.push(false);
        self.kinds.push(kind);
        idx
    }
    fn use_val(&mut self, value: usize) {
        self.used[value] = true;
    }
    fn read(&mut self, local: usize) -> usize {
        let v = self.held[self.place[local] as usize] as usize;
        self.use_val(v);
        v
    }
    fn write(&mut self, local: usize) -> usize {
        let p = self.place[local] as usize;
        if self.apart {
            let v = self.value(0, None, 0);
            self.held[p] = v as i32;
            v
        } else {
            self.held[p] as usize
        }
    }
    fn of(&self, local: usize, held: &[i32]) -> usize {
        held[self.place[local] as usize] as usize
    }

    fn open(&mut self, op: u8) {
        if self.count == 0 || !self.apart {
            return;
        }
        let id = self.blocks;
        self.blocks += 1;
        if op == 0x03 {
            let cur = self.held.clone();
            for (i, &v) in cur.iter().enumerate() {
                self.held[i] = self.value(0, Some(vec![v as usize]), id) as i32;
            }
        }
        self.labels.push(FloatLabel {
            id,
            is_loop: op == 0x03,
            join: if op == 0x03 { Some(self.held.clone()) } else { None },
            before: if op == 0x04 { Some(self.held.clone()) } else { None },
        });
    }

    fn meet(&mut self, label_idx: usize, held: &[i32]) {
        let id = self.labels[label_idx].id;
        if self.labels[label_idx].join.is_none() {
            self.labels[label_idx].join = Some(held.to_vec());
            return;
        }
        let mut join = self.labels[label_idx].join.take().unwrap();
        for i in 0..join.len() {
            let value = held[i] as usize;
            let there = join[i] as usize;
            if value == there {
                continue;
            }
            if self.owner[there] == id {
                self.from[there].as_mut().unwrap().push(value);
            } else {
                join[i] = self.value(0, Some(vec![there, value]), id) as i32;
            }
        }
        self.labels[label_idx].join = Some(join);
    }

    fn branch(&mut self, depth: usize) {
        if self.count > 0 && self.apart && depth < self.labels.len() {
            let idx = self.labels.len() - 1 - depth;
            let held = self.held.clone();
            self.meet(idx, &held);
        }
    }

    fn otherwise(&mut self, dead: bool) {
        if self.count == 0 || !self.apart {
            return;
        }
        let last = self.labels.len() - 1;
        if !dead {
            let held = self.held.clone();
            self.meet(last, &held);
        }
        self.held = self.labels[last].before.take().unwrap();
    }

    fn close(&mut self, dead: bool) {
        if self.count == 0 || !self.apart {
            return;
        }
        let last = self.labels.len() - 1;
        if self.labels[last].is_loop {
            self.labels.pop();
            return;
        }
        if !dead {
            let held = self.held.clone();
            self.meet(last, &held);
        }
        if let Some(before) = self.labels[last].before.take() {
            self.meet(last, &before);
        }
        let label = self.labels.pop().unwrap();
        if let Some(join) = label.join {
            self.held = join;
        }
    }

    fn root(&mut self, mut value: usize) -> usize {
        while self.parent[value] != value {
            let p = self.parent[value];
            self.parent[value] = self.parent[p];
            value = self.parent[value];
        }
        value
    }

    fn unite(&mut self, a: usize, b: usize) {
        let x = self.root(a);
        let y = self.root(b);
        if x == y {
            return;
        }
        self.parent[y] = x;
        self.kinds[x] = if self.kinds[x] == -1 || self.kinds[y] == -1 { -1 } else { 0 };
    }

    fn join(&mut self, stops: &[(Vec<i32>, &[u32])]) {
        if !self.apart {
            return;
        }
        for (held, live) in stops {
            for &local in *live {
                let l = local as usize;
                if self.has(l) {
                    let v = self.of(l, held);
                    self.use_val(v);
                }
            }
        }
        let mut open: Vec<usize> = self.used.iter().enumerate().filter_map(|(i, &u)| u.then_some(i)).collect();
        while let Some(value) = open.pop() {
            if let Some(from) = self.from[value].clone() {
                for f in from {
                    self.unite(value, f);
                    if !self.used[f] {
                        self.used[f] = true;
                        open.push(f);
                    }
                }
            }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Stretch {
    lo: i64,
    hi: i64,
    at: i32,
    epoch: u32,
    end: i64,
}

#[derive(Clone)]
struct KnownState {
    value: Vec<i32>,
    plus: Vec<i32>,
    /// Preserves insertion order for LRU eviction at MOST_FACTS.
    facts: Vec<(i32, Vec<Stretch>)>,
}

impl KnownState {
    fn get(&self, val: i32) -> Option<&[Stretch]> {
        self.facts.iter().find(|(v, _)| *v == val).map(|(_, s)| s.as_slice())
    }
    fn get_mut(&mut self, val: i32) -> Option<&mut Vec<Stretch>> {
        self.facts.iter_mut().find(|(v, _)| *v == val).map(|(_, s)| s)
    }
    fn insert_lru(&mut self, val: i32, stretches: Vec<Stretch>) {
        if let Some(pos) = self.facts.iter().position(|(v, _)| *v == val) {
            self.facts.remove(pos);
        }
        self.facts.push((val, stretches));
        if self.facts.len() > MOST_FACTS {
            self.facts.remove(0);
        }
    }
}

struct KnownLabel {
    op: u8,
    state: Option<KnownState>,
    before: Option<KnownState>,
}

struct KnownPages<'a> {
    how: Vec<u8>,
    local: Vec<i32>,
    offset: Vec<i32>,
    stack: Vec<i32>,
    top: usize,
    versions: Vec<i32>,
    is_word: Vec<u8>,
    labels: Vec<KnownLabel>,
    body: &'a [u8],
    written: Option<Vec<Vec<u32>>>,
    loop_idx: usize,
    next: i32,
    epoch: u32,
    now: KnownState,
    form: PageKnowledge,
    prove: bool,
}

impl<'a> KnownPages<'a> {
    fn new(body: &'a [u8], locals: &[u8], params: usize, cfg: PageCheckConfig, cap: usize) -> Self {
        let mut next = 1i32;
        let mut value = vec![0i32; locals.len()];
        for v in value.iter_mut().take(params) {
            *v = next;
            next += 1;
        }
        Self {
            how: vec![0; cap],
            local: vec![0; cap],
            offset: vec![0; cap],
            stack: vec![0; 256],
            top: 0,
            versions: vec![0; locals.len()],
            is_word: locals.iter().map(|&t| u8::from(t == I32)).collect(),
            labels: Vec::new(),
            body,
            written: None,
            loop_idx: 0,
            next,
            epoch: 0,
            now: KnownState { value, plus: vec![0; locals.len()], facts: Vec::new() },
            form: cfg.form,
            prove: cfg.prove,
        }
    }

    fn push(&mut self) {
        let at = self.top;
        if at + 4 > self.stack.len() {
            self.stack.resize(self.stack.len() * 2, 0);
        }
        self.stack[at] = self.next;
        self.next += 1;
        self.stack[at + 1] = 0;
        self.stack[at + 2] = -1;
        self.stack[at + 3] = 0;
        self.top = at + 4;
    }
    fn pop(&mut self) { self.top -= 4; }
    fn cut(&mut self, height: usize) { self.top = height * 4; }
    fn read(&mut self, local: usize) {
        if self.is_word[local] == 0 { return; }
        let top = self.top - 4;
        self.stack[top] = self.now.value[local];
        self.stack[top + 1] = self.now.plus[local];
        self.stack[top + 2] = local as i32;
        self.stack[top + 3] = self.versions[local];
    }
    fn write(&mut self, local: usize) {
        self.versions[local] = self.versions[local].wrapping_add(1);
        if self.is_word[local] == 0 { return; }
        let top = self.top - 4;
        self.now.value[local] = self.stack[top];
        self.now.plus[local] = self.stack[top + 1];
    }
    fn constant(&mut self, n: i32) {
        self.stack[self.top - 4] = 0;
        self.stack[self.top - 3] = n;
    }
    fn is(&mut self, of: Option<(i32, i32)>) {
        if let Some((v, p)) = of {
            self.stack[self.top - 4] = v;
            self.stack[self.top - 3] = p;
        }
    }
    fn sum(&self, minus: bool) -> Option<(i32, i32)> {
        let b = self.top - 4;
        let a = b - 4;
        if self.stack[b] == 0 {
            let plus = if minus {
                self.stack[a + 1].wrapping_sub(self.stack[b + 1])
            } else {
                self.stack[a + 1].wrapping_add(self.stack[b + 1])
            };
            return Some((self.stack[a], plus));
        }
        if !minus && self.stack[a] == 0 {
            return Some((self.stack[b], self.stack[a + 1].wrapping_add(self.stack[b + 1])));
        }
        None
    }

    fn access(&mut self, i: usize, under: usize, offset: u32, size: u8) -> bool {
        let slot = self.top - 4 - 4 * under;
        let at = slot >> 2;
        let value = self.stack[slot];
        let from = i64::from(self.stack[slot + 1]) + i64::from(offset);
        let covered = i64::from(offset) < FAR && self.covers(i as i32, value, from, from + i64::from(size));
        if covered && !self.prove {
            self.how[i] = PAGE_KNOWN;
            return false;
        }
        if !covered && i64::from(offset) < FAR {
            self.learn(value, Stretch { lo: from, hi: from + COVERED, at: i as i32, epoch: self.epoch, end: from + i64::from(size) });
        }
        let holder = self.stack[slot + 2];
        let held = holder >= 0 && self.versions[holder as usize] == self.stack[slot + 3];
        self.how[i] = (if held { PAGE_AT_LOCAL } else if under == 0 { PAGE_ON_TOP } else { PAGE_IN_SLOT })
            + if covered { PAGE_PROVED } else { 0 };
        self.local[i] = if held { holder } else { at as i32 };
        self.offset[i] = offset as i32;
        !held && under > 0
    }

    fn range(&mut self, i: usize, copy: bool) {
        let n = self.top;
        let size = if self.stack[n - 4] == 0 { i64::from(self.stack[n - 3]) } else { -1 };
        self.how[i] = PAGE_RANGE;
        if size <= 0 || size >= FAR {
            return;
        }
        let starts: &[usize] = if copy { &[n - 12, n - 8] } else { &[n - 12] };
        let all_covered = starts.iter().all(|&at| {
            let val = self.stack[at];
            let base = i64::from(self.stack[at + 1]);
            self.covers(-1, val, base, base + size)
        });
        if all_covered {
            self.how[i] = if self.prove { PAGE_RANGE + PAGE_PROVED } else { PAGE_KNOWN };
            return;
        }
        for &at in starts {
            let val = self.stack[at];
            let base = i64::from(self.stack[at + 1]);
            self.learn(val, Stretch { lo: base, hi: base + size, at: -1, epoch: 0, end: 0 });
        }
    }

    fn covers(&mut self, i: i32, value: i32, lo: i64, hi: i64) -> bool {
        let Some(list) = self.now.get_mut(value) else { return false; };
        for s in list.iter_mut() {
            if lo >= s.lo && hi <= s.hi {
                if hi > s.end && s.at >= 0 {
                    s.end = hi;
                }
                return true;
            }
            if i >= 0 && s.at >= 0 && s.epoch == self.epoch && lo < s.lo && s.end.max(hi) <= lo + COVERED {
                let delta = (lo - s.lo) as i32;
                self.offset[s.at as usize] = self.offset[s.at as usize].wrapping_add(delta);
                s.end = s.end.max(hi);
                s.lo = lo;
                s.hi = lo + COVERED;
                return true;
            }
        }
        false
    }

    fn learn(&mut self, value: i32, stretch: Stretch) {
        let mut next = vec![stretch];
        if let Some(existing) = self.now.get(value) {
            for &s in existing {
                if s.lo < stretch.lo || s.hi > stretch.hi {
                    next.push(s);
                    if next.len() >= MOST_STRETCHES {
                        break;
                    }
                }
            }
        }
        self.now.insert_lru(value, next);
    }

    fn control(&mut self) { self.epoch += 1; }
    fn site(&mut self) {
        self.epoch += 1;
        if self.form != PageKnowledge::Resumed {
            return;
        }
        self.now.facts.clear();
        let mut at = 2;
        while at < self.top {
            self.stack[at] = -1;
            at += 4;
        }
    }

    fn open(&mut self, op: u8) -> Result<(), Rejected> {
        self.epoch += 1;
        if op == 0x03 {
            if self.written.is_none() {
                self.written = Some(written_in_loops(self.body)?);
            }
            let idx = self.loop_idx;
            self.loop_idx += 1;
            if let Some(locals) = self.written.as_ref().and_then(|w| w.get(idx)) {
                for &l in locals {
                    self.now.value[l as usize] = self.next;
                    self.next += 1;
                    self.now.plus[l as usize] = 0;
                }
            }
        }
        let before = if op == 0x04 { Some(self.now.clone()) } else { None };
        self.labels.push(KnownLabel { op, state: None, before });
        Ok(())
    }

    fn skip_loop(&mut self, op: u8) {
        if op == 0x03 {
            self.loop_idx += 1;
        }
    }

    fn branch(&mut self, label: usize) {
        self.epoch += 1;
        let idx = self.labels.len() - 1 - label;
        if self.labels[idx].op == 0x03 {
            return;
        }
        if self.labels[idx].state.is_none() {
            self.labels[idx].state = Some(self.now.clone());
        } else {
            let mut st = self.labels[idx].state.take().unwrap();
            self.join_into(&mut st, &self.now.clone());
            self.labels[idx].state = Some(st);
        }
    }

    fn otherwise(&mut self, is_dead: bool, height: usize) {
        self.epoch += 1;
        let last = self.labels.len() - 1;
        let before = self.labels[last].before.take().unwrap();
        if !is_dead && self.labels[last].state.is_none() {
            self.labels[last].state = Some(core::mem::replace(&mut self.now, before));
        } else {
            if !is_dead {
                let mut st = self.labels[last].state.take().unwrap();
                self.join_into(&mut st, &self.now.clone());
                self.labels[last].state = Some(st);
            }
            self.now = before;
        }
        self.cut(height);
    }

    fn close(&mut self, is_dead: bool, height: usize) {
        self.epoch += 1;
        let label = self.labels.pop().unwrap();
        let mut state = label.state;
        if let Some(before) = label.before {
            if state.is_none() {
                state = Some(before);
            } else {
                let mut st = state.unwrap();
                self.join_into(&mut st, &before);
                state = Some(st);
            }
        }
        if let Some(mut st) = state {
            if !is_dead {
                self.join_into(&mut st, &self.now.clone());
            }
            self.now = st;
        }
        self.cut(height);
    }

    fn join_into(&mut self, state: &mut KnownState, here: &KnownState) {
        let mut new_facts = Vec::new();
        if !here.facts.is_empty() {
            for (val, list) in &state.facts {
                if let Some(hlist) = here.get(*val) {
                    let both = overlap(list, 0, hlist, 0);
                    if !both.is_empty() {
                        new_facts.push((*val, both));
                    }
                }
            }
        }
        for i in 0..state.value.len() {
            if (state.value[i] == here.value[i] && state.plus[i] == here.plus[i]) || self.is_word[i] == 0 {
                continue;
            }
            let val = self.next;
            self.next += 1;
            if let (Some(la), Some(lb)) = (state.get(state.value[i]), here.get(here.value[i])) {
                let both = overlap(la, i64::from(state.plus[i]), lb, i64::from(here.plus[i]));
                if !both.is_empty() {
                    new_facts.push((val, both));
                }
            }
            state.value[i] = val;
            state.plus[i] = 0;
        }
        state.facts = new_facts;
    }
}

fn overlap(a: &[Stretch], p: i64, b: &[Stretch], q: i64) -> Vec<Stretch> {
    let mut out = Vec::new();
    for s in a {
        for t in b {
            let lo = (s.lo - p).max(t.lo - q);
            let hi = (s.hi - p).min(t.hi - q);
            if lo < hi && out.len() < MOST_STRETCHES {
                out.push(Stretch { lo, hi, at: -1, epoch: 0, end: 0 });
            }
        }
    }
    out
}

fn written_in_loops(body: &[u8]) -> Result<Vec<Vec<u32>>, Rejected> {
    let mut r = Reader::new(body);
    let groups = r.u32()?;
    for _ in 0..groups {
        r.u32()?;
        r.byte()?;
    }
    let mut loops: Vec<Vec<u32>> = Vec::new();
    let mut open: Vec<Option<BTreeSet<u32>>> = Vec::new();
    let mut order: Vec<usize> = Vec::new();
    while !r.done() {
        let op = r.byte()?;
        if op == 0x21 || op == 0x22 {
            let local = r.u32()?;
            if let Some(Some(set)) = open.iter_mut().rev().find(|s| s.is_some()) {
                set.insert(local);
            }
            continue;
        }
        if op == 0x02 || op == 0x04 {
            open.push(None);
        } else if op == 0x03 {
            let idx = loops.len();
            loops.push(Vec::new());
            order.push(idx);
            open.push(Some(BTreeSet::new()));
        } else if op == 0x0b {
            if let Some(Some(written)) = open.pop() {
                let idx = order.pop().unwrap();
                loops[idx] = written.iter().copied().collect();
                if let Some(Some(around)) = open.iter_mut().rev().find(|s| s.is_some()) {
                    around.extend(written);
                }
            }
        }
        skip_immediates(&mut r, op)?;
    }
    Ok(loops)
}

struct Frame {
    at: i32,
    op: u8,
    base: usize,
    params: Vec<u8>,
    results: Vec<u8>,
    region_key: i32,
}

#[allow(unused_assignments, unused_comparisons)]
pub fn walk_body(
    module: &WalkModule<'_>,
    ty: &FuncSig,
    body: &[u8],
    stops: impl Fn(Option<u32>) -> bool,
    slices: Asks,
    checks: Option<PageCheckConfig>,
) -> Result<BodyWalk, Rejected> {
    let mut r = Reader::new(body);
    let mut locals = ty.params.clone();
    let groups = r.u32()?;
    for _ in 0..groups {
        let n = r.u32()? as usize;
        let t = numeric(r.byte()?)?;
        if locals.len() + n > 50_000 {
            return rej("too_many_locals");
        }
        locals.resize(locals.len() + n, t);
    }
    let most = body.len() - r.pos + 1;
    let mut ops = vec![0u8; most];
    let mut subs = vec![0u8; most];
    let mut dead = vec![0u8; most];
    let mut canonical = vec![0u8; most];
    let mut clean_local_get = vec![0u8; most];
    let mut start = vec![0u32; most];
    let mut charge = vec![0u32; most];
    let mut base = vec![0u32; most];
    let mut immediate = vec![0i32; most];
    let mut value_at = vec![0i32; most];

    let mut kept: BTreeMap<usize, Vec<bool>> = BTreeMap::new();
    let mut results_of: BTreeMap<usize, Vec<u8>> = BTreeMap::new();
    let mut regions: BTreeMap<i32, WalkRegion> = BTreeMap::new();
    let mut else_of: BTreeMap<i32, i32> = BTreeMap::new();
    let mut sites: Vec<StopSite> = Vec::new();

    let mut floats = FloatValues::new(&locals, ty.params.len(), body.len());
    let mut local_writes: Vec<(usize, i32)> = Vec::new();
    let mut local_reads: Vec<(usize, u8, u8, bool)> = Vec::new();
    let mut site_values: Vec<(usize, Vec<i32>)> = Vec::new();

    let mut known = checks.map(|cfg| KnownPages::new(body, &locals, ty.params.len(), cfg, most));

    let mut types: Vec<u8> = Vec::new();
    let mut from: Vec<i32> = Vec::new();
    let mut marked = 0usize;

    let consume_producer = |producer: i32,
                            consumer_op: u8,
                            consumer_sub: u8,
                            force_bits: bool,
                            ops: &[u8],
                            subs: &[u8],
                            immediate: &[i32],
                            floats: &FloatValues,
                            local_reads: &mut Vec<(usize, u8, u8, bool)>,
                            canonical: &mut [u8]| {
        if producer < 0 {
            return;
        }
        let p = producer as usize;
        let p_op = ops[p];
        if p_op == 0x20 || p_op == 0x22 {
            if floats.has(immediate[p] as usize) {
                local_reads.push((p, consumer_op, consumer_sub, force_bits));
            }
            return;
        }
        let kind = nan_kind_of(p_op, subs[p]);
        if kind != NAN_NONE && (force_bits || !takes_any_nan_kind(consumer_op, consumer_sub, kind)) {
            canonical[p] = kind;
        }
    };

    macro_rules! push_op {
        ($t:expr, $at:expr) => {{
            types.push($t);
            from.push($at);
            if let Some(ref mut k) = known { k.push(); }
        }};
    }
    macro_rules! pop_op {
        ($cop:expr, $csub:expr) => {{
            let prod = from.pop().unwrap();
            consume_producer(prod, $cop, $csub, false, &ops, &subs, &immediate, &floats, &mut local_reads, &mut canonical);
            if marked > from.len() { marked = from.len(); }
            if let Some(ref mut k) = known { k.pop(); }
            types.pop().unwrap()
        }};
    }
    macro_rules! pop_many {
        ($n:expr, $cop:expr, $csub:expr) => {{
            for _ in 0..$n { let _ = pop_op!($cop, $csub); }
        }};
    }
    macro_rules! produce {
        ($res:expr, $at:expr) => {{
            base[$at] = types.len() as u32;
            for &t in $res { push_op!(t, $at as i32); }
            if $res.len() > 1 { results_of.insert($at, $res.to_vec()); }
        }};
    }
    macro_rules! keep_up_to {
        ($height:expr) => {{
            while marked < $height {
                let at = from[marked];
                if at < 0 { return rej("operand_without_origin"); }
                let atu = at as usize;
                consume_producer(at, 0, 0, true, &ops, &subs, &immediate, &floats, &mut local_reads, &mut canonical);
                let res_len = results_of.get(&atu).map_or(1, Vec::len);
                let flags = kept.entry(atu).or_insert_with(|| vec![false; res_len]);
                results_of.entry(atu).or_insert_with(|| vec![types[marked]]);
                flags[marked - base[atu] as usize] = true;
                marked += 1;
            }
        }};
    }
    macro_rules! keep_one {
        ($height:expr) => {{
            let at = from[$height];
            if at < 0 { return rej("operand_without_origin"); }
            let atu = at as usize;
            let res_len = results_of.get(&atu).map_or(1, Vec::len);
            let flags = kept.entry(atu).or_insert_with(|| vec![false; res_len]);
            results_of.entry(atu).or_insert_with(|| vec![types[$height]]);
            flags[$height - base[atu] as usize] = true;
        }};
    }

    regions.insert(-1, WalkRegion { at: -1, places: Vec::new(), base: 0, params: Vec::new() });
    let mut frames = vec![Frame { at: -1, op: 0x02, base: 0, params: Vec::new(), results: ty.results.clone(), region_key: -1 }];
    let mut next_site = 1u32;

    macro_rules! add_site {
        ($number:expr, $at:expr, $results:expr, $height:expr) => {{
            keep_up_to!($height);
            let site_idx = sites.len();
            sites.push(StopSite {
                number: $number,
                at: $at,
                results: $results.to_vec(),
                operands: types[..$height].to_vec(),
                live: Vec::new(),
                unclean: Vec::new(),
            });
            if floats.count > 0 {
                site_values.push((site_idx, floats.held.clone()));
            }
            for fi in 0..frames.len() {
                let inner_at = frames.get(fi + 1).map(|f| f.at);
                let rkey = frames[fi].region_key;
                let places = &mut regions.get_mut(&rkey).unwrap().places;
                match inner_at {
                    None => places.push(RegionPlace { at: $at, site_index: Some(site_idx), first: $number, last: $number }),
                    Some(iat) => {
                        if let Some(last) = places.last_mut().filter(|l| l.at == iat) {
                            last.last = $number;
                        } else {
                            places.push(RegionPlace { at: iat, site_index: None, first: $number, last: $number });
                        }
                    }
                }
            }
        }};
    }

    if slices.entry {
        add_site!(0, -1, &[] as &[u8], 0);
    }
    if let Some(ref mut k) = known {
        k.open(0x02)?;
    }

    let mut i = 0usize;
    let mut cost: i64 = 0;
    let mut charged: i64 = 0;
    let mut overrun: i64 = -1;
    let mut piece: i32 = -1;
    let mut segment: i32 = -1;
    let mut entry_charge: u32 = 0;

    macro_rules! close_stretch {
        ($at:expr) => {{
            if segment < 0 { entry_charge = charged as u32; }
            else { charge[segment as usize] = charged as u32; }
            segment = $at;
        }};
    }
    macro_rules! close_piece {
        ($at:expr) => {{
            if overrun < 0 {
                charged = cost;
                overrun = 0;
            } else if overrun + cost <= WASM_STRETCH_OVERRUN {
                charged += cost;
                overrun += cost;
            } else {
                close_stretch!(piece);
                charged = cost;
                overrun = 0;
            }
            piece = $at;
            cost = 0;
        }};
    }
    macro_rules! close_segment {
        ($at:expr) => {{
            close_piece!($at);
            close_stretch!($at);
            overrun = -1;
        }};
    }

    let mut dead_depth = 0usize;
    let mut is_dead = false;

    while !r.done() {
        if frames.is_empty() {
            return rej("code_after_function_end");
        }
        start[i] = r.pos as u32;
        let op = r.byte()?;
        ops[i] = op;
        cost += op_fuel(op);
        if is_dead {
            dead[i] = 1;
        }
        if op == 0x02 || op == 0x03 || op == 0x04 {
            let bt = match r.peek() {
                Some(0x40) => { r.pos += 1; FuncSig { params: Vec::new(), results: Vec::new() } }
                Some(b @ (I32 | I64 | F32 | F64 | V128)) => { r.pos += 1; FuncSig { params: Vec::new(), results: vec![b] } }
                Some(0x70 | 0x6f) => return rej("reference_or_vector_value"),
                _ => module.types[r.s33()? as usize].clone(),
            };
            let number = if op == 0x03 { let n = next_site; next_site += 1; Some(n) } else { None };
            if op == 0x03 { close_segment!(i as i32); } else if op == 0x04 { close_piece!(i as i32); }
            if is_dead {
                dead_depth += 1;
                if let Some(ref mut k) = known { k.skip_loop(op); }
                i += 1;
                continue;
            }
            if op == 0x04 { let _ = pop_op!(op, 0); }
            let height = types.len() - bt.params.len();
            if op == 0x03 {
                pop_many!(bt.params.len(), op, 0);
                produce!(&bt.params, i);
            }
            let at = i as i32;
            regions.insert(at, WalkRegion { at, places: Vec::new(), base: height, params: bt.params.clone() });
            frames.push(Frame { at, op, base: height, params: bt.params, results: bt.results, region_key: at });
            floats.open(op);
            if let Some(ref mut k) = known { k.open(op)?; }
            if let Some(num) = number {
                if slices.loops {
                    add_site!(num, at, &[] as &[u8], types.len());
                    if let Some(ref mut k) = known { k.site(); }
                }
            }
            i += 1;
            continue;
        }
        if op == 0x05 {
            close_segment!(i as i32);
            if dead_depth > 0 { i += 1; continue; }
            let (f_at, f_base, f_params, f_results_len) = {
                let f = frames.last().unwrap();
                (f.at, f.base, f.params.clone(), f.results.len())
            };
            if !is_dead { pop_many!(f_results_len, op, 0); }
            dead[i] = 0;
            types.truncate(f_base);
            from.truncate(f_base);
            if marked > f_base { marked = f_base; }
            floats.otherwise(is_dead);
            if let Some(ref mut k) = known { k.otherwise(is_dead, f_base); }
            produce!(&f_params, i);
            let at = i as i32;
            regions.insert(at, WalkRegion { at, places: Vec::new(), base: f_base, params: f_params });
            else_of.insert(f_at, at);
            frames.last_mut().unwrap().region_key = at;
            is_dead = false;
            i += 1;
            continue;
        }
        if op == 0x0b {
            if frames.len() > 1 || dead_depth > 0 { close_segment!(i as i32); }
            if dead_depth > 0 { dead_depth -= 1; i += 1; continue; }
            let frame = frames.pop().unwrap();
            if !is_dead { pop_many!(frame.results.len(), op, 0); }
            dead[i] = 0;
            types.truncate(frame.base);
            from.truncate(frame.base);
            if marked > frame.base { marked = frame.base; }
            floats.close(is_dead);
            if let Some(ref mut k) = known { k.close(is_dead, frame.base); }
            produce!(&frame.results, i);
            is_dead = false;
            i += 1;
            continue;
        }
        if op == 0x10 || op == 0x11 {
            let index = r.u32()?;
            immediate[i] = index as i32;
            if op == 0x11 && r.u32()? != 0 {
                return rej("several_tables");
            }
            let number = next_site;
            next_site += 1;
            if let Some(ref mut k) = known { k.control(); }
            if is_dead { i += 1; continue; }
            let callee = &module.types[if op == 0x10 { module.functions[index as usize] } else { index } as usize];
            if op == 0x11 { let _ = pop_op!(op, 0); }
            let height = types.len() - callee.params.len();
            let pauses = stops(if op == 0x10 { Some(index) } else { None });
            if pauses { add_site!(number, i as i32, &callee.results, height); }
            pop_many!(callee.params.len(), op, 0);
            if pauses { if let Some(ref mut k) = known { k.site(); } }
            produce!(&callee.results, i);
            i += 1;
            continue;
        }
        if op == 0x0c || op == 0x0d {
            if op == 0x0d { close_piece!(i as i32); }
            let label = r.u32()? as usize;
            immediate[i] = label as i32;
            if is_dead { i += 1; continue; }
            if op == 0x0d { let _ = pop_op!(op, 0); }
            {
                let f = &frames[frames.len() - 1 - label];
                let n = if f.op == 0x03 { f.params.len() } else { f.results.len() };
                for k in 0..n {
                    let at = from[from.len() - 1 - k];
                    consume_producer(at, 0, 0, true, &ops, &subs, &immediate, &floats, &mut local_reads, &mut canonical);
                }
            }
            floats.branch(label);
            if let Some(ref mut k) = known { k.branch(label); }
            if op == 0x0c { is_dead = true; }
            i += 1;
            continue;
        }
        if op == 0x0e {
            let n = r.u32()?;
            let mut label = 0usize;
            let mut targets = Vec::new();
            for _ in 0..=n {
                label = r.u32()? as usize;
                if !targets.contains(&label) {
                    targets.push(label);
                }
            }
            if is_dead { i += 1; continue; }
            for target in targets {
                floats.branch(target);
                if let Some(ref mut k) = known { k.branch(target); }
            }
            let _ = pop_op!(op, 0);
            {
                let f = &frames[frames.len() - 1 - label];
                let nv = if f.op == 0x03 { f.params.len() } else { f.results.len() };
                for k in 0..nv {
                    let at = from[from.len() - 1 - k];
                    consume_producer(at, 0, 0, true, &ops, &subs, &immediate, &floats, &mut local_reads, &mut canonical);
                }
            }
            is_dead = true;
            i += 1;
            continue;
        }
        if (0x20..=0x24).contains(&op) {
            let index = r.u32()? as usize;
            immediate[i] = index as i32;
            if is_dead { i += 1; continue; }
            if op == 0x20 {
                if floats.has(index) {
                    value_at[i] = floats.read(index) as i32;
                }
                produce!(&[locals[index]], i);
                if let Some(ref mut k) = known { k.read(index); }
            } else if op == 0x21 || op == 0x22 {
                if let Some(ref mut k) = known { k.write(index); }
                let prod = from.pop().unwrap();
                if marked > from.len() { marked = from.len(); }
                if let Some(ref mut k) = known { k.pop(); }
                let _ = types.pop().unwrap();
                if floats.has(index) {
                    let v = floats.write(index);
                    local_writes.push((v, prod));
                    if op == 0x22 {
                        value_at[i] = v as i32;
                        floats.use_val(v);
                    }
                }
                if op == 0x22 {
                    produce!(&[locals[index]], i);
                    if let Some(ref mut k) = known { k.read(index); }
                }
            } else if op == 0x23 {
                produce!(&[module.globals[index]], i);
            } else {
                let _ = pop_op!(op, 0);
            }
            i += 1;
            continue;
        }
        if op == 0x1c {
            let n = r.u32()?;
            if n != 1 { return rej("select_types"); }
            let t = numeric(r.byte()?)?;
            if is_dead { i += 1; continue; }
            pop_many!(3, op, 0);
            produce!(&[t], i);
            i += 1;
            continue;
        }
        if op == 0x25 || op == 0x26 { return rej("mutable_table_state"); }
        if matches!(op, 0xd0 | 0xd1 | 0xd2) { return rej("reference_or_vector_value"); }

        let constant = if known.is_some() && op == 0x41 { Some(r.sleb32()?) } else { None };
        let access = known.is_some() && (0x28..=0x3e).contains(&op);
        let mut offset = 0u32;
        if access {
            r.u32()?;
            offset = r.u32()?;
        }
        if op == 0xfd {
            let sub_start = r.pos;
            let sub = skip_immediates(&mut r, op)? as u8;
            subs[i] = sub;
            let fuel = simd_fuel(sub);
            if fuel > 1 {
                cost += i64::from(fuel - 1);
            }
            let mem_bytes = simd_mem_bytes(sub);
            if mem_bytes > 0 && known.is_some() {
                let mut mr = Reader::new(body);
                mr.pos = sub_start;
                mr.u32()?;
                mr.u32()?;
                offset = mr.u32()?;
            }
            if is_dead { i += 1; continue; }
            if mem_bytes > 0 {
                if let Some(ref mut k) = known {
                    let is_store_or_lane = is_simd_store(sub) || (0x54..=0x57).contains(&sub);
                    if k.access(i, usize::from(is_store_or_lane), offset, mem_bytes) {
                        keep_one!(types.len() - 2);
                    }
                }
            }
            let (params_s, results_s) = simd_sig(sub);
            pop_many!(params_s.len(), op, sub);
            produce!(results_s, i);
            i += 1;
            continue;
        }
        let sub = if constant.is_some() || access { -1 } else { skip_immediates(&mut r, op)? };
        if sub >= 0 { subs[i] = sub as u8; }
        if sub == 9 { return rej("passive_segment_state"); }
        if is_dead { i += 1; continue; }

        if (0x45..=0xc4).contains(&op) {
            let (n, _, result) = numeric_signature(op);
            if (op == 0x6a || op == 0x6b) && known.is_some() {
                let sum = known.as_ref().unwrap().sum(op == 0x6b);
                pop_many!(n, op, 0);
                produce!(&[result], i);
                known.as_mut().unwrap().is(sum);
                i += 1;
                continue;
            }
            pop_many!(n, op, 0);
            produce!(&[result], i);
        } else if (0x28..=0x35).contains(&op) {
            if let Some(ref mut k) = known { k.access(i, 0, offset, access_bytes(op)); }
            let _ = pop_op!(op, 0);
            produce!(&[load_type(op)], i);
        } else if (0x36..=0x3e).contains(&op) {
            if let Some(ref mut k) = known {
                if k.access(i, 1, offset, access_bytes(op)) {
                    keep_one!(types.len() - 2);
                }
            }
            pop_many!(2, op, 0);
        } else if op == 0x3f {
            produce!(&[I32], i);
        } else if op == 0x40 {
            let _ = pop_op!(op, 0);
            produce!(&[I32], i);
        } else if op == 0x41 {
            produce!(&[I32], i);
            if let (Some(c), Some(ref mut k)) = (constant, known.as_mut()) {
                k.constant(c);
            }
        } else if op == 0x42 {
            produce!(&[I64], i);
        } else if op == 0x43 {
            produce!(&[F32], i);
        } else if op == 0x44 {
            produce!(&[F64], i);
        } else if op == 0xfc {
            if sub <= 7 {
                let _ = pop_op!(op, sub as u8);
                produce!(&[if sub <= 3 { I32 } else { I64 }], i);
            } else {
                if let Some(ref mut k) = known { k.range(i, sub == 10); }
                pop_many!(3, op, sub as u8);
            }
        } else if op == 0x1a {
            let _ = pop_op!(op, 0);
        } else if op == 0x1b {
            let _ = pop_op!(op, 0);
            let t = pop_op!(op, 0);
            let _ = pop_op!(op, 0);
            produce!(&[t], i);
        } else if op == 0x0f {
            pop_many!(ty.results.len(), op, 0);
            is_dead = true;
        } else if op == 0x00 {
            is_dead = true;
        } else if op != 0x01 {
            return Err(Rejected(format!("opcode_0x{op:x}")));
        }
        i += 1;
    }

    if !frames.is_empty() {
        return rej("function_body_unterminated");
    }
    close_segment!(i as i32);
    start[i] = r.pos as u32;
    let count = i;
    ops.truncate(count);
    subs.truncate(count);
    dead.truncate(count);
    canonical.truncate(count);
    clean_local_get.truncate(count);
    start.truncate(count + 1);
    charge.truncate(count);
    base.truncate(count);
    immediate.truncate(count);
    value_at.truncate(count);

    // Sort sites by number while preserving site_values mapping
    let mut order: Vec<usize> = (0..sites.len()).collect();
    order.sort_by_key(|&idx| sites[idx].number);
    let mut inv_order = vec![0usize; sites.len()];
    for (new_idx, &old_idx) in order.iter().enumerate() {
        inv_order[old_idx] = new_idx;
    }
    let sites_sorted: Vec<StopSite> = order.iter().map(|&idx| sites[idx].clone()).collect();
    sites = sites_sorted;
    for reg in regions.values_mut() {
        for pl in &mut reg.places {
            if let Some(ref mut si) = pl.site_index {
                *si = inv_order[*si];
            }
        }
    }
    for (si, _) in &mut site_values {
        *si = inv_order[*si];
    }

    let is_non_nan_producer = |producer: usize| -> bool {
        let p_op = ops[producer];
        if p_op == 0x43 {
            let at = start[producer] as usize + 1;
            return !f32::from_le_bytes(body[at..at + 4].try_into().unwrap()).is_nan();
        }
        if p_op == 0x44 {
            let at = start[producer] as usize + 1;
            return !f64::from_le_bytes(body[at..at + 8].try_into().unwrap()).is_nan();
        }
        if (0xb2..=0xb5).contains(&p_op) || (0xb7..=0xba).contains(&p_op) {
            return true;
        }
        if p_op == 0xfd {
            let sub = subs[producer];
            if matches!(sub, 0xfa | 0xfb | 0xfe | 0xff) {
                return true;
            }
            if sub == 0x0c {
                let mut cr = Reader::new(body);
                cr.pos = start[producer] as usize + 1;
                let _ = cr.u32();
                let at = cr.pos;
                for k in 0..4 {
                    if f32::from_le_bytes(body[at + k * 4..at + k * 4 + 4].try_into().unwrap()).is_nan() {
                        return false;
                    }
                }
                for k in 0..2 {
                    if f64::from_le_bytes(body[at + k * 8..at + k * 8 + 8].try_into().unwrap()).is_nan() {
                        return false;
                    }
                }
                return true;
            }
        }
        false
    };

    if !sites.is_empty() {
        find_live(&ops, &dead, &immediate, &start, count, locals.len(), &mut sites, body)?;
    }

    if floats.count > 0 {
        let stops_refs: Vec<(Vec<i32>, &[u32])> = site_values
            .iter()
            .map(|(si, held)| (held.clone(), sites[*si].live.as_slice()))
            .collect();
        floats.join(&stops_refs);
        loop {
            let mut changed = false;
            for &(value, producer) in &local_writes {
                let to = floats.root(value);
                if floats.kinds[to] == -1 {
                    continue;
                }
                let kind: i8 = if producer >= 0 {
                    let p = producer as usize;
                    let p_op = ops[p];
                    if p_op == 0x20 || p_op == 0x22 {
                        let rv = floats.root(value_at[p] as usize);
                        floats.kinds[rv]
                    } else if is_non_nan_producer(p) {
                        0
                    } else {
                        let k = nan_kind_of(p_op, subs[p]) as i8;
                        if k != 0 { k } else { -1 }
                    }
                } else {
                    -1
                };
                if kind == 0 || kind == floats.kinds[to] {
                    continue;
                }
                floats.kinds[to] = if floats.kinds[to] == 0 { kind } else { -1 };
                changed = true;
            }
            if !changed {
                break;
            }
        }
        for &(value, producer) in &local_writes {
            if producer < 0 {
                continue;
            }
            let r_val = floats.root(value);
            if floats.kinds[r_val] != -1 {
                continue;
            }
            let p = producer as usize;
            let p_op = ops[p];
            if p_op == 0x20 || p_op == 0x22 {
                let rv = floats.root(value_at[p] as usize);
                let k = floats.kinds[rv];
                if k > 0 {
                    clean_local_get[p] = k as u8;
                }
            } else {
                canonical[p] = nan_kind_of(p_op, subs[p]);
            }
        }
        for &(at, consumer_op, consumer_sub, force_bits) in &local_reads {
            let rv = floats.root(value_at[at] as usize);
            let k = floats.kinds[rv];
            if k > 0 && (force_bits || !takes_any_nan_kind(consumer_op, consumer_sub, k as u8)) {
                clean_local_get[at] = k as u8;
            }
        }
        for (si, held) in &site_values {
            let live = sites[*si].live.clone();
            let mut unclean = Vec::new();
            for l in live {
                let lu = l as usize;
                if floats.has(lu) {
                    let v = floats.of(lu, held);
                    let rv = floats.root(v);
                    let k = floats.kinds[rv];
                    if k > 0 {
                        unclean.push((l, k as u8));
                    }
                }
            }
            sites[*si].unclean = unclean;
        }
    }

    let pages = known.map(|mut k| {
        k.how.truncate(count);
        k.local.truncate(count);
        k.offset.truncate(count);
        PageChecks { how: k.how, local: k.local, offset: k.offset }
    });

    Ok(BodyWalk {
        params: ty.params.len(),
        locals,
        count,
        ops,
        subs,
        start,
        immediate,
        dead,
        charge,
        entry_charge,
        canonical,
        clean_local_get,
        base,
        kept,
        results: results_of,
        regions,
        sites,
        pages,
        else_of,
    })
}

fn find_live(
    ops: &[u8],
    dead: &[u8],
    immediate: &[i32],
    start: &[u32],
    count: usize,
    n_locals: usize,
    sites: &mut [StopSite],
    body: &[u8],
) -> Result<(), Rejected> {
    let words = (n_locals + 31) >> 5;
    let mut loops = 0usize;
    let mut depth = 0usize;
    let mut deepest = 0usize;
    for i in 0..count {
        if dead[i] != 0 { continue; }
        match ops[i] {
            0x02 | 0x03 | 0x04 => {
                if ops[i] == 0x03 { loops += 1; }
                depth += 1;
                deepest = deepest.max(depth);
            }
            0x0b => depth -= 1,
            _ => {}
        }
    }
    let mut heads = vec![0u32; loops * words];
    let mut ends = vec![0u32; (deepest + 2) * words];
    let mut others = vec![0u32; (deepest + 2) * words];
    let mut has_else = vec![0u8; deepest + 2];
    let mut loop_at = vec![-1i32; deepest + 2];
    let mut live = vec![0u32; words];

    // Opener of each end
    let mut opener = vec![-1i32; count];
    let mut open = Vec::new();
    for i in 0..count {
        match ops[i] {
            0x02 | 0x03 | 0x04 => open.push(i as i32),
            0x0b => {
                if let Some(o) = open.pop() {
                    opener[i] = o;
                }
            }
            _ => {}
        }
    }

    loop {
        let mut again = false;
        let mut lp = 0usize;
        let mut top = 0usize;
        let mut next = sites.len() as i32 - 1;
        live.fill(0);
        loop_at[0] = -1;

        let add = |label: usize, top: usize, loop_at: &[i32], ends: &[u32], heads: &[u32], live: &mut [u32]| {
            let at = loop_at[top - label];
            let (from, base): (&[u32], usize) = if at < 0 {
                (ends, (top - label) * words)
            } else {
                (heads, at as usize * words)
            };
            for w in 0..words {
                live[w] |= from[base + w];
            }
        };

        for i in (0..count.saturating_sub(1)).rev() {
            if dead[i] != 0 { continue; }
            match ops[i] {
                0x0b => {
                    top += 1;
                    let base = top * words;
                    ends[base..base + words].copy_from_slice(&live);
                    let o = opener[i];
                    loop_at[top] = if o >= 0 && ops[o as usize] == 0x03 {
                        let cur = lp as i32;
                        lp += 1;
                        cur
                    } else {
                        -1
                    };
                    has_else[top] = 0;
                }
                0x05 => {
                    let base = top * words;
                    others[base..base + words].copy_from_slice(&live);
                    live.copy_from_slice(&ends[base..base + words]);
                    has_else[top] = 1;
                }
                0x02 => { top -= 1; }
                0x04 => {
                    let base = top * words;
                    let from = if has_else[top] != 0 { &others } else { &ends };
                    top -= 1;
                    for w in 0..words { live[w] |= from[base + w]; }
                }
                0x03 => {
                    let base = loop_at[top] as usize * words;
                    top -= 1;
                    for w in 0..words {
                        if heads[base + w] != live[w] {
                            again = true;
                            heads[base + w] = live[w];
                        }
                    }
                }
                0x0c => {
                    live.fill(0);
                    add(immediate[i] as usize, top, &loop_at, &ends, &heads, &mut live);
                }
                0x0d => {
                    add(immediate[i] as usize, top, &loop_at, &ends, &heads, &mut live);
                }
                0x0e => {
                    live.fill(0);
                    let mut r = Reader::new(body);
                    r.pos = start[i] as usize + 1;
                    let n = r.u32()?;
                    for _ in 0..=n {
                        let lbl = r.u32()? as usize;
                        add(lbl, top, &loop_at, &ends, &heads, &mut live);
                    }
                }
                0x0f | 0x00 => live.fill(0),
                0x21 | 0x22 => {
                    let x = immediate[i] as usize;
                    live[x >> 5] &= !(1u32 << (x & 31));
                }
                0x20 => {
                    let x = immediate[i] as usize;
                    live[x >> 5] |= 1u32 << (x & 31);
                }
                _ => {}
            }
            if next >= 0 && sites[next as usize].at == i as i32 {
                sites[next as usize].live = members_of(&live);
                next -= 1;
            }
        }
        if next >= 0 {
            sites[next as usize].live = members_of(&live);
        }
        if !again {
            break;
        }
    }
    Ok(())
}

fn members_of(set: &[u32]) -> Vec<u32> {
    let mut out = Vec::new();
    for (w, &bits_init) in set.iter().enumerate() {
        let mut bits = bits_init;
        while bits != 0 {
            let tz = bits.trailing_zeros();
            out.push((w as u32) * 32 + tz);
            bits &= bits - 1;
        }
    }
    out
}
