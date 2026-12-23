//! For the attacks: a generator, a state as plain values with its root made the slowest way, edits on it by the words of docs/STATE_TREE.md, and a
//! witness as a tree of its own that can be bent and written out again. It shares only the bytes of steps with the crate.
#![allow(dead_code)]
use chronolog_tree::{Edit, Key, StateKeys, What};
use std::collections::BTreeMap;

pub type D = [u8; 32];
pub type Step = Vec<u8>;
pub type Path = Vec<Step>;

/// xoshiro256**, seeded by splitmix64.
pub struct Rng([u64; 4]);
impl Rng {
    pub fn new(mut seed: u64) -> Self {
        Self(std::array::from_fn(|_| {
            seed = seed.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let z = (seed ^ seed >> 30).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            let z = (z ^ z >> 27).wrapping_mul(0x94d0_49bb_1331_11eb);
            z ^ z >> 31
        }))
    }
    pub fn next(&mut self) -> u64 {
        let s = &mut self.0;
        let out = s[1].wrapping_mul(5).rotate_left(7).wrapping_mul(9);
        let t = s[1] << 17;
        s[2] ^= s[0]; s[3] ^= s[1]; s[1] ^= s[2]; s[0] ^= s[3];
        s[2] ^= t;
        s[3] = s[3].rotate_left(45);
        out
    }
    pub fn below(&mut self, n: usize) -> usize { (self.next() % n.max(1) as u64) as usize }
    pub fn one_in(&mut self, n: usize) -> bool { self.below(n) == 0 }
    pub fn pick<'a, T>(&mut self, all: &'a [T]) -> &'a T { &all[self.below(all.len())] }
}

// ---- hashes, by the library and by name
pub fn key_of(usage: &str) -> D { *blake3::hash(format!("chronolog/state-tree/v1/{usage}").as_bytes()).as_bytes() }
pub fn h(usage: &'static str, parts: &[&[u8]]) -> D {
    thread_local!(static KEYS: std::cell::RefCell<BTreeMap<&'static str, D>> = Default::default());
    let key = KEYS.with(|k| *k.borrow_mut().entry(usage).or_insert_with(|| key_of(usage)));
    let mut hash = blake3::Hasher::new_keyed(&key);
    for p in parts { hash.update(p); }
    *hash.finalize().as_bytes()
}
pub const ZERO: D = [0; 32];
pub fn top(root: &D, kind: u8, count: u64) -> D { h("top", &[root, &[kind], &count.to_le_bytes(), &[0; 23]]) }
/// What stands at a place that was opened with `salt`.
pub fn blind(salt: Option<D>, digest: D) -> D { salt.map_or(digest, |salt| h("blind", &[&salt, &digest])) }
/// An item's number, as its keys are made with it.
pub fn numbered(i: u64) -> D { let mut out = ZERO; out[..8].copy_from_slice(&i.to_le_bytes()); out }
/// With `TREE_RAW_PLACES` a byte string of 32 is its own place, for a crate whose `layout::place` was changed the same way: so keys can share all but the last
/// of 256 bits, which nobody can find for the real hash.
pub fn place(step: &[u8]) -> D { if raw() && step.len() == 33 { step[1..].try_into().unwrap() } else { h("key", &[step]) } }
fn raw() -> bool { static RAW: std::sync::OnceLock<bool> = std::sync::OnceLock::new(); *RAW.get_or_init(|| std::env::var("TREE_RAW_PLACES").is_ok()) }
pub fn bit(p: &D, at: usize) -> bool { p[at / 8] & (0x80 >> (at % 8)) != 0 }
pub fn depth(count: u64) -> usize { let mut d = 0; while (1u128 << d) < count as u128 { d += 1 } d }
pub fn empty(level: usize) -> D { (0..level).fold(ZERO, |e, _| h("list-inner", &[&e, &e])) }

/// The two keys of a place in a private state.
#[derive(Clone, Copy, Debug)]
pub struct Place { pub secret: D, pub inside: D }
impl Place {
    pub fn root(state_key: &D) -> Self { Self { secret: h("secret", &[state_key]), inside: h("inside", &[state_key]) } }
    pub fn under(&self, at: &D) -> Self { Self { secret: h("secret", &[&self.inside, at]), inside: h("inside", &[&self.inside, at]) } }
    pub fn theirs(&self) -> Key { Key { secret: self.secret, inside: self.inside } }
    pub fn salt(&self, digest: &D) -> D { h("salt", &[&self.secret, digest]) }
}

/// The keys a private state has had, and which of them each place was last written with, by its path.
#[derive(Clone, Debug)]
pub struct Hidden { pub keys: Vec<Place>, pub by: BTreeMap<Path, usize> }
impl Hidden {
    /// All of `v` under one key.
    pub fn new(state_key: &D, v: &Val) -> Self { Self { keys: vec![Place::root(state_key)], by: v.paths().into_iter().map(|p| (p, 0)).collect() } }
    pub fn theirs(&self) -> StateKeys { StateKeys::new(&self.keys.iter().map(Place::theirs).collect::<Vec<_>>()).unwrap() }
    /// After `edits`, which are made: what they go through and what they set is written, and nothing else.
    pub fn after(&self, edits: &[Change]) -> Self {
        let mut out = self.clone();
        let last = self.keys.len() - 1;
        for (path, what) in edits {
            for i in 0..path.len() { out.by.insert(path[..i].to_vec(), last); }
            out.by.retain(|p, _| !p.starts_with(path));
            if let Do::Set(v) = what { out.by.extend(v.paths().into_iter().map(|p| ([path.clone(), p].concat(), last))); }
        }
        out
    }
}

// ---- states
#[derive(Clone, Debug, PartialEq)]
pub enum Val { Plain(Vec<u8>), Long { text: bool, bytes: Vec<u8> }, Record([u8; 64]), Map(BTreeMap<Step, Val>), List(Vec<Val>) }

fn map_root(entries: &[(D, D)], at: usize) -> D {
    match entries {
        [] => ZERO,
        [(p, v)] => h("map-leaf", &[p, v]),
        _ => {
            let (r, l): (Vec<_>, Vec<_>) = entries.iter().copied().partition(|(p, _)| bit(p, at));
            h("map-inner", &[&map_root(&l, at + 1), &map_root(&r, at + 1)])
        }
    }
}
pub fn list_root(items: &[D], level: usize) -> D {
    if items.is_empty() { return empty(level); }
    if level == 0 { return items[0]; }
    let half = items.len().min(1 << (level - 1));
    h("list-inner", &[&list_root(&items[..half], level - 1), &list_root(&items[half..], level - 1)])
}
fn list_all(items: &[D]) -> D { if items.is_empty() { ZERO } else { list_root(items, depth(items.len() as u64)) } }

impl Val {
    /// The digest of a place that has this, all of it under one key.
    pub fn root(&self, s: Option<Place>) -> D {
        let digest = self.content(&mut |_, at, v| v.root(s.map(|s| s.under(at))));
        blind(s.map(|s| s.salt(&digest)), digest)
    }
    /// The digest of the place at `path` in this state.
    pub fn digest(&self, path: &[Step], hidden: Option<&Hidden>) -> D {
        let Some(hidden) = hidden else { return self.at(path).unwrap().root(None) };
        self.at(path).unwrap().written(&mut path.to_vec(), &hidden.keys.iter().map(|k| self.keys_at(path, *k)).collect::<Vec<_>>(), hidden)
    }
    fn written(&self, path: &mut Path, here: &[Place], hidden: &Hidden) -> D {
        let digest = self.content(&mut |step, at, v| {
            path.push(step);
            let d = v.written(path, &here.iter().map(|k| k.under(at)).collect::<Vec<_>>(), hidden);
            path.pop();
            d
        });
        blind(Some(here[hidden.by[path]].salt(&digest)), digest)
    }
    /// `member` gives the digest of each place in it, from its step and its place or number.
    fn content(&self, member: &mut dyn FnMut(Step, &D, &Val) -> D) -> D {
        match self {
            Val::Plain(b) => h("value", &[b]),
            Val::Record(b) => h("record", &[b]),
            Val::Long { text, bytes } => {
                let pieces: Vec<D> = bytes.chunks(4096).map(|p| h("piece", &[p])).collect();
                top(&list_all(&pieces), if *text { 3 } else { 4 }, bytes.len() as u64)
            }
            Val::Map(m) => {
                let entries: Vec<_> = m.iter().map(|(k, v)| { let p = place(k); (p, member(k.clone(), &p, v)) }).collect();
                top(&map_root(&entries, 0), 1, m.len() as u64)
            }
            Val::List(l) => {
                let items: Vec<_> = l.iter().enumerate().map(|(i, v)| member(num(i as i64), &numbered(i as u64), v)).collect();
                top(&list_all(&items), 2, l.len() as u64)
            }
        }
    }
    pub fn cbor(&self) -> Vec<u8> {
        match self {
            Val::Plain(b) => b.clone(),
            Val::Long { text, bytes } => [head(if *text { 3 } else { 2 }, bytes.len() as u64), bytes.clone()].concat(),
            Val::Record(_) => panic!("a record has no CBOR"),
            Val::List(l) => std::iter::once(head(4, l.len() as u64)).chain(l.iter().map(Val::cbor)).collect::<Vec<_>>().concat(),
            Val::Map(m) => {
                let mut all: Vec<_> = m.iter().map(|(k, v)| (key_cbor(k), v.cbor())).collect();
                all.sort_by(|a, b| (a.0.len(), &a.0).cmp(&(b.0.len(), &b.0)));
                std::iter::once(head(5, m.len() as u64)).chain(all.into_iter().map(|(k, v)| [k, v].concat())).collect::<Vec<_>>().concat()
            }
        }
    }
    pub fn at(&self, path: &[Step]) -> Option<&Val> {
        path.iter().try_fold(self, |v, s| match v {
            Val::Map(m) => m.get(s),
            Val::List(l) => index(s).and_then(|i| l.get(usize::try_from(i).ok()?)),
            _ => None,
        })
    }
    pub fn paths(&self) -> Vec<Path> {
        let mut out = vec![vec![]];
        let mut under = |s: Step, v: &Val| out.extend(v.paths().into_iter().map(|p| [vec![s.clone()], p].concat()));
        match self {
            Val::Map(m) => m.iter().for_each(|(k, v)| under(k.clone(), v)),
            Val::List(l) => l.iter().enumerate().for_each(|(i, v)| under(num(i as i64), v)),
            _ => {}
        }
        out
    }
    pub fn keys_at(&self, path: &[Step], s: Place) -> Place {
        path.iter().enumerate().fold(s, |s, (i, step)| match self.at(&path[..i]) { Some(Val::List(_)) => s.under(&numbered(index(step).unwrap())), _ => s.under(&place(step)) })
    }
}
pub fn head(major: u8, n: u64) -> Vec<u8> {
    let m = major << 5;
    match n {
        0..=23 => vec![m | n as u8],
        24..=0xff => vec![m | 24, n as u8],
        0x100..=0xffff => [&[m | 25][..], &(n as u16).to_be_bytes()].concat(),
        0x10000..=0xffff_ffff => [&[m | 26][..], &(n as u32).to_be_bytes()].concat(),
        _ => [&[m | 27][..], &n.to_be_bytes()].concat(),
    }
}
fn key_cbor(step: &[u8]) -> Vec<u8> {
    match step[0] {
        1 => [head(3, step.len() as u64 - 1), step[1..].to_vec()].concat(),
        2 => [head(2, step.len() as u64 - 1), step[1..].to_vec()].concat(),
        _ => { let n = i64::from_le_bytes(step[1..].try_into().unwrap()); if n < 0 { head(1, !n as u64) } else { head(0, n as u64) } }
    }
}
pub fn txt(s: &str) -> Step { [&[1], s.as_bytes()].concat() }
pub fn num(n: i64) -> Step { [&[3][..], &n.to_le_bytes()].concat() }
pub fn index(s: &[u8]) -> Option<u64> { (s[0] == 3).then(|| i64::from_le_bytes(s[1..].try_into().unwrap())).and_then(|n| u64::try_from(n).ok()) }

/// Keys whose places share long starts, and some others.
pub fn pool() -> Vec<Step> {
    if raw() {
        let mut r = Rng::new(5);
        let mut out = vec![];
        for _ in 0..3 {
            let base: D = std::array::from_fn(|_| r.next() as u8);
            out.push(base);
            for at in [0, 1, 7, 8, 9, 63, 64, 100, 127, 128, 200, 247, 248, 253, 254, 255] {
                let mut p = base;
                p[at / 8] ^= 0x80 >> (at % 8);
                out.push(p);
                p[31] ^= 1;
                out.push(p);
            }
        }
        out.sort();
        out.dedup();
        return out.into_iter().map(|p| [&[2][..], &p].concat()).collect();
    }
    let mut all: Vec<(D, Step)> = (0..300_000i64).map(|i| match i % 3 { 0 => txt(&format!("k{i}")), 1 => num(i - 150_000), _ => [&[2][..], &i.to_be_bytes()].concat() }).map(|s| (place(&s), s)).collect();
    all.sort();
    let shared = |a: &D, b: &D| (0..256).take_while(|i| bit(a, *i) == bit(b, *i)).count();
    let mut near: Vec<(usize, usize)> = (1..all.len()).map(|i| (shared(&all[i - 1].0, &all[i].0), i)).collect();
    near.sort();
    let mut out: Vec<Step> = near.iter().rev().take(8).flat_map(|(_, i)| [i - 2, i - 1, *i, i + 1]).filter_map(|i| all.get(i)).map(|e| e.1.clone()).collect();
    out.extend(all[1000..1012].iter().map(|e| e.1.clone()));
    out.extend((0..24).map(|i| all[i * 12_345 % 300_000].1.clone()));
    out.extend([txt(""), txt("a"), num(0), num(1), num(-1), txt("1"), vec![2]]);
    out.sort();
    out.dedup();
    out
}

pub fn plain(r: &mut Rng) -> Val {
    Val::Plain(match r.below(9) {
        0 => vec![0xf6], 1 => vec![0xf5],
        2 => head(0, r.next() >> r.below(64)), 3 => head(1, r.next() >> r.below(64)),
        4 => [&[0xfb][..], &(r.below(1000) as f64 + 0.5).to_be_bytes()].concat(),
        5 => { let n = r.below(60); [head(3, n as u64), vec![b'a' + r.below(4) as u8; n]].concat() }
        6 => { let n = 60 + r.below(8); [head(2, n as u64), (0..n).map(|_| r.next() as u8).collect()].concat() }
        7 => { let n = 9 + r.below(9); [vec![0xc2 | r.below(2) as u8], head(2, n as u64), vec![7; n]].concat() }
        _ => vec![r.below(4) as u8],
    })
}
pub fn value(r: &mut Rng, pool: &[Step], room: usize, most: usize) -> Val {
    match if room == 0 { 0 } else { r.below(10) } {
        0..=3 => plain(r),
        4 if r.one_in(4) => { let n = 4097 + r.below(9000); Val::Long { text: r.one_in(2), bytes: vec![b'x' + r.below(2) as u8; n] } }
        4..=7 => Val::Map((0..r.below(most + 1)).map(|_| (r.pick(pool).clone(), value(r, pool, room - 1, most / 3))).collect()),
        _ => Val::List((0..r.below(most + 1)).map(|_| value(r, pool, room - 1, most / 3)).collect()),
    }
}
/// A map or list of up to `most` entries.
pub fn state(r: &mut Rng, pool: &[Step], most: usize) -> Val {
    loop {
        let v = value(r, pool, 3, most);
        if matches!(v, Val::Map(_) | Val::List(_)) { return v; }
    }
}

// ---- edits
#[derive(Clone, Debug)]
pub enum Do { Set(Val), Gone }
pub type Change = (Path, Do);

/// The state after `edits`, or None when they make no sense.
pub fn apply(v: &Val, edits: &[Change]) -> Option<Val> {
    for (i, a) in edits.iter().enumerate() {
        for (j, b) in edits.iter().enumerate() {
            if i != j && b.0.starts_with(&a.0) { return None; }
        }
    }
    let mut out = v.clone();
    // What each edit goes through is looked up in the old state
    for (p, _) in edits {
        if p.is_empty() { continue; }
        match v.at(&p[..p.len() - 1])? { Val::Map(_) => {} Val::List(_) => { index(p.last()?)?; } _ => return None }
    }
    let mut sorted = edits.to_vec();
    sorted.sort_by(|a, b| a.0.len().cmp(&b.0.len()).then_with(|| a.0[..a.0.len().max(1) - 1].cmp(&b.0[..b.0.len().max(1) - 1])).then_with(|| a.0.last().and_then(|s| index(s)).cmp(&b.0.last().and_then(|s| index(s)))));
    for (p, what) in sorted.iter().filter(|e| matches!(e.1, Do::Set(_))) {
        let Do::Set(new) = what else { unreachable!() };
        let Some((last, up)) = p.split_last() else { out = new.clone(); continue };
        match at_mut(&mut out, up)? {
            Val::Map(m) => { m.insert(last.clone(), new.clone()); }
            Val::List(l) => { let i = index(last)? as usize; if i < l.len() { l[i] = new.clone() } else if i == l.len() { l.push(new.clone()) } else { return None } }
            _ => return None,
        }
    }
    // Gone items are the end of the old list, and none came in the same step
    for (p, _) in sorted.iter().rev().filter(|e| matches!(e.1, Do::Gone)) {
        let (last, up) = p.split_last()?;
        let before = match v.at(up)? { Val::List(l) => l.len(), _ => 0 };
        match at_mut(&mut out, up)? {
            Val::Map(m) => { m.remove(last); }
            Val::List(l) => {
                let i = index(last)? as usize;
                if i >= before || l.len() > before || i + 1 != l.len() { return None; }
                l.pop();
            }
            _ => return None,
        }
    }
    Some(out)
}
fn at_mut<'a>(v: &'a mut Val, path: &[Step]) -> Option<&'a mut Val> {
    path.iter().try_fold(v, |v, s| match v { Val::Map(m) => m.get_mut(s), Val::List(l) => l.get_mut(index(s)? as usize), _ => None })
}

pub fn changes(r: &mut Rng, v: &Val, pool: &[Step], most: usize) -> Vec<Change> {
    let known = v.paths();
    let containers: Vec<&Path> = known.iter().filter(|p| matches!(v.at(p), Some(Val::Map(_) | Val::List(_)))).collect();
    let mut out: Vec<Change> = Vec::new();
    for _ in 0..1 + r.below(most) {
        let under = if containers.is_empty() { vec![] } else { r.pick(&containers).to_vec() };
        let what = |r: &mut Rng| if r.one_in(8) { Do::Set(Val::Record([r.below(3) as u8; 64])) } else { Do::Set(value(r, pool, 2, 4)) };
        match v.at(&under) {
            Some(Val::Map(m)) => {
                let known: Vec<&Step> = m.keys().collect();
                let key = if !known.is_empty() && !r.one_in(3) { r.pick(&known).to_vec() } else { r.pick(pool).clone() };
                out.push(([under, vec![key]].concat(), if r.one_in(2) { Do::Gone } else { what(r) }));
            }
            Some(Val::List(l)) => {
                let n = l.len();
                match r.below(4) {
                    0 => for i in 0..1 + r.below(5) { out.push(([under.clone(), vec![num((n + i) as i64)]].concat(), what(r))) },
                    1 => for i in 0..(1 + r.below(5)).min(n) { out.push(([under.clone(), vec![num((n - 1 - i) as i64)]].concat(), Do::Gone)) },
                    2 => out.push(([under, vec![num(r.below(n + 2) as i64 - 1)]].concat(), if r.one_in(4) { Do::Gone } else { what(r) })),
                    _ => out.push(([under, vec![num(r.below(n) as i64)]].concat(), what(r))),
                }
            }
            _ => out.push((r.pick(&known).clone(), what(r))),
        }
    }
    if !r.one_in(10) {
        // Mostly drop what cannot stand together, so that most rounds change something
        let mut keep: Vec<Change> = Vec::new();
        for c in out { if !keep.iter().any(|k| k.0.starts_with(&c.0) || c.0.starts_with(&k.0)) { keep.push(c) } }
        out = keep;
    }
    for i in (1..out.len()).rev() { let j = r.below(i + 1); out.swap(i, j) }
    out
}
/// What the crate is given for `changes`.
pub fn with_edits<T>(changes: &[Change], run: impl FnOnce(&[Edit]) -> T) -> T {
    let bytes: Vec<Vec<u8>> = changes.iter().map(|c| match &c.1 { Do::Set(Val::Record(_)) | Do::Gone => vec![], Do::Set(v) => v.cbor() }).collect();
    let edits: Vec<Edit> = changes.iter().zip(&bytes).map(|((path, what), b)| Edit {
        path,
        what: match what { Do::Gone => What::Gone, Do::Set(Val::Record(x)) => What::Record(x), Do::Set(_) => What::Value(b) },
    }).collect();
    run(&edits)
}

// ---- a witness that can be bent
#[derive(Clone, Debug, PartialEq)]
pub enum N {
    Stub(D), Nothing,
    Value(Option<D>, Vec<u8>), Record(Option<D>, [u8; 64]),
    Map(u64, Option<D>, Box<N>), List(u64, Option<D>, Option<Box<N>>), Long(u8, u64, Option<D>, D),
    Leaf(D, Box<N>), MInner(Box<N>, Box<N>), LInner(Box<N>, Option<Box<N>>),
}
pub struct Parse<'a> { pub b: &'a [u8], pub salted: bool }
impl Parse<'_> {
    fn take<const K: usize>(&mut self) -> [u8; K] { let (a, b) = self.b.split_at(K); self.b = b; a.try_into().unwrap() }
    fn salt(&mut self) -> Option<D> { self.salted.then(|| self.take()) }
    pub fn whole(b: &[u8]) -> N { let mut p = Parse { b: &b[1..], salted: b[0] == 1 }; let n = p.node(); assert!(p.b.is_empty()); n }
    fn node(&mut self) -> N {
        match self.take::<1>()[0] {
            0 => N::Stub(self.take()),
            1 => { let s = self.salt(); let n = u32::from_le_bytes(self.take()) as usize; let (a, b) = self.b.split_at(n); self.b = b; N::Value(s, a.to_vec()) }
            2 => N::Record(self.salt(), self.take()),
            3 => { let s = self.salt(); let c = u64::from_le_bytes(self.take()); N::Map(c, s, Box::new(self.map())) }
            4 => { let s = self.salt(); let c = u64::from_le_bytes(self.take()); N::List(c, s, (c > 0).then(|| Box::new(self.list(depth(c), 0, c)))) }
            t => { let s = self.salt(); N::Long(t, u64::from_le_bytes(self.take()), s, self.take()) }
        }
    }
    fn map(&mut self) -> N {
        match self.take::<1>()[0] {
            0 => N::Stub(self.take()), 7 => N::Nothing,
            8 => N::Leaf(self.take(), Box::new(self.node())),
            _ => N::MInner(Box::new(self.map()), Box::new(self.map())),
        }
    }
    fn list(&mut self, level: usize, start: u64, count: u64) -> N {
        if level == 0 { return self.node(); }
        if self.take::<1>()[0] == 0 { return N::Stub(self.take()); }
        let half = start + (1 << (level - 1));
        N::LInner(Box::new(self.list(level - 1, start, count)), (half < count).then(|| Box::new(self.list(level - 1, half, count))))
    }
}
impl N {
    pub fn digest(&self, level: usize) -> D {
        match self {
            N::Stub(d) => *d, N::Nothing => ZERO,
            N::Value(s, b) => blind(*s, h("value", &[b])),
            N::Record(s, b) => blind(*s, h("record", &[b])),
            N::Map(c, s, r) => blind(*s, top(&r.digest(0), 1, *c)),
            N::List(c, s, r) => blind(*s, top(&r.as_ref().map_or(ZERO, |r| r.digest(depth(*c))), 2, *c)),
            N::Long(t, c, s, r) => blind(*s, top(r, t - 2, *c)),
            N::Leaf(p, v) => h("map-leaf", &[p, &v.digest(0)]),
            N::MInner(l, r) => h("map-inner", &[&l.digest(0), &r.digest(0)]),
            N::LInner(l, r) => { let up = level.max(1) - 1; h("list-inner", &[&l.digest(up), &r.as_ref().map_or_else(|| empty(up), |r| r.digest(up))]) }
        }
    }
    pub fn write(&self, out: &mut Vec<u8>) {
        let salt = |out: &mut Vec<u8>, s: &Option<D>| out.extend(s.iter().flatten());
        match self {
            N::Stub(d) => { out.push(0); out.extend(d) }
            N::Nothing => out.push(7),
            N::Value(s, b) => { out.push(1); salt(out, s); out.extend((b.len() as u32).to_le_bytes()); out.extend(b) }
            N::Record(s, b) => { out.push(2); salt(out, s); out.extend(b) }
            N::Map(c, s, r) => { out.push(3); salt(out, s); out.extend(c.to_le_bytes()); r.write(out) }
            N::List(c, s, r) => { out.push(4); salt(out, s); out.extend(c.to_le_bytes()); if let Some(r) = r { r.write(out) } }
            N::Long(t, c, s, r) => { out.push(*t); salt(out, s); out.extend(c.to_le_bytes()); out.extend(r) }
            N::Leaf(p, v) => { out.push(8); out.extend(p); v.write(out) }
            N::MInner(l, r) => { out.push(9); l.write(out); r.write(out) }
            N::LInner(l, r) => { out.push(9); l.write(out); if let Some(r) = r { r.write(out) } }
        }
    }
    pub fn bytes(&self, salted: bool) -> Vec<u8> { let mut out = vec![salted as u8]; self.write(&mut out); out }
    pub fn size(&self) -> usize {
        1 + match self { N::Map(_, _, r) => r.size(), N::List(_, _, Some(r)) => r.size(), N::Leaf(_, v) => v.size(), N::MInner(l, r) => l.size() + r.size(), N::LInner(l, r) => l.size() + r.as_ref().map_or(0, |r| r.size()), _ => 0 }
    }
    /// Node `at` in the order they are written.
    pub fn nth(&mut self, at: &mut usize) -> Option<&mut N> {
        if *at == 0 { return Some(self); }
        *at -= 1;
        match self {
            N::Map(_, _, r) => r.nth(at), N::List(_, _, Some(r)) => r.nth(at), N::Leaf(_, v) => v.nth(at),
            N::MInner(l, r) => { if let Some(x) = l.nth(at) { return Some(x) } r.nth(at) }
            N::LInner(l, r) => { if let Some(x) = l.nth(at) { return Some(x) } r.as_mut().and_then(|r| r.nth(at)) }
            _ => None,
        }
    }
}
/// One bend at a random node. Some keep every hash input and change only what it is said to be, so they pass where two uses are not kept apart.
pub fn bend(r: &mut Rng, tree: &mut N) {
    let size = tree.size();
    let other = tree.clone().nth(&mut r.below(size)).unwrap().clone();
    let mut at = r.below(size);
    let node = tree.nth(&mut at).unwrap();
    let old = node.clone();
    let stub = |n: &N| Box::new(N::Stub(n.digest(0)));
    *node = match (r.below(16), old) {
        // The digest is right wherever a part may be a stub, so this is a smaller honest witness, unless the node is a list's inner one with an end
        (0..=2, n) => N::Stub(n.digest(1)),
        (3, _) => N::Nothing,
        (4, _) => other,
        (5, N::MInner(a, b)) => N::MInner(b, a),
        (5, N::LInner(a, Some(b))) => N::LInner(b, Some(a)),
        (6, N::MInner(a, b)) => N::LInner(a, Some(b)),
        (6, N::LInner(a, Some(b))) => N::MInner(a, b),
        (7, N::Leaf(p, v)) => N::MInner(Box::new(N::Stub(p)), stub(&v)),
        (7, N::MInner(a, b)) => N::Leaf(a.digest(0), stub(&b)),
        (8, N::MInner(a, b)) | (8, N::LInner(a, Some(b))) => N::Record(None, [a.digest(0), b.digest(0)].concat().try_into().unwrap()),
        (8, N::Record(_, b)) => N::Leaf(b[..32].try_into().unwrap(), Box::new(N::Stub(b[32..].try_into().unwrap()))),
        (9, N::Map(c, s, x)) => N::List(c, s, (c > 0).then_some(x)),
        (9, N::List(c, s, x)) => N::Map(c, s, x.unwrap_or(Box::new(N::Nothing))),
        (10, N::Map(c, s, x)) => N::Long(5 + r.below(2) as u8, c, s, x.digest(0)),
        (10, N::Long(t, c, s, x)) => match r.below(3) { 0 => N::Long(11 - t, c, s, x), 1 => N::Map(c, s, Box::new(N::Stub(x))), _ => N::List(c, s, Some(Box::new(N::Stub(x)))) },
        (11, N::Map(c, s, x)) => N::Map([c.wrapping_sub(1), c.wrapping_add(1), c.wrapping_mul(2), 0, c | 1 << 53, c.wrapping_add(1 << 32)][r.below(6)], s, x),
        (11, N::List(c, s, x)) => { let c = [c.wrapping_sub(1), c.wrapping_add(1), c.wrapping_mul(2), c | 1 << 53, c.wrapping_add(1 << 32)][r.below(5)]; N::List(c, s, if c == 0 { None } else { x }) }
        (12, N::Map(c, s, x)) => N::Map(c, s, Box::new(if r.one_in(2) { N::MInner(x, Box::new(N::Nothing)) } else { N::MInner(Box::new(N::Nothing), x) })),
        (12, N::Leaf(p, v)) => { let mut p = p; p[r.below(32)] ^= 1 << r.below(8); N::Leaf(p, v) }
        (12, N::Value(s, b)) => { let mut b = b; let i = r.below(b.len()); b[i] ^= 1 << r.below(8); N::Value(s, b) }
        (13, N::List(1, _, Some(x))) => *x,
        (13, N::Map(_, _, x)) => *x,
        (13, N::Value(s, b)) => if r.one_in(2) { N::Stub(h("value", &[&b])) } else { N::Value(if s.is_some() { None } else { Some(ZERO) }, b) },
        (13, N::Record(s, b)) => N::Record(s.map(|s| h("salt", &[&s, &s])), b),
        (14, N::MInner(a, b)) => if r.one_in(2) { *a } else { *b },
        (14, N::LInner(a, Some(b))) => N::LInner(a.clone(), Some(if r.one_in(2) { a } else { b })),
        (14, N::Leaf(p, v)) => N::MInner(Box::new(N::Leaf(p, v)), Box::new(N::Nothing)),
        (_, N::Value(s, b)) => N::Value(s, [&b[..], &[0]].concat()),
        (_, n) => N::Stub({ let mut d = n.digest(0); d[r.below(32)] ^= 1; d }),
    };
}

/// Every entry a witness shows by its place.
pub fn places_shown(n: &N, out: &mut Vec<D>) {
    match n {
        N::Leaf(p, v) => { out.push(*p); places_shown(v, out) }
        N::Map(_, _, r) => places_shown(r, out),
        N::MInner(l, r) => { places_shown(l, out); places_shown(r, out) }
        N::LInner(l, r) => { places_shown(l, out); if let Some(r) = r { places_shown(r, out) } }
        N::List(_, _, Some(r)) => places_shown(r, out),
        _ => {}
    }
}
