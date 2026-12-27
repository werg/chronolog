//! Vectors of 128 bits, as two halves of 64: the lower one is in the slot that the compiler gave the vector, the upper one in a slot for itself. Lanes are computed within the halves, all at once where that is less.
//!
//! A function without vectors is lowered as if this weren't here.

use chronolog_wasm_compiler::{
    CompiledFunc,
    ir::{CompiledModule, ConstExpr, ConvOp, FloatBinOp, FloatUnOp, FuncSig, Op, ValType},
};

use super::{Alu, BRIDGE, Cc, End, FIRST_GLOBAL, Far, Fun, I, K, LOW, Lower, NONE, R, Reg, Sh, V};

/// Lower half and upper half.
type Pair = [V; 2];

/// A one in every lane.
fn ones(w: u32) -> u64 {
    u64::MAX / (u64::MAX >> (64 - w))
}
/// The highest bit of every lane.
fn tops(w: u32) -> u64 {
    ones(w) << (w - 1)
}
/// The lower half of every lane.
fn evens(w: u32) -> u64 {
    ones(w) * (u64::MAX >> (64 - w / 2))
}
const ALL: u64 = u64::MAX;

/// Where the upper half of an argument or a result is, in the frame of the function that is called.
fn passed(i: usize) -> Reg {
    BRIDGE - 1 - i as Reg
}
/// Which arguments and results have an upper half.
fn vectors(types: &[ValType]) -> impl Iterator<Item = usize> + '_ {
    let all = types.iter().enumerate();
    all.filter(|(_, t)| **t == ValType::V128).map(|(i, _)| i)
}
/// The slots of a call's upper halves, for the arguments and for the results.
pub(super) fn upper(of: &FuncSig) -> [Vec<Reg>; 2] {
    [&of.params, &of.results].map(|t| vectors(t).map(passed).collect())
}

/// What the upper halves of the global vectors are at first, in their order.
pub(super) fn upper_globals(m: &CompiledModule) -> Vec<u64> {
    let mut all: Vec<u64> = vec![];
    for g in &m.globals {
        all.push(match &g.init {
            ConstExpr::V128(b) => u64::from_le_bytes(b[8..].try_into().unwrap()),
            ConstExpr::GlobalGet(g) => all[*g as usize],
            _ => 0,
        });
    }
    let all = all.into_iter().zip(&m.globals);
    all.filter(|(_, g)| g.ty == ValType::V128)
        .map(|(v, _)| v)
        .collect()
}

impl Lower<'_> {
    /// The upper halves come after all other globals.
    pub(super) fn upper_global(&self, idx: u32) -> Option<Far> {
        let (before, of) = self.m.globals.split_at(idx as usize);
        if of[0].ty != ValType::V128 {
            return None;
        }
        let first = self.m.globals.len() + self.data.iter().flatten().count();
        let i = first + before.iter().filter(|g| g.ty == ValType::V128).count();
        Some(Far::Global(self.place.globals + FIRST_GLOBAL + i as u32))
    }
    fn signature(&self, f: &CompiledFunc) -> &FuncSig {
        &self.m.types[f.type_idx as usize]
    }

    /// Gives an upper half to every slot that can hold a vector somewhere.
    pub(super) fn halves(&self, f: &CompiledFunc, g: &mut Fun) {
        let mut wide = vec![false; f.frame_slots as usize];
        let of = self.signature(f);
        vectors(&of.params).for_each(|i| wide[i] = true);
        // Also those that nothing is ever written to
        vectors(&f.local_types).for_each(|i| wide[of.params.len() + i] = true);
        loop {
            let mut more = false;
            let mut set = |wide: &mut Vec<bool>, d: Reg, is: bool| {
                let now = &mut wide[d as usize];
                more |= is && !*now;
                *now |= is;
            };
            for op in &f.ops {
                match *op {
                    Op::ConstV128(dst, _)
                    | Op::SimdLoad { dst, .. }
                    | Op::SimdLoadLane { dst, .. }
                    | Op::SimdShuffle { dst, .. }
                    | Op::SimdSplat { dst, .. }
                    | Op::SimdReplaceLane { dst, .. }
                    | Op::SimdShift { dst, .. }
                    | Op::SimdUnary { dst, .. }
                    | Op::SimdBinary { dst, .. }
                    | Op::SimdBitselect { dst, .. } => set(&mut wide, dst, true),
                    Op::GlobalGet { dst, idx } => {
                        let is = self.m.globals[idx as usize].ty == ValType::V128;
                        set(&mut wide, dst, is)
                    }
                    Op::Copy(d, s) => {
                        let is = wide[s as usize];
                        set(&mut wide, d, is)
                    }
                    Op::Select { dst, a, b, .. } => {
                        let is = wide[a as usize] || wide[b as usize];
                        set(&mut wide, dst, is)
                    }
                    Op::CallDirect { func, ret_base, .. } => {
                        let of = &self.m.types[self.m.func_type_indices[func as usize] as usize];
                        vectors(&of.results).for_each(|i| set(&mut wide, ret_base + i as Reg, true))
                    }
                    Op::CallIndirect {
                        type_idx, ret_base, ..
                    } => vectors(&self.m.types[type_idx as usize].results)
                        .for_each(|i| set(&mut wide, ret_base + i as Reg, true)),
                    _ => {}
                }
            }
            if !more {
                break;
            }
        }
        if vectors(&of.params).chain(vectors(&of.results)).count() > 0 {
            g.top = BRIDGE - of.params.len().max(of.results.len()) as Reg;
        }
        if !wide.contains(&true) {
            return;
        }
        g.high = wide
            .iter()
            .map(|is| if *is { g.reg() } else { NONE })
            .collect();
        for d in g.high.clone().into_iter().filter(|d| *d != NONE) {
            // Local vectors are zero at first. For the others it is only that nothing is read before it is written: what nobody reads goes away
            g.mov(d, K(0));
        }
        for i in vectors(&of.params) {
            g.i(I::Get(g.high[i], Far::Frame(0, passed(i), false)));
        }
    }

    /// The upper halves of the results.
    pub(super) fn returned(&self, f: &CompiledFunc, g: &mut Fun, src_base: Reg) {
        for i in vectors(&self.signature(f).results) {
            let v = R(g.high[src_base as usize + i]);
            g.i(I::Put(v, Far::Frame(0, passed(i), false)));
        }
    }

    /// Whether what follows is reached from here.
    pub(super) fn vector(&self, g: &mut Fun, op: &Op) -> Result<bool, String> {
        let (dst, v) = match *op {
            Op::ConstV128(d, b) => {
                let half = |at: usize| K(u64::from_le_bytes(b[at..at + 8].try_into().unwrap()));
                (d, [half(0), half(8)])
            }
            Op::SimdLoad {
                sub,
                dst,
                addr,
                offset,
            } => (dst, g.vector_load(sub, R(addr), self.place.memory + offset)),
            Op::SimdLoadLane {
                sub,
                lane,
                dst,
                addr,
                vec,
                offset,
            } => {
                let w = 8 << (sub - 0x54);
                let v = g.memory(R(addr), self.place.memory + offset, w / 8);
                let old = g.pair(vec);
                (dst, g.replaced(w, lane, old, v))
            }
            Op::SimdStore { addr, val, offset } => {
                let [low, high] = g.pair(val);
                // The upper one first: if it traps then nothing is written, and if it doesn't then neither does the lower one
                for (v, at) in [(high, 8), (low, 0)] {
                    g.i(I::Store {
                        a: R(addr),
                        v,
                        off: self.place.memory + offset + at,
                        bytes: 8,
                        traps: true,
                    });
                }
                return Ok(true);
            }
            Op::SimdStoreLane {
                sub,
                lane,
                addr,
                vec,
                offset,
            } => {
                let w = 8 << (sub - 0x58);
                let of = g.pair(vec);
                let v = g.lane(w, lane as u32, of);
                g.i(I::Store {
                    a: R(addr),
                    v,
                    off: self.place.memory + offset,
                    bytes: w / 8,
                    traps: true,
                });
                return Ok(true);
            }
            Op::SimdShuffle { dst, a, b, lanes } => {
                let ([a, b], [c, d]) = (g.pair(a), g.pair(b));
                (dst, g.shuffled([a, b, c, d], lanes))
            }
            Op::SimdSplat { sub, dst, scalar } => {
                let w = [8, 16, 32, 64, 32, 64][sub as usize - 0x0f];
                let v = g.splat(w, R(scalar));
                (dst, [v, v])
            }
            Op::SimdExtractLane {
                sub,
                lane,
                dst,
                vec,
            } => {
                let (w, signed) = match sub {
                    0x15 => (8, true),
                    0x16 => (8, false),
                    0x18 => (16, true),
                    0x19 => (16, false),
                    0x1b | 0x1f => (32, false),
                    _ => (64, false),
                };
                let of = g.pair(vec);
                let v = g.lane(w, lane as u32, of);
                let v = if signed {
                    g.sign_extend(v, w as u64, false)
                } else {
                    v
                };
                g.mov(dst, v);
                return Ok(true);
            }
            Op::SimdReplaceLane {
                sub,
                lane,
                dst,
                vec,
                scalar,
            } => {
                let w = match sub {
                    0x17 => 8,
                    0x1a => 16,
                    0x1c | 0x20 => 32,
                    _ => 64,
                };
                let old = g.pair(vec);
                (dst, g.replaced(w, lane, old, R(scalar)))
            }
            Op::SimdToI32 { sub, dst, vec } => {
                let v = g.pair(vec);
                let v = g.gathered(sub, v);
                g.mov(dst, v);
                return Ok(true);
            }
            Op::SimdShift {
                sub,
                dst,
                vec,
                shift,
            } => {
                let (w, op) = match sub {
                    0x6b..=0x6d => (8, sub - 0x6b),
                    0x8b..=0x8d => (16, sub - 0x8b),
                    0xab..=0xad => (32, sub - 0xab),
                    _ => (64, sub - 0xcb),
                };
                let by = g.and(R(shift), K(w as u64 - 1));
                let v = g.pair(vec);
                let op = [Sh::Shl, Sh::ShrS, Sh::ShrU][op as usize];
                (dst, g.lanes_shifted(w, op, v, by))
            }
            Op::SimdUnary { sub, dst, src } => {
                let v = g.pair(src);
                match g.vector_unary(sub, v) {
                    Some(v) => (dst, v),
                    None => return Ok(self.not_yet(g, op, sub)),
                }
            }
            Op::SimdBinary { sub, dst, lhs, rhs } => {
                let (a, b) = (g.pair(lhs), g.pair(rhs));
                match g.vector_binary(sub, a, b) {
                    Some(v) => (dst, v),
                    None => return Ok(self.not_yet(g, op, sub)),
                }
            }
            Op::SimdBitselect { dst, a, b, mask } => {
                let (a, b, m) = (g.pair(a), g.pair(b), g.pair(mask));
                (dst, [0, 1].map(|i| g.chosen(m[i], a[i], b[i])))
            }
            _ => return Ok(self.not_yet(g, op, 0)),
        };
        let [low, high] = v;
        // Neither is one that the other reads: both were computed into registers of their own, or `dst` is what they come from
        let up = g.high[dst as usize];
        let kept = g.kept(high);
        g.mov(dst, low);
        g.mov(up, kept);
        Ok(true)
    }

    fn not_yet(&self, g: &mut Fun, op: &Op, sub: u8) -> bool {
        let name = format!("{op:?}");
        let name = name.split([' ', '(']).next().unwrap_or("");
        let more = if name.starts_with("Simd") {
            format!(" {sub:#04x}")
        } else {
            String::new()
        };
        g.end(End::Never(format!("the instruction {name}{more}")));
        false
    }
}

impl Fun {
    /// Both halves of what a slot holds.
    fn pair(&mut self, s: Reg) -> Pair {
        [R(s), R(self.high[s as usize])]
    }
    /// The same value in a register that nothing else writes.
    fn kept(&mut self, v: V) -> V {
        let d = self.reg();
        self.mov(d, v);
        R(d)
    }
    /// If the first moves, then so does its upper half.
    pub(super) fn upper_moves(&mut self, d: Reg, s: Reg) {
        if let Some(up) = self.high.get(s as usize).copied()
            && up != NONE
        {
            self.mov(self.high[d as usize], R(up));
        }
    }
    pub(super) fn upper_selected(&mut self, d: Reg, a: Reg, b: Reg, cond: Reg) {
        let up = |s: Reg| self.high.get(s as usize).copied().filter(|up| *up != NONE);
        // Both are vectors, or what is chosen isn't one
        if let (Some(d), Some(a), Some(b)) = (up(d), up(a), up(b)) {
            self.i(I::Select(d, R(a), R(b), R(cond)));
        }
    }
    /// The upper halves of arguments, on their way to a function that is `step` away.
    pub(super) fn upper_passed(&mut self, of: &FuncSig, base: Reg, step: u64, deep: bool) {
        for i in vectors(&of.params) {
            let v = R(self.high[base as usize + i]);
            self.i(I::Put(v, Far::Frame(step, passed(i), deep)));
        }
    }
    pub(super) fn upper_brought(&mut self, of: &FuncSig, base: Reg, step: u64) {
        for i in vectors(&of.results) {
            let d = self.high[base as usize + i];
            self.i(I::Get(d, Far::Frame(step, passed(i), false)));
        }
    }

    fn and(&mut self, a: V, b: V) -> V {
        self.alu(Alu::And, true, a, b)
    }
    fn or(&mut self, a: V, b: V) -> V {
        self.alu(Alu::Or, true, a, b)
    }
    fn xor(&mut self, a: V, b: V) -> V {
        self.alu(Alu::Xor, true, a, b)
    }
    fn plus(&mut self, a: V, b: V) -> V {
        self.alu(Alu::Add, true, a, b)
    }
    fn minus(&mut self, a: V, b: V) -> V {
        self.alu(Alu::Sub, true, a, b)
    }
    fn not(&mut self, a: V) -> V {
        self.xor(a, K(ALL))
    }
    fn up(&mut self, a: V, by: u32) -> V {
        if by == 0 {
            a
        } else {
            self.shift(Sh::Shl, true, a, K(by as u64))
        }
    }
    fn down(&mut self, a: V, by: u32) -> V {
        if by == 0 {
            a
        } else {
            self.shift(Sh::ShrU, true, a, K(by as u64))
        }
    }
    fn times(&mut self, a: V, b: V) -> V {
        let d = self.reg();
        self.i(I::Mul(true, d, a, b));
        R(d)
    }
    fn is(&mut self, cc: Cc, a: V, b: V) -> V {
        let d = self.reg();
        self.i(I::Set(cc, true, d, a, b));
        R(d)
    }
    /// `a` where `m` has ones, and `b` elsewhere.
    fn chosen(&mut self, m: V, a: V, b: V) -> V {
        let x = self.xor(a, b);
        let x = self.and(x, m);
        self.xor(x, b)
    }
    /// Bytes of the program's memory, which has to have them.
    fn memory(&mut self, a: V, off: u64, bytes: u32) -> V {
        let d = self.reg();
        self.i(I::Load {
            d,
            a,
            off,
            bytes,
            traps: true,
        });
        R(d)
    }

    fn lanes_plus(&mut self, w: u32, a: V, b: V) -> V {
        if w == 64 {
            return self.plus(a, b);
        }
        // Without the highest bits, so that no lane reaches into the next one
        let (x, y) = (self.and(a, K(!tops(w))), self.and(b, K(!tops(w))));
        let sum = self.plus(x, y);
        let x = self.xor(a, b);
        let x = self.and(x, K(tops(w)));
        self.xor(sum, x)
    }
    fn lanes_minus(&mut self, w: u32, a: V, b: V) -> V {
        if w == 64 {
            return self.minus(a, b);
        }
        let (x, y) = (self.or(a, K(tops(w))), self.and(b, K(!tops(w))));
        let less = self.minus(x, y);
        let x = self.xor(a, b);
        let x = self.not(x);
        let x = self.and(x, K(tops(w)));
        self.xor(less, x)
    }
    fn lanes_times(&mut self, w: u32, a: V, b: V) -> V {
        if w == 64 {
            return self.times(a, b);
        }
        let mut all = K(0);
        for at in (0..64).step_by(w as usize) {
            let (x, y) = (self.down(a, at), self.down(b, at));
            let x = self.times(x, y);
            let x = if at + w < 64 {
                self.and(x, K(ALL >> (64 - w)))
            } else {
                x
            };
            let x = self.up(x, at);
            all = self.or(all, x);
        }
        all
    }
    /// All bits of the lanes whose highest one `h` has.
    fn filled(&mut self, w: u32, h: V) -> V {
        let (x, y) = (self.up(h, 1), self.down(h, w - 1));
        self.minus(x, y)
    }
    /// The highest bits of the lanes of `a` that aren't zero.
    fn nonzero(&mut self, w: u32, a: V) -> V {
        let x = self.and(a, K(!tops(w)));
        let x = self.plus(x, K(!tops(w)));
        let x = self.or(x, a);
        self.and(x, K(tops(w)))
    }
    /// The highest bits of the lanes where `a` is less than `b`.
    fn less(&mut self, w: u32, signed: bool, a: V, b: V) -> V {
        if w == 64 {
            let x = self.is(if signed { Cc::LtS } else { Cc::Lt }, a, b);
            return self.up(x, 63);
        }
        let (x, y) = (self.or(a, K(tops(w))), self.and(b, K(!tops(w))));
        let rest = self.minus(x, y);
        // If the highest bits differ then they say it, and else what lies below
        let differ = self.xor(a, b);
        let by_top = self.and(differ, if signed { a } else { b });
        let x = self.or(differ, rest);
        let x = self.not(x);
        let x = self.or(by_top, x);
        self.and(x, K(tops(w)))
    }
    /// In the order of the instructions: eq, ne, then lt, gt, le, ge, each signed and unsigned.
    fn compared(&mut self, w: u32, which: u8, a: V, b: V) -> V {
        let not = matches!(which, 0 | 6..=9);
        let h = if which < 2 {
            let x = self.xor(a, b);
            if w == 64 {
                let x = self.is(Cc::Ne, x, K(0));
                self.up(x, 63)
            } else {
                self.nonzero(w, x)
            }
        } else {
            let signed = which.is_multiple_of(2);
            // a > b and a <= b ask whether b < a
            let turned = matches!(which, 4..=7);
            let (a, b) = if turned { (b, a) } else { (a, b) };
            self.less(w, signed, a, b)
        };
        let h = if not { self.xor(h, K(tops(w))) } else { h };
        self.filled(w, h)
    }
    fn lanes_least(&mut self, w: u32, signed: bool, most: bool, a: V, b: V) -> V {
        let h = self.less(w, signed, a, b);
        let m = self.filled(w, h);
        if most {
            self.chosen(m, b, a)
        } else {
            self.chosen(m, a, b)
        }
    }
    /// Sums and differences that stay at the least or the largest number.
    fn saturated(&mut self, w: u32, signed: bool, minus: bool, a: V, b: V) -> V {
        let x = if minus {
            self.lanes_minus(w, a, b)
        } else {
            self.lanes_plus(w, a, b)
        };
        if !signed {
            return if minus {
                let h = self.less(w, false, a, b);
                let m = self.filled(w, h);
                let m = self.not(m);
                self.and(x, m)
            } else {
                let h = self.less(w, false, x, a);
                let m = self.filled(w, h);
                self.or(x, m)
            };
        }
        // Beyond them if the sign isn't that of `a`, though both had the same, or for a difference another one
        let differ = self.xor(a, b);
        let differ = if minus { differ } else { self.not(differ) };
        let turned = self.xor(a, x);
        let h = self.and(differ, turned);
        let h = self.and(h, K(tops(w)));
        let m = self.filled(w, h);
        let negative = self.down(a, w - 1);
        let negative = self.and(negative, K(ones(w)));
        let end = self.plus(negative, K(tops(w) - ones(w)));
        self.chosen(m, end, x)
    }
    fn lanes_shifted(&mut self, w: u32, op: Sh, v: Pair, by: V) -> Pair {
        if w == 64 {
            return v.map(|v| self.shift(op, true, v, by));
        }
        // What of each lane stays in it
        let kept = self.shift(Sh::ShrU, true, K(ALL >> (64 - w)), by);
        let kept = self.times(kept, K(ones(w)));
        v.map(|v| {
            if op == Sh::Shl {
                let v = self.and(v, kept);
                return self.shift(Sh::Shl, true, v, by);
            }
            let x = self.shift(Sh::ShrU, true, v, by);
            if op == Sh::ShrU {
                return self.and(x, kept);
            }
            let h = self.and(v, K(tops(w)));
            let signs = self.filled(w, h);
            self.chosen(kept, x, signs)
        })
    }

    fn lane(&mut self, w: u32, lane: u32, v: Pair) -> V {
        let at = lane * w;
        let v = v[(at / 64) as usize];
        let x = self.down(v, at % 64);
        if at % 64 + w == 64 {
            x
        } else {
            self.and(x, K(ALL >> (64 - w)))
        }
    }
    fn replaced(&mut self, w: u32, lane: u8, old: Pair, v: V) -> Pair {
        let at = lane as u32 * w;
        let (i, at) = ((at / 64) as usize, at % 64);
        let mut new = old;
        new[i] = if w == 64 {
            v
        } else {
            let m = ALL >> (64 - w);
            let x = self.and(v, K(m));
            let x = self.up(x, at);
            let rest = self.and(old[i], K(!(m << at)));
            self.or(rest, x)
        };
        new.map(|v| self.kept(v))
    }
    fn splat(&mut self, w: u32, v: V) -> V {
        if w == 64 {
            return self.kept(v);
        }
        let x = self.and(v, K(ALL >> (64 - w)));
        self.times(x, K(ones(w)))
    }
    /// The four lower bytes, two lower half words or lower word of `v`, as lanes of twice the size.
    fn widened(&mut self, w: u32, signed: bool, v: V) -> V {
        if w == 32 {
            return if signed {
                self.sign_extend(v, 32, true)
            } else {
                self.and(v, K(LOW))
            };
        }
        let mut x = self.and(v, K(LOW));
        for w in [16, 8].into_iter().filter(|x| *x >= w) {
            let y = self.up(x, w);
            let y = self.or(x, y);
            x = self.and(y, K(evens(2 * w)));
        }
        if signed { self.with_sign(w, x) } else { x }
    }
    /// Lanes of `2 * w` that hold numbers of `w` bits, with their signs.
    fn with_sign(&mut self, w: u32, v: V) -> V {
        let sign = K(ones(2 * w) << (w - 1));
        let x = self.xor(v, sign);
        self.lanes_minus(2 * w, x, sign)
    }
    /// The lower halves of all lanes of `2 * w`, one after another.
    fn packed(&mut self, w: u32, v: V) -> V {
        let mut x = self.and(v, K(evens(2 * w)));
        for w in [8, 16].into_iter().filter(|x| *x >= w) {
            let y = self.down(x, w);
            let y = self.or(x, y);
            let m = if w == 16 { LOW } else { evens(4 * w) };
            x = self.and(y, K(m));
        }
        x
    }
    fn shuffled(&mut self, from: [V; 4], lanes: [u8; 16]) -> Pair {
        [0, 8].map(|first| {
            // Bytes that come from the same half and move as far go together
            let mut parts: Vec<(usize, i32, u64)> = vec![];
            for i in 0..8 {
                let l = lanes[first + i] as usize;
                let (half, by) = (l / 8, i as i32 - (l % 8) as i32);
                let m = 0xff << (8 * i);
                match parts.iter_mut().find(|p| (p.0, p.1) == (half, by)) {
                    Some(p) => p.2 |= m,
                    None => parts.push((half, by, m)),
                }
            }
            let mut all = K(0);
            for (half, by, m) in parts {
                let by = 8 * by;
                let x = if by < 0 {
                    self.down(from[half], -by as u32)
                } else {
                    self.up(from[half], by as u32)
                };
                let x = self.and(x, K(m));
                all = self.or(all, x);
            }
            self.kept(all)
        })
    }

    fn vector_load(&mut self, sub: u8, a: V, off: u64) -> Pair {
        match sub {
            0x00 => {
                let high = self.memory(a, off + 8, 8);
                [self.memory(a, off, 8), high]
            }
            0x01..=0x06 => {
                let v = self.memory(a, off, 8);
                let (w, signed) = (8 << ((sub - 1) / 2), sub % 2 == 1);
                [0, 32].map(|at| {
                    let v = self.down(v, at);
                    self.widened(w, signed, v)
                })
            }
            0x07..=0x0a => {
                let w = 8 << (sub - 0x07);
                let v = self.memory(a, off, w / 8);
                let v = self.splat(w, v);
                [v, v]
            }
            // The rest is zero
            0x5c => [self.memory(a, off, 4), K(0)],
            _ => [self.memory(a, off, 8), K(0)],
        }
    }

    fn gathered(&mut self, sub: u8, v: Pair) -> V {
        let w = match sub {
            0x53 => {
                let x = self.or(v[0], v[1]);
                return self.is(Cc::Ne, x, K(0));
            }
            0x63 | 0x64 => 8,
            0x83 | 0x84 => 16,
            0xa3 | 0xa4 => 32,
            _ => 64,
        };
        if matches!(sub, 0x63 | 0x83 | 0xa3 | 0xc3) {
            let [x, y] = v.map(|v| {
                if w == 64 {
                    self.is(Cc::Ne, v, K(0))
                } else {
                    self.nonzero(w, v)
                }
            });
            let x = self.and(x, y);
            return self.is(Cc::Eq, x, K(if w == 64 { 1 } else { tops(w) }));
        }
        let [x, y] = v.map(|v| {
            let v = self.down(v, w - 1);
            // Brings the bits of all lanes together at the top: no two products meet there
            let by = match w {
                8 => 0x0102_0408_1020_4080,
                16 => 1 << 60 | 1 << 45 | 1 << 30 | 1 << 15,
                32 => 1 << 62 | 1 << 31,
                _ => return v,
            };
            let v = self.and(v, K(ones(w)));
            let v = self.times(v, K(by));
            self.down(v, 64 - 64 / w)
        });
        let y = self.up(y, 64 / w);
        self.or(x, y)
    }

    /// The lanes, each from a register for itself, one after another. What they don't fill is zero.
    fn joined(&mut self, w: u32, lanes: &[V]) -> Pair {
        let mut all = [K(0); 2];
        for (i, v) in lanes.iter().enumerate() {
            let at = i as u32 * w;
            let x = self.up(*v, at % 64);
            let half = (at / 64) as usize;
            all[half] = self.or(all[half], x);
        }
        all
    }
    /// Lane by lane, with what one number of that kind takes. These may go through several blocks.
    fn float_lanes(&mut self, sub: u8, v: Pair) -> Option<Pair> {
        enum Of {
            One(FloatUnOp),
            To(u32, ConvOp),
        }
        use {ConvOp::*, FloatUnOp::*, Of::*};
        let (w, op) = match sub {
            0x67 => (32, One(F32Ceil)),
            0x68 => (32, One(F32Floor)),
            0x69 => (32, One(F32Trunc)),
            0x6a => (32, One(F32Nearest)),
            0xe3 => (32, One(F32Sqrt)),
            0x74 => (64, One(F64Ceil)),
            0x75 => (64, One(F64Floor)),
            0x7a => (64, One(F64Trunc)),
            0x94 => (64, One(F64Nearest)),
            0xef => (64, One(F64Sqrt)),
            0x5e => (64, To(32, F32DemoteF64)),
            0x5f => (32, To(64, F64PromoteF32)),
            0xf8 => (32, To(32, I32TruncSatF32S)),
            0xf9 => (32, To(32, I32TruncSatF32U)),
            0xfa => (32, To(32, F32ConvertI32S)),
            0xfb => (32, To(32, F32ConvertI32U)),
            0xfc => (64, To(32, I32TruncSatF64S)),
            0xfd => (64, To(32, I32TruncSatF64U)),
            0xfe => (32, To(64, F64ConvertI32S)),
            0xff => (32, To(64, F64ConvertI32U)),
            _ => return None,
        };
        let to = if let To(to, _) = op { to } else { w };
        let mut lanes = vec![];
        for i in 0..128 / w.max(to) {
            let x = self.lane(w, i, v);
            let d = self.reg();
            match op {
                One(op) => self.float_unary(op, d, x),
                To(_, op) => assert!(self.float_conversion(op, d, x)),
            }
            lanes.push(R(d));
        }
        Some(self.joined(to, &lanes))
    }
    fn float_pairs(&mut self, sub: u8, a: Pair, b: Pair) -> Option<Pair> {
        use FloatBinOp::*;
        const COMPARED: [[FloatBinOp; 6]; 2] = [
            [F32Eq, F32Ne, F32Lt, F32Gt, F32Le, F32Ge],
            [F64Eq, F64Ne, F64Lt, F64Gt, F64Le, F64Ge],
        ];
        const OTHERS: [[FloatBinOp; 6]; 2] = [
            [F32Add, F32Sub, F32Mul, F32Div, F32Min, F32Max],
            [F64Add, F64Sub, F64Mul, F64Div, F64Min, F64Max],
        ];
        let (wide, i) = match sub {
            0x41..=0x46 => (0, sub - 0x41),
            0x47..=0x4c => (1, sub - 0x47),
            0xe4..=0xeb => (0, sub - 0xe4),
            0xf0..=0xf7 => (1, sub - 0xf0),
            _ => return None,
        };
        let (w, i) = ([32, 64][wide], i as usize);
        let mut lanes = vec![];
        for at in 0..128 / w {
            let (x, y) = (self.lane(w, at, a), self.lane(w, at, b));
            let d = self.reg();
            let less = COMPARED[wide][2];
            lanes.push(if sub < 0x80 {
                self.float_binary(COMPARED[wide][i], d, x, y);
                self.times(R(d), K(ALL >> (64 - w)))
            } else if i < 6 {
                self.float_binary(OTHERS[wide][i], d, x, y);
                R(d)
            } else {
                // `pmin` and `pmax`: the second one if it is less or greater, and else the first as it is
                let (l, r) = if i == 6 { (y, x) } else { (x, y) };
                self.float_binary(less, d, l, r);
                let e = self.reg();
                self.i(I::Select(e, y, x, R(d)));
                R(e)
            });
        }
        Some(self.joined(w, &lanes))
    }

    /// None: there is no proof of it yet.
    fn vector_unary(&mut self, sub: u8, v: Pair) -> Option<Pair> {
        // Of one half, or of two: lanes that become twice as large
        let of = |high: bool| if high { v[1] } else { v[0] };
        let (w, op) = match sub {
            0x4d => return Some(v.map(|v| self.not(v))),
            // The signs of floats, which are bits like any others: abs and neg
            0xe0 => return Some(v.map(|v| self.and(v, K(!tops(32))))),
            0xe1 => return Some(v.map(|v| self.xor(v, K(tops(32))))),
            0xec => return Some(v.map(|v| self.and(v, K(!tops(64))))),
            0xed => return Some(v.map(|v| self.xor(v, K(tops(64))))),
            0x60 | 0x61 => (8, sub - 0x60),
            0x80 | 0x81 => (16, sub - 0x80),
            0xa0 | 0xa1 => (32, sub - 0xa0),
            0xc0 | 0xc1 => (64, sub - 0xc0),
            0x62 => {
                return Some(v.map(|x| {
                    let half = self.down(x, 1);
                    let half = self.and(half, K(0x5555_5555_5555_5555));
                    let x = self.minus(x, half);
                    let up = self.down(x, 2);
                    let m = K(0x3333_3333_3333_3333);
                    let (x, y) = (self.and(x, m), self.and(up, m));
                    let x = self.plus(x, y);
                    let up = self.down(x, 4);
                    let x = self.plus(x, up);
                    self.and(x, K(0x0f0f_0f0f_0f0f_0f0f))
                }));
            }
            0x7c..=0x7f => {
                let (w, signed) = (if sub < 0x7e { 8 } else { 16 }, sub.is_multiple_of(2));
                return Some(v.map(|v| {
                    let up = self.down(v, w);
                    let [x, y] = [v, up].map(|v| {
                        let v = self.and(v, K(evens(2 * w)));
                        if signed { self.with_sign(w, v) } else { v }
                    });
                    self.lanes_plus(2 * w, x, y)
                }));
            }
            0x87..=0x8a | 0xa7..=0xaa | 0xc7..=0xca => {
                let (w, i) = match sub {
                    0x87..=0x8a => (8, sub - 0x87),
                    0xa7..=0xaa => (16, sub - 0xa7),
                    _ => (32, sub - 0xc7),
                };
                let v = of(i % 2 == 1);
                return Some([0, 32].map(|at| {
                    let v = self.down(v, at);
                    self.widened(w, i < 2, v)
                }));
            }
            _ => return self.float_lanes(sub, v),
        };
        Some(v.map(|v| {
            if op == 1 {
                return self.lanes_minus(w, K(0), v);
            }
            let h = self.and(v, K(tops(w)));
            let m = self.filled(w, h);
            let x = self.xor(v, m);
            self.lanes_minus(w, x, m)
        }))
    }

    /// None: there is no proof of it yet.
    fn vector_binary(&mut self, sub: u8, a: Pair, b: Pair) -> Option<Pair> {
        // Half by half
        let mut each = |f: &mut dyn FnMut(&mut Fun, V, V) -> V| {
            Some([0, 1].map(|i| {
                let v = f(self, a[i], b[i]);
                self.kept(v)
            }))
        };
        match sub {
            0x0e => Some(self.swizzled(a, b)),
            0x23..=0x2c => each(&mut |g, a, b| g.compared(8, sub - 0x23, a, b)),
            0x2d..=0x36 => each(&mut |g, a, b| g.compared(16, sub - 0x2d, a, b)),
            0x37..=0x40 => each(&mut |g, a, b| g.compared(32, sub - 0x37, a, b)),
            0xd6..=0xdb => {
                // There are only signed ones
                let which = [0, 1, 2, 4, 6, 8][sub as usize - 0xd6];
                each(&mut |g, a, b| g.compared(64, which, a, b))
            }
            0x4e => each(&mut |g, a, b| g.and(a, b)),
            0x4f => each(&mut |g, a, b| {
                let b = g.not(b);
                g.and(a, b)
            }),
            0x50 => each(&mut |g, a, b| g.or(a, b)),
            0x51 => each(&mut |g, a, b| g.xor(a, b)),
            0x65 | 0x66 => Some(self.narrowed(8, sub == 0x65, a, b)),
            0x85 | 0x86 => Some(self.narrowed(16, sub == 0x85, a, b)),
            0x6e..=0x73 | 0x8e..=0x93 => {
                let (w, i) = if sub < 0x80 {
                    (8, sub - 0x6e)
                } else {
                    (16, sub - 0x8e)
                };
                each(&mut |g, a, b| match i {
                    0 => g.lanes_plus(w, a, b),
                    3 => g.lanes_minus(w, a, b),
                    _ => g.saturated(w, i % 3 == 1, i > 3, a, b),
                })
            }
            0xae => each(&mut |g, a, b| g.lanes_plus(32, a, b)),
            0xb1 => each(&mut |g, a, b| g.lanes_minus(32, a, b)),
            0xce => each(&mut |g, a, b| g.lanes_plus(64, a, b)),
            0xd1 => each(&mut |g, a, b| g.lanes_minus(64, a, b)),
            0x95 => each(&mut |g, a, b| g.lanes_times(16, a, b)),
            0xb5 => each(&mut |g, a, b| g.lanes_times(32, a, b)),
            0xd5 => each(&mut |g, a, b| g.lanes_times(64, a, b)),
            0x76..=0x79 | 0x96..=0x99 | 0xb6..=0xb9 => {
                let (w, i) = match sub {
                    0x76..=0x79 => (8, sub - 0x76),
                    0x96..=0x99 => (16, sub - 0x96),
                    _ => (32, sub - 0xb6),
                };
                each(&mut |g, a, b| g.lanes_least(w, i % 2 == 0, i > 1, a, b))
            }
            0x7b | 0x9b => {
                let w = if sub == 0x7b { 8 } else { 16 };
                // Half of the sum, rounded up
                each(&mut |g, a, b| {
                    let (x, y) = (g.or(a, b), g.xor(a, b));
                    let y = g.down(y, 1);
                    let y = g.and(y, K(!tops(w)));
                    g.minus(x, y)
                })
            }
            0x82 => each(&mut |g, a, b| {
                let mut all = K(0);
                for at in [0, 16, 32, 48] {
                    let [x, y] = [a, b].map(|v| {
                        let v = g.up(v, 48 - at);
                        g.shift(Sh::ShrS, true, v, K(48))
                    });
                    let x = g.times(x, y);
                    let x = g.plus(x, K(0x4000));
                    let x = g.shift(Sh::ShrS, true, x, K(15));
                    // Only the least number by itself is too large
                    let over = g.is(Cc::Eq, x, K(0x8000));
                    let x = g.minus(x, over);
                    let x = g.and(x, K(0xffff));
                    let x = g.up(x, at);
                    all = g.or(all, x);
                }
                all
            }),
            0xba => each(&mut |g, a, b| {
                let mut all = K(0);
                for at in [0, 32] {
                    let [x, y] = [0, 16].map(|more| {
                        let [x, y] = [a, b].map(|v| {
                            let v = g.up(v, 48 - at - more);
                            g.shift(Sh::ShrS, true, v, K(48))
                        });
                        g.times(x, y)
                    });
                    let x = g.plus(x, y);
                    let x = g.and(x, K(LOW));
                    let x = g.up(x, at);
                    all = g.or(all, x);
                }
                all
            }),
            0x9c..=0x9f | 0xbc..=0xbf | 0xdc..=0xdf => {
                let (w, i) = match sub {
                    0x9c..=0x9f => (8, sub - 0x9c),
                    0xbc..=0xbf => (16, sub - 0xbc),
                    _ => (32, sub - 0xdc),
                };
                let half = (i % 2) as usize;
                Some([0, 32].map(|at| {
                    let [x, y] = [a[half], b[half]].map(|v| {
                        let v = self.down(v, at);
                        self.widened(w, i < 2, v)
                    });
                    self.lanes_times(2 * w, x, y)
                }))
            }
            _ => self.float_pairs(sub, a, b),
        }
    }

    fn narrowed(&mut self, w: u32, signed: bool, a: Pair, b: Pair) -> Pair {
        // The least and the largest that fits
        let (least, most) = if signed {
            (
                ALL >> (64 - 2 * w) << (w - 1) & (ALL >> (64 - 2 * w)),
                (1 << (w - 1)) - 1,
            )
        } else {
            (0, (1u64 << w) - 1)
        };
        let [least, most] = [least, most].map(|x| K(x * ones(2 * w)));
        [a, b].map(|v| {
            let [x, y] = v.map(|v| {
                let v = self.lanes_least(2 * w, true, true, v, least);
                let v = self.lanes_least(2 * w, true, false, v, most);
                self.packed(w, v)
            });
            let y = self.up(y, 32);
            self.or(x, y)
        })
    }
    /// Bytes of `a` by the numbers in `b`, and zero for those that there aren't.
    fn swizzled(&mut self, a: Pair, b: Pair) -> Pair {
        b.map(|b| {
            let mut all = K(0);
            for at in (0..64).step_by(8) {
                let i = self.down(b, at);
                let i = self.and(i, K(0xff));
                let which = self.and(i, K(8));
                let d = self.reg();
                self.i(I::Select(d, a[1], a[0], which));
                // The shift takes six bits of it
                let by = self.up(i, 3);
                let x = self.shift(Sh::ShrU, true, R(d), by);
                let there = self.is(Cc::Lt, i, K(16));
                let m = self.times(there, K(0xff));
                let x = self.and(x, m);
                let x = self.up(x, at);
                all = self.or(all, x);
            }
            all
        })
    }
}
