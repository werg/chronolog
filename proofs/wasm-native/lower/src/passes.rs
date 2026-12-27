//! What a function computes stays the same when copies are followed, when what nobody reads goes away, and when values share slots.

use super::*;

/// All that is seen of a run: the way that it takes, what it puts out of its frame, and what it returns.
#[derive(Debug, PartialEq)]
struct Seen {
    blocks: Vec<Block>,
    put: Vec<u64>,
}
/// More than this many blocks aren't looked at, so that every run ends.
const BLOCKS: usize = 16;

/// A run by the blocks alone. A slot that nothing was written to holds `rest`.
fn run(f: &Fun, params: &[u64], rest: u64) -> Seen {
    let mut slots = [rest; 8];
    slots[..params.len()].copy_from_slice(params);
    let mut seen = Seen {
        blocks: vec![0],
        put: vec![],
    };
    while seen.blocks.len() < BLOCKS {
        let (block, end) = &f.blocks[*seen.blocks.last().unwrap()];
        let of = |slots: &[u64], v: V| match v {
            R(r) => slots[r as usize],
            K(k) => k,
        };
        for i in block {
            let mut i = i.clone();
            i.uses(|v| *v = K(of(&slots, *v)));
            let value = match i {
                I::Put(K(k), _) => {
                    seen.put.push(k);
                    continue;
                }
                I::Mov(_, K(k)) => k,
                I::Select(_, K(a), K(b), K(c)) => [b, a][(c != 0) as usize],
                _ => compute(&i).expect("an instruction of these tests"),
            };
            slots[*i.def().unwrap() as usize] = value;
        }
        seen.blocks.push(match end {
            End::Jump(t) => *t,
            End::Br(cc, wide, x, y, yes, no) => {
                let holds = holds(*cc, *wide, of(&slots, *x), of(&slots, *y));
                if holds { *yes } else { *no }
            }
            _ => {
                seen.put.extend(&slots[..f.results as usize]);
                break;
            }
        });
    }
    seen
}

/// All that [`Out::function`] does before it writes lines, with a look after each step.
fn stays_the_same(mut f: Fun, inputs: &[[u64; 3]]) -> Result<(), String> {
    let before = f.clone();
    let params = f.params as usize;
    let mut live = None;
    for step in ["follow", "trim", "follow again", "trim again", "pack", "share"] {
        let mut now = match step {
            "follow" | "follow again" => {
                f.follow();
                f.clone()
            }
            "trim" | "trim again" => {
                let live = live.get_or_insert_with(|| f.live().expect("a small function"));
                f.trim(live);
                f.clone()
            }
            _ => f.clone(),
        };
        match step {
            "pack" => drop(pack(&mut now, BRIDGE)?),
            "share" => drop(pack(&mut now, 0)?),
            _ => {}
        }
        for input in inputs {
            let [was, is] = [(&before, 0xdead), (&now, 0xbeef)]
                .map(|(f, rest)| run(f, &input[..params], rest));
            if was != is {
                return Err(format!(
                    "{step}, with {input:?}: {was:?} became {is:?}\n{:?}\n{:?}",
                    before.blocks, now.blocks
                ));
            }
        }
    }
    Ok(())
}

/// One value goes to two slots, of which one is a parameter that is written and read only once.
#[test]
fn a_value_comes_into_two_slots() {
    let mut f = Fun::new(3, 6, FRAME, FIRST);
    f.results = 1;
    let next = f.block();
    f.blocks[0] = (
        vec![
            I::Alu(Alu::Add, true, 3, R(0), K(1)),
            I::Mov(4, R(3)),
            I::Mov(1, R(3)),
        ],
        End::Jump(next),
    );
    f.blocks[next] = (
        vec![
            I::Alu(Alu::Add, true, 5, R(1), K(7)),
            I::Alu(Alu::Xor, true, 0, R(5), R(4)),
        ],
        End::Return,
    );
    stays_the_same(f, &[[2, 50, 0]]).unwrap();
}

/// xorshift: the same numbers every time.
struct Random(u64);
impl Random {
    fn below(&mut self, n: usize) -> usize {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        (self.0 >> 20) as usize % n
    }
    fn one<T: Copy>(&mut self, of: &[T]) -> T {
        of[self.below(of.len())]
    }
}

/// A small function with few slots, where most of what is written is a copy, and what one block writes is read in others.
fn some(r: &mut Random) -> Fun {
    let (params, regs) = (r.below(4) as Reg, 4 + r.below(3) as Reg);
    let mut f = Fun::new(params, regs, FRAME, FIRST);
    f.results = r.below(2) as Reg;
    let n = 2 + r.below(3);
    while f.blocks.len() < n {
        f.block();
    }
    for b in 0..n {
        let mut block: Vec<I> = vec![];
        if b == 0 {
            block.extend((params..regs).map(|d| I::Mov(d, K(0))));
        }
        for _ in 0..r.below(6) {
            let mut v = |known: usize| match r.below(known) {
                0 => K(r.one(&[0, 1, 2, u64::MAX, LOW])),
                _ => R(r.below(regs as usize) as Reg),
            };
            let (x, y, z) = (v(9), v(3), v(9));
            let d = r.below(regs as usize) as Reg;
            let wide = r.below(2) == 0;
            // Of 32 bits only what gives such numbers for any: a slot of these tests holds one of 64
            let i = match r.below(16) {
                0..6 => I::Mov(d, x),
                6..8 => I::Alu(r.one(&[Alu::Add, Alu::Sub, Alu::And, Alu::Or, Alu::Xor]), true, d, x, y),
                8..10 => {
                    let cc = r.one(&[Cc::Eq, Cc::Ne, Cc::Ge, Cc::Lt, Cc::GeS, Cc::LtS]);
                    I::Set(cc, true, d, x, y)
                }
                10 => I::Set(r.one(&[Cc::Eq, Cc::Ne]), true, d, x, K(0)),
                11 => I::Mul(wide, d, x, y),
                12 => I::Shift(r.one(&[Sh::Shl, Sh::ShrU, Sh::ShrS, Sh::Rotl, Sh::Rotr]), wide, d, x, y),
                13 => I::Select(d, x, y, z),
                _ => I::Put(x, Far::Cell(0)),
            };
            block.push(i);
            // The same value once more, as `local.tee` leaves it
            for _ in 0..r.below(5).saturating_sub(2) {
                block.push(I::Mov(r.below(regs as usize) as Reg, R(d)));
            }
        }
        // Some are seen here for once, whoever wrote them
        for s in 0..regs {
            if r.below(4) == 0 {
                block.push(I::Put(R(s), Far::Cell(0)));
            }
        }
        let (yes, no) = (r.below(n), r.below(n));
        let x = R(r.below(regs as usize) as Reg);
        let end = match r.below(4) {
            _ if b == n - 1 => End::Return,
            0 => End::Jump(yes),
            1 => End::Br(r.one(&[Cc::Ge, Cc::Lt, Cc::GeS, Cc::LtS]), true, x, R(0), yes, no),
            _ => End::Br(r.one(&[Cc::Eq, Cc::Ne]), true, x, K(0), yes, no),
        };
        f.blocks[b] = (block, end);
    }
    f
}

/// `PASSES=<n>` looks at that many, and `SEED` begins elsewhere.
#[test]
fn random_functions_stay_the_same() {
    let of = |name: &str, or: u64| std::env::var(name).map_or(or, |v| v.parse().unwrap());
    let mut r = Random(of("SEED", 1).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    let all = of("PASSES", 100_000);
    let mut bad = vec![];
    for _ in 0..all {
        let f = some(&mut r);
        let inputs = [[1000, 2000, 3000], [0, 1, 5], [7, 0, u64::MAX], [1 << 40, 1 << 63, 0]];
        bad.extend(stays_the_same(f, &inputs).err());
    }
    // The shortest one says the most
    bad.sort_by_key(String::len);
    assert!(bad.is_empty(), "{} of {all} differ, as this one: {}", bad.len(), bad[0]);
}
