//! What a function computes stays the same when copies are followed and what nobody reads goes away.

use super::*;

/// What a function returns, by its blocks alone.
fn returns(f: &Fun, params: &[u64]) -> u64 {
    let mut slots = vec![0xdead; f.regs as usize];
    slots[..params.len()].copy_from_slice(params);
    let mut b = 0;
    loop {
        let (block, end) = &f.blocks[b];
        let of = |slots: &[u64], v: V| match v {
            R(r) => slots[r as usize],
            K(k) => k,
        };
        for i in block {
            let mut i = i.clone();
            i.uses(|v| *v = K(of(&slots, *v)));
            let value = match i {
                I::Mov(_, K(k)) => k,
                _ => compute(&i).expect("an instruction of these tests"),
            };
            slots[*i.def().unwrap() as usize] = value;
        }
        b = match end {
            End::Jump(t) => *t,
            End::Br(cc, wide, x, y, yes, no) => {
                let holds = holds(*cc, *wide, of(&slots, *x), of(&slots, *y));
                if holds { *yes } else { *no }
            }
            _ => return slots[0],
        };
    }
}

/// Both passes as [`Out::function`] has them, with a look after each.
fn stays_the_same(mut f: Fun, inputs: &[[u64; 3]]) -> Result<(), String> {
    let before = f.clone();
    let mut live = None;
    for pass in ["follow", "trim", "follow again", "trim again"] {
        if pass.starts_with("follow") {
            f.follow();
        } else {
            let live = live.get_or_insert_with(|| f.live());
            f.trim(live);
        }
        for params in inputs {
            let [was, is] = [&before, &f].map(|f| returns(f, params));
            if was != is {
                return Err(format!(
                    "{pass}: {was} became {is}\n{:?}\n{:?}",
                    before.blocks, f.blocks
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

#[test]
fn random_functions_stay_the_same() {
    // xorshift: the same functions every time
    let mut state = 0x9e37_79b9_7f4a_7c15u64;
    let mut random = |n: u64| {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        (state >> 20) % n
    };
    let mut bad = vec![];
    let all = 200_000;
    for _ in 0..all {
        let mut f = Fun::new(3, 8, FRAME, FIRST);
        f.results = 1;
        while f.blocks.len() < 4 {
            f.block();
        }
        for b in 0..4 {
            let mut block: Vec<I> = vec![];
            if b == 0 {
                block.extend((3..8).map(|r| I::Mov(r, K(0))));
            }
            for _ in 0..1 + random(6) {
                let d = random(8) as Reg;
                let mut v = || {
                    if random(5) == 0 {
                        K(random(3))
                    } else {
                        R(random(8) as Reg)
                    }
                };
                let (x, y) = (v(), v());
                block.push(match random(8) {
                    0..5 => I::Mov(d, x),
                    5 => I::Alu(Alu::Add, true, d, x, y),
                    6 => I::Alu(Alu::Xor, true, d, x, y),
                    _ => I::Set([Cc::Eq, Cc::Ne, Cc::Lt][random(3) as usize], true, d, x, y),
                });
            }
            // Only forward, so that every one ends
            let mut later = || b + 1 + random(3 - b as u64) as usize;
            let end = if b == 3 {
                End::Return
            } else {
                let (yes, no) = (later(), later());
                let r = R(random(8) as Reg);
                if yes == no {
                    End::Jump(yes)
                } else {
                    End::Br(Cc::Ne, true, r, K(0), yes, no)
                }
            };
            f.blocks[b] = (block, end);
        }
        let inputs = [[1000, 2000, 3000], [0, 1, 5], [7, 0, 0], [0, 0, 1 << 40]];
        bad.extend(stays_the_same(f, &inputs).err());
    }
    assert!(
        bad.is_empty(),
        "{} of {all} differ, as this one:\n{}",
        bad.len(),
        bad[0]
    );
}
