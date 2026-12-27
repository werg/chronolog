//! Slots of a frame. A line can name fewer than 4,096 of them, so in a large function values that are never there together share one.

use std::collections::{BTreeMap, BTreeSet};

use super::{Fun, NONE, R, Reg, V};

/// Numbers the slots that are still in use: those that hold a value from one block to another have one for themselves, and the rest share. Returns the first that is free.
/// The first `keep` stay where they are.
pub(super) fn share(f: &mut Fun, keep: Reg) -> Reg {
    let regs = f.regs as usize;
    // What some block reads without having written it before
    let mut stays = vec![false; regs];
    let mut written = vec![NONE; regs];
    for (b, (block, end)) in f.blocks.iter_mut().enumerate() {
        let mut read = |v: &mut V, written: &[u32]| {
            if let R(r) = *v {
                stays[r as usize] |= written[r as usize] != b as u32;
            }
        };
        for i in block {
            i.uses(|v| read(v, &written));
            if let Some(d) = i.def() {
                written[*d as usize] = b as u32;
            }
        }
        end.uses(|v| read(v, &written));
    }
    let mut to = vec![NONE; regs];
    let mut next = keep;
    for (r, to) in to.iter_mut().enumerate() {
        if (r as Reg) < keep {
            *to = r as Reg;
        } else if stays[r] {
            *to = next;
            next += 1;
        }
    }
    let stays = |r: Reg| r < keep || stays[r as usize];
    let first = next;
    let mut last = vec![0; regs];
    let mut free: Vec<Reg> = vec![];
    for (block, end) in &mut f.blocks {
        // All slots that were shared are free again, the lowest ones first
        free.clear();
        free.extend((first..next).rev());
        for (k, i) in block.iter_mut().enumerate() {
            i.uses(|v| {
                if let R(r) = *v {
                    last[r as usize] = k;
                }
            });
            if let Some(d) = i.def() {
                last[*d as usize] = k;
            }
        }
        let n = block.len();
        end.uses(|v| {
            if let R(r) = *v {
                last[r as usize] = n;
            }
        });
        for (k, i) in block.iter_mut().enumerate() {
            let def = i.def().copied();
            // An instruction reads before it writes, so what it reads last leaves its slot to what it writes. One that it names twice leaves once
            let mut gone = [NONE; 3];
            let mut n = 0;
            i.uses(|v| {
                if let R(r) = v
                    && !stays(*r)
                    && last[*r as usize] == k
                    && Some(*r) != def
                    && !gone[..n].contains(r)
                {
                    gone[n] = *r;
                    n += 1;
                }
            });
            i.uses(|v| {
                if let R(r) = v {
                    *r = to[*r as usize];
                }
            });
            for r in &gone[..n] {
                free.push(std::mem::replace(&mut to[*r as usize], NONE));
            }
            if let Some(r) = def {
                if to[r as usize] == NONE {
                    to[r as usize] = free.pop().unwrap_or_else(|| {
                        next += 1;
                        next - 1
                    });
                }
                *i.def().expect("the same one") = to[r as usize];
                // Nobody reads it
                if !stays(r) && last[r as usize] == k {
                    free.push(std::mem::replace(&mut to[r as usize], NONE));
                }
            }
        }
        let mut at_end = [NONE; 2];
        end.uses(|v| {
            if let R(r) = v {
                let was = *r;
                *r = to[was as usize];
                if !stays(was) {
                    at_end[(at_end[0] != NONE) as usize] = was;
                }
            }
        });
        for r in at_end.into_iter().filter(|r| *r != NONE) {
            to[r as usize] = NONE;
        }
    }
    next
}

/// Whether every slot that `after` reads holds the value that `before` reads there, whichever way a run takes. It knows nothing of how the slots were given out.
pub(super) fn agree(before: &Fun, after: &Fun, keep: Reg) -> Result<(), String> {
    let blocks = |f: &Fun| {
        let mut all = vec![];
        for (block, end) in &f.blocks {
            let mut lines: Vec<(Vec<V>, Option<Reg>)> = vec![];
            for mut i in block.iter().cloned() {
                let mut uses = vec![];
                i.uses(|v| uses.push(*v));
                lines.push((uses, i.def().copied()));
            }
            let mut uses = vec![];
            end.clone().uses(|v| uses.push(*v));
            lines.push((uses, None));
            all.push(lines);
        }
        all
    };
    let (before, after) = (blocks(before), blocks(after));
    let same = before.len() == after.len();
    if !same || before.iter().zip(&after).any(|(a, b)| a.len() != b.len()) {
        return Err("another number of instructions".into());
    }
    // What a block reads that it didn't write comes from another one: that has one slot in the whole function, where nothing else is ever written
    let mut home: BTreeMap<Reg, Reg> = (0..keep).map(|r| (r, r)).collect();
    let mut owner = home.clone();
    for (a, b) in before.iter().zip(&after) {
        let mut written: BTreeSet<Reg> = BTreeSet::new();
        for ((uses, def), (now, _)) in a.iter().zip(b) {
            for pair in uses.iter().zip(now) {
                match pair {
                    (R(r), R(s)) if !written.contains(r) => {
                        let one = *home.entry(*r).or_insert(*s) == *s;
                        if !one || *owner.entry(*s).or_insert(*r) != *r {
                            return Err(format!("{r} comes from another block in {s}"));
                        }
                    }
                    (R(_), R(_)) => {}
                    (a, b) if a == b => {}
                    _ => return Err("another operand".into()),
                }
            }
            written.extend(def);
        }
    }
    for (a, b) in before.iter().zip(&after) {
        let mut holds = owner.clone();
        for ((uses, def), (now, at)) in a.iter().zip(b) {
            for pair in uses.iter().zip(now) {
                if let (R(r), R(s)) = pair
                    && holds.get(s) != Some(r)
                {
                    return Err(format!("{s} is read for {r} and holds {:?}", holds.get(s)));
                }
            }
            match (def, at) {
                (Some(d), Some(s)) => {
                    if home.get(d).is_some_and(|h| h != s) || owner.get(s).is_some_and(|o| o != d) {
                        return Err(format!("{d} is written to {s}"));
                    }
                    holds.insert(*s, *d);
                }
                (None, None) => {}
                _ => return Err("another instruction".into()),
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{super::*, *};

    fn sum(d: Reg, a: Reg, b: Reg) -> I {
        I::Alu(Alu::Add, true, d, R(a), R(b))
    }
    /// Two parameters. 2 goes from the first block to the others; the rest stays in its block.
    fn some() -> Fun {
        let mut f = Fun::new(2, 9, FRAME, FIRST);
        f.results = 1;
        let (b, c) = (f.block(), f.block());
        f.blocks[0] = (
            vec![sum(2, 0, 1), sum(3, 2, 2), sum(4, 3, 0), sum(5, 3, 4)],
            End::Br(Cc::Eq, true, R(5), R(4), b, c),
        );
        f.blocks[b] = (vec![sum(6, 0, 0), sum(7, 6, 2), sum(0, 7, 6)], End::Return);
        // One that is written and never read, while another one is alive
        f.blocks[c] = (vec![sum(6, 1, 1), sum(8, 1, 1), sum(0, 6, 2)], End::Jump(b));
        f
    }

    #[test]
    fn values_that_are_never_there_together_share() {
        let (before, mut f) = (some(), some());
        // Three for themselves, and never more than two others at once
        assert_eq!(share(&mut f, 2), 5);
        agree(&before, &f, 2).unwrap();
    }

    /// Every other slot for every operand of every instruction: none passes, but where a value has a slot of its own under another name.
    #[test]
    fn a_value_that_is_read_elsewhere_is_noticed() {
        let before = some();
        let mut good = some();
        let n = share(&mut good, 2);
        let mut seen = 0;
        for b in 0..good.blocks.len() {
            for k in 0..=good.blocks[b].0.len() {
                for which in 0..2 {
                    for other in 0..n {
                        let mut bad = good.clone();
                        let mut at = 0;
                        let mut changed = false;
                        let mut change = |v: &mut V| {
                            if let R(r) = v
                                && at == which
                                && *r != other
                            {
                                *r = other;
                                changed = true;
                            }
                            at += 1;
                        };
                        let (block, end) = &mut bad.blocks[b];
                        match block.get_mut(k) {
                            Some(i) => i.uses(&mut change),
                            None => end.uses(&mut change),
                        }
                        if changed {
                            seen += 1;
                            assert!(agree(&before, &bad, 2).is_err(), "{b} {k} {which} {other}");
                        }
                    }
                }
            }
        }
        assert!(seen > 50);
        // A slot that is given away too early: 3 is still read after 4 is written
        let mut bad = good.clone();
        let [three, four] = [1, 2].map(|k| *bad.blocks[0].0[k].def().unwrap());
        assert_ne!(three, four);
        *bad.blocks[0].0[2].def().unwrap() = three;
        assert!(agree(&before, &bad, 2).is_err());
        // One that holds a value for another block
        let mut bad = good.clone();
        let two = *bad.blocks[0].0[0].def().unwrap();
        *bad.blocks[2].0[1].def().unwrap() = two;
        assert!(agree(&before, &bad, 2).is_err());
    }
}
