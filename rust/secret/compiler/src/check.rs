//! An early word for whoever writes a program: where something hidden would steer it, without a shape and without a run.
//!
//! **Nothing trusts this.** What refuses a program is the interpreter (`Why::Branch` and the others). This looks at all ways through a program at once, in the manner of CT-Wasm
//! (Watt et al., POPL 2019): each register is public, hidden, or read from memory. Memory holds both kinds, so of what comes from there only the run can tell.
//!
//! Something hidden enters by the function that the program exports as `secret_word`, as `chronolog_secret::areas!` makes it.

use crate::lower::Module;
use crate::Refused;
use chronolog_wires::{Bin, Op, Why};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Label {
    Public,
    /// It was read from memory.
    Unsure,
    Hidden,
}
use Label::{Hidden, Public, Unsure};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Finding {
    pub why: Why,
    pub at: String,
    /// Hidden: it will be refused, if it gets there. Unsure: it will be if that is hidden.
    pub label: Label,
}

struct Known {
    params: Vec<Vec<Label>>,
    results: Vec<Vec<Label>>,
    globals: Vec<Label>,
    reached: Vec<bool>,
    changed: bool,
}

fn raise(to: &mut Label, by: Label, changed: &mut bool) {
    if *to < by {
        *to = by;
        *changed = true;
    }
}

/// What may go wrong in `entry` and all that it calls. Empty: no shape is refused for something hidden.
pub fn check(module: &Module, entry: &str) -> Result<Vec<Finding>, Refused> {
    let entry = module.export(entry, 2, 1)?;
    let source = module.export("secret_word", 2, 1).ok();
    let funcs = &module.program.funcs;
    let mut known = Known {
        params: funcs.iter().map(|f| vec![Public; f.params as usize]).collect(),
        results: funcs.iter().map(|f| vec![Public; f.results as usize]).collect(),
        globals: vec![Public; module.program.globals.len()],
        reached: vec![false; funcs.len()],
        changed: true,
    };
    known.reached[entry as usize] = true;
    if let Some(source) = source {
        known.results[source as usize] = vec![Hidden];
    }
    let mut findings = Vec::new();
    // Labels only go up, so this ends. The last round changes nothing, and its findings are of the labels that hold
    while known.changed {
        known.changed = false;
        findings.clear();
        for func in 0..funcs.len() {
            if known.reached[func] {
                look(module, func, &mut known, &mut findings);
            }
        }
        if known.results[entry as usize][0] != Public {
            findings.push(Finding { why: Why::Length, at: format!("the result of {}", module.name(entry)), label: known.results[entry as usize][0] });
        }
    }
    Ok(findings)
}

fn look(module: &Module, func: usize, known: &mut Known, findings: &mut Vec<Finding>) {
    let program = &module.program;
    let f = &program.funcs[func];
    // The labels before each instruction. None: no way there was found yet
    let mut before: Vec<Option<Vec<Label>>> = vec![None; f.ops.len()];
    let mut first = vec![Public; f.slots as usize];
    first[..f.params as usize].copy_from_slice(&known.params[func]);
    before[0] = Some(first);
    let mut waiting = vec![0usize];
    let mut found: BTreeMap<(usize, u8), Finding> = BTreeMap::new();
    while let Some(pc) = waiting.pop() {
        let Some(mut now) = before[pc].clone() else { continue };
        let mut next: Vec<usize> = Vec::new();
        let mut goes_on = true;
        let mut asks: Vec<(Why, Label)> = Vec::new();
        match f.ops[pc] {
            Op::Nothing => {}
            Op::Trap => goes_on = false,
            Op::CallsOut => {
                asks.push((Why::CallsOut, Hidden));
                goes_on = false;
            }
            // Nobody knows whether it ever gets here
            Op::Unsupported => {
                asks.push((Why::Unsupported, Unsure));
                goes_on = false;
            }
            Op::Const { dst, .. } | Op::MemorySize { dst } => now[dst as usize] = Public,
            Op::Copy { dst, src } => now[dst as usize] = now[src as usize],
            Op::Select { dst, a, b, cond } => now[dst as usize] = now[a as usize].max(now[b as usize]).max(now[cond as usize]),
            Op::GlobalGet { dst, idx } => now[dst as usize] = known.globals[idx as usize],
            Op::GlobalSet { idx, src } => raise(&mut known.globals[idx as usize], now[src as usize], &mut known.changed),
            Op::Br { target } => {
                next.push(target as usize);
                goes_on = false;
            }
            Op::BrIf { cond, target, .. } => {
                asks.push((Why::Branch, now[cond as usize]));
                next.push(target as usize);
            }
            Op::BrTable { idx, start, len, default } => {
                asks.push((Why::Branch, now[idx as usize]));
                next.extend(f.targets[start as usize..(start + len) as usize].iter().map(|t| *t as usize));
                next.push(default as usize);
                goes_on = false;
            }
            Op::Return { src, count } => {
                for i in 0..count as usize {
                    raise(&mut known.results[func][i], now[src as usize + i], &mut known.changed);
                }
                goes_on = false;
            }
            Op::Call { func: callee, args, rets } => call(program, callee as usize, args as usize, rets as usize, &mut now, known),
            Op::CallIndirect { ty, idx, args, rets } => {
                asks.push((Why::Callee, now[idx as usize]));
                let given = now.clone();
                for callee in program.table.iter().flatten().map(|c| *c as usize) {
                    if program.funcs[callee].ty == ty {
                        let mut after = given.clone();
                        call(program, callee, args as usize, rets as usize, &mut after, known);
                        for (to, by) in now.iter_mut().zip(after) {
                            *to = (*to).max(by);
                        }
                    }
                }
            }
            Op::Load { dst, addr, .. } => {
                asks.push((Why::Address, now[addr as usize]));
                now[dst as usize] = Unsure;
            }
            Op::Store { addr, .. } => asks.push((Why::Address, now[addr as usize])),
            Op::MemoryGrow { dst, delta } => {
                asks.push((Why::Length, now[delta as usize]));
                now[dst as usize] = Public;
            }
            Op::MemoryCopy { dst, src, len } => {
                asks.push((Why::Address, now[dst as usize].max(now[src as usize])));
                asks.push((Why::Length, now[len as usize]));
            }
            Op::MemoryFill { dst, len, .. } => {
                asks.push((Why::Address, now[dst as usize]));
                asks.push((Why::Length, now[len as usize]));
            }
            Op::Un { dst, src, .. } => now[dst as usize] = now[src as usize],
            Op::Bin { op, dst, lhs, rhs, .. } => {
                if matches!(op, Bin::DivS | Bin::DivU | Bin::RemS | Bin::RemU) {
                    asks.push((Why::Divisor, now[rhs as usize]));
                }
                now[dst as usize] = now[lhs as usize].max(now[rhs as usize]);
            }
        }
        for (n, (why, label)) in asks.into_iter().enumerate() {
            if label != Public {
                found.insert((pc, n as u8), Finding { why, at: module.place(func as u32, pc as u32), label });
            }
        }
        if goes_on {
            next.push(pc + 1);
        }
        for to in next {
            match &mut before[to] {
                Some(there) => {
                    let mut changed = false;
                    for (a, b) in there.iter_mut().zip(&now) {
                        raise(a, *b, &mut changed);
                    }
                    if changed {
                        waiting.push(to);
                    }
                }
                none => {
                    *none = Some(now.clone());
                    waiting.push(to);
                }
            }
        }
    }
    findings.extend(found.into_values());
}

fn call(program: &chronolog_wires::Program, callee: usize, args: usize, rets: usize, now: &mut [Label], known: &mut Known) {
    if !known.reached[callee] {
        known.reached[callee] = true;
        known.changed = true;
    }
    for i in 0..program.funcs[callee].params as usize {
        raise(&mut known.params[callee][i], now[args + i], &mut known.changed);
    }
    let results = &known.results[callee];
    now[rets..rets + results.len()].copy_from_slice(results);
}
