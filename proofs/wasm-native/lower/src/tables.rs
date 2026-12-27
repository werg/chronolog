//! Tables that a program reads and writes with `table.get` and `table.set`.
//!
//! An entry of a table says where a function begins and how far its frame is, and both hang on the table. So in a module that writes to tables a reference is the function's number, plus one: each
//! table has a second list with those, and each one that is written to has a list of what its entry for any of them would be. Other modules have neither, and can only see whether a reference is null.

use std::collections::BTreeSet;

use chronolog_wasm_compiler::ir::{CompiledModule, ConstExpr, FuncSig, Op, ValType};

use super::{program::WHERE_CELLS, Cc, Fun, K, Lower, R, Reg, Sh, V};

/// Where a table's lists begin, among the cells of all tables.
pub(super) struct Lists {
    /// The reference in each entry.
    pub names: u64,
    /// By references, the first of which is null: the entries that this table would have for them.
    pub entries: Option<u64>,
}

fn written(m: &CompiledModule) -> BTreeSet<u32> {
    let ops = m.funcs.iter().flat_map(|f| &f.ops);
    ops.filter_map(|op| match op {
        Op::TableSet { table, .. } => Some(*table),
        _ => None,
    })
    .collect()
}

/// One for each table, if the module writes to any. `room` gives so many cells.
pub(super) fn lists(m: &CompiledModule, mut room: impl FnMut(u64) -> u64) -> Vec<Lists> {
    let written = written(m);
    if written.is_empty() {
        return vec![];
    }
    let references = 1 + m.func_type_indices.len() as u64;
    let of = |(i, t): (usize, &chronolog_wasm_compiler::ir::TableDef)| Lists {
        names: room(t.initial as u64),
        entries: written.contains(&(i as u32)).then(|| room(references)),
    };
    m.tables.iter().enumerate().map(of).collect()
}

/// Every function that the program can have a reference to.
pub(super) fn references(m: &CompiledModule) -> BTreeSet<u32> {
    let items = m.elements.iter().flat_map(|e| &e.items).flatten().copied();
    let globals = m.globals.iter().filter_map(|g| match g.init {
        ConstExpr::RefFunc(f) => Some(f),
        _ => None,
    });
    let ops = m.funcs.iter().flat_map(|f| &f.ops);
    let ops = ops.filter_map(|op| match op {
        Op::ConstRef(_, _, f) => *f,
        _ => None,
    });
    items.chain(globals).chain(ops).collect()
}

/// What an entry says of a function's type. It is the same number in every module, so a library can call what the program put there: three bits for each value, parameters before results, with nothing between
/// them, and a bit above all. Types with more values than there is room for have numbers of their module, with another bit.
pub(super) fn codes(m: &CompiledModule) -> Vec<u64> {
    let mut long: Vec<&FuncSig> = vec![];
    let mut code = |of| {
        code_of(of).unwrap_or_else(|| {
            let n = long.iter().position(|t| *t == of).unwrap_or_else(|| {
                long.push(of);
                long.len() - 1
            });
            1 << 62 | n as u64
        })
    };
    m.types.iter().map(&mut code).collect()
}
/// None if it has more than 20 values.
pub(super) fn code_of(of: &FuncSig) -> Option<u64> {
    let digit = |t: &ValType| match t {
        ValType::I32 => 1,
        ValType::I64 => 2,
        ValType::F32 => 3,
        ValType::F64 => 4,
        ValType::V128 => 5,
        ValType::FuncRef => 6,
        ValType::ExternRef => 7,
    };
    let digits: Vec<u64> = of.params.iter().map(digit).chain([0]).chain(of.results.iter().map(digit)).collect();
    (digits.len() <= 21).then(|| digits.iter().rev().fold(1, |code, digit| code << 3 | digit))
}

impl Lower<'_> {
    /// The functions that a table can have.
    pub(super) fn functions_of(&self, table: u32) -> BTreeSet<u32> {
        if (self.lists.get(table as usize)).is_some_and(|l| l.entries.is_some()) {
            return references(self.m);
        }
        let of = self.m.elements.iter();
        let of = of.filter(|e| e.table_idx == Some(table));
        of.flat_map(|e| &e.items).flatten().copied().collect()
    }

    /// The offset of an entry, from the first one. The program traps if there is none.
    fn entry_at(&self, g: &mut Fun, table: u32, idx: Reg) -> V {
        let (_, len) = self.table(g, table);
        let trap = g.trap("an entry that a table doesn't have");
        g.check(Cc::Lt, R(idx), len, trap);
        g.shift(Sh::Shl, true, R(idx), K(3))
    }
    pub(super) fn table_get(&self, g: &mut Fun, dst: Reg, table: u32, idx: Reg) {
        let at = self.entry_at(g, table, idx);
        let first = match self.lists.get(table as usize) {
            Some(lists) => lists.names,
            None => self.tables[table as usize].0,
        };
        let v = g.load(at, self.place.table + 8 * first, 8);
        g.mov(dst, v);
    }
    pub(super) fn table_set(&self, g: &mut Fun, table: u32, idx: Reg, val: Reg) {
        let at = self.entry_at(g, table, idx);
        let base = |first: u64| self.place.table + 8 * first;
        let lists = &self.lists[table as usize];
        let entries = lists.entries.expect("a table that is written to");
        let which = g.shift(Sh::Shl, true, R(val), K(3));
        for half in [0, WHERE_CELLS] {
            let entry = g.load(which, base(entries + half), 8);
            g.store(at, base(self.tables[table as usize].0 + half), entry, 8);
        }
        g.store(at, base(lists.names), R(val), 8);
    }
}
