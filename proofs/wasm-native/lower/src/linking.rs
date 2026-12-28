//! Libraries that a program loads with `dlopen`.
//!
//! A library is a module like others, with lines and a number of its own, so what is known of it holds in every run. It runs in the program's frames and has its memory and its table. Its globals lie among
//! those of the program's owner, apart by its number. What it takes from other modules are cells too: the system, which is the linker, says what they are ([`Out::setup`]), and a call of another module's
//! function goes by such a cell as one through a table does.
//!
//! Two globals of a program have the same place in all programs, since libraries write to them.

use std::collections::BTreeMap;

use chronolog_wasi_proof_core::{
    dylink::{SideExport, SideExportKind, SideImport, SideImportKind, SideImportModule, SideModule},
    meter::DL_FUNCTIONS,
};
use chronolog_wasm_compiler::{CompiledModule, frontend::CompiledLibrary, ir::{ConstExpr, ValType}};

use super::{Alu, BRIDGE, ENDED, Far, Fun, I, K, NOT, Out, Place, R, Reg, V, constant, program::*};

/// Of a program that can load libraries: so many globals of its memory come before its own, with room for the lengths of its segments.
pub(super) const SHARED: u32 = 64;
/// Names and types of the globals with a place of their own, the first after those.
const PLACED: [(&str, ValType); 2] = [("__stack_pointer", ValType::I32), ("__chronolog_exn", ValType::I64)];
/// How long the table is, among the globals of the memory.
pub(super) const TABLE: u32 = 2;

/// What another module can have from this one.
#[derive(Clone, Debug)]
pub struct Link {
    pub name: String,
    pub what: What,
    /// Of a function: where it begins, as an entry of a table says it, without the module's number. Of a constant: its value.
    pub value: u64,
    /// The first entry of the program's table that has this function.
    pub entry: Option<u32>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// With the code of its type.
    Function(u64),
    /// Of 32 bits, and nobody writes to it.
    Constant,
    /// A global of 32 bits that the program changes.
    Variable,
    /// Another global.
    Other,
    /// A function that isn't the module's own.
    Foreign,
}
impl What {
    /// Codes of types are greater than the others.
    pub fn code(self) -> u64 {
        match self {
            What::Function(code) => code,
            What::Constant => 1,
            What::Variable => 2,
            What::Other => 3,
            What::Foreign => 4,
        }
    }
}

/// What a library needs before it can run, in the order in which the system gives it ([`Border::Values`]), after its number, its table's and its memory's place.
#[derive(Clone, Debug)]
pub struct Wanted {
    pub module: String,
    pub name: String,
    pub what: What,
}

/// What the linker has to know of a module.
#[derive(Clone, Debug, Default)]
pub struct Links {
    /// In the order of their names.
    pub exports: Vec<Link>,
    /// Whether all functions in its table are its own. Else a call through it may be of the system, which isn't deeper by the rules.
    pub deep: bool,
    /// Whether it has the global by which functions say that they threw.
    pub exceptions: bool,
    /// Of a library: where its lines begin that set it up, save/load its own mutable globals, and what it wants.
    pub setup: u32,
    pub save_globals: u32,
    pub load_globals: u32,
    pub globals_bytes: u32,
    pub wanted: Vec<Wanted>,
}

/// Which one of the linker's own functions this is, if it is one, and how many arguments it has.
pub(super) fn of_linker(module: &str, name: &str) -> Option<(u64, Reg)> {
    let n = DL_FUNCTIONS.iter().position(|f| module == "env" && f.0 == name)?;
    Some((n as u64, DL_FUNCTIONS[n].1 as Reg))
}
fn placed(name: &str, ty: ValType) -> Option<u32> {
    PLACED.iter().position(|p| *p == (name, ty)).map(|i| i as u32)
}
/// The global that has this place in every program.
fn shared(i: u32) -> Far {
    Far::Own(GUEST_GLOBALS + FIRST_GLOBAL + SHARED + i)
}

fn is_base(module: &str, name: &str) -> bool {
    module == "env" && matches!(name, "__memory_base" | "__table_base")
}

/// Where a program that can load libraries has its globals and the upper halves of its vectors, and what is there at first, from the first of its own on.
pub(super) fn of_program(m: &CompiledModule, own: &[u64], upper: &[u64]) -> (Vec<Far>, Vec<u64>) {
    let mut there = vec![0; PLACED.len()];
    let places = own.iter().zip(&m.globals).enumerate().map(|(i, (value, of))| {
        let mut names = m.exports.iter().filter(|e| !e.function && e.index as usize == i);
        let place = names.find_map(|e| placed(&e.name, of.ty)).filter(|_| of.mutable);
        let place = place.unwrap_or_else(|| {
            there.push(0);
            there.len() as u32 - 1
        });
        there[place as usize] = *value;
        shared(place)
    });
    let mut places: Vec<Far> = places.collect();
    for value in upper {
        places.push(shared(there.len() as u32));
        there.push(*value);
    }
    (places, there)
}

/// The same for a library, whose globals begin as nothing. Before them come the functions of others that it calls.
pub(super) fn of_library(m: &CompiledModule, uppers: usize) -> Result<Vec<Far>, String> {
    let all = 0..m.globals.len() + uppers;
    // Behind them come those of the next module
    if m.imports.len() + all.len() > 1 << MODULE_GLOBALS {
        return Err("a library with too many globals".into());
    }
    let place = |i: usize| {
        let own = Far::Module((m.imports.len() + i) as u32);
        let Some((module, name)) = m.imported_globals.get(i) else { return Ok(own) };
        let of = &m.globals[i];
        match placed(name, of.ty).filter(|_| of.mutable && module == "env") {
            Some(place) => Ok(shared(place)),
            None if of.ty == ValType::V128 => Err(format!("a library with the vector {name} of another module")),
            None if of.mutable && module == "env" => Err(format!("a library that writes to the global {name} of another module")),
            None => Ok(own),
        }
    };
    all.map(place).collect()
}

/// The cell that says where this function of another module begins.
pub(super) fn imported(f: u32) -> Far {
    Far::Module(f)
}

/// What a library wants, in the order of its imports, which decides what `dlopen` misses first; and which cells have it then.
pub(super) fn wanted(lib: &CompiledLibrary, codes: &[u64], places: &[Far]) -> Vec<(Wanted, Far)> {
    let m = &lib.module;
    let mut functions = m.imports.iter().zip(0..);
    // The one for exceptions is no import of the file: `lower_exceptions` puts it there
    let mut globals = (m.imported_globals.iter().zip(&m.globals).zip(places)).filter(|(((module, name), of), _)| !is_base(module, name) && placed(name, of.ty) != Some(1));
    let mut all = vec![];
    for want in &lib.side.imports {
        let (what, to) = if want.kind == SideImportKind::Function {
            let (import, f) = functions.next().expect("the same imports");
            if of_linker(&import.module, &import.name).is_some() {
                continue;
            }
            (What::Function(codes[import.type_idx as usize]), imported(f))
        } else {
            let ((_, of), place) = globals.next().expect("the same imports");
            let what = match (of.ty, of.mutable && want.module == SideImportModule::Env) {
                (ValType::I32, true) => What::Variable,
                (ValType::I32, false) => What::Constant,
                _ => What::Other,
            };
            (what, *place)
        };
        all.push((Wanted { module: want.module.as_str().into(), name: want.name.clone(), what }, to));
    }
    all
}

/// The names of a library that the runtime refuses once it has found what it wants. Nothing of it is ever used, so all that counts is which of them are functions.
pub fn of_refused(side: &SideModule, exceptions: bool) -> Links {
    let what = |function| if function { What::Foreign } else { What::Constant };
    let exports = side.exports.iter().filter(|e| e.kind != SideExportKind::Other);
    let link = |e: &SideExport| Link { name: e.name.clone(), what: what(e.kind == SideExportKind::Function), value: 0, entry: None };
    let mut exports: Vec<Link> = exports.map(link).collect();
    exports.sort_by(|a, b| a.name.cmp(&b.name));
    let wanted = side.imports.iter().filter(|i| of_linker(i.module.as_str(), &i.name).is_none() || i.kind != SideImportKind::Function);
    let want = |i: &SideImport| Wanted { module: i.module.as_str().into(), name: i.name.clone(), what: what(i.kind == SideImportKind::Function) };
    Links { exports, exceptions, wanted: wanted.map(want).collect(), ..Links::default() }
}

/// What others can have of it. `own_globals`: what a program's globals are at first. Where the entries of a library lie only the linker knows. `entry_of`: where a function begins that takes its arguments in the next frame.
pub(super) fn exports(m: &CompiledModule, codes: &[u64], own_globals: Option<&[u64]>, mut entry_of: impl FnMut(u32) -> Result<u64, String>) -> Result<Vec<Link>, String> {
    // A later segment takes places of an earlier one. Of several entries for a function the first one counts
    let mut table = BTreeMap::new();
    for (at, e) in m.elements.iter().filter_map(|e| Some((e.offset.as_ref()?, e))) {
        let Some(own_globals) = own_globals else { break };
        let at = constant(at, own_globals)?;
        table.extend((at as u32..).zip(e.items.iter().copied()));
    }
    let mut entries = BTreeMap::new();
    for (at, f) in table.into_iter().rev() {
        entries.extend(f.map(|f| (f, at)));
    }
    let own = |f: u32| f as usize >= m.imports.len();
    let link = |e: &chronolog_wasm_compiler::ir::ExportDef| {
        let (what, value, entry) = if !e.function {
            match &m.globals[e.index as usize] {
                g if g.ty != ValType::I32 => (What::Other, 0, None),
                g if g.mutable => (What::Variable, 0, None),
                g => match g.init {
                    ConstExpr::I32(v) => (What::Constant, v as u32 as u64, None),
                    _ => (What::Other, 0, None),
                },
            }
        } else if own(e.index) {
            let code = codes[m.func_type_indices[e.index as usize] as usize];
            (What::Function(code), entry_of(e.index)?, entries.get(&e.index).copied())
        } else {
            (What::Foreign, 0, None)
        };
        Ok(Link { name: e.name.clone(), what, value, entry })
    };
    m.exports.iter().map(link).collect()
}

/// What sets a library up, a function without arguments that the linker calls once: its cells for what it wants, its own globals, and its entries of the table. `entry_of`: for its functions, in two words.
///
/// The linker has seen to it that the table is long enough and that nothing is there yet.
pub(super) fn setup(lib: &CompiledLibrary, place: Place, places: &[Far], upper: &[u64], wanted: &[(Wanted, Far)], mut entry_of: impl FnMut(u32) -> Result<[u64; 2], String>) -> Result<Fun, String> {
    let m = &lib.module;
    let mut f = Fun::new(0, 0, FRAME, place);
    let given = |f: &mut Fun, i: usize| {
        let r = f.reg();
        f.i(I::Get(r, Far::Cell(Border::Values.cell() + i as u64)));
        R(r)
    };
    let [number, table, memory] = [0, 1, 2].map(|i| given(&mut f, i));
    let mut values = BTreeMap::new();
    for (i, (want, to)) in wanted.iter().enumerate() {
        // A variable is where it is
        if want.what != What::Variable {
            let v = given(&mut f, 3 + i);
            f.i(I::Put(v, *to));
            // What others have of its cells isn't there yet while its own globals get their values
            let is_theirs = want.module == "env";
            values.insert(format!("{to:?}"), if is_theirs { v } else { K(0) });
        }
    }
    let of_import = |g: u32| -> Result<V, String> {
        let (module, name) = &m.imported_globals[g as usize];
        match name.as_str() {
            "__memory_base" if module == "env" => Ok(memory),
            "__table_base" if module == "env" => Ok(table),
            _ => values.get(&format!("{:?}", places[g as usize])).copied().ok_or("a global that begins as another one is then".into()),
        }
    };
    let n = m.imported_globals.len();
    for (g, (module, name)) in m.imported_globals.iter().enumerate() {
        if is_base(module, name) {
            f.i(I::Put(of_import(g as u32)?, places[g]));
        }
    }
    for (i, of) in m.globals.iter().enumerate().skip(n) {
        let mut init = &of.init;
        while let ConstExpr::GlobalGet(g) = init {
            if (*g as usize) < n {
                break;
            }
            init = &m.globals[*g as usize].init;
        }
        let v = match init {
            ConstExpr::GlobalGet(g) => of_import(*g)?,
            ConstExpr::Plus(g, more) => {
                let base = of_import(*g)?;
                f.alu(Alu::Add, false, base, K(*more as u32 as u64))
            }
            ConstExpr::RefFunc(_) => return Err("a library with a reference in a global".into()),
            init => K(constant(init, &[])?),
        };
        if v != K(0) {
            f.i(I::Put(v, places[i]));
        }
    }
    for (v, to) in upper.iter().zip(&places[m.globals.len()..]) {
        if *v != 0 {
            f.i(I::Put(K(*v), *to));
        }
    }
    let mut kinds: BTreeMap<u64, V> = BTreeMap::new();
    let first = f.shift(super::Sh::Shl, true, table, K(3));
    for e in &m.elements {
        let Some(at) = &e.offset else { continue };
        let at = match at {
            ConstExpr::Plus(g, at) if is_table(m, *g) => *at as u32,
            ConstExpr::GlobalGet(g) if is_table(m, *g) => 0,
            _ => return Err("entries of a library that aren't at its place in the table".into()),
        };
        if at as u64 + e.items.len() as u64 > lib.side.dylink.table_size as u64 {
            return Err("more entries of a library than it says".into());
        }
        for (i, item) in e.items.iter().enumerate() {
            let [kind, whither] = item.map_or(Ok([0; 2]), &mut entry_of)?;
            let kind = *kinds.entry(kind).or_insert_with(|| {
                let r = f.reg();
                f.i(I::Mov(r, K(kind)));
                R(r)
            });
            let to = place.table + 8 * (LINKED + at as u64 + i as u64);
            f.i(I::Store { a: first, v: kind, off: to, bytes: 8, traps: false });
            let whither = match item {
                Some(_) => f.alu(Alu::Xor, true, number, K(whither)),
                None => K(0),
            };
            f.i(I::Store { a: first, v: whither, off: to + 8 * WHERE_CELLS, bytes: 8, traps: false });
        }
    }
    f.end(super::End::Settle);
    Ok(f)
}

/// Own mutable defined globals of a library: `(places_index, optional_upper_places_index, byte_offset, byte_len)` and total bytes.
pub(super) fn library_changing(m: &CompiledModule) -> Result<(Vec<(usize, Option<usize>, u64, u32)>, u32), String> {
    let n = m.imported_globals.len();
    let mut upper_of: Vec<Option<usize>> = Vec::with_capacity(m.globals.len());
    let mut u = 0usize;
    for g in &m.globals {
        if g.ty == ValType::V128 {
            upper_of.push(Some(m.globals.len() + u));
            u += 1;
        } else {
            upper_of.push(None);
        }
    }
    let mut off = 0u64;
    let mut out = Vec::new();
    for (i, g) in m.globals.iter().enumerate().skip(n) {
        if !g.mutable {
            continue;
        }
        let bytes = match g.ty {
            ValType::I32 | ValType::F32 => 4,
            ValType::I64 | ValType::F64 => 8,
            ValType::V128 => 16,
            _ => return Err("a library global that is no number or vector has no slices yet".into()),
        };
        out.push((i, upper_of[i], off, bytes));
        off += u64::from(bytes);
    }
    Ok((out, off as u32))
}

/// Zero-fuel helper lines run between slices to save (`save == true`) or restore (`save == false`)
/// a library's own mutable defined globals to/from `SYSTEM_MEMORY` at `at_border::TO` / `at_border::FROM`.
pub(super) fn library_globals_fn(
    m: &CompiledModule,
    place: Place,
    places: &[Far],
    changing: &[(usize, Option<usize>, u64, u32)],
    save: bool,
) -> Fun {
    let mut f = Fun::new(0, 0, 0, place);
    let border_word = if save {
        crate::slices::at_border::TO
    } else {
        crate::slices::at_border::FROM
    };
    let at_r = f.reg();
    f.i(I::Get(at_r, Far::Cell(Space::Border.first_cell() + border_word as u64)));
    let at = R(at_r);
    for &(idx, upper, off, bytes) in changing {
        if bytes == 16 {
            let up = upper.expect("v128 upper global");
            if save {
                let lo = f.reg();
                f.i(I::Get(lo, places[idx]));
                f.i(I::Store { a: at, v: R(lo), off: SYSTEM_MEMORY + off, bytes: 8, traps: false });
                let hi = f.reg();
                f.i(I::Get(hi, places[up]));
                f.i(I::Store { a: at, v: R(hi), off: SYSTEM_MEMORY + off + 8, bytes: 8, traps: false });
            } else {
                let lo = f.reg();
                f.i(I::Load { d: lo, a: at, off: SYSTEM_MEMORY + off, bytes: 8, traps: false });
                f.i(I::Put(R(lo), places[idx]));
                let hi = f.reg();
                f.i(I::Load { d: hi, a: at, off: SYSTEM_MEMORY + off + 8, bytes: 8, traps: false });
                f.i(I::Put(R(hi), places[up]));
            }
        } else if save {
            let v = f.reg();
            f.i(I::Get(v, places[idx]));
            f.i(I::Store { a: at, v: R(v), off: SYSTEM_MEMORY + off, bytes, traps: false });
        } else {
            let v = f.reg();
            f.i(I::Load { d: v, a: at, off: SYSTEM_MEMORY + off, bytes, traps: false });
            f.i(I::Put(R(v), places[idx]));
        }
    }
    f.end(super::End::Settle);
    f
}
fn is_table(m: &CompiledModule, g: u32) -> bool {
    m.imported_globals.get(g as usize).is_some_and(|(module, name)| module == "env" && name == "__table_base")
}

impl Out {
    /// A call of the linker: its arguments go to the system. What the linker has the program do before it answers, like `aligned_alloc` or a library's constructors, begins in the frame of whoever called the linker,
    /// as deep as by the rules. So the system comes back to these lines one frame higher ([`Border::Back`] is where they go in the end), and they have one slot there.
    pub(super) fn linker(&mut self, n: u64, params: Reg) -> u32 {
        let entry = self.here();
        let global = |g: u32| [GLOBALS + (GUEST_GLOBALS + g) as u64, 0, 0];
        let next = |r: Reg| [SLOTS + FRAME + r as u64, SLOT_MASK, 0];
        let own = |i: Border| [i.cell(), 0, 0];
        for r in 0..params {
            self.put(Class::Put, r, 0, 0, [Border::Arguments.cell() + r as u64, 0, 0]);
        }
        self.put(Class::Put, RETURN, 0, 0, own(Border::Back));
        // Its own frame has room for this
        self.put(Class::Li, 0, BRIDGE, 0, [LINKER + n, 0, 0]);
        self.put(Class::Put, BRIDGE, 0, 0, global(ENDED));
        self.settle();
        let again = self.here();
        self.put(Class::Get, 0, BRIDGE, 0, own(Border::Entry));
        let ends = self.lines.len();
        self.put(Class::BrI, BRIDGE, 0, 0, [NOT, 0, 0]);
        let (d, b) = self.deeper(FRAME, true);
        for (r, from) in [Border::First, Border::Second].into_iter().enumerate() {
            self.put(Class::Get, 0, BRIDGE, 0, own(from));
            self.put(Class::Put, BRIDGE, d, b, next(r as Reg));
        }
        self.put(Class::Get, 0, BRIDGE, 0, own(Border::Entry));
        self.call(Class::CallR, BRIDGE, d, b, 0);
        self.put(Class::Get, 0, BRIDGE, 0, next(0));
        self.put(Class::Put, BRIDGE, 0, 0, own(Border::Arguments));
        self.put(Class::Get, 0, BRIDGE, 0, super::far(shared(1)));
        self.put(Class::Put, BRIDGE, 0, 0, [Border::Arguments.cell() + 1, 0, 0]);
        self.put(Class::Li, 0, BRIDGE, 0, [DONE, 0, 0]);
        self.put(Class::Put, BRIDGE, 0, 0, global(ENDED));
        self.settle();
        self.put(Class::Li, 0, BRIDGE, 0, [0; 3]);
        self.lines.last_mut().unwrap().next = again;
        let answer = self.here();
        self.lines[ends].c[1] = (answer ^ self.lines[ends].next) as u64;
        self.put(Class::Get, 0, BRIDGE, 0, own(Border::Answer));
        self.put(Class::Put, BRIDGE, 0, 0, next(0));
        self.put(Class::Get, 0, BRIDGE, 0, own(Border::Back));
        self.put(Class::Ret, BRIDGE, 0, 0, [0; 3]);
        entry
    }
}
