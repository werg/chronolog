//! A program whose runs can be cut into slices (docs/WASM_NATIVE_JOBS.md): at each place where the runtime can stop it, it asks whether the slice's fuel is used, and has lines that write its frame in
//! the runtime's form and lines that read it.
//!
//! The system begins a slice with as much fuel in the time as leaves the slice's own below [`FULL`], so what a program compares with is the same for every slice. It walks the calls under way itself:
//! which lines belong to a call is said by a table among the program's cells ([`sites`]), which is as fixed as its lines are.

use super::*;
use crate::stops::{Callee, Kind, Site, Stops, size_of};
use wasmparser::ValType;

/// When there is so much fuel in the time, a slice is over.
pub const FULL: u64 = 1 << (63 - FUEL_BIT);
/// [`Border::Why`] of a program that stands at one of its stops, with its innermost frame written down.
pub const SAVED: u64 = 6;

/// Words of the border, after those for a call. Where to write a frame or the globals; how long the frame is, how much deeper than its caller's, and the line that it goes back to. And where to read them
/// from, or to how many pages the memory is to grow.
pub mod at_border {
    pub const TO: u32 = super::super::Border::Arguments as u32 + super::super::MOST_ARGUMENTS as u32;
    pub const SIZE: u32 = TO + 1;
    pub const STEP: u32 = TO + 2;
    pub const BACK: u32 = TO + 3;
    pub const FROM: u32 = TO + 4;
    /// Placed after `Border::Back = 35` so slices with dynamic linking never collide with `Border::Entry..Back` (32..=35) or `Border::Refused` (62..=63).
    /// Only for whoever makes the proof, and the next slice's: where the frames lie and how many bytes they have, the same of the globals, how much of the input is left, how long the outputs are, the job's fuel so far, and where the encoded `HostProcessState` and `HostRestoreData` lie.
    pub const LEFT: u32 = 36;
    pub const LEFT_WORDS: usize = 12;
    /// And what it says that the slice came to: the outcome, its fuel and instructions, where the outputs, reads and effects lie and how long they are.
    pub const CAME: u32 = LEFT + LEFT_WORDS as u32;
    pub const CAME_WORDS: usize = 11;
    /// `(main_place << LINE_BITS)` so `unit_of_slices_at` lines are independent of which place the main program occupies.
    pub const MAIN_LINES: u32 = CAME + CAME_WORDS as u32;
}

/// Words of [`Space::Sites`].
pub mod sites {
    /// Lines that the system goes to: puts the return line of the first function in its place; writes the globals; reads them; lets the memory grow.
    pub const BEGIN: u32 = 0;
    pub const SAVE_GLOBALS: u32 = 1;
    pub const LOAD_GLOBALS: u32 = 2;
    pub const GROW: u32 = 3;
    /// Bytes of all globals that can change.
    pub const GLOBALS: u32 = 4;
    pub const FUNCTIONS: u32 = 5;
    /// The first function by its number.
    pub const START: u32 = 6;
    /// Between which pages of 4 KiB its memory can have something else than zeros at first: the first one, and from bit 32 on the one after the last.
    pub const DATA: u32 = 7;
    /// Two words for each function: how much deeper its frame is, with the line from bit 32 on that puts its bridge's line in the frame of a table's functions, or 0; its first site, and from bit 32 on how
    /// many it has.
    pub const EACH: u32 = 8;
    /// Three words for each site: the line that reads its frame, with the frame's size from bit 32 on, or 0 for a number that the function has no site for; and one more than the function that it calls, or
    /// 0, with what it is from bit 32 on; and how much deeper it takes the frame of that function to be.
    pub const SITE: u32 = 3;
    pub const BETWEEN: u64 = 1;
    pub const CALL: u64 = 2;
    /// From here on, by the line that a call goes back to: the line that writes the frame of the function there. [`FIRST`] where the program began.
    pub const BACK: u32 = 1 << 26;
    /// How many words there are.
    pub const ALL: u64 = 2 * BACK as u64;
    pub const FIRST: u64 = 1;
}

/// A line that the table names.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Mark {
    /// Where a function goes on after a call.
    Back(u32, u32, u64),
    Save(u32, u32),
    Load(u32, u32),
    /// Of a function's bridge, if a table's functions need one.
    BridgeBack(u32),
    BridgeSave(u32),
    BridgeLoad(u32),
    Begin,
    SaveGlobals,
    LoadGlobals,
    Grow,
}

/// Which sites a program has.
pub(super) struct Slices<'s> {
    stops: &'s Stops,
}

impl<'s> Slices<'s> {
    pub(super) fn new(m: &CompiledModule, stops: &'s Stops) -> Result<Self, String> {
        if stops.functions.len() < m.funcs.len() || stops.imported as usize != m.imports.len() {
            return Err("the stops of another module".into());
        }
        if stops.interrupt.is_some() {
            return Err("a program that takes signals has no slices yet".into());
        }
        if (m.funcs.iter().flat_map(|f| &f.ops)).any(|op| matches!(op, Op::DataDrop(_))) {
            return Err("a program that drops a segment has no slices yet".into());
        }
        Ok(Self { stops })
    }
    /// The sites of a function by the op that each became.
    pub(super) fn of(
        &self,
        number: u32,
        f: &CompiledFunc,
    ) -> Result<BTreeMap<u32, &'s Site>, String> {
        let mut all = BTreeMap::new();
        let ops = f.places.iter().map(|(op, at)| (*at, *op));
        let ops: BTreeMap<u32, u32> = ops.collect();
        for site in &self.stops.functions[number as usize].sites {
            let op = match site.at {
                Some(at) => ops.get(&(at as u32)).copied(),
                // What the first stretch costs comes right after the depth
                None => (f.ops.iter().take(2))
                    .position(|op| matches!(op, Op::ChargeFuel(_)))
                    .map(|i| i as u32),
            };
            let op = op.ok_or("a stop that no op became")?;
            if site.values().any(|t| t == ValType::V128) {
                return Err("a vector in a frame has no slices yet".into());
            }
            if all.insert(op, site).is_some() {
                // A loop is a stretch of its own
                return Err("two stops at one op".into());
            }
        }
        Ok(all)
    }
}

fn border(word: u32) -> Far {
    Far::Cell(Space::Border.first_cell() + word as u64)
}

impl Fun {
    fn mark(&mut self, block: Block, mark: Mark) {
        self.marks.push((block, mark));
    }
    fn at_border(&mut self, word: u32) -> V {
        let d = self.reg();
        self.i(I::Get(d, border(word)));
        R(d)
    }
    /// The registers of a site's values, each with where it lies in the frame and its bytes, and the end of them.
    fn values(&self, f: &CompiledFunc, site: &Site) -> (Vec<(Reg, u64, u32)>, u64) {
        let locals = f.param_count + f.local_types.len() as Reg;
        let registers = site.locals.iter().map(|(l, _)| *l);
        let registers = registers.chain((0..site.operands.len() as Reg).map(|i| locals + i));
        let mut at = 0;
        let all = registers.zip(site.values()).map(|(r, t)| {
            let bytes = size_of(t) as u64;
            at += bytes;
            (r, at - bytes, bytes as u32)
        });
        (all.collect(), at)
    }
    /// The lines that write the frame and leave the program, and those that read it. These go on at `on`, or leave too if the function waits for the one that it calls, whose frame is `callee` further.
    fn frame_of(
        &mut self,
        f: &CompiledFunc,
        number: u32,
        site: &Site,
        on: Block,
        callee: Option<u64>,
    ) -> Block {
        let open = self.at;
        let (values, end) = self.values(f, site);
        let save = self.block();
        self.mark(save, Mark::Save(number, site.number));
        self.at = save;
        let to = self.at_border(at_border::TO);
        for (r, at, bytes) in &values {
            self.store(to, SYSTEM_MEMORY + at, R(*r), *bytes);
        }
        let whose = site.number as u64 | (number as u64) << 32;
        self.store(to, SYSTEM_MEMORY + end, K(whose), 8);
        let back = self.reg();
        self.i(I::Get(back, Far::Frame(0, RETURN, false)));
        for (word, v) in [
            (at_border::SIZE, K(end + 8)),
            (at_border::STEP, K(self.step)),
            (at_border::BACK, R(back)),
        ] {
            self.i(I::Put(v, border(word)));
        }
        self.set_global(ENDED, K(SAVED));
        self.end(End::Settle);

        let load = self.block();
        self.mark(load, Mark::Load(number, site.number));
        self.at = load;
        let from = self.at_border(at_border::FROM);
        for (r, at, bytes) in &values {
            self.i(I::Load {
                d: *r,
                a: from,
                off: SYSTEM_MEMORY + at,
                bytes: *bytes,
                traps: false,
            });
        }
        match callee {
            None => self.end(End::Jump(on)),
            Some(step) => {
                let line = self.reg();
                self.i(I::Line(line, on));
                // As a call leaves it there, with its module
                let main_lines = self.at_border(at_border::MAIN_LINES);
                let line = self.alu(Alu::Or, true, R(line), main_lines);
                self.i(I::Put(line, Far::Frame(step, RETURN, false)));
                self.end(End::Settle);
            }
        }
        self.at = open;
        save
    }
    /// A place between two instructions, which cost `fuel` up to the next one: they are paid, and if the slice was over before they would be done, the program stops.
    pub(super) fn between(&mut self, f: &CompiledFunc, number: u32, site: &Site, fuel: u64) {
        let time = self.reg();
        self.i(I::Time(time));
        self.i(I::Fuel(fuel));
        let on = self.block();
        let save = self.frame_of(f, number, site, on, None);
        // No stretch costs as much as a slice may
        let full = (FULL - fuel) << FUEL_BIT;
        self.end(End::Br(Cc::Ge, true, R(time), K(full), save, on));
        self.at = on;
    }
    /// Right after a call of a function whose frame is `step` further.
    pub(super) fn after_call(&mut self, f: &CompiledFunc, number: u32, site: &Site, step: u64) {
        let on = self.block();
        self.mark(on, Mark::Back(number, site.number, step));
        let save = self.frame_of(f, number, site, on, Some(step));
        self.end(End::Site(on, save));
        self.at = on;
    }
}

impl Lower<'_> {
    /// What the system can ask of the program between its slices.
    pub(super) fn between_slices(&self, start: u32) -> Result<Fun, String> {
        let mut g = Fun::new(0, 0, 0, self.place);
        // Nobody goes there: the first block is for calls
        g.end(End::Never("no function".into()));
        let part = |g: &mut Fun, mark| {
            g.at = g.block();
            g.mark(g.at, mark);
        };
        part(&mut g, Mark::Begin);
        let main_lines = g.at_border(at_border::MAIN_LINES);
        let first = g.alu(Alu::Or, true, main_lines, K(1));
        g.i(I::Put(first, Far::Frame(self.step(start), RETURN, false)));
        g.end(End::Settle);
        for (mark, save) in [(Mark::SaveGlobals, true), (Mark::LoadGlobals, false)] {
            part(&mut g, mark);
            let at = g.at_border(if save { at_border::TO } else { at_border::FROM });
            for (i, off, bytes) in self.changing()? {
                let global = self.own(i);
                if save {
                    let v = g.reg();
                    g.i(I::Get(v, global));
                    g.store(at, SYSTEM_MEMORY + off, R(v), bytes);
                } else {
                    let v = g.load(at, SYSTEM_MEMORY + off, bytes);
                    g.i(I::Put(v, global));
                }
            }
            g.end(End::Settle);
        }
        part(&mut g, Mark::Grow);
        let pages = g.of_memory(PAGES);
        let all = g.at_border(at_border::FROM);
        let less = g.never("a memory that got smaller");
        g.check(Cc::Ge, all, pages, less);
        let (more, was) = (g.alu(Alu::Sub, true, all, pages), g.reg());
        let R(delta) = more else { unreachable!() };
        let any = self.m.funcs.first().ok_or("a program without functions")?;
        self.op(any, &mut g, &Op::MemoryGrow { dst: was, delta }, &|_| 0, 0)?;
        let much = g.never("more memory than there may be");
        g.check(Cc::Eq, R(was), pages, much);
        g.end(End::Settle);
        Ok(g)
    }
    /// Globals that can change: which one, where it lies among them, and its bytes.
    fn changing(&self) -> Result<Vec<(u32, u64, u32)>, String> {
        let mut at = 0;
        let all = self.m.globals.iter().zip(0..).filter(|(g, _)| g.mutable);
        all.map(|(g, i)| {
            use chronolog_wasm_compiler::ir::ValType::*;
            let bytes = match g.ty {
                I32 | F32 => 4,
                I64 | F64 => 8,
                _ => return Err("a global that is no number has no slices yet".to_string()),
            };
            at += bytes as u64;
            Ok((i, at - bytes as u64, bytes))
        })
        .collect()
    }

    /// The cells of [`Space::Sites`]. `marks`: where the lines are.
    pub(super) fn table_of_sites(
        &self,
        start: u32,
        marks: &[(Mark, u32)],
        data: (u64, u64),
    ) -> Result<Vec<(u64, u64)>, String> {
        let slices = self.slices.as_ref().ok_or("no slices")?;
        let functions = &slices.stops.functions[..self.m.funcs.len()];
        let mut out: BTreeMap<u32, u64> = BTreeMap::new();
        let mut add = |word: u32, v: u64| *out.entry(word).or_default() |= v;
        let imported = self.m.imports.len() as u32;
        let globals = self.changing()?.last().map_or(0, |g| g.1 + g.2 as u64);
        add(sites::GLOBALS, globals);
        add(sites::FUNCTIONS, functions.len() as u64);
        add(
            sites::START,
            start
                .checked_sub(imported)
                .ok_or("a program that begins with an import")? as u64,
        );
        let (from, to) = (data.0 >> 12, data.1.div_ceil(1 << 12));
        add(sites::DATA, if from < to { from | to << 32 } else { 0 });
        let mut first = vec![];
        let mut next = sites::EACH + 2 * functions.len() as u32;
        for (f, of) in (0..).zip(functions) {
            let word = sites::EACH + 2 * f;
            let n = of.sites.last().map_or(0, |s| s.number + 1);
            add(word, self.step(imported + f));
            add(word + 1, next as u64 | (n as u64) << 32);
            for s in &of.sites {
                add(next + sites::SITE * s.number, (s.size() as u64) << 32);
                add(next + sites::SITE * s.number + 1, about(s));
            }
            first.push(next);
            next += sites::SITE * n;
        }
        if next >= sites::BACK {
            return Err("more stops than there is room for".into());
        }
        let back = |line: u32| sites::BACK + line;
        add(back(1), sites::FIRST);
        // Those of one site follow each other
        let mut returns = BTreeMap::new();
        let saves: BTreeMap<(u32, Option<u32>), u32> = (marks.iter())
            .filter_map(|(m, line)| match *m {
                Mark::Save(f, s) => Some(((f, Some(s)), *line)),
                Mark::BridgeSave(f) => Some(((f, None), *line)),
                _ => None,
            })
            .collect();
        let save =
            |of: (u32, Option<u32>)| saves.get(&of).copied().ok_or("a stop without its lines");
        for (mark, line) in marks {
            let line = *line;
            match *mark {
                Mark::Begin => add(sites::BEGIN, line as u64),
                Mark::SaveGlobals => add(sites::SAVE_GLOBALS, line as u64),
                Mark::LoadGlobals => add(sites::LOAD_GLOBALS, line as u64),
                Mark::Grow => add(sites::GROW, line as u64),
                Mark::Load(f, s) => add(first[f as usize] + sites::SITE * s, line as u64),
                Mark::BridgeLoad(f) => add(sites::EACH + 2 * f, (line as u64) << 32),
                Mark::Back(f, s, step) => {
                    add(first[f as usize] + sites::SITE * s + 2, step);
                    if returns.insert(line, save((f, Some(s)))?).is_some() {
                        return Err("two calls that go back to one line".into());
                    }
                }
                Mark::BridgeBack(f) => {
                    // Functions with the same lines share a bridge
                    returns.insert(line, save((f, None))?);
                }
                Mark::Save(..) | Mark::BridgeSave(_) => {}
            }
        }
        for (line, save) in returns {
            add(back(line), save as u64);
        }
        let cells = out.into_iter().filter(|(_, v)| *v != 0);
        Ok(cells
            .map(|(word, v)| (Space::Sites.first_cell() + word as u64, v))
            .collect())
    }
}
fn about(site: &Site) -> u64 {
    let kind = match site.kind {
        Kind::Between => sites::BETWEEN,
        Kind::Call => sites::CALL,
        Kind::Wait => 0,
    };
    let callee = match site.callee {
        Some(Callee::Function(f)) => f as u64 + 1,
        _ => 0,
    };
    callee | kind << 32
}

impl Fun {
    /// Whoever goes on after a stop reads only what the frame had.
    pub(super) fn frames_are_whole(&mut self) -> Result<(), String> {
        let live = self.live()?;
        let reads = |b: Block| {
            let (live, start) = (&live, live.start(b));
            live.among
                .iter()
                .copied()
                .filter(|r| live.has(start, *r))
                .collect::<Vec<_>>()
        };
        let loads = self.marks.iter().filter_map(|(b, m)| match *m {
            Mark::Load(f, s) => Some(((f, s), *b)),
            _ => None,
        });
        let loads: BTreeMap<(u32, u32), Block> = loads.collect();
        let mut given = vec![];
        for (b, mark) in &self.marks {
            let missing = match *mark {
                Mark::Load(..) => reads(*b).first().copied(),
                Mark::Back(f, s, _) => {
                    given.clear();
                    let load = *loads.get(&(f, s)).ok_or("a stop without its lines")?;
                    given.extend(self.blocks[load].0.iter().filter_map(|i| match i {
                        I::Load { d, .. } => Some(*d),
                        _ => None,
                    }));
                    reads(*b).into_iter().find(|r| !given.contains(r))
                }
                _ => None,
            };
            if let Some(r) = missing {
                return Err(format!("{mark:?}: the frame has no slot {r}"));
            }
        }
        Ok(())
    }
}

impl Out {
    /// What a stop in a function behind a bridge needs of it: `back` is the bridge's line that the function goes back to.
    pub(super) fn bridge_between_slices(&mut self, f: u32, step: u64, back: u32) {
        let slot = |by: u64| [SLOTS + by + RETURN as u64, SLOT_MASK, 0];
        self.marks.push((Mark::BridgeBack(f), back));
        self.marks.push((Mark::BridgeSave(f), self.here()));
        self.put(Class::Get, 0, BRIDGE, 0, slot(FRAME));
        let border = |word: u32| [Space::Border.first_cell() + word as u64, 0, 0];
        self.put(Class::Put, BRIDGE, 0, 0, border(at_border::BACK));
        // It has no frame of its own
        self.put(Class::Li, 0, BRIDGE, 0, [0; 3]);
        self.put(Class::Put, BRIDGE, 0, 0, border(at_border::SIZE));
        self.put(Class::Put, BRIDGE, 0, 0, border(at_border::STEP));
        self.settle();
        self.marks.push((Mark::BridgeLoad(f), self.here()));
        self.put(Class::Get, 0, BRIDGE, 0, border(at_border::MAIN_LINES));
        self.put(
            Class::AluI,
            BRIDGE,
            BRIDGE,
            0,
            [alu::flags(true, true, true, false, false), back as u64, 0],
        );
        self.put(Class::Put, BRIDGE, 0, 0, slot(step));
        self.settle();
    }
}

/// Lowers a program whose runs can be cut into slices, where the runtime has these stops.
pub fn unit_of_slices(m: &CompiledModule, stops: &Stops) -> Result<Unit, String> {
    unit_of_slices_at(m, stops, 1)
}

/// The same at any module place `number` (1..512), keeping its lowered lines place-independent.
pub fn unit_of_slices_at(
    m: &CompiledModule,
    stops: &Stops,
    number: u64,
) -> Result<Unit, String> {
    super::build(m, None, Role::Run, BRIDGE, number, Some(Slices::new(m, stops)?))
}
