//! What is said of a hidden program as one proof that hides, whatever number of shards it takes (docs/WASM_NATIVE_FOLDING.md): that it has a run with some name, that what it is known by belongs to a
//! module, or that a run with this name uses no modules but those of a list ([`What`]).
//!
//! Such a proof is of one of a few sizes, each with a circuit of its own. A proof only says something by the circuit that it is of, since anybody can make a circuit that accepts everything. So a checker
//! has a list of the circuits of this source, with the root and the form of each (`folded.pins`), and [`verify`] takes no root from anyone. A proof has the number of its size, and nothing else about its
//! circuit. `cargo run --release --example folded` makes the list from the source, and `tests/folded.rs` compares them.

use std::{
    borrow::Borrow,
    collections::HashMap,
    sync::{Arc, OnceLock},
};

use binius_verifier::config::B128;
use rand::CryptoRng;

use crate::{
    Error,
    batch::Batch,
    bus::Boundary,
    fold::{self, Checker, Fold, Form, Part},
    known::log_rows,
    listed::{self, Beside, Entry, List},
    machine::{Program, Run},
    modules::{Outline, Parts, Rooted},
    record::{Num, Tape, record},
    sizes::{Kind, of_class},
    slice_chain::SliceChain,
    slices::SHOWS,
    stated::{self, Apart, Class},
    system::{self, System},
    wide::Root,
};

/// What a folded proof is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum What {
    /// A run of a hidden program. It says the run's name, then the commitment that the program is known by.
    Run,
    /// The translation of a hidden program. It says the commitment.
    Translation,
    /// A run beside the system ([`process`]), which has whatever the reference has for one. It says the run's name, then the digest of the list of its modules ([`List::known_by`]). The device makes that list, from the
    /// modules that a run is said to have.
    Process,
    /// One slice of a job beside `slices.wasm` ([`slice_process`]). It says what the slice shows (`slices::shown`, 160 bytes), then the digest of the list of its modules.
    Slice,
}
impl What {
    fn kind(self) -> Kind {
        match self {
            Self::Run => Kind::Hidden,
            Self::Translation => Kind::Translation,
            Self::Process | Self::Slice => Kind::Beside,
        }
    }
    fn beside(self) -> Beside {
        match self {
            Self::Slice => Beside::FoldedSlice,
            _ => Beside::Folded,
        }
    }
    /// How many bytes it says.
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Run | Self::Process => 64,
            Self::Translation => 32,
            Self::Slice => SHOWS + 32,
        }
    }
    /// How many of them the run itself shows.
    fn shown(self) -> usize {
        match self {
            Self::Run => 64,
            Self::Translation | Self::Process => 32,
            Self::Slice => SHOWS,
        }
    }
    /// From the smallest to the largest. A proof has the number of its size here.
    pub fn sizes(self) -> &'static [Size] {
        match self {
            Self::Run => &RUNS,
            Self::Translation => &TRANSLATIONS,
            Self::Process | Self::Slice => &PROCESSES,
        }
    }
    /// The smallest size that has room for a run, as its number. None if the largest hasn't. `program`: whose run it is, which a [`What::Process`] or [`What::Slice`] needs places for.
    pub fn size_for(self, program: &Program, run: &Run) -> Option<usize> {
        let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
        let modules = match self {
            Self::Process | Self::Slice => Outline::of(program).modules.split_off(1),
            _ => vec![],
        };
        self.sizes().iter().position(|size| {
            let tables = of_class(self.kind(), size.class, size.shards);
            let room = tables.iter().map(|log| log.map_or(0, |log| size.shards << log));
            rows.iter().zip(room).all(|(rows, room)| *rows <= room) && size.has_places(&modules)
        })
    }
}

/// The modules of a run that begins with `module` and may start or load `others`, as [`process`] and whoever checks a proof take them. With each stands what [`stated::in_order`] says of it.
pub fn modules<'a>(module: &'a [u8], others: &[&'a [u8]]) -> Vec<(&'a [u8], bool)> {
    [(module, false)].into_iter().chain(stated::in_order(module, others)).collect()
}
/// A run's program, as a proof of a [`What::Process`] takes it: the system, and these modules in their places. The run is made with it (`stated::run_process`).
pub fn process(modules: &[(&[u8], bool)]) -> Result<Program, Error> {
    let rows = modules.iter().map(|(module, exceptions)| Ok(tables_beside(Beside::Folded, module, *exceptions)?.1)).collect::<Result<Vec<_>, Error>>()?;
    let set = SETS.into_iter().find(|set| in_places(set, &rows).is_some()).ok_or_else(|| too_many(&rows))?;
    let places = in_places(set, &rows).into_iter().flatten().map(|of| of.map(|i| modules[i]));
    stated::in_places(&places.collect::<Vec<_>>())
}
/// A slice job's program, as a proof of a [`What::Slice`] takes it: `slices.wasm`, with `modules[0]` lowered for slicing and its libraries/other modules in their places.
pub fn slice_process(modules: &[(&[u8], bool)]) -> Result<Program, Error> {
    let rows = modules.iter().map(|(module, exceptions)| Ok(tables_beside(Beside::FoldedSlice, module, *exceptions)?.1)).collect::<Result<Vec<_>, Error>>()?;
    let set = SETS.into_iter().find(|set| in_places(set, &rows).is_some()).ok_or_else(|| too_many(&rows))?;
    let placed = in_places(set, &rows).ok_or_else(|| too_many(&rows))?;
    let main_at = placed.iter().position(|of| *of == Some(0));
    let places: Vec<_> = placed.into_iter().map(|of| of.map(|i| modules[i])).collect();
    stated::in_places_slices(&places, main_at)
}
fn too_many(rows: &[[usize; 2]]) -> Error {
    let most: Vec<String> = SETS.iter().map(|set| {
        let of = |tables| set.iter().filter(|rows| **rows == tables).count();
        format!("{} small, {} large, {} wide, {} huge and {} giant", of(SMALL), of(LARGE), of(WIDE), of(HUGE), of(GIANT))
    }).collect();
    format!("too many modules for a folded proof: the run has {}, and there are places for {}", rows.len(), most.join(", or ")).into()
}
/// Which module is in which place, with none in those that are left: each in the first one that is free with tables of its size. So it hangs on nothing but the sizes and the order, and whoever checks finds the same places.
fn in_places(set: &[[usize; 2]], rows: &[[usize; 2]]) -> Option<Vec<Option<usize>>> {
    let mut all = vec![None; set.len()];
    for (i, own) in rows.iter().enumerate() {
        let free = (0..set.len()).find(|at| all[*at].is_none() && set[*at] == *own)?;
        all[free] = Some(i);
    }
    Some(all)
}
/// A module's root for a [`What::Process`]: at the rate of the proofs that are folded, and in the smallest tables of [`TABLES`] that it fits. Whoever checks makes it from the module itself, or has it from a list that
/// they trust. `exceptions`: see [`stated::in_order`].
pub fn rooted(module: &[u8], exceptions: bool) -> Result<Rooted, Error> {
    let (parts, rows) = tables_beside(Beside::Folded, module, exceptions)?;
    Rooted::within(parts, rows, INNER)
}
/// A module's root for a [`What::Slice`].
pub fn rooted_slice(module: &[u8], exceptions: bool) -> Result<Rooted, Error> {
    let (parts, rows) = tables_beside(Beside::FoldedSlice, module, exceptions)?;
    Rooted::within(parts, rows, INNER)
}
fn tables_beside(beside: Beside, module: &[u8], exceptions: bool) -> Result<(Parts, [usize; 2]), Error> {
    let parts = stated::alone(beside, module, exceptions)?;
    let own = log_rows([parts.lines.len(), parts.cells.len(), parts.spans.len()]);
    let room = TABLES.into_iter().find(|room| own.iter().zip(room).all(|(own, room)| own <= room));
    Ok((parts, room.ok_or("a module that is larger than any that a folded proof has room for")?))
}
/// The list that a [`What::Process`] proof of this size says, if its run has the modules with these roots ([`rooted`]), in the order of [`modules`], and no others. A place without one has the root of nothing.
pub fn list(size: usize, roots: &[Rooted]) -> Result<List, Error> {
    list_beside(Beside::Folded, size, roots)
}
/// The list that a [`What::Slice`] proof of this size says, for roots made with [`rooted_slice`].
pub fn slice_list(size: usize, roots: &[Rooted]) -> Result<List, Error> {
    list_beside(Beside::FoldedSlice, size, roots)
}
fn list_beside(beside: Beside, size: usize, roots: &[Rooted]) -> Result<List, Error> {
    let set = What::Process.sizes().get(size).ok_or("a size that there isn't")?.modules;
    let rows: Vec<_> = roots.iter().map(|root| root.log_rows).collect();
    let places = in_places(set, &rows).ok_or("a size without places for these modules")?;
    let places: Vec<_> = places.into_iter().zip(set).map(|(of, rows)| of.map_or_else(|| stated::empty_root(*rows), |i| roots[i])).collect();
    Ok(list_of(beside, places.iter().map(|of| (of.log_rows, of.root))))
}
fn list_of(beside: Beside, places: impl Iterator<Item = ([usize; 2], Root)>) -> List {
    List(places.map(|(rows, root)| Entry { form: form(beside, rows), root }).collect())
}
fn form(beside: Beside, log_rows: [usize; 2]) -> listed::Form {
    listed::Form { beside, log_rows, log_inverse_rate: INNER }
}

/// Rates of the code, as powers of a half: of the proofs that never leave the prover, of the folds between, and of the one that leaves it.
pub(crate) const INNER: usize = 2;
pub(crate) const MIDDLE: usize = 1;
pub(crate) const LAST: usize = 3;

/// How large a run is, which is in the open.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Size {
    pub class: usize,
    /// A power of two.
    pub shards: usize,
    /// The tables of each module of a [`What::Process`], by its place.
    pub modules: &'static [[usize; 2]],
}
impl Size {
    /// Whether a program with modules of these sizes is one for its places ([`process`]). No two sets have as many.
    fn has_places(&self, modules: &[[usize; 2]]) -> bool {
        modules.len() == self.modules.len() && modules.iter().zip(self.modules).all(|(own, room)| own[0] <= room[0] && own[1] <= room[1])
    }
}
const fn size(class: usize, shards: usize) -> Size {
    Size { class, shards, modules: &[] }
}
/// Tables for modules, as rows of lines and of cells: for 344,000 lines and 118,000 cells (`SMALL`, up to 1 MB and Node.js);
/// for 1,376,000 and 237,000 (`LARGE`, the shell with all commands); for 2,752,000 and 475,000 (`WIDE`, OpenBLAS at 2.55M lines
/// and numpy's `_multiarray_umath` at 1.99M lines); for 5,505,000 and 475,000 (`HUGE`, CPython at 3.07M lines);
/// and for 11,010,000 and 1,900,000 (`GIANT`, CPython lowered for slices, which also writes and reads the frame of each of its
/// 136,000 stops and has a table of where those lines are: 6.53M lines and 993,000 cells).
const SMALL: [usize; 2] = [13, 11];
const LARGE: [usize; 2] = [15, 12];
const WIDE: [usize; 2] = [16, 13];
const HUGE: [usize; 2] = [17, 13];
const GIANT: [usize; 2] = [18, 15];
pub(crate) const TABLES: [[usize; 2]; 5] = [SMALL, LARGE, WIDE, HUGE, GIANT];
/// The places of a run's modules: for small programs (4), for shell commands (8), for CPython (16), and for CPython with
/// large scientific libraries such as numpy's OpenBLAS + `_multiarray_umath` + extensions (32); and the last with a `GIANT` place
/// for a slice of a job of such a program. All of them are proved once for a run, so what an empty place costs is little, but
/// a proof shows which of these it has. A run takes the first set with room.
const SETS: [&[[usize; 2]]; 5] = [
    &[SMALL; 4],
    &[LARGE, LARGE, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL],
    &[HUGE, LARGE, LARGE, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL],
    &[
        HUGE, WIDE, WIDE, LARGE, LARGE,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
    ],
    &[
        GIANT, WIDE, WIDE, LARGE, LARGE,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
        SMALL, SMALL, SMALL, SMALL, SMALL, SMALL, SMALL,
    ],
];
const fn beside(class: usize, shards: usize, modules: &'static [[usize; 2]]) -> Size {
    Size { class, shards, modules }
}
/// One circuit checks so many proofs at most. Each of them takes as much of it as a shard of 2^24 words, and the memory that a prover needs is that for its largest circuit.
const AT_ONCE: usize = 2;
const RUNS: [Size; 12] = [
    size(21, 1),
    size(22, 1),
    size(23, 1),
    size(23, 2),
    size(23, 4),
    size(23, 8),
    size(23, 16),
    size(23, 32),
    size(23, 64),
    // From here on with work ([`crate::drawn::MOST_WORK`])
    size(23, 128),
    size(23, 256),
    size(23, 512),
];
const TRANSLATIONS: [Size; 5] = [size(25, 4), size(25, 8), size(25, 16), size(25, 32), size(25, 64)];

/// For each set of places the first size with room for a run is the one that costs least to prove. A shard's check in the first fold takes as much as a shard of 2^24 words itself, whatever its class, so more than two small
/// shards cost more than a quarter as many large ones.
const PROCESSES: [Size; SETS.len() * LONG.len()] = {
    let mut all = [beside(23, 2, SETS[0]); SETS.len() * LONG.len()];
    let mut i = 0;
    while i < all.len() {
        let (class, shards) = LONG[i % LONG.len()];
        all[i] = beside(class, shards, SETS[i / LONG.len()]);
        i += 1;
    }
    all
};
/// Class and shards. The largest has room for some 200 million steps of a program such as Python, and twice as many shards would have more than the time has.
const LONG: [(usize, usize); 10] = [(23, 2), (25, 1), (25, 2), (25, 4), (25, 8), (25, 16), (25, 32), (25, 64), (25, 128), (25, 256)];

/// The proof, and which of [`What::sizes`] it has.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Folded {
    pub size: u8,
    pub proof: Vec<u8>,
}

/// What a checker has of the circuit of one size.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Pin {
    pub root: Root,
    pub form: Form,
}
impl Pin {
    fn bytes(&self) -> Vec<u8> {
        let form = self.form.bytes();
        [&self.root[..], &(form.len() as u32).to_le_bytes(), &form].concat()
    }
}
/// The list: for each size of each kind its pin, first those of runs, then batch, then slice chains. Empty if it isn't one of these sizes.
#[derive(Default)]
struct Circuits {
    all: Vec<(What, Pin)>,
    batch: Option<Pin>,
    slice_chain: Option<Pin>,
}
fn circuits() -> &'static Circuits {
    static LIST: OnceLock<Circuits> = OnceLock::new();
    LIST.get_or_init(|| read(include_bytes!("../folded.pins")).unwrap_or_default())
}
fn read(mut rest: &[u8]) -> Option<Circuits> {
    let mut one = || {
        let (root, after) = rest.split_first_chunk::<32>()?;
        let (len, after) = after.split_first_chunk::<4>()?;
        let (form, after) = after.split_at_checked(u32::from_le_bytes(*len) as usize)?;
        rest = after;
        let form = Form::read(form)?;
        Some(Pin { root: *root, form })
    };
    let all = KINDS.iter().flat_map(|what| what.sizes().iter().map(|_| *what));
    let all = all.map(|what| Some((what, one()?))).collect::<Option<_>>()?;
    let batch = Some(one()?);
    let slice_chain = Some(one()?);
    rest.is_empty().then_some(Circuits { all, batch, slice_chain })
}
const KINDS: [What; 4] = [What::Run, What::Translation, What::Process, What::Slice];

pub(crate) fn pin(what: What, size: u8) -> Option<&'static Pin> {
    let mut own = circuits().all.iter().filter(|(of, _)| *of == what);
    own.nth(size.into()).map(|(_, pin)| pin)
}
pub(crate) fn all_pins() -> Result<Vec<(What, Pin)>, Error> {
    match &circuits().all[..] {
        [] => Err("folded.pins is of other sizes".into()),
        all => Ok(all.to_vec()),
    }
}
pub(crate) fn batch_pin() -> Option<&'static Pin> {
    circuits().batch.as_ref()
}
pub(crate) fn slice_chain_pin() -> Option<&'static Pin> {
    circuits().slice_chain.as_ref()
}
/// The list of circuits as this source has them. It takes some minutes.
pub fn make_pins() -> Result<Vec<u8>, Error> {
    let mut all = vec![];
    let mut layers = Layers::new();
    for what in KINDS {
        for i in 0..what.sizes().len() {
            all.push((what, SetUp::unlisted(what, i, &mut layers)?.pin()));
        }
        // The next kind has none of them
        layers.clear();
    }
    let batch = Batch::of(&all)?.pin();
    let slice_chain = SliceChain::of(&all)?.pin();
    let pins = all.iter().map(|(_, pin)| pin).chain([&batch, &slice_chain]);
    Ok(pins.flat_map(Pin::bytes).collect())
}

/// What makes proofs of one size. It takes some seconds to make, and is the same for all programs.
pub struct SetUp {
    size: u8,
    shards: Shards,
    last: Fold,
}
/// The proof of a part, with what it says.
type Proved = (Vec<B128>, Vec<u8>);

/// The proofs that never leave the prover, and the check of all of them.
struct Shards {
    what: What,
    of: Of,
    /// How the shards come together: the circuit that checks [`AT_ONCE`] of them, then the one that joins as many of its proofs, and so on, until a last one can check all that are left.
    layers: Vec<Arc<Layer>>,
}
enum Of {
    One(Class),
    /// With the circuit that checks the proof of the modules.
    Apart(Apart, Arc<Layer>),
}
struct Layer {
    fold: Fold,
    checker: Checker,
    /// The shards that one of its proofs is about.
    shards: usize,
}
impl Layer {
    fn new(dry: Tape, shards: usize) -> Arc<Self> {
        let fold = Fold::new(&dry, MIDDLE, false);
        Arc::new(Self { checker: fold.checker(), fold, shards })
    }
    fn prove(&self, tape: &Tape, rng: impl CryptoRng) -> Result<Proved, Error> {
        let numbers = tape.public.iter().map(|c| tape.values[*c as usize]);
        Ok((numbers.collect(), self.fold.prove(tape, rng)?))
    }
}
/// The circuits that were made, since a part's check doesn't depend on how many there are in all, nor that of a shard on the run's modules: by the places of the run's modules, the class of the shards and how many one
/// of its proofs is about. With no shard it is that of the proof of the modules. A circuit of one set of places isn't another's: a shard's root names them all.
type Layers = HashMap<(What, &'static [[usize; 2]], usize, usize), Arc<Layer>>;

impl Shards {
    /// `known`: those of its layers that aren't there yet are added.
    fn new(what: What, size: Size, known: &mut Layers) -> Result<Self, Error> {
        let Size { class, shards, modules } = size;
        assert!(shards.is_power_of_two());
        let of = match what {
            What::Run => Of::One(Class::new(stated::hidden(), class, shards, INNER)?),
            What::Translation => Of::One(Class::new(stated::translation(), class, shards, INNER)?),
            What::Process | What::Slice => {
                let of = Apart::new_beside(what.beside(), class, shards, modules, INNER)?;
                let layer = match known.get(&(what, modules, 0, 0)) {
                    Some(layer) => layer.clone(),
                    None => {
                        let zeros = vec![B128::new(0); of.pair.modules.n_in_common() + 2 * (modules.len() + 1)];
                        let layer = Layer::new(part_of_modules(&of, &zeros, None)?, 1);
                        known.insert((what, modules, 0, 0), layer.clone());
                        layer
                    }
                };
                Of::Apart(of, layer)
            }
        };
        let is_apart = matches!(what, What::Process | What::Slice);
        // The proof of the modules takes the room of the others in the last circuit
        let left = if is_apart { 1 } else { AT_ONCE };
        let mut this = Self {
            what,
            of,
            layers: vec![],
        };
        while this.n_shards() / this.below(this.layers.len()) > left || is_apart && this.layers.is_empty() {
            let at = this.layers.len();
            let shards = this.below(at) * this.at_once(at);
            let layer = match known.get(&(what, modules, class, shards)) {
                Some(layer) => layer.clone(),
                None => {
                    let zeros = vec![B128::new(0); this.system().n_in_common()];
                    let layer = Layer::new(this.part(at, &zeros, 0, None)?, shards);
                    known.insert((what, modules, class, shards), layer.clone());
                    layer
                }
            };
            this.layers.push(layer);
        }
        Ok(this)
    }
    /// What the proofs of the shards are by.
    fn system(&self) -> &System {
        match &self.of {
            Of::One(of) => &of.system,
            Of::Apart(of, _) => &of.pair.shards,
        }
    }
    fn n_shards(&self) -> usize {
        match &self.of {
            Of::One(of) => of.shards,
            Of::Apart(of, _) => of.shards,
        }
    }
    fn outline(&self) -> &Outline {
        match &self.of {
            Of::One(of) => of.outline(),
            Of::Apart(of, _) => &of.outline,
        }
    }
    /// How many shards one of the proofs is about that a layer takes, and how many of these it takes at once.
    fn below(&self, layer: usize) -> usize {
        layer.checked_sub(1).map_or(1, |below| self.layers[below].shards)
    }
    fn at_once(&self, layer: usize) -> usize {
        AT_ONCE.min(self.n_shards() / self.below(layer))
    }

    /// The check in one circuit of a layer: of the `at`th few of the proofs of the layer below, which are given with all others.
    fn part(&self, layer: usize, common: &[B128], at: usize, below: Option<Below>) -> Result<Tape, Error> {
        let n = self.at_once(layer);
        let (out, tape) = record(|| match layer {
            0 => {
                let first = at * n;
                let own = match below {
                    None => None,
                    Some(Below::Shards(all)) => Some(&all[first..][..n]),
                    Some(Below::Parts(_)) => return Err("proofs of another layer".into()),
                };
                fold::part(self.system(), common, first, n, own)
            }
            _ => {
                let parts = self.parts(layer, at * n, n, below)?;
                fold::join(common, at * n * self.below(layer), &parts)
            }
        });
        out.map(|()| tape)
    }
    /// Some proofs of the layer below this one, for whoever checks them.
    fn parts<'a>(
        &'a self,
        layer: usize,
        first: usize,
        n: usize,
        below: Option<Below<'a>>,
    ) -> Result<Vec<Part<'a>>, Error> {
        let of = &self.layers[layer - 1];
        let proofs = match below {
            None => None,
            Some(Below::Parts(all)) => Some(&all[first..][..n]),
            Some(Below::Shards(_)) => return Err("proofs of another layer".into()),
        };
        let part = |i: usize| Part {
            fold: &of.checker,
            shards: of.shards,
            proof: proofs.map(|p| (&p[i].0[..], &p[i].1[..])),
        };
        Ok((0..n).map(part).collect())
    }

    /// The check of the whole: that of all shards, or of the last layer's proofs and the shards' work. `modules`: the proof of the run's modules, if they have one, and their roots.
    fn whole(&self, says: &[u8], modules: Option<(&Proved, &[Root])>, below: Option<Below>, work: Option<&[u8]>) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let (run, list) = says.split_at(self.what.shown());
            let boundary = stated::showing(self.outline(), run);
            let last = self.layers.len();
            let n = self.n_shards() / self.below(last);
            match (&self.of, below) {
                (Of::Apart(of, layer), below) => {
                    let known = roots_of(self.what.beside(), of, list, modules.map(|m| m.1))?;
                    let modules = Part {
                        fold: &layer.checker,
                        shards: 1,
                        proof: modules.map(|((says, proof), _)| (&says[..], &proof[..])),
                    };
                    fold::whole_run(&of.pair, &known, &boundary, &self.parts(last, 0, n, below)?, &modules, work)
                }
                (Of::One(of), None) if last == 0 => of.system.record(&[], &boundary, None),
                (Of::One(of), Some(Below::Shards(all))) if last == 0 => of.system.record(&[], &boundary, Some(all)),
                (Of::One(of), below) if last > 0 => fold::whole(&of.system, &boundary, &self.parts(last, 0, n, below)?, work),
                _ => Err("proofs of another layer".into()),
            }
        });
        out.map(|()| tape)
    }

    /// `whole` with the proofs of a run. `says`: what its proof is to say, but for the list of its modules, which is made here.
    fn prove(&self, program: &Program, run: impl Borrow<Run>, says: &[u8], mut rng: impl CryptoRng) -> Result<Tape, Error> {
        let boundary = self.outline().boundary(&run.borrow().shown);
        match &self.of {
            Of::One(of) => {
                let shards = of.prove(program, run.borrow(), &mut rng);
                // All of its rows, which nothing needs from here on
                drop(run);
                if self.layers.is_empty() {
                    return self.whole(says, None, Some(Below::Shards(&shards)), None);
                }
                self.fold(&shards, &of.system.in_common(&[], &boundary, &shards)?, says, None, rng)
            }
            Of::Apart(of, _) => {
                let proved = of.prove(program, run.borrow(), &mut rng)?;
                drop(run);
                self.fold_apart(&proved, &boundary, says, rng)
            }
        }
    }
    /// The proofs of a run whose modules have one of their own.
    fn fold_apart(&self, of: &stated::Proved, boundary: &Boundary, says: &[u8], mut rng: impl CryptoRng) -> Result<Tape, Error> {
        let (Of::Apart(apart, layer), stated::Proved { pair, roots, proofs }) = (&self.of, of) else {
            return Err("a run whose modules are in its shards".into());
        };
        let common = pair.in_common(boundary, proofs)?;
        let halves = roots.iter().flat_map(|root| root.as_chunks::<16>().0);
        let halves = halves.map(|half| B128::new(u128::from_le_bytes(*half)));
        let own: Vec<_> = common[..pair.modules.n_in_common()].iter().copied().chain(halves).collect();
        let tape = part_of_modules(apart, &own, Some(&proofs[self.n_shards()..][..1]))?;
        let modules = layer.prove(&tape, &mut rng)?;
        let places = apart.outline.modules.iter().zip(roots).skip(1);
        let list = list_of(self.what.beside(), places.map(|(rows, root)| (*rows, *root))).known_by();
        self.fold(proofs, &common, &[says, &list].concat(), Some((&modules, roots)), rng)
    }
    /// `proofs`: those of the shards first, and the work, if there is any, last.
    fn fold(&self, proofs: &[Vec<u8>], common: &[B128], says: &[u8], modules: Option<(&Proved, &[Root])>, mut rng: impl CryptoRng) -> Result<Tape, Error> {
        let mut parts: Vec<Proved> = vec![];
        for (i, layer) in self.layers.iter().enumerate() {
            let below = match i {
                0 => Below::Shards(proofs),
                _ => Below::Parts(&parts),
            };
            let mut own = vec![];
            for at in 0..self.n_shards() / layer.shards {
                own.push(layer.prove(&self.part(i, common, at, Some(below))?, &mut rng)?);
            }
            parts = own;
        }
        let (_, work) = self.system().parts_of(proofs)?;
        self.whole(says, modules, Some(Below::Parts(&parts)), Some(work))
    }
}
/// The check of the one proof of a run's modules, which comes after all shards.
fn part_of_modules(of: &Apart, common: &[B128], proof: Option<&[Vec<u8>]>) -> Result<Tape, Error> {
    let (out, tape) = record(|| fold::part(&of.pair.modules, common, of.shards, 1, proof));
    out.map(|()| tape)
}
/// The roots of a run's modules by their places: that of the system, which is part of the circuit, and those whose list has this digest.
fn roots_of(beside: Beside, of: &Apart, list: &[u8], roots: Option<&[Root]>) -> Result<Vec<[Num; 2]>, Error> {
    if roots.is_some_and(|roots| roots.len() != of.modules.len() + 1 || roots[0] != of.own) {
        return Err("another number of modules than there are places, or another system".into());
    }
    let mut all = vec![system::root_of(Some(&of.own), Num::from)];
    all.extend((1..=of.modules.len()).map(|n| system::root_of(roots.map(|roots| &roots[n][..]), Num::said)));
    let digest = listed::record(of.modules.iter().map(|rows| form(beside, *rows)), &all[1..]);
    // It is said in words, like all else that a proof says
    for (half, cell) in list.as_chunks::<16>().0.iter().zip(&digest) {
        for (word, half) in half.as_chunks::<8>().0.iter().zip(cell.halves()) {
            Num::public(B128::new(u64::from_le_bytes(*word).into())).equals(&half);
        }
    }
    Ok(all)
}

/// The proofs that a circuit takes some of.
#[derive(Clone, Copy)]
enum Below<'a> {
    Shards(&'a [Vec<u8>]),
    Parts(&'a [Proved]),
}

impl SetUp {
    /// `size`: its number in [`What::sizes`].
    pub fn new(what: What, size: usize) -> Result<Self, Error> {
        let this = Self::unlisted(what, size, &mut Layers::new())?;
        if pin(what, this.size) != Some(&this.pin()) {
            return Err("folded.pins is of another source: nobody would take these proofs".into());
        }
        Ok(this)
    }
    fn unlisted(what: What, size: usize, layers: &mut Layers) -> Result<Self, Error> {
        let of = *what.sizes().get(size).ok_or("a size that there isn't")?;
        let shards = Shards::new(what, of, layers)?;
        let last = Fold::new(&shards.whole(&vec![0; what.len()], None, None, None)?, LAST, true);
        Ok(Self {
            size: size as u8,
            shards,
            last,
        })
    }
    fn pin(&self) -> Pin {
        Pin {
            root: self.last.root(),
            form: self.last.program.form(),
        }
    }
    /// The sizes of the circuit's tables.
    pub fn form(&self) -> Form {
        self.last.program.form()
    }
    /// `program`: as whoever proves has it, with its lines if it is a hidden one. `run`: with a size that [`What::size_for`] says is this one. `says`: the bytes that it shows. A run that is given away takes no memory while its proofs are folded.
    pub fn prove(
        &self,
        program: &Program,
        run: impl Borrow<Run>,
        says: &[u8],
        rng: impl CryptoRng,
    ) -> Result<Folded, Error> {
        if matches!(self.shards.what, What::Process | What::Slice) {
            return Err("a run whose modules have to be on a list".into());
        }
        if says.len() != self.shards.what.len() {
            return Err("another number of bytes".into());
        }
        self.prove_by(program, run, says, rng)
    }
    /// The same of a [`What::Process`]: that there is a run with this name which has just these modules. `program`: of [`process`], as is the run. The proof says the [`list`] of its modules.
    pub fn prove_process(&self, program: &Program, run: impl Borrow<Run>, name: &[u8; 32], rng: impl CryptoRng) -> Result<Folded, Error> {
        if self.shards.what != What::Process {
            return Err("a proof that has no list".into());
        }
        if !run.borrow().claims.is_empty() {
            return Err("a run that takes other proofs has one only with them folded into it".into());
        }
        self.prove_by(program, run, name, rng)
    }
    /// The same of a [`What::Slice`]: `shows` is what the run showed (`slices::shown`). The proof says `[shows, slice_list]`.
    pub fn prove_slice(&self, program: &Program, run: impl Borrow<Run>, shows: &[u8; SHOWS], rng: impl CryptoRng) -> Result<Folded, Error> {
        if self.shards.what != What::Slice {
            return Err("a proof that is not a slice".into());
        }
        if !run.borrow().claims.is_empty() {
            return Err("a slice that takes other proofs has one only with them folded into it".into());
        }
        self.prove_by(program, run, shows, rng)
    }
    fn prove_by(&self, program: &Program, run: impl Borrow<Run>, says: &[u8], mut rng: impl CryptoRng) -> Result<Folded, Error> {
        let tape = self.shards.prove(program, run, says, &mut rng)?;
        Ok(Folded {
            size: self.size,
            proof: self.last.prove(&tape, rng)?,
        })
    }
}

/// Whether this is a proof, by one of the circuits of this source, that `what` holds of `says`.
pub fn verify(what: What, says: &[u8], of: &Folded) -> Result<(), Error> {
    if says.len() != what.len() {
        return Err("another number of bytes".into());
    }
    let pin = pin(what, of.size).ok_or("a size of which this checker has no circuit in its list")?;
    let words = says.as_chunks::<8>().0.iter();
    let says: Vec<B128> = words
        .map(|w| B128::new(u64::from_le_bytes(*w) as u128))
        .collect();
    let checker = Checker::new(pin.form.clone(), pin.root, LAST, true);
    let held = checker.verify(&says, &of.proof);
    held.map_err(|e| format!("not proved by the circuit that this checker has in its list: {e}").into())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::asked;

    /// A shard commits to a power of two, with each table at a place of its own size and the pad behind them. So a list of sizes that has a little too much for a class takes twice the room, although the words by
    /// themselves would fit. The proof of the modules has as many rows as the largest of them has pinned.
    #[test]
    fn shards_and_modules_commit_to_what_their_sizes_say() {
        let mut wrong = vec![];
        for (i, size) in PROCESSES.iter().enumerate() {
            let of = Apart::new(size.class, size.shards, size.modules, INNER).unwrap();
            let words = [&of.pair.shards, &of.pair.modules].map(|of| of.committed_words().ilog2() as usize);
            println!("{size:?}: {words:?}, {}", of.pair.shards.soundness);
            if words != [size.class, [22, 24, 26, 26][i / LONG.len()]] {
                wrong.push(size);
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// A prover makes the circuits of one size by itself, and the list of pins is made with layers kept from size to size. Both have to come to the same, also
    /// for the sizes of the later sets of places, which large programs take. Needs the artifacts that the pins were made with.
    #[test]
    fn every_set_of_places_is_set_up_as_pinned() {
        let wrong: Vec<_> = (0..SETS.len())
            .map(|set| set * LONG.len() + 7)
            .filter_map(|size| SetUp::new(What::Slice, size).err().map(|why| (size, why.to_string())))
            .collect();
        assert!(wrong.is_empty(), "{wrong:?}");
    }

    /// The circuits of a run's shards and of its modules are made without a run.
    #[test]
    fn a_size_is_set_up_without_a_run() {
        let start = std::time::Instant::now();
        let with = SetUp::unlisted(What::Process, 0, &mut Layers::new()).unwrap();
        println!("{:?} {:?}", start.elapsed(), with.last.checker().form.tables);
    }

    /// What the tests of small tables show (`tests/known.rs`), with the machine and its real sizes: parts of two runs of the same modules, which each hold with the rest of their own.
    #[test]
    fn a_run_is_folded_with_its_own_modules_alone() {
        let with = SetUp::unlisted(What::Process, 0, &mut Layers::new()).unwrap();
        let shards = &with.shards;
        let Of::Apart(apart, _) = &shards.of else { panic!("modules in the shards") };
        let run = |later: u8| {
            let (mut of, module) = asked::system_case("spawn-program");
            of.time_ms += i64::from(later);
            let others = stated::modules(&of);
            let others: Vec<&[u8]> = others.iter().map(|m| &m[..]).collect();
            let program = process(&modules(&module, &others)).unwrap();
            let (run, name) = stated::run_process(&program, &module, of, 1 << 24).unwrap();
            (program, run, name)
        };
        let [(program, a, name), (_, b, other)] = [1, 2].map(run);
        assert_ne!(name, other);
        let refused = |what: &str, of: &stated::Proved, run: &Run, says: &[u8; 32]| {
            let tape = shards.fold_apart(of, &shards.outline().boundary(&run.shown), says, rand::rng());
            assert!(tape.map_or(true, |tape| tape.wrong().is_some()), "{what}");
        };
        let mut one = apart.prove(&program, &a, rand::rng()).unwrap();
        let two = apart.prove(&program, &b, rand::rng()).unwrap();
        for (of, run, says) in [(&one, &a, &name), (&two, &b, &other)] {
            let tape = shards.fold_apart(of, &shards.outline().boundary(&run.shown), says, rand::rng()).unwrap();
            assert_eq!(tape.wrong(), None);
        }
        refused("another name", &one, &a, &other);
        refused("another run", &one, &b, &other);
        // Two shards, and the modules
        assert_eq!(one.proofs.len(), 3);
        for at in 0..3 {
            let own = one.proofs[at].clone();
            one.proofs[at] = two.proofs[at].clone();
            refused(&format!("proof {at} of another run"), &one, &a, &name);
            one.proofs[at] = [&two.proofs[at][..32], &own[32..]].concat();
            refused(&format!("commitment {at} of another run"), &one, &a, &name);
            one.proofs[at] = [&own[..32], &two.proofs[at][32..]].concat();
            refused(&format!("all but commitment {at} of another run"), &one, &a, &name);
            one.proofs[at] = own;
        }
        one.proofs.swap(0, 2);
        refused("the modules in a shard's place", &one, &a, &name);
        one.proofs.swap(0, 2);
        // The list is made from the roots that are given, so whoever checks would see it. But there is no proof of them either
        for (i, j) in [(1, 2), (2, 3)] {
            one.roots.swap(i, j);
            refused("modules in each other's places", &one, &a, &name);
            one.roots.swap(i, j);
        }

        // The roots of another run with this set of places, and none for a module that the run has started
        let (_, module) = asked::system_case("drive-mv-dir");
        let theirs = apart.roots(&process(&modules(&module, &[])).unwrap()).unwrap();
        let own = std::mem::replace(&mut one.roots, theirs);
        refused("the roots of another run", &one, &a, &name);
        one.roots = own.clone();
        one.roots[2] = own[4];
        refused("a module that isn't there", &one, &a, &name);
        one.roots = own;

        // Proofs that hold by themselves, of modules of which other lines are read
        let read = a.lines_read();
        let unread = read.iter().map(|line| line + 1).find(|line| read.binary_search(line).is_err()).unwrap();
        for (what, read) in [("a line less", read[1..].to_vec()), ("a line more", [&read[..], &[unread]].concat())] {
            refused(what, &apart.prove_reading(&program, &a, &read, rand::rng()).unwrap(), &a, &name);
        }
    }
}
