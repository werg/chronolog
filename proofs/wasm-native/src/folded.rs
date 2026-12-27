//! What is said of a hidden program as one proof that hides, whatever number of shards it takes (docs/WASM_NATIVE_FOLDING.md): that it has a run with some name, that what it is known by belongs to a
//! module, or that a run with this name uses no modules but those of a list ([`What`]).
//!
//! Such a proof is of one of a few sizes, each with a circuit of its own. A proof only says something by the circuit that it is of, since anybody can make a circuit that accepts everything. So a checker
//! has a list of the circuits of this source, with the root and the form of each (`folded.pins`), and [`verify`] takes no root from anyone. A proof has the number of its size, and nothing else about its
//! circuit. `cargo run --release --example folded` makes the list from the source, and `tests/folded.rs` compares them.

use std::{
    borrow::Borrow,
    sync::{Arc, OnceLock},
};

use binius_verifier::config::B128;
use chronolog_wasi_proof_core::cas::blob_dag_hash;
use rand::CryptoRng;

use crate::{
    Error,
    batch::Batch,
    fold::{self, Checker, Fold, Form, Part},
    known::{Module, log_rows},
    listed::{self, Beside, Entry, List, Shown},
    machine::{Program, Run},
    modules::Outline,
    record::{Num, Tape, record},
    sizes::{Kind, of_class},
    stated::{self, Class},
    wide::Root,
};

/// What a folded proof is of.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum What {
    /// A run of a hidden program. It says the run's name, then the commitment that the program is known by.
    Run,
    /// The translation of a hidden program. It says the commitment.
    Translation,
    /// A run beside the system ([`process`]), which has whatever the reference has for one. It says the run's name, then the digest of the list that its modules are on ([`List::known_by`]). Which ones they are, and
    /// how many, only the prover knows.
    Process,
}
impl What {
    fn program(self, size: Size) -> Result<Program, Error> {
        Ok(match self {
            Self::Run => stated::hidden(),
            Self::Translation => stated::translation(),
            Self::Process => stated::in_places(&vec![None; size.modules.len()])?,
        })
    }
    fn kind(self) -> Kind {
        match self {
            Self::Run => Kind::Hidden,
            Self::Translation => Kind::Translation,
            Self::Process => Kind::Known,
        }
    }
    /// How many bytes it says.
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Run | Self::Process => 64,
            Self::Translation => 32,
        }
    }
    /// How many of them the run itself shows.
    fn shown(self) -> usize {
        match self {
            Self::Run => 64,
            Self::Translation | Self::Process => 32,
        }
    }
    /// From the smallest to the largest. A proof has the number of its size here.
    pub fn sizes(self) -> &'static [Size] {
        match self {
            Self::Run => &RUNS,
            Self::Translation => &TRANSLATIONS,
            Self::Process => &PROCESSES,
        }
    }
    /// The smallest size that has room for a run, as its number. None if the largest hasn't. `program`: whose run it is, which a [`What::Process`] needs places for.
    pub fn size_for(self, program: &Program, run: &Run) -> Option<usize> {
        let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
        let modules = match self {
            Self::Process => Outline::of(program).modules.split_off(1),
            _ => vec![],
        };
        self.sizes().iter().position(|size| {
            let tables = of_class(self.kind(), size.class, size.shards);
            let room = tables.iter().map(|log| log.map_or(0, |log| size.shards << log));
            rows.iter().zip(room).all(|(rows, room)| *rows <= room) && size.has_places(&modules)
        })
    }
}

/// A run's program, as a proof of a [`What::Process`] takes it: with the largest modules in the first places, and so many places that a size has. The run is made with it (`stated::run_process`).
pub fn process(module: &[u8], others: &[&[u8]]) -> Result<Program, Error> {
    let mut all = stated::in_order(module, others);
    all.insert(0, (module, false));
    // Tables grow with modules, but for a little that `size_for` sees
    all.sort_by_key(|(module, _)| std::cmp::Reverse(module.len()));
    let mut places: Vec<_> = all.into_iter().map(Some).collect();
    places.resize(places.len().next_power_of_two().max(LEAST_PLACES), None);
    stated::in_places(&places)
}
/// All that a list ([`List`]) has of a module, by its hash: a root for each size of tables in which it fits. `exceptions`: see [`stated::in_order`]; a library has entries for both.
pub fn entries(module: &[u8], exceptions: bool) -> Result<Vec<Entry>, Error> {
    let of = stated::alone(Beside::System, module, exceptions)?;
    let hash = blob_dag_hash(module);
    let fits = log_rows([of.lines.len(), of.cells.len(), of.spans.len()]);
    let sizes = TABLES.iter().filter(|size| fits.iter().zip(*size).all(|(own, room)| own <= room));
    let one = |size: &[usize; 2]| {
        let module = Module::within(&of.lines, &of.cells, &of.spans, *size)?;
        Ok(Entry::new(hash, Beside::System, &module, INNER))
    };
    sizes.map(one).collect()
}
/// What a place has where there is no module. Every list has them, since a proof doesn't say how many modules there are.
pub fn no_module() -> Result<Vec<Entry>, Error> {
    let one = |size: &[usize; 2]| Ok(Entry::new([0; 32], Beside::System, &Module::within(&[], &[], &[], *size)?, INNER));
    TABLES.iter().map(one).collect()
}

/// Rates of the code, as powers of a half: of the proofs that never leave the prover, of the folds between, and of the one that leaves it.
const INNER: usize = 2;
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
    /// Whether it has as many places as there are modules with tables of these sizes, and room in each.
    fn has_places(&self, modules: &[[usize; 2]]) -> bool {
        let fits = |(own, room): (&[usize; 2], &[usize; 2])| own.iter().zip(room).all(|(own, room)| own <= room);
        self.modules.len() == modules.len() && modules.iter().zip(self.modules).all(fits)
    }
}
const fn size(class: usize, shards: usize) -> Size {
    Size { class, shards, modules: &[] }
}
/// Tables for modules, as rows of lines and of cells: for 344,000 lines and 950 KB of data that isn't zero, which most programs of the sandbox stay under, and for 1,376,000 lines and 7.6 MB.
const SMALL: [usize; 2] = [13, 11];
const LARGE: [usize; 2] = [15, 14];
const TABLES: [[usize; 2]; 2] = [SMALL, LARGE];
/// A proof shows how many places there are. With at least two, it doesn't show that a run has a single module.
const LEAST_PLACES: usize = 2;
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

const TWO: &[[usize; 2]] = &[SMALL; 2];
const FOUR: &[[usize; 2]] = &[SMALL; 4];
/// With one that is as large as CPython.
const LARGE_TWO: &[[usize; 2]] = &[LARGE, SMALL];
const LARGE_FOUR: &[[usize; 2]] = &[LARGE, SMALL, SMALL, SMALL];
/// Those of the same places and class stand together, since they share their first circuits.
const PROCESSES: [Size; 26] = [
    beside(23, 1, TWO),
    beside(23, 2, TWO),
    beside(23, 4, TWO),
    beside(23, 8, TWO),
    beside(23, 16, TWO),
    beside(23, 32, TWO),
    beside(23, 64, TWO),
    beside(23, 1, FOUR),
    beside(23, 2, FOUR),
    beside(23, 4, FOUR),
    beside(23, 8, FOUR),
    beside(23, 16, FOUR),
    beside(23, 32, FOUR),
    beside(23, 64, FOUR),
    beside(24, 8, LARGE_TWO),
    beside(24, 16, LARGE_TWO),
    beside(24, 32, LARGE_TWO),
    beside(24, 64, LARGE_TWO),
    beside(24, 128, LARGE_TWO),
    beside(24, 256, LARGE_TWO),
    beside(24, 8, LARGE_FOUR),
    beside(24, 16, LARGE_FOUR),
    beside(24, 32, LARGE_FOUR),
    beside(24, 64, LARGE_FOUR),
    beside(24, 128, LARGE_FOUR),
    beside(24, 256, LARGE_FOUR),
];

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
/// The list: for each size of each kind its pin, first those of runs, and at the end that of batches (`batch`). Empty if it isn't one of these sizes.
#[derive(Default)]
struct Circuits {
    all: Vec<(What, Pin)>,
    batch: Option<Pin>,
}
fn list() -> &'static Circuits {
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
    rest.is_empty().then_some(Circuits { all, batch })
}
const KINDS: [What; 3] = [What::Run, What::Translation, What::Process];

pub(crate) fn pin(what: What, size: u8) -> Option<&'static Pin> {
    let mut own = list().all.iter().filter(|(of, _)| *of == what);
    own.nth(size.into()).map(|(_, pin)| pin)
}
pub(crate) fn all_pins() -> Result<Vec<(What, Pin)>, Error> {
    match &list().all[..] {
        [] => Err("folded.pins is of other sizes".into()),
        all => Ok(all.to_vec()),
    }
}
pub(crate) fn batch_pin() -> Option<&'static Pin> {
    list().batch.as_ref()
}
/// The list of circuits as this source has them. It takes some minutes.
pub fn make_pins() -> Result<Vec<u8>, Error> {
    let mut all = vec![];
    for what in KINDS {
        let mut layers = ((0, &[][..]), vec![]);
        for (i, size) in what.sizes().iter().enumerate() {
            if layers.0 != (size.class, size.modules) {
                layers = ((size.class, size.modules), vec![]);
            }
            all.push((what, SetUp::unlisted(what, i, &mut layers.1)?.pin()));
        }
    }
    let batch = Batch::of(&all)?.pin();
    let pins = all.iter().map(|(_, pin)| pin).chain([&batch]);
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
    of: Class,
    /// How the shards come together: the circuit that checks [`AT_ONCE`] of them, then the one that joins as many of its proofs, and so on, until a last one can check all that are left.
    layers: Vec<Arc<Layer>>,
}
struct Layer {
    fold: Fold,
    checker: Checker,
    /// The shards that one of its proofs is about.
    shards: usize,
}

impl Shards {
    /// `known`: the first layers of any number of shards of this class, since a part's check doesn't depend on how many there are in all. Those that it hasn't yet are added.
    fn new(what: What, size: Size, known: &mut Vec<Arc<Layer>>) -> Result<Self, Error> {
        let Size { class, shards, modules } = size;
        assert!(shards.is_power_of_two());
        let of = Class::new(what.program(size)?, class, shards, modules, INNER)?;
        let mut this = Self {
            what,
            of,
            layers: vec![],
        };
        let mut proofs = shards;
        while proofs > AT_ONCE {
            proofs /= AT_ONCE;
            let at = this.layers.len();
            if at == known.len() {
                let roots = if what == What::Process { 2 * this.of.system.n_roots() } else { 0 };
                let zeros = vec![B128::new(0); this.of.system.n_in_common() + roots];
                let fold = Fold::new(&this.part(at, &zeros, 0, None)?, MIDDLE, false);
                known.push(Arc::new(Layer {
                    checker: fold.checker(),
                    fold,
                    shards: shards / proofs,
                }));
            }
            this.layers.push(known[at].clone());
        }
        Ok(this)
    }

    /// The check in one circuit of a layer: of the `at`th few of the proofs of the layer below, which are given with all others.
    fn part(&self, layer: usize, common: &[B128], at: usize, below: Option<Below>) -> Result<Tape, Error> {
        let (out, tape) = record(|| match layer {
            0 => {
                let first = at * AT_ONCE;
                let own = match below {
                    None => None,
                    Some(Below::Shards(all)) => Some(&all[first..][..AT_ONCE]),
                    Some(Below::Parts(_)) => return Err("proofs of another layer".into()),
                };
                fold::part(&self.of.system, common, first, AT_ONCE, own)
            }
            _ => {
                let parts = self.parts(layer, at * AT_ONCE, AT_ONCE, below)?;
                fold::join(common, at * AT_ONCE * self.layers[layer - 1].shards, &parts)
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

    /// The check of the whole: that of all shards, or of the last layer's proofs and the shards' work. `shown`: the modules of the run, if it is one with a list.
    fn whole(&self, says: &[u8], shown: Option<&[Shown]>, below: Option<Below>, work: Option<&[u8]>) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let (run, list) = says.split_at(self.what.shown());
            let boundary = stated::showing(self.of.outline(), run);
            let system = &self.of.system;
            let known = match self.what {
                What::Process => Some(self.modules(list, shown)?),
                _ => None,
            };
            match (self.layers.last(), below) {
                (None, Some(Below::Parts(_))) => Err("proofs of another layer".into()),
                (None, below) => {
                    let all = match below {
                        Some(Below::Shards(all)) => Some(all),
                        _ => None,
                    };
                    system.record_by(&known.unwrap_or_else(|| system.known()), &[], &boundary, all)
                }
                (Some(last), below) => {
                    let n = self.of.shards / last.shards;
                    let parts = self.parts(self.layers.len(), 0, n, below)?;
                    fold::whole(system, known.as_deref(), &boundary, &parts, work)
                }
            }
        });
        out.map(|()| tape)
    }
    /// The roots of a run's modules by their places: that of the system, which is part of the circuit, and those which the list with this digest has for tables of the sizes here.
    fn modules(&self, list: &[u8], shown: Option<&[Shown]>) -> Result<Vec<[Num; 2]>, Error> {
        if shown.is_some_and(|shown| shown.len() != self.of.modules.len()) {
            return Err("another number of modules than there are places".into());
        }
        // It is said in words, like all else that a proof says
        let digest: [Num; 2] = std::array::from_fn(|i| {
            let half = list.as_chunks::<16>().0[i];
            let cell = Num::said(B128::new(u128::from_le_bytes(half)));
            for (word, half) in half.as_chunks::<8>().0.iter().zip(cell.halves()) {
                Num::public(B128::new(u64::from_le_bytes(*word).into())).equals(&half);
            }
            cell
        });
        let mut all = vec![self.of.system.known()[0]];
        for (i, form) in self.forms().enumerate() {
            all.push(listed::record(&digest, form, shown.map(|s| &s[i]))?.root);
        }
        Ok(all)
    }
    /// What the list's entries for the places have to be of.
    fn forms(&self) -> impl Iterator<Item = listed::Form> {
        let of = |log_rows: &[usize; 2]| listed::Form { beside: Beside::System, log_rows: *log_rows, log_inverse_rate: INNER };
        self.of.modules.iter().map(of)
    }

    /// `whole` with the proofs of a run.
    fn prove(&self, program: &Program, run: impl Borrow<Run>, says: &[u8], list: Option<&List>, mut rng: impl CryptoRng) -> Result<Tape, Error> {
        let boundary = self.of.outline().boundary(&run.borrow().shown);
        let stated::Proved { system, roots, shards } = self.of.prove(program, run.borrow(), &mut rng)?;
        // All of its rows, which nothing needs from here on
        drop(run);
        let shown = list.map(|list| {
            let places = self.forms().zip(&roots[1..]).map(|(form, root)| list.find(form, root).ok_or("a module that isn't on the list"));
            list.show(&places.collect::<Result<Vec<_>, _>>()?)
        });
        let shown = shown.transpose()?;
        let shown = shown.as_deref();
        if self.layers.is_empty() {
            return self.whole(says, shown, Some(Below::Shards(&shards)), None);
        }
        let mut common = system.in_common(&[], &boundary, &shards)?;
        if shown.is_some() {
            let halves = roots.iter().flat_map(|root| root.as_chunks::<16>().0);
            common.extend(halves.map(|half| B128::new(u128::from_le_bytes(*half))));
        }
        let mut proofs: Vec<Proved> = vec![];
        for (i, layer) in self.layers.iter().enumerate() {
            let below = match i {
                0 => Below::Shards(&shards),
                _ => Below::Parts(&proofs),
            };
            let mut own = vec![];
            for at in 0..self.of.shards / layer.shards {
                let tape = self.part(i, &common, at, Some(below))?;
                let numbers = tape.public.iter().map(|c| tape.values[*c as usize]);
                own.push((numbers.collect(), layer.fold.prove(&tape, &mut rng)?));
            }
            proofs = own;
        }
        let (_, work) = system.parts_of(&shards)?;
        self.whole(says, shown, Some(Below::Parts(&proofs)), Some(work))
    }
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
        let this = Self::unlisted(what, size, &mut vec![])?;
        if pin(what, this.size) != Some(&this.pin()) {
            return Err("folded.pins is of another source: nobody would take these proofs".into());
        }
        Ok(this)
    }
    fn unlisted(what: What, size: usize, layers: &mut Vec<Arc<Layer>>) -> Result<Self, Error> {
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
        if self.shards.what == What::Process {
            return Err("a run whose modules have to be on a list".into());
        }
        self.prove_by(program, run, says, None, rng)
    }
    /// The same of a [`What::Process`]: that there is a run with this name which uses no modules but those of the list. `program`: of [`process`], as is the run.
    pub fn prove_process(&self, program: &Program, run: impl Borrow<Run>, name: &[u8; 32], list: &List, rng: impl CryptoRng) -> Result<Folded, Error> {
        if self.shards.what != What::Process {
            return Err("a proof that has no list".into());
        }
        if !run.borrow().claims.is_empty() {
            return Err("a run that takes other proofs has one only with them folded into it".into());
        }
        self.prove_by(program, run, &[*name, list.known_by()].concat(), Some(list), rng)
    }
    fn prove_by(&self, program: &Program, run: impl Borrow<Run>, says: &[u8], list: Option<&List>, mut rng: impl CryptoRng) -> Result<Folded, Error> {
        if says.len() != self.shards.what.len() {
            return Err("another number of bytes".into());
        }
        let tape = self.shards.prove(program, run, says, list, &mut rng)?;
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
    use crate::modules::Modules;

    /// A shard with more than its class says would take twice the room, and one with less than half of it a circuit for nothing.
    #[test]
    fn shards_with_the_tables_of_modules_fill_their_class() {
        let mut wrong = vec![];
        for size in &PROCESSES {
            let outline = Modules::within(&What::Process.program(*size).unwrap(), size.modules).unwrap().0;
            let words = stated::committed(&outline, size.class, size.shards);
            println!("{size:?}: {words} of {} words", 1usize << size.class);
            if words > 1 << size.class || words <= 1 << (size.class - 1) {
                wrong.push(size);
            }
        }
        assert!(wrong.is_empty(), "{wrong:?}");
    }
}
