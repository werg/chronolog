//! What is said of a hidden program as one proof that hides, whatever number of shards it takes (docs/WASM_NATIVE_FOLDING.md): that it has a run with some name, or that what it is known by belongs to a
//! module ([`What`]).
//!
//! Such a proof is of one of a few sizes, each with a circuit of its own. A proof only says something by the circuit that it is of, since anybody can make a circuit that accepts everything. So a checker
//! has a list of the circuits of this source, with the root and the form of each (`folded.pins`), and [`verify`] takes no root from anyone. A proof has the number of its size, and nothing else about its
//! circuit. `cargo run --release --example folded` makes the list from the source, and `tests/folded.rs` compares them.

use std::{
    borrow::Borrow,
    sync::{Arc, OnceLock},
};

use binius_verifier::config::B128;
use rand::CryptoRng;

use crate::{
    Error,
    batch::Batch,
    fold::{self, Checker, Fold, Form, Part},
    machine::{Program, Run, Runs},
    record::{Tape, record},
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
}
impl What {
    fn program(self) -> Program {
        match self {
            Self::Run => stated::hidden(),
            Self::Translation => stated::translation(),
        }
    }
    fn kind(self) -> Kind {
        match self {
            Self::Run => Kind::Hidden,
            Self::Translation => Kind::Translation,
        }
    }
    /// How many bytes it says.
    pub(crate) fn len(self) -> usize {
        match self {
            Self::Run => 64,
            Self::Translation => 32,
        }
    }
    /// From the smallest to the largest. A proof has the number of its size here.
    pub fn sizes(self) -> &'static [Size] {
        match self {
            Self::Run => &RUNS,
            Self::Translation => &TRANSLATIONS,
        }
    }
    /// The smallest size that has room for a run, as its number. None if the largest hasn't.
    pub fn size_for(self, run: &Run) -> Option<usize> {
        let rows: Vec<usize> = run.n_rows().iter().map(|(_, n)| *n).collect();
        self.sizes().iter().position(|size| {
            let tables = of_class(self.kind(), size.class, size.shards);
            let room = tables.iter().map(|log| log.map_or(0, |log| size.shards << log));
            rows.iter().zip(room).all(|(rows, room)| *rows <= room)
        })
    }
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
}
const fn size(class: usize, shards: usize) -> Size {
    Size { class, shards }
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
struct List {
    all: Vec<(What, Pin)>,
    batch: Option<Pin>,
}
fn list() -> &'static List {
    static LIST: OnceLock<List> = OnceLock::new();
    LIST.get_or_init(|| read(include_bytes!("../folded.pins")).unwrap_or_default())
}
fn read(mut rest: &[u8]) -> Option<List> {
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
    rest.is_empty().then_some(List { all, batch })
}
const KINDS: [What; 2] = [What::Run, What::Translation];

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
        let mut layers = (0, vec![]);
        for (i, size) in what.sizes().iter().enumerate() {
            if layers.0 != size.class {
                layers = (size.class, vec![]);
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
    fn new(what: What, Size { class, shards }: Size, known: &mut Vec<Arc<Layer>>) -> Result<Self, Error> {
        assert!(shards.is_power_of_two());
        let of = Class::new(what.program(), class, shards, INNER)?;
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
                let zeros = vec![B128::new(0); this.of.system.n_in_common()];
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

    /// The check of the whole: that of all shards, or of the last layer's proofs and the shards' work.
    fn whole(&self, says: &[u8], below: Option<Below>, work: Option<&[u8]>) -> Result<Tape, Error> {
        let (out, tape) = record(|| {
            let boundary = stated::showing(&self.what.program(), says);
            let system = &self.of.system;
            match (self.layers.last(), below) {
                (None, None) => system.record(&[], &boundary, None),
                (None, Some(Below::Shards(all))) => system.record(&[], &boundary, Some(all)),
                (None, Some(Below::Parts(_))) => Err("proofs of another layer".into()),
                (Some(last), below) => {
                    let n = self.of.shards / last.shards;
                    fold::whole(system, None, &boundary, &self.parts(self.layers.len(), 0, n, below)?, work)
                }
            }
        });
        out.map(|()| tape)
    }

    /// `whole` with the proofs of a run.
    fn prove(&self, program: &Program, run: impl Borrow<Run>, says: &[u8], mut rng: impl CryptoRng) -> Result<Tape, Error> {
        let boundary = self.what.program().boundary(&run.borrow().shown);
        let shards = self.of.prove(program, run.borrow(), &mut rng);
        // All of its rows, which nothing needs from here on
        drop(run);
        if self.layers.is_empty() {
            return self.whole(says, Some(Below::Shards(&shards)), None);
        }
        let common = self.of.system.in_common(&[], &boundary, &shards)?;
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
        let (_, work) = self.of.system.parts_of(&shards)?;
        self.whole(says, Some(Below::Parts(&proofs)), Some(work))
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
        let last = Fold::new(&shards.whole(&vec![0; what.len()], None, None)?, LAST, true);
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
        mut rng: impl CryptoRng,
    ) -> Result<Folded, Error> {
        if says.len() != self.shards.what.len() {
            return Err("another number of bytes".into());
        }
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
