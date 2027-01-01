//! The proof of a contribution (docs/HOMOMORPHIC.md §9.1): what lies in content under its `proof`, and what it shows.

use crate::{Hash, Host, Stop};
use chronolog_he::codec::{map, Fields, Record, Val};
use chronolog_he::HeError;
use chronolog_run_statement::{outcome, End, Field, OpenRun, PROCESS_RULES};

/// `{v, run: bstr, proof: bstr}`: the run with the fields that it opens, as `showWasiProcessRun` writes it, and the `wasm-native` proof of it. Open have to be
/// `program`, `rules`, `place`, `outcome` and `stdout`. **`input` stays closed: it has the plaintext and the coins.**
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SealProof {
    pub run: Vec<u8>,
    pub proof: Vec<u8>,
}
impl Record for SealProof {
    fn to_val(&self) -> Val<'_> {
        map(vec![("v", 1u8.into()), ("run", self.run.as_slice().into()), ("proof", self.proof.as_slice().into())])
    }
    fn from_val(v: Val<'_>) -> Result<Self, HeError> {
        let mut f = Fields::of(v)?;
        f.version()?;
        let all = SealProof { run: f.take("run")?.bytes()?.into_owned(), proof: f.take("proof")?.bytes()?.into_owned() };
        f.done()?;
        Ok(all)
    }
}

/// The module of `he-seal`, and its root in the store: the `program` of its runs.
pub struct Seal<'a> {
    pub module: &'a [u8],
    pub root: Hash,
}

/// Whether these bytes prove that `he-seal` said `statement`.
///
/// The run is for no place in particular: who made the contribution, and for what, stands in the statement (§9.2).
pub fn proves(host: &impl Host, seal: &Seal, bytes: &[u8], statement: &[u8; 128]) -> Result<bool, Stop> {
    let Ok(SealProof { run, proof }) = SealProof::decode(bytes) else { return Ok(false) };
    let sha = |parts: &[&[u8]]| host.sha256(&parts.concat());
    let Some(run) = OpenRun::read(sha, &run) else { return Ok(false) };
    let has = |field, bytes: &[u8]| run.field(field) == Some(bytes);
    // The cheap part first. A check of a proof costs as much as all else that is done with an input
    let said = has(Field::Program, &seal.root)
        && has(Field::Rules, PROCESS_RULES.as_bytes())
        && has(Field::Place, &[])
        && has(Field::Outcome, &outcome(End::Exit, 0, 0))
        && has(Field::Stdout, statement);
    Ok(said && host.holds(&proof, &run.names.run, seal.module)?)
}
