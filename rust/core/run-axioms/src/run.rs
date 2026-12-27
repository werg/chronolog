//! A run that is hidden, for a program that may read it (docs/HIDDEN_CODE.md): its name, its proof, and those of its fields that the run's owner opens to this program. In a hidden
//! proof of this program they stay hidden, the other proof is a part of it, and it says of the run what it is made for.
use crate::{json::Json, view};
use alloc::{string::String, vec::Vec};
use chronolog_run_statement::{args, journal, outcome, End, Field, OpenRun, PROCESS_RULES};
use chronolog_sealed_guest::state::{commit, Hash, Reader};
use sha2::{Digest, Sha256};

/// All that a run is given besides its input: another program, script, file, package or time makes another code of it.
const CODE: [Field; 7] = [Field::Program, Field::Rules, Field::Args, Field::Environment, Field::Grants, Field::Limits, Field::Reads];

pub fn sha256(parts: &[&[u8]]) -> Hash {
    let mut all = Sha256::new();
    parts.iter().for_each(|part| all.update(part));
    all.finalize().into()
}

pub struct SealedRun<'a> {
    run: OpenRun<'a>,
    /// The image by which it could take other proofs.
    by: Hash,
    receipt: &'a [u8],
}
impl<'a> SealedRun<'a> {
    /// The run as its owner hands it over, the image by which it could take others, and the receipt. None if a field isn't of this run, or if it went by other
    /// rules than those of today, or doesn't say by which. Whether there was such a run at all, `proven` says.
    pub fn read(r: &mut Reader<'a>) -> Option<Self> {
        let run = OpenRun::read(sha256, r.value()?)?;
        (run.field(Field::Rules)? == PROCESS_RULES.as_bytes()).then_some(())?;
        Some(SealedRun { run, by: r.hash()?, receipt: r.value()? })
    }
    pub fn name(&self) -> Hash {
        self.run.names.run
    }
    /// Whether the run was proved, by the reference image or by that of a program that everybody knows.
    pub fn proven(&self, image: Option<&Hash>) -> bool {
        chronolog_sealed_guest::holds(self.receipt, &journal(&self.name(), &self.by), image)
    }
    pub fn field(&self, field: Field) -> Option<&'a [u8]> {
        self.run.field(field)
    }
    pub fn json(&self, field: Field) -> Option<Json> {
        view::view(field, self.field(field)?)
    }
    /// The program by its reference, as a log has it.
    pub fn program(&self) -> Option<String> {
        view::program_ref(self.field(Field::Program)?)
    }
    pub fn was_asked(&self, words: &[&[u8]]) -> bool {
        args(words.iter().copied()).is_some_and(|asked| self.field(Field::Args) == Some(&asked))
    }
    /// Whether it ended well. A run that didn't has no output.
    pub fn exited(&self) -> bool {
        self.field(Field::Outcome) == Some(&outcome(End::Exit, 0, 0))
    }
    /// What the log knows of the code. Two runs of one code on one input have the same output. So there is none of a run that took other proofs (`given`): its own proof
    /// shows that there are such proofs, and not that the program had one in its hands.
    pub fn code(&self, key: &Hash) -> Option<Hash> {
        if !self.alone() {
            return None;
        }
        let mut all = Vec::new();
        for field in CODE {
            let value = self.field(field)?;
            all.extend_from_slice(&(value.len() as u32).to_le_bytes());
            all.extend_from_slice(value);
        }
        Some(commit(key, &all))
    }
    /// Whether it shows that it took no other proofs. Of one that did, its own proof doesn't show that they were what the program had.
    pub fn alone(&self) -> bool {
        self.field(Field::Given) == Some(&[])
    }
}
