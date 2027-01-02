//! Dealings (§5.4). The file is content that this program doesn't see. It goes by what the entry says of it: the names of the three keys, each of which fixes its key. A seat compares them with the file before it uses it, and
//! refuses what differs. So whoever says another name than the file has gets no run.
use crate::cbor::Val;
use crate::entry::three;
use crate::fold::{content, Fold};
use crate::rules::{fresh, outcome, Hash, Outcome};
use crate::state::{hash, within, words};
use crate::{Id, No, AGAIN, ATTEMPT, AUTHOR, CONTENT, OVER, REUSED, TIME};

impl Fold<'_> {
    pub(crate) fn deal(&mut self, id: &Id, attempt: u32, names: &[Id; 3], file: &Id) -> Result<(), No> {
        let mut run = self.run(id)?;
        let owner = run.owners.iter().position(|owner| *owner == self.who).ok_or(AUTHOR)?;
        if attempt < run.attempt || attempt > run.redos {
            return Err(ATTEMPT);
        }
        if run.outputs.is_some() {
            return Err(OVER);
        }
        let row = |attempt: u32| within("dealt", id, &[attempt as u8, owner as u8]);
        if self.rows.has(&row(attempt)) {
            return Err(AGAIN);
        }
        // For a later try it is never late: an owner deals ahead to be away when it comes
        if attempt == run.attempt {
            if matches!(outcome(&words(id, &run, &self.sayings(id, run.attempt))), Outcome::Failed) {
                return Err(OVER);
            }
            if self.now > self.last(&run) {
                return Err(TIME);
            }
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        // With a key that served before, a seat that saw both dealings learns how the inputs differ
        let mut used: Vec<Hash> = Vec::new();
        for other in 0..=run.redos {
            if let Some(dealing) = self.rows.get(&row(other)) {
                let [_, names] = dealing.of().expect("a dealing");
                used.extend(three(names).expect("three names").iter().map(hash));
            }
        }
        let [a, b, c] = names;
        if !fresh(&used, &hash(a), &hash(b), &hash(c)) {
            return Err(REUSED);
        }
        self.rows.set(row(attempt), Val::Array(vec![content(file), Val::Array(names.iter().map(Val::from).collect())]));
        run.deals[attempt as usize] += 1;
        if attempt == run.attempt && run.all_dealt() {
            run.dealt = Some(self.now);
        }
        self.keep(id, &run);
        Ok(())
    }
}
