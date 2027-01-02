//! The life of a run among three named seats, from their offers to what they give out (§5.5). The three are the same in every try: who else may read is another request.
use crate::cbor::Val;
use crate::entry::Said;
use crate::fold::{content, Fold, ALL, KEPT_MS, MOST_SEATS, SEATS};
use crate::rules::{self, Outcome};
use crate::state::{at, sayings_to_val, within, word, words};
use crate::{Id, No, AGAIN, ATTEMPT, AUTHOR, CONTENT, DEALT, FULL, MALFORMED, OVER, REDOS, RUNNING, TIME, UNKNOWN};

impl Fold<'_> {
    pub(crate) fn serve(&mut self, key: &[u8], provider: Option<&Id>) -> Result<(), No> {
        let row = at("seat", &self.who);
        if !self.rows.has(&row) && self.add("count", SEATS, true) > MOST_SEATS {
            return Err(FULL);
        }
        self.rows.set(row, Val::Array(vec![key.into(), provider.into()]));
        Ok(())
    }
    /// What was asked of it before goes on, with the key that it had then. It isn't drawn any more either.
    pub(crate) fn leave(&mut self) -> Result<(), No> {
        let who = self.who;
        let (named, drawn) = (self.rows.has(&at("seat", &who)), self.stands(&who));
        if named {
            self.rows.drop_row(at("seat", &who));
            self.add("count", SEATS, false);
        }
        self.lay_down(&who);
        if named || drawn { Ok(()) } else { Err(UNKNOWN) }
    }

    pub(crate) fn say(&mut self, id: &Id, attempt: u32, said: Said) -> Result<(), No> {
        let mut run = self.run(id)?;
        let seat = run.seat_of(&self.who).ok_or(AUTHOR)?;
        if attempt != run.attempt {
            return Err(ATTEMPT);
        }
        if matches!(said, Said::Done(_)) {
            if run.dealt.is_none() {
                return Err(DEALT);
            }
            if self.now > self.last(&run) {
                return Err(TIME);
            }
        }
        let mut all = self.sayings(id, attempt);
        let Some(now) = rules::say(&words(id, &run, &all), seat as u8, word(id, &run, &said)) else {
            return Err(if all[seat].is_some() { AGAIN } else if said == Said::Gone(seat as u8) { MALFORMED } else { OVER });
        };
        // It was done by this word, so these are the hashes that two agree on
        if let (Outcome::Done(_), Said::Done(outputs)) = (rules::outcome(&now), &said) {
            run.outputs = Some(*outputs);
            self.keep(id, &run);
        }
        all[seat] = Some(said);
        self.rows.set(within("words", id, &[attempt as u8]), sayings_to_val(&all, rules::missed(&now)));
        Ok(())
    }

    pub(crate) fn again(&mut self, id: &Id, attempt: u32) -> Result<(), No> {
        let mut run = self.run(id)?;
        if run.asker != self.who && !run.owners.contains(&self.who) && run.seat_of(&self.who).is_none() {
            return Err(AUTHOR);
        }
        if attempt != run.attempt {
            return Err(ATTEMPT);
        }
        let now = words(id, &run, &self.sayings(id, attempt));
        let Some(next) = rules::again(&now, attempt, run.redos, self.now > self.last(&run)) else {
            return Err(if run.outputs.is_some() { OVER } else if attempt >= run.redos { REDOS } else { RUNNING });
        };
        run.attempt = next;
        run.began = self.now;
        // If all dealt ahead it goes on at once
        run.dealt = run.all_dealt().then_some(self.now);
        self.keep(id, &run);
        Ok(())
    }

    pub(crate) fn give(&mut self, id: &Id) -> Result<(), No> {
        let run = self.run(id)?;
        let seat = run.seat_of(&self.who).ok_or(AUTHOR)?;
        let output = run.outputs.ok_or(RUNNING)?[seat];
        let row = within("given", id, &[seat as u8]);
        if self.rows.has(&row) {
            return Err(AGAIN);
        }
        if !self.rows.declared(&output) {
            return Err(CONTENT);
        }
        self.rows.set(row, content(&output));
        Ok(())
    }

    pub(crate) fn clear(&mut self, id: &Id) -> Result<(), No> {
        let run = self.run(id)?;
        if run.asker != self.who && self.now <= self.last(&run) + KEPT_MS {
            return Err(AUTHOR);
        }
        for table in ["request", "dealt", "words", "given"] {
            self.rows.cut(at(table, id));
        }
        self.rows.drop_row(at("run", id));
        self.rows.drop_row(at("keys", id));
        self.forget(&run.asker);
        Ok(())
    }
    /// A request of theirs makes room.
    pub(crate) fn forget(&mut self, asker: &Id) {
        self.add("count", asker, false);
        self.add("count", &ALL, false);
    }
}
