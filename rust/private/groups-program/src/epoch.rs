//! The life of a drawn group (§6.5 and §6.6). Its shares belong to an epoch. Another epoch begins when seats are given to others, and each day for a group that stays. Then the holders deal their shares anew, and the old ones say nothing together
//! with the new ones. **There is no entry that gives a seat to somebody without that.**
//!
//! What a group settles it settles by `k` seats that say the same, since then one of them is honest. A seat may change its word until then.
use crate::cbor::Val;
use crate::drawn::{seat_bytes, seats, Group, Phase, Seat, LONGEST_MS};
use crate::entry::Heard;
use crate::fold::{content, Fold, DAY, KEPT_MS};
use crate::rules::{agreed, may_replace, Ballot, Hash};
use crate::state::{at, hash, within, Path, Step};
use crate::{Id, No, AGAIN, ATTEMPT, AUTHOR, CONTENT, FEW, KEPT, MALFORMED, NOBODY, OVER, REDOS, REPLACED, RUNNING, TIME};
use chronolog_draw::{key_of, next_seat, Key, Stand};

fn epoch_row(table: &'static str, id: &Id, epoch: u32) -> Path {
    within(table, id, &epoch.to_be_bytes())
}
fn renewed(id: &Id, epoch: u32, seat: u8) -> Path {
    let mut path = epoch_row("renewed", id, epoch);
    path.push(Step::Bytes(vec![seat]));
    path
}
fn place_of(all: &[Seat], who: &Id) -> Result<usize, No> {
    all.iter().position(|s| s.name == *who).ok_or(AUTHOR)
}

impl Fold<'_> {
    pub(crate) fn word(&mut self, id: &Id, epoch: u32, heard: &Heard, what: &Id) -> Result<(), No> {
        let mut g = self.group(id)?;
        // Whoever gets the new shares says whether they came, and all else is for those who hold some
        let (phase, now, table) = if matches!(heard, Heard::Took(_)) { (Phase::Renewing, g.epoch + 1, "took") } else { (Phase::Running, g.epoch, "word") };
        if g.phase == Phase::Done {
            return Err(OVER);
        }
        if g.phase != phase || epoch != now {
            return Err(ATTEMPT);
        }
        let sits = self.sits(id, epoch);
        let seat = place_of(&sits, &self.who)?;
        if self.now > self.until(&g) {
            return Err(TIME);
        }
        self.may_be(id, &g, heard)?;
        let row = epoch_row(table, id, epoch);
        let mut all: Vec<Option<Id>> = self.rows.get(&row).map_or(vec![None; sits.len()], |row| row.array().expect("words").into_iter().map(|word| word.maybe().and_then(Val::id)).collect());
        all[seat] = Some(*what);
        let ballots: Vec<Ballot> = all.iter().map(|word| Ballot { there: word.is_some(), what: word.as_ref().map_or(Hash { high: 0, low: 0 }, hash) }).collect();
        self.rows.set(row, Val::Array(all.iter().map(|word| word.as_ref().into()).collect()));
        if agreed(&ballots, &hash(what), g.k() as usize) {
            match heard {
                Heard::Done(outputs) => {
                    self.rows.set(at("outputs", id), Val::Array(outputs.iter().map(|one| one.as_ref().into()).collect()));
                    (g.phase, g.began) = (Phase::Done, self.now);
                }
                Heard::Out { named, seats } => self.replace(id, &mut g, &sits, *named, seats)?,
                Heard::Took(from) => {
                    // What they hold now they got from these. All before that is over
                    self.rows.set(at("basis", id), Val::Array(from.iter().map(|seat| u64::from(*seat).into()).collect()));
                    self.rows.drop_row(epoch_row("sits", id, g.epoch));
                    self.rows.drop_row(epoch_row("word", id, g.epoch));
                    self.rows.drop_row(epoch_row("took", id, g.epoch));
                    if let Some(before) = g.epoch.checked_sub(1) {
                        self.rows.cut(epoch_row("renewed", id, before));
                    }
                    (g.epoch, g.phase, g.began) = (epoch, Phase::Running, self.now);
                }
            }
            self.keep_group(id, &g);
        }
        Ok(())
    }
    /// Whether that can be said of this group at all.
    fn may_be(&self, id: &Id, g: &Group, heard: &Heard) -> Result<(), No> {
        let (n, compute) = (g.n as usize, 2 * g.c as usize + 1);
        match heard {
            Heard::Done(outputs) => {
                // What a group that stays comes to is for its task, and no end of it
                if g.until > 0 { return Err(KEPT) }
                if outputs.len() != n { return Err(MALFORMED) }
                if outputs.iter().flatten().count() < compute { return Err(FEW) }
            }
            Heard::Out { seats, .. } => {
                if seats.iter().any(|seat| usize::from(*seat) >= n) { return Err(MALFORMED) }
                if !may_replace(g.replaced, seats.len() as u32, g.n) { return Err(REPLACED) }
                // So many have to be left to deal the shares anew
                if n - seats.len() < compute { return Err(FEW) }
                if g.until == 0 && g.tries >= g.redos { return Err(REDOS) }
            }
            Heard::Took(from) => {
                // With fewer a wrong share could go unseen (`Renewal::new` of the crate `shares`)
                if from.len() < compute { return Err(FEW) }
                if from.iter().any(|seat| !self.rows.has(&renewed(id, g.epoch, *seat))) { return Err(FEW) }
            }
        }
        Ok(())
    }
    /// Their seats go to the next of the draw, and everybody who holds a share deals it anew. What the others held is worth nothing after that.
    fn replace(&mut self, id: &Id, g: &mut Group, sits: &[Seat], named: bool, out: &[u8]) -> Result<(), No> {
        let after = seats(&self.rows.get(&at("queue", id)).and_then(Val::bytes).expect("who comes after them"));
        let stand = |place: usize, s: &Seat| Stand { place: Key { high: 0, low: place as u128 }, name: key_of(s.name), provider: key_of(s.provider) };
        let pool: Vec<Stand> = after.iter().enumerate().map(|(i, s)| stand(i, s)).collect();
        g.gone.extend(out.iter().map(|seat| sits[usize::from(*seat)].name));
        // One who shows up twice in what they say cheated. Of a pair one is honest, and nobody knows which
        if let (true, [seat]) = (named, out) {
            self.bar(&sits[usize::from(*seat)].name);
        }
        let mut never: Vec<Key> = g.gone.iter().map(|name| key_of(*name)).collect();
        let mut stay: Vec<Stand> = sits.iter().enumerate().filter(|(i, _)| !out.contains(&(*i as u8))).map(|(i, s)| stand(i, s)).collect();
        let mut next = sits.to_vec();
        for seat in out {
            let new = loop {
                let i = next_seat(&pool, &stay, &never, g.k() as usize).ok_or(NOBODY)?;
                if self.stands(&after[i].name) { break i }
                never.push(pool[i].name);
            };
            stay.push(pool[new]);
            next[usize::from(*seat)] = after[new];
            self.keep_key(id, usize::from(*seat), &after[new].name);
        }
        g.replaced += out.len() as u32;
        g.tries += 1;
        self.renewing(id, g, &next);
        Ok(())
    }
    fn renewing(&mut self, id: &Id, g: &mut Group, next: &[Seat]) {
        self.rows.set(epoch_row("sits", id, g.epoch + 1), seat_bytes(next));
        (g.phase, g.began) = (Phase::Renewing, self.now);
    }

    /// A holder's dealing of its own share to the seats of the next epoch. In a group that stays the first one of them begins it, a day after the last.
    pub(crate) fn renew(&mut self, id: &Id, epoch: u32, file: &Id) -> Result<(), No> {
        let mut g = self.group(id)?;
        if epoch != g.epoch {
            return Err(ATTEMPT);
        }
        let begins = match g.phase {
            Phase::Renewing => false,
            Phase::Running if g.until > 0 => true,
            Phase::Running => return Err(KEPT),
            Phase::Waiting | Phase::Dealing => return Err(RUNNING),
            Phase::Done => return Err(OVER),
        };
        if self.now > self.until(&g) || begins && self.now < g.began + DAY {
            return Err(TIME);
        }
        let sits = self.sits(id, epoch);
        let seat = place_of(&sits, &self.who)?;
        if begins {
            self.renewing(id, &mut g, &sits);
            self.keep_group(id, &g);
        }
        // Whose seat went to another doesn't deal
        if self.sits(id, epoch + 1)[seat].name != self.who {
            return Err(AUTHOR);
        }
        let row = renewed(id, epoch, seat as u8);
        if self.rows.has(&row) {
            return Err(AGAIN);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        self.rows.set(row, content(file));
        Ok(())
    }

    /// For a standing task: the group stays, and holds what it has between the runs. It can be made longer and never shorter, and a year after the ask it ends.
    pub(crate) fn keep_until(&mut self, id: &Id, until: u64) -> Result<(), No> {
        let mut g = self.group(id)?;
        if g.asker != self.who {
            return Err(AUTHOR);
        }
        if g.phase == Phase::Done {
            return Err(OVER);
        }
        if !g.steady {
            return Err(KEPT);
        }
        if self.now > self.until(&g) || until <= self.now || until <= g.until || until > g.asked + LONGEST_MS {
            return Err(TIME);
        }
        g.until = until;
        self.keep_group(id, &g);
        Ok(())
    }

    pub(crate) fn give_drawn(&mut self, id: &Id) -> Result<(), No> {
        let g = self.group(id)?;
        if g.phase != Phase::Done {
            return Err(RUNNING);
        }
        let seat = place_of(&self.sits(id, g.epoch), &self.who)?;
        let outputs = self.rows.get(&at("outputs", id)).and_then(Val::array).expect("what came out");
        // It had nothing to give when the others agreed
        let output = outputs[seat].clone().maybe().and_then(Val::id).ok_or(CONTENT)?;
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
    pub(crate) fn clear_drawn(&mut self, id: &Id) -> Result<(), No> {
        let g = self.group(id)?;
        if g.asker != self.who && self.now <= self.until(&g) + KEPT_MS {
            return Err(AUTHOR);
        }
        for table in ["request", "sits", "sealing", "queue", "shared", "renewed", "word", "took", "basis", "outputs", "given"] {
            self.rows.cut(at(table, id));
        }
        self.rows.drop_row(at("group", id));
        self.forget(&g.asker);
        Ok(())
    }
}
