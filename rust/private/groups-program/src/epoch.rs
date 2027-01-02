//! The life of a drawn group (§6.5 and §6.6). A try that fails is followed by another one of the same epoch: who lied or went away is out, and who stood by with shares of their own steps in. Another epoch begins each day for a group that stays,
//! and as soon as it has no spare left. Then seats that are out go to others, the holders deal their shares anew, and the old ones say nothing together with the new ones. **There is no entry that gives a seat to somebody without that.**
//!
//! What a group settles it settles by `k` seats that say the same, since then one of them is honest. A seat may change its word until then.
use crate::cbor::Val;
use crate::drawn::{seat_bytes, seats, Group, Phase, Seat, LONGEST_MS};
use crate::entry::{Heard, Out};
use crate::fold::{content, Fold, DAY, KEPT_MS};
use crate::rules::{agreed, may_replace, Ballot, Hash};
use crate::state::{at, hash, within, Path, Step};
use crate::{Id, No, AGAIN, ATTEMPT, AUTHOR, CONTENT, FEW, KEPT, MALFORMED, OVER, RUNNING, TIME};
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
    /// The group while it computes, in this try, and the seat of whoever says so.
    fn trying(&self, id: &Id, attempt: u32) -> Result<(Group, usize), No> {
        let g = self.group(id)?;
        if g.over() {
            return Err(OVER);
        }
        if g.phase != Phase::Running || attempt != g.tries {
            return Err(ATTEMPT);
        }
        let seat = place_of(&self.sits(id, g.epoch), &self.who)?;
        if g.is_out(seat) {
            return Err(AUTHOR);
        }
        if self.now > self.until(&g) {
            return Err(TIME);
        }
        Ok((g, seat))
    }
    /// What each seat said of when it stopped. `Some(None)`: others did.
    fn halts(&self, id: &Id, g: &Group) -> Vec<Option<Option<u32>>> {
        let one = |said: Val| {
            let [rounds] = said.maybe()?.of().expect("rounds or nothing");
            Some(rounds.maybe().map(|rounds| rounds.uint().expect("rounds") as u32))
        };
        self.rows.get(&at("halts", id)).map_or(vec![None; g.n as usize], |row| row.array().expect("halts").into_iter().map(one).collect())
    }
    /// **A try that failed is first settled as such.** All who compute say when they stopped, so that all speak of the same rounds: those up to the first stop. Before all did nobody says more.
    pub(crate) fn halt(&mut self, id: &Id, attempt: u32, rounds: Option<u32>) -> Result<(), No> {
        let (g, seat) = self.trying(id, attempt)?;
        if !g.computing().contains(&seat) {
            return Err(AUTHOR);
        }
        let mut all = self.halts(id, &g);
        if all[seat].is_some() {
            return Err(AGAIN);
        }
        // Somebody has to be the one who stopped
        if rounds.is_none() && all.iter().all(Option::is_none) {
            return Err(RUNNING);
        }
        all[seat] = Some(rounds);
        let one = |said: &Option<Option<u32>>| said.as_ref().map_or(Val::Null, |rounds| Val::Array(vec![rounds.map(u64::from).into()]));
        self.rows.set(at("halts", id), Val::Array(all.iter().map(one).collect()));
        Ok(())
    }
    /// What a seat says of the try, once: who computed what it saw, and after all of them who stood by what the owner dealt it. The program doesn't read it.
    pub(crate) fn tell(&mut self, id: &Id, attempt: u32, file: &Id) -> Result<(), No> {
        let (g, seat) = self.trying(id, attempt)?;
        let computing = g.computing();
        let ready = if computing.contains(&seat) {
            let halts = self.halts(id, &g);
            computing.iter().all(|s| halts[*s].is_some())
        } else {
            computing.iter().all(|s| self.rows.has(&within("told", id, &[*s as u8])))
        };
        if !ready {
            return Err(RUNNING);
        }
        let row = within("told", id, &[seat as u8]);
        if self.rows.has(&row) {
            return Err(AGAIN);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        self.rows.set(row, content(file));
        Ok(())
    }

    pub(crate) fn word(&mut self, id: &Id, (epoch, attempt): (u32, u32), heard: &Heard, what: &Id) -> Result<(), No> {
        let mut g = self.group(id)?;
        // Whoever gets the new shares says whether they came, and all else is for those who hold some
        let (phase, now, table) = if matches!(heard, Heard::Took(_)) { (Phase::Renewing, g.epoch + 1, "took") } else { (Phase::Running, g.epoch, "word") };
        if g.over() {
            return Err(OVER);
        }
        if g.phase != phase || epoch != now || attempt != g.tries {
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
                Heard::Out { why, seats } => self.put_out(id, &mut g, &sits, *why, seats),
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
        let (n, compute) = (g.n as usize, g.seats_of_a_try());
        match heard {
            Heard::Done(outputs) => {
                // What a group that stays comes to is for its task, and no end of it
                if g.until > 0 { return Err(KEPT) }
                if outputs.len() != n { return Err(MALFORMED) }
                if outputs.iter().flatten().count() < compute { return Err(FEW) }
            }
            Heard::Out { seats, .. } => {
                if seats.iter().any(|seat| usize::from(*seat) >= n) { return Err(MALFORMED) }
                // Once for each seat, or one liar could be the reason for every new try
                if seats.iter().any(|seat| g.is_out(usize::from(*seat))) { return Err(AGAIN) }
            }
            Heard::Took(from) => {
                // With fewer a wrong share could go unseen (`Renewal::new` of the crate `shares`)
                if from.len() < compute { return Err(FEW) }
                if from.iter().any(|seat| !self.rows.has(&renewed(id, g.epoch, *seat))) { return Err(FEW) }
            }
        }
        Ok(())
    }
    /// They are out, and the next try begins with the same shares: **whoever stands by steps in, and nothing is dealt.** Somebody from the queue comes only with new shares, and for those `2c + 1` have to deal. As many compute.
    /// So where spares don't suffice any more nobody can come either, and a group that stays fills its seats as soon as the last spare computes.
    fn put_out(&mut self, id: &Id, g: &mut Group, sits: &[Seat], why: Out, out: &[u8]) {
        let mut said: Vec<Val> = vec![why.name().into()];
        said.extend(out.iter().map(|seat| Val::from(u64::from(*seat))));
        self.rows.set(within("found", id, &g.tries.to_be_bytes()), Val::Array(said));
        for seat in out {
            g.out |= 1 << seat;
            // Of a pair one is honest, and nobody knows which
            if why == Out::Cheat {
                let person = self.rows.get(&within("whose", id, &[*seat])).and_then(Val::id).expect("who isn't out is somebody");
                self.bar(&person);
            }
        }
        self.rows.drop_row(at("halts", id));
        self.rows.cut(at("told", id));
        self.rows.drop_row(epoch_row("word", id, g.epoch));
        g.tries += 1;
        g.began = self.now;
        let left = g.holders().len();
        if left < g.seats_of_a_try() || g.until == 0 && g.tries > g.redos {
            g.phase = Phase::Failed;
        } else if g.until > 0 && left == g.seats_of_a_try() {
            let next = self.filled_again(id, g, sits);
            if next != sits {
                self.renewing(id, g, &next);
            }
        }
    }
    /// The seats of the next epoch: those who are out make room for the next of the draw, as long as there is somebody and no more than a quarter of the group was replaced. What the others held is worth nothing after that.
    fn filled_again(&mut self, id: &Id, g: &mut Group, sits: &[Seat]) -> Vec<Seat> {
        let after = seats(&self.rows.get(&at("queue", id)).and_then(Val::bytes).expect("who comes after them"));
        let stand = |place: usize, s: &Seat| Stand { place: Key { high: 0, low: place as u128 }, name: key_of(s.name), provider: key_of(s.provider) };
        let pool: Vec<Stand> = after.iter().enumerate().map(|(i, s)| stand(i, s)).collect();
        let mut never: Vec<Key> = g.gone.iter().chain(sits.iter().map(|s| &s.name)).map(|name| key_of(*name)).collect();
        let mut stay: Vec<Stand> = g.holders().into_iter().map(|seat| stand(seat, &sits[seat])).collect();
        let mut next = sits.to_vec();
        let out = g.out;
        for seat in (0..sits.len()).filter(|seat| out >> seat & 1 == 1) {
            if !may_replace(g.replaced, 1, g.n) {
                break;
            }
            while let Some(i) = next_seat(&pool, &stay, &never, g.k() as usize) {
                never.push(pool[i].name);
                if self.keep_key(id, seat, &after[i].name) {
                    stay.push(pool[i]);
                    g.gone.push(sits[seat].name);
                    next[seat] = after[i];
                    g.out &= !(1 << seat);
                    g.replaced += 1;
                    break;
                }
            }
        }
        next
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
            Phase::Done | Phase::Failed => return Err(OVER),
        };
        if self.now > self.until(&g) || begins && self.now < g.began + DAY {
            return Err(TIME);
        }
        let sits = self.sits(id, epoch);
        let seat = place_of(&sits, &self.who)?;
        // Who is out doesn't deal, nor whoever's seat went to another
        if g.is_out(seat) {
            return Err(AUTHOR);
        }
        if begins {
            let next = self.filled_again(id, &mut g, &sits);
            self.renewing(id, &mut g, &next);
            self.keep_group(id, &g);
        }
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
        if g.over() {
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
        for table in ["request", "sits", "sealing", "whose", "queue", "shared", "renewed", "halts", "told", "word", "found", "took", "basis", "outputs", "given"] {
            self.rows.cut(at(table, id));
        }
        self.rows.drop_row(at("group", id));
        self.forget(&g.asker);
        Ok(())
    }
}
