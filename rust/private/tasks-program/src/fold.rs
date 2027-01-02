//! What one entry does, in the order in which the log has them. It changes the state wholly or not at all.
use crate::cbor::{decode, encode, Val};
use crate::entry::{act_hash, task_id, Entry, Opening};
use crate::shown::Shown;
use crate::state::{at, within, Draft, State, Writes};
use crate::task::{read, Task, When};
use crate::{rules, Id, No};
use crate::{ACT, AGAIN, AUTHOR, CONTENT, DIFFERS, FULL, KNOWN, MALFORMED, OVER, PROOF, RUNNING, SHOWN, SLOT, STOPPED, TIME, TURN, UNKNOWN, UNTIL, WAIT};
use chronolog_tree::{layout, Answer, Limits, Store};
use standing::{changed, due, may_act, turn, Every, OnChange, Slots};

/// Tasks of one owner, and of all.
pub const MOST_OF_ONE: u64 = 64;
pub const MOST_OF_ALL: u64 = 1_024;
/// Beats kept of one executor.
pub const KEPT: u64 = 256;
/// How far ahead a task may end.
pub const MOST_MS: u64 = 366 * 24 * 3_600_000;
/// Leaves in one beat.
pub const MOST_LEAVES: u64 = 1 << 20;
/// States of a row that one entry can show.
pub const MOST_STATES: usize = 16;
/// Bytes of a task's JSON in one row.
pub const PIECE: usize = 4_096;
/// The row for all owners together.
const ALL: [u8; 0] = [];

/// What is the same for every entry.
pub struct Ctx { pub log: Id, pub beat: u64, pub answer: u64, owners: Vec<Id> }
impl Ctx {
    /// None: that is no config.
    pub fn new(log: Id, config: &[u8]) -> Option<Self> {
        let [beat, answer, owners] = decode(config)?.of()?;
        let (beat, answer) = (beat.uint()?, answer.uint()?);
        // At most half of the beats that are kept, so that there is as much time left to ask
        let fits = (300_000..=86_400_000).contains(&beat) && (60_000..=beat * KEPT / 2).contains(&answer);
        fits.then_some(Ctx { log, beat, answer, owners: owners.array()?.into_iter().map(Val::id).collect::<Option<_>>()? })
    }
}
pub struct Fact<'a> {
    pub author: Option<Id>,
    pub at_ms: u64,
    pub payload: &'a [u8],
    pub shown: Vec<Shown<'a>>,
}

pub fn run(ctx: &Ctx, state: &dyn State, fact: &Fact) -> Result<Writes, No> {
    let entry = Entry::decode(fact.payload).ok_or(MALFORMED)?;
    let mut fold = Fold { ctx, now: fact.at_ms, who: fact.author.ok_or(AUTHOR)?, rows: Draft::new(state) };
    match entry {
        Entry::Begin { json } => fold.begin(&json)?,
        Entry::End { task } => fold.end(&task)?,
        Entry::Clear { task } => fold.clear(&task)?,
        Entry::Change { task } => fold.change(&task, &fact.shown)?,
        Entry::Beat { period, count, root, file } => fold.beat(period, count, &root, &file)?,
        Entry::Question { task, n, seat } => fold.question(&task, n, seat)?,
        Entry::Answer { task, n, opening, act, index, proof } => fold.answer(&task, n, &opening, &act, index, &proof)?,
        Entry::Announce { task, n, what, opening } => fold.announce(&task, n, &what, &opening)?,
        Entry::Act { task, n, what, opening } => fold.act(&task, n, &what, &opening)?,
        Entry::Stop { task, n } => fold.stop(&task, n)?,
    }
    Ok(fold.rows.writes)
}

/// When a slot is due, and from when turns and beats count it: the same, unless it is of a row, which has to be shown here first.
struct Slot { due: u64, from: u64 }
struct Beat { count: u64, root: Id }
/// What a seat said that it would do, or did.
struct Acted { seat: u64, leaf: Id, at: u64, how: String }
const ANNOUNCED: &str = "announced";
const DONE: &str = "done";
const HALTED: &str = "stopped";

fn seat_key(n: u64, seat: u64) -> Vec<u8> {
    let mut key = n.to_be_bytes().to_vec();
    key.push(seat as u8);
    key
}

struct Fold<'a> { ctx: &'a Ctx, now: u64, who: Id, rows: Draft<'a> }
impl Fold<'_> {
    fn task(&self, id: &Id) -> Result<Task, No> {
        let row = self.rows.get(&at("task", id)).ok_or(UNKNOWN)?;
        Ok(Task::from_val(row).expect("a task as it was written"))
    }
    fn keep(&mut self, id: &Id, task: &Task) {
        self.rows.set(at("task", id), task.to_val());
    }
    fn add(&mut self, table: &'static str, key: &[u8], up: bool) -> u64 {
        let n = self.rows.count(&at(table, key));
        let n = if up { n + 1 } else { n - 1 };
        self.rows.set_count(at(table, key), n);
        n
    }
    fn is_over(&self, task: &Task) -> bool {
        task.ended.is_some() || self.now > task.record.until
    }
    fn slot(&self, id: &Id, task: &Task, n: u64) -> Result<Slot, No> {
        match &task.record.when {
            When::Every { first, every } => {
                let due = due(&Every { first_ms: *first, every_ms: *every, until_ms: task.record.until }, n).ok_or(SLOT)?;
                // What is due when a task begins is that of the one it was changed from, if of any (`OneDeed` in specs/tla/Firing.tla). After its end nobody has to
                if due <= task.began || task.ended.is_some_and(|ended| due >= ended) { Err(SLOT) } else { Ok(Slot { due, from: due }) }
            }
            When::Row { .. } => {
                let row = self.rows.get(&within("slot", id, &n.to_be_bytes())).ok_or(SLOT)?;
                let [due, from] = row.of().expect("a slot");
                Ok(Slot { due: due.uint().expect("a time"), from: from.uint().expect("a time") })
            }
        }
    }
    fn beat_of(&self, seat: &Id, period: u64) -> Option<Beat> {
        let [there, count, root, _] = self.rows.get(&within("beats", seat, &[(period % KEPT) as u8]))?.of().expect("a beat");
        (there.uint() == Some(period)).then(|| Beat { count: count.uint().expect("a count"), root: root.id().expect("a root") })
    }
    fn acted(&self, id: &Id, n: u64) -> Option<Acted> {
        let [seat, leaf, at, how] = self.rows.get(&within("acted", id, &n.to_be_bytes()))?.of().expect("an act");
        Some(Acted { seat: seat.uint().expect("a seat"), leaf: leaf.id().expect("a leaf"), at: at.uint().expect("a time"), how: how.text().expect("how it stands") })
    }
    fn set_acted(&mut self, id: &Id, n: u64, seat: u64, leaf: &Id, how: &str) {
        self.rows.set(within("acted", id, &n.to_be_bytes()), Val::Array(vec![seat.into(), leaf.into(), self.now.into(), how.into()]));
    }

    fn begin(&mut self, json: &[u8]) -> Result<(), No> {
        if !self.ctx.owners.is_empty() && !self.ctx.owners.contains(&self.who) {
            return Err(AUTHOR);
        }
        let record = read(json).ok_or(MALFORMED)?;
        let id = task_id(json);
        // An id is used once, for good: so one (task, n) is one slot, and the keys that follow from it are used once
        if self.rows.has(&at("past", &id)) {
            return Err(KNOWN);
        }
        if record.until <= self.now {
            return Err(OVER);
        }
        if record.until - self.now > MOST_MS {
            return Err(UNTIL);
        }
        let who = self.who;
        if self.add("count", &who, true) > MOST_OF_ONE || self.add("count", &ALL, true) > MOST_OF_ALL {
            return Err(FULL);
        }
        for seat in &record.seats {
            self.add("serves", seat, true);
        }
        self.rows.set(at("past", &id), Val::Bool(true));
        for (i, piece) in json.chunks(PIECE).enumerate() {
            self.rows.set(within("record", &id, &[i as u8]), piece);
        }
        let task = Task { owner: who, began: self.now, ended: None, missed: vec![0; record.seats.len()], next: 0, last: self.now, here: 0, seen: 0, value: None, record };
        self.keep(&id, &task);
        Ok(())
    }

    fn end(&mut self, id: &Id) -> Result<(), No> {
        let mut task = self.task(id)?;
        if task.owner != self.who {
            return Err(AUTHOR);
        }
        if self.is_over(&task) {
            return Err(OVER);
        }
        task.ended = Some(self.now);
        self.keep(id, &task);
        Ok(())
    }

    fn clear(&mut self, id: &Id) -> Result<(), No> {
        let task = self.task(id)?;
        if !self.is_over(&task) {
            return Err(RUNNING);
        }
        // No question goes back further than the beats that are kept
        if task.owner != self.who && self.now / self.ctx.beat <= task.over_ms() / self.ctx.beat + KEPT {
            return Err(AUTHOR);
        }
        for table in ["record", "slot", "acted", "asked", "proved"] {
            self.rows.cut(at(table, id));
        }
        self.rows.drop_row(at("task", id));
        self.add("count", &task.owner, false);
        self.add("count", &ALL, false);
        for seat in &task.record.seats {
            if self.add("serves", seat, false) == 0 {
                self.rows.cut(at("beats", seat));
            }
        }
        Ok(())
    }

    fn change(&mut self, id: &Id, shown: &[Shown]) -> Result<(), No> {
        let mut task = self.task(id)?;
        if task.owner != self.who && task.seat_of(&self.who).is_none() {
            return Err(AUTHOR);
        }
        let When::Row { at_most, per, log, domain, path } = task.record.when.clone() else { return Err(SLOT) };
        if self.is_over(&task) {
            return Err(OVER);
        }
        let mut states: Vec<&Shown> = shown.iter().filter(|s| s.domain == domain && s.log.unwrap_or(self.ctx.log) == log && s.at > task.seen && s.at <= self.now).collect();
        states.sort_by_key(|s| s.at);
        let w = OnChange { at_most, per_ms: per, until_ms: task.record.until };
        let mut new = false;
        for state in states.into_iter().take(MOST_STATES) {
            let Some(value) = state.value(&path) else { continue };
            new = true;
            task.seen = state.at;
            let before = task.value.replace(value);
            if before.is_none_or(|before| before == value) {
                continue;
            }
            let slots = Slots { next: task.next, last_ms: task.last, here: task.here };
            if let Some(slots) = changed(&w, &slots, state.at) {
                self.rows.set(within("slot", id, &task.next.to_be_bytes()), Val::Array(vec![state.at.into(), self.now.into()]));
                (task.next, task.last, task.here) = (slots.next, slots.last_ms, slots.here);
            }
        }
        if !new {
            return Err(SHOWN);
        }
        self.keep(id, &task);
        Ok(())
    }

    fn beat(&mut self, period: u64, count: u64, root: &Id, file: &Id) -> Result<(), No> {
        if self.rows.count(&at("serves", &self.who)) == 0 {
            return Err(UNKNOWN);
        }
        if count == 0 || count > MOST_LEAVES {
            return Err(MALFORMED);
        }
        if !rules::in_beat(period, self.ctx.beat, self.now) {
            return Err(TIME);
        }
        if self.beat_of(&self.who, period).is_some() {
            return Err(AGAIN);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        // As a name of the content, so that the runner keeps the file as long as the row stands
        let name: String = file.iter().map(|b| format!("{b:02x}")).collect();
        self.rows.set(within("beats", &self.who, &[(period % KEPT) as u8]), Val::Array(vec![period.into(), count.into(), root.into(), format!("cas:sha256-{name}")[..].into()]));
        Ok(())
    }

    fn question(&mut self, id: &Id, n: u64, seat: u64) -> Result<(), No> {
        let mut task = self.task(id)?;
        let asked = usize::try_from(seat).ok().and_then(|seat| task.record.seats.get(seat)).ok_or(UNKNOWN)?;
        if task.owner != self.who && (*asked == self.who || task.seat_of(&self.who).is_none()) {
            return Err(AUTHOR);
        }
        let slot = self.slot(id, &task, n)?;
        let (beat, grace) = (self.ctx.beat, task.record.grace);
        let place = |seat| rules::place(slot.from, grace, seat, beat).ok_or(SLOT);
        let (first, last) = (place(0)?, place(seat)?);
        // Its turn would have come after the end
        if task.ended.is_some_and(|ended| slot.from + seat * grace >= ended) {
            return Err(SLOT);
        }
        let key = seat_key(n, seat);
        if self.rows.has(&within("asked", id, &key)) || self.rows.has(&within("proved", id, &key)) {
            return Err(AGAIN);
        }
        let until = rules::ask_until(first, last, beat, self.ctx.answer, self.now).ok_or(TIME)?;
        for before in 0..seat {
            if self.beat_of(&task.record.seats[before as usize], place(before)?).is_some() {
                return Err(TURN);
            }
        }
        task.missed[seat as usize] += 1;
        self.rows.set(within("asked", id, &key), until);
        self.keep(id, &task);
        Ok(())
    }

    fn answer(&mut self, id: &Id, n: u64, opening: &Opening, act: &Id, index: u64, proof: &[u8]) -> Result<(), No> {
        let mut task = self.task(id)?;
        let seat = task.seat_of(&self.who).ok_or(AUTHOR)?;
        let j = seat as u64;
        let key = seat_key(n, j);
        let until = self.rows.get(&within("asked", id, &key)).ok_or(UNKNOWN)?.uint().expect("a time");
        if self.now > until {
            return Err(TIME);
        }
        if task.record.act.is_none() && *act != [0; 32] {
            return Err(ACT);
        }
        let leaf = opening.leaf(id, n, act);
        if self.acted(id, n).is_some_and(|acted| acted.seat == j && acted.leaf != leaf) {
            return Err(DIFFERS);
        }
        let slot = self.slot(id, &task, n)?;
        let period = rules::place(slot.from, task.record.grace, j, self.ctx.beat).ok_or(SLOT)?;
        let beat = self.beat_of(&self.who, period).ok_or(PROOF)?;
        if !stands_in(&beat, index, &leaf, proof) {
            return Err(PROOF);
        }
        task.missed[seat] -= 1;
        self.rows.drop_row(within("asked", id, &key));
        self.rows.set(within("proved", id, &key), Val::Array(vec![(&opening.result).into(), opening.units.into(), (&opening.output).into(), act.into()]));
        self.keep(id, &task);
        Ok(())
    }

    /// What `announce` and `act` have in common: how long is waited and until when it may be done, which seat this is, the leaf, and the row there may be.
    fn doing(&self, id: &Id, n: u64, what: &str, opening: &Opening) -> Result<Doing, No> {
        let task = self.task(id)?;
        let seat = task.seat_of(&self.who).ok_or(AUTHOR)? as u64;
        let acts = task.record.act.as_ref().ok_or(ACT)?;
        if what.len() as u64 > acts.most {
            return Err(ACT);
        }
        if task.ended.is_some() {
            return Err(OVER);
        }
        let slot = self.slot(id, &task, n)?;
        let row = self.acted(id, n);
        match row.as_ref().map(|row| &row.how[..]) {
            Some(DONE) => return Err(AGAIN),
            Some(HALTED) => return Err(STOPPED),
            _ => {}
        }
        // Done or stopped is out already, so there is no act yet
        if !may_act(slot.due, acts.late, self.now, false) {
            return Err(TIME);
        }
        let turn = turn(slot.from, task.record.grace, task.record.seats.len() as u64, self.now);
        Ok(Doing { seat, wait: acts.wait, turn: turn == Some(seat), leaf: opening.leaf(id, n, &act_hash(id, n, what)), row })
    }
    fn announce(&mut self, id: &Id, n: u64, what: &str, opening: &Opening) -> Result<(), No> {
        let d = self.doing(id, n, what, opening)?;
        if d.wait == 0 {
            return Err(WAIT);
        }
        if !d.turn {
            return Err(TURN);
        }
        // What a seat before it said and didn't do is replaced. Turns only go on, so nobody takes it back
        if d.row.is_some_and(|row| row.seat == d.seat) {
            return Err(AGAIN);
        }
        self.set_acted(id, n, d.seat, &d.leaf, ANNOUNCED);
        Ok(())
    }
    fn act(&mut self, id: &Id, n: u64, what: &str, opening: &Opening) -> Result<(), No> {
        let d = self.doing(id, n, what, opening)?;
        match d.row {
            None if d.wait > 0 => return Err(WAIT),
            None if !d.turn => return Err(TURN),
            None => {}
            // It said so in its turn
            Some(row) => {
                if row.seat != d.seat {
                    return Err(TURN);
                }
                if row.leaf != d.leaf {
                    return Err(DIFFERS);
                }
                if self.now - row.at < d.wait {
                    return Err(WAIT);
                }
            }
        }
        self.set_acted(id, n, d.seat, &d.leaf, DONE);
        Ok(())
    }
    fn stop(&mut self, id: &Id, n: u64) -> Result<(), No> {
        let task = self.task(id)?;
        if task.owner != self.who && task.seat_of(&self.who).is_none() {
            return Err(AUTHOR);
        }
        let row = self.acted(id, n).ok_or(UNKNOWN)?;
        if row.how != ANNOUNCED {
            return Err(AGAIN);
        }
        self.set_acted(id, n, row.seat, &row.leaf, HALTED);
        Ok(())
    }
}
struct Doing { seat: u64, wait: u64, turn: bool, leaf: Id, row: Option<Acted> }

/// Whether `leaf` is item `index` of the list whose root and length the beat has.
fn stands_in(beat: &Beat, index: u64, leaf: &Id, proof: &[u8]) -> bool {
    let Ok(step) = i64::try_from(index) else { return false };
    let value = encode(&leaf.into());
    let limits = Limits::of(1, 0, 1, layout::depth(beat.count) as usize, value.len());
    let mut store = Store::with_most(4 * limits.nodes + 64);
    let Ok(tree) = store.open_witness(&beat.root, proof, limits) else { return false };
    matches!(store.get(tree, &[]), Ok(Answer::Container(_, layout::Kind::List, count)) if count == beat.count)
        && matches!(store.get(tree, &[layout::number(step)]), Ok(Answer::Value(_, bytes)) if bytes == value)
}
