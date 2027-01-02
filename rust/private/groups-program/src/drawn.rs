//! A request whose group is drawn (§6.3), from the ask to the shares of its owners. What comes after is in epoch.rs.
//!
//! **Each request has a draw of its own** among those who were there for an hour, by `H(seed ‖ request id)`. With `next` the hour is the first whose seed nobody knew before the request was there, by a whole margin. With `now` it is this
//! hour. Then whoever asks can try ids until they like the group, and that is theirs to do with their own data alone.
use crate::ask::{id_of, Asked};
use crate::cbor::Val;
use crate::fold::{content, Fold, DAY};
use crate::rules::{seed_after, HOUR};
use crate::stand::{class_of, SEEDS_MS};
use crate::state::{at, within};
use crate::{Id, No, AGAIN, AUTHOR, BELOW, CONTENT, MALFORMED, MODE, NOW, NO_SEED, OFFER, OVER, TIME, UNKNOWN};
use chronolog_draw::{drawn, in_order, key_of, part, parts, place, risk_of, Drawn, Key, Stand};
use runs::form::To;
use runs::readers::{meets, Seen};
use runs::{shape, Class, Runs, When};
use sha2::{Digest, Sha256};

/// A task may keep its group this long after it was asked for.
pub const LONGEST_MS: u64 = 366 * DAY;
/// Those who may come after the group, at most. For 31 seats of which 14 can read no more than five providers have all their seats at a time, and of each of them seven are here, so this is always enough. In a small group with very many
/// spare seats it may end before somebody who fits. Then nobody is replaced any more.
const QUEUE: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Phase {
    /// Nobody is drawn yet.
    Waiting,
    /// The owners deal to the first epoch.
    Dealing,
    /// The shares of `epoch` are in force.
    Running,
    /// The holders of `epoch` deal their shares anew to the seats of the next.
    Renewing,
    Done,
    /// So many seats are out that the others can't compute, or there were as many tries as the request allows.
    Failed,
}
const PHASES: [Phase; 6] = [Phase::Waiting, Phase::Dealing, Phase::Running, Phase::Renewing, Phase::Done, Phase::Failed];

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Group {
    pub asker: Id,
    pub owners: Vec<Id>,
    /// `k` is `c + 1`.
    pub n: u32,
    pub c: u32,
    pub steady: bool,
    pub next: bool,
    pub redos: u32,
    pub asked: u64,
    /// The hour it was drawn from. While it waits: the last one that gave no group.
    pub hour: u64,
    pub phase: Phase,
    /// Since when it is in this phase.
    pub began: u64,
    pub epoch: u32,
    /// How many seats were given to others.
    pub replaced: u32,
    /// How many tries failed, which is the number of the one that runs.
    pub tries: u32,
    /// A bit for each owner who dealt.
    pub dealt: u32,
    /// The group stays until then, and is dealt to anew each day. 0: it is for one run.
    pub until: u64,
    /// Who sat there once. They don't come back.
    pub gone: Vec<Id>,
    /// A bit for each seat that does nothing any more: it has no key, or the group put it out. Until it goes to another.
    pub out: u32,
}
impl Group {
    pub fn to_val(&self) -> Val {
        let ids = |all: &[Id]| Val::Array(all.iter().map(Val::from).collect());
        let n = |n: u32| Val::from(u64::from(n));
        Val::Array(vec![
            (&self.asker).into(), ids(&self.owners), n(self.n), n(self.c), Val::Bool(self.steady), Val::Bool(self.next), n(self.redos), self.asked.into(), self.hour.into(), (self.phase as u64).into(), self.began.into(), n(self.epoch),
            n(self.replaced), n(self.tries), n(self.dealt), self.until.into(), ids(&self.gone), n(self.out),
        ])
    }
    pub fn from_val(value: Val) -> Option<Self> {
        let [asker, owners, n, c, steady, next, redos, asked, hour, phase, began, epoch, replaced, tries, dealt, until, gone, out] = value.of()?;
        let ids = |all: Val| all.array()?.into_iter().map(Val::id).collect::<Option<Vec<Id>>>();
        let small = |n: Val| u32::try_from(n.uint()?).ok();
        Some(Group {
            asker: asker.id()?, owners: ids(owners)?, n: small(n)?, c: small(c)?, steady: steady == Val::Bool(true), next: next == Val::Bool(true), redos: small(redos)?, asked: asked.uint()?, hour: hour.uint()?,
            phase: *PHASES.get(small(phase)? as usize)?, began: began.uint()?, epoch: small(epoch)?, replaced: small(replaced)?, tries: small(tries)?, dealt: small(dealt)?, until: until.uint()?, gone: ids(gone)?, out: small(out)?,
        })
    }
    pub fn k(&self) -> u32 {
        self.c + 1
    }
    /// How many compute.
    pub fn seats_of_a_try(&self) -> usize {
        2 * self.c as usize + 1
    }
    pub fn is_out(&self, seat: usize) -> bool {
        self.out >> seat & 1 == 1
    }
    /// The seats that hold shares and aren't out, in their order.
    pub fn holders(&self) -> Vec<usize> {
        (0..self.n as usize).filter(|seat| !self.is_out(*seat)).collect()
    }
    /// **The first `2c + 1` of them compute,** and the others stand by. So who stood by steps in by the same rule by which the others sit, and no share moves.
    pub fn computing(&self) -> Vec<usize> {
        let mut all = self.holders();
        all.truncate(self.seats_of_a_try());
        all
    }
    pub fn over(&self) -> bool {
        matches!(self.phase, Phase::Done | Phase::Failed)
    }
}

/// Somebody with their provider, as they stand in a row: 64 bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Seat { pub name: Id, pub provider: Id }
pub fn seats(bytes: &[u8]) -> Vec<Seat> {
    bytes.chunks_exact(64).map(|s| Seat { name: s[..32].try_into().expect("32 bytes"), provider: s[32..].try_into().expect("32 bytes") }).collect()
}
pub(crate) fn seat_bytes(all: &[Seat]) -> Val {
    let bytes: Vec<u8> = all.iter().flat_map(|s| [s.name, s.provider].concat()).collect();
    bytes[..].into()
}
fn id(key: &Key) -> Id {
    id_of(&runs::Id { high: key.high, low: key.low })
}

/// The pool of a request, in the order of its own draw.
pub fn pool_of(seed: &Id, request: &Id, steady: bool, people: &[Seat]) -> Vec<Stand> {
    let own: Id = Sha256::new().chain_update(b"chronolog/groups/draw\0").chain_update(seed).chain_update(request).finalize().into();
    in_order(people.iter().map(|s| {
        let name: String = s.name.iter().map(|b| format!("{b:02x}")).collect();
        Stand { place: place(&own, class_of(steady), &name), name: key_of(s.name), provider: key_of(s.provider) }
    }).collect())
}
/// Of those left over, the first ones that could ever come to sit there: no more than `each` are replaced in all, so of each provider no more than that.
fn queue(rest: &[Stand], each: usize) -> Vec<Seat> {
    let mut out: Vec<Seat> = Vec::new();
    for s in rest {
        let seat = Seat { name: id(&s.name), provider: id(&s.provider) };
        if out.len() < QUEUE && out.iter().filter(|o| o.provider == seat.provider).count() < each {
            out.push(seat);
        }
    }
    out
}

impl Fold<'_> {
    pub(crate) fn group(&self, id: &Id) -> Result<Group, No> {
        let row = self.rows.get(&at("group", id)).ok_or(UNKNOWN)?;
        Ok(Group::from_val(row).expect("a group as it was written"))
    }
    pub(crate) fn keep_group(&mut self, id: &Id, group: &Group) {
        self.rows.set(at("group", id), group.to_val());
    }
    pub(crate) fn sits(&self, id: &Id, epoch: u32) -> Vec<Seat> {
        seats(&self.rows.get(&within("sits", id, &epoch.to_be_bytes())).and_then(Val::bytes).expect("who sits there"))
    }
    pub(crate) fn stands(&self, name: &Id) -> bool {
        self.rows.has(&at("stand", name))
    }
    /// Until when something may be done in this phase.
    pub(crate) fn until(&self, g: &Group) -> u64 {
        match g.phase {
            Phase::Waiting => g.asked + SEEDS_MS,
            Phase::Dealing => g.began + self.ctx.deal,
            Phase::Running | Phase::Renewing if g.until > 0 => g.until,
            Phase::Renewing => g.began + self.ctx.deal,
            Phase::Running | Phase::Done | Phase::Failed => g.began + self.ctx.run,
        }
    }

    pub(crate) fn ask_drawn(&mut self, asked: &Asked, json: &[u8]) -> Result<(), No> {
        let Runs::Drawn { shape: s, class, when, redos } = asked.how.runs else { return Err(MODE) };
        if !self.ctx.offers.is_empty() && !shape::on_offer(&self.ctx.offers, &s, redos) {
            return Err(OFFER);
        }
        // Nobody ever showed what the log's members draw, or they don't
        if !self.rows.has(&at("last", &[])) {
            return Err(NO_SEED);
        }
        let owners = self.owners(asked)?;
        let who = self.who;
        let next = matches!(when, When::Next);
        // A group of friends may read what is the asker's own, and nothing that comes to others from it is worth anything
        let theirs = asked.how.opens.iter().any(|open| match &open.to {
            To::Reply => false,
            To::Log => true,
            To::One(one) => id_of(one) != who,
        });
        if !next && theirs {
            return Err(NOW);
        }
        // The risk is known once there is a group
        if !meets(&self.ctx.minimum, &asked.how.runs, &Seen { risk5: 0, providers: shape::providers(s).ok_or(MALFORMED)? }) {
            return Err(BELOW);
        }
        self.take_in(asked, json)?;
        let steady = matches!(class, Class::Steady);
        let now = self.now;
        self.keep_group(&asked.id, &Group {
            asker: who, owners, n: s.n, c: s.c, steady, next, redos, asked: now, hour: 0, phase: Phase::Waiting, began: now, epoch: 0, replaced: 0, tries: 0, dealt: 0, until: 0, gone: Vec::new(), out: 0,
        });
        Ok(())
    }

    /// Which seed it is follows from the request, and who posts this can't choose. An hour that gives no group, or one with more risk than the domain allows, is passed over for good.
    pub(crate) fn draw(&mut self, request: &Id) -> Result<(), No> {
        let mut g = self.group(request)?;
        if g.phase != Phase::Waiting {
            return Err(AGAIN);
        }
        if self.now > self.until(&g) {
            return Err(TIME);
        }
        let seeds = self.hours("seed").into_iter().filter(|hour| *hour > g.hour);
        let hour = if g.next {
            let first = seed_after(g.asked, self.ctx.margin);
            seeds.filter(|hour| *hour >= first).min()
        } else {
            seeds.filter(|hour| self.now < *hour + HOUR).max()
        };
        g.hour = hour.ok_or(NO_SEED)?;
        let pool = pool_of(&self.seed_of(g.hour), request, g.steady, &seats(&self.called(g.hour, g.steady)));
        if let Some(d) = self.filled(&g, &pool) {
            let sits: Vec<Seat> = d.sits.iter().map(|s| Seat { name: id(&s.name), provider: id(&s.provider) }).collect();
            self.rows.set(within("sits", request, &0u32.to_be_bytes()), seat_bytes(&sits));
            for (seat, s) in sits.iter().enumerate() {
                if !self.keep_key(request, seat, &s.name) {
                    g.out |= 1 << seat;
                }
            }
            self.rows.set(at("queue", request), seat_bytes(&queue(&d.rest, g.n as usize / 4)));
            (g.phase, g.began) = (Phase::Dealing, self.now);
        }
        self.keep_group(request, &g);
        Ok(())
    }
    /// The key with which that seat stands now, and whose it is. To the key its shares are sealed and by it the others know it, whatever it stands with later, and the person answers for it, whatever name they take. Whoever lay down has
    /// neither, and then it is false.
    pub(crate) fn keep_key(&mut self, request: &Id, seat: usize, name: &Id) -> bool {
        let [row, whose] = ["sealing", "whose"].map(|table| within(table, request, &[seat as u8]));
        match self.rows.get(&at("stand", name)) {
            Some(stand) => {
                let [key, person] = stand.of().expect("who stands");
                self.rows.set(row, key);
                self.rows.set(whose, person);
                true
            }
            None => {
                self.rows.drop_row(row);
                self.rows.drop_row(whose);
                false
            }
        }
    }
    fn filled(&self, g: &Group, pool: &[Stand]) -> Option<Drawn> {
        let (n, k) = (g.n as usize, g.k() as usize);
        // Somebody of them may have lain down since, and has no key any more. Their seat is out then like that of anybody who goes away. To draw again would let everybody in a group they don't like ask for another
        let d = drawn(pool, n, k)?;
        // Liars are always awake, so they are a part of all who stand
        let enrolled = self.rows.count(&at("count", class_of(g.steady).as_bytes())).max(pool.len() as u64) as u32;
        (risk_of(&parts(pool, &d.sits, k, 0), k, part(enrolled, 5) as usize) <= self.ctx.minimum.risk5).then_some(d)
    }

    /// An owner's dealing to all seats of the first epoch (§6.4). There is one for a request: after that the holders deal. A seat that can't use it says nothing, and the others call it gone.
    pub(crate) fn share(&mut self, request: &Id, file: &Id) -> Result<(), No> {
        let mut g = self.group(request)?;
        let owner = g.owners.iter().position(|owner| *owner == self.who).ok_or(AUTHOR)?;
        match g.phase {
            Phase::Waiting => return Err(NO_SEED),
            Phase::Dealing => {}
            _ => return Err(OVER),
        }
        if g.dealt >> owner & 1 == 1 {
            return Err(AGAIN);
        }
        if self.now > self.until(&g) {
            return Err(TIME);
        }
        if !self.rows.declared(file) {
            return Err(CONTENT);
        }
        self.rows.set(within("shared", request, &[owner as u8]), content(file));
        g.dealt |= 1 << owner;
        if g.dealt.count_ones() as usize == g.owners.len() {
            // With too many who had no key at the draw there is nothing to begin
            let phase = if g.holders().len() < g.seats_of_a_try() { Phase::Failed } else { Phase::Running };
            (g.phase, g.began) = (phase, self.now);
        }
        self.keep_group(request, &g);
        Ok(())
    }
}
