//! How an epoch gets its seeds (docs/HOMOMORPHIC.md §5.4), as the model `specs/tla/KeyholderCeremony.tla` has it: whose turn it is, which deals stand, who checked, what is
//! complained of, who is convicted. Who signed is checked before, and boxes are opened outside.
use crate::subject::{Epoch, Phase};
use crate::tally::{bit, seats};
use crate::{No, AGAIN, BOX, DIFFERS, EARLY, EPOCH, RANK, TURN};
use chronolog_he::ceremony::{box_count, seen};
use chronolog_he::codec::{HeDeal, PassOn};
use chronolog_he::committee::Committee;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Dealt {
    pub dealer: u8,
    pub deal: u32,
    pub commit: [u8; 32],
}
/// A subset.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Slot {
    /// Who had its turn. Each has one at most.
    pub spent: u16,
    /// Who passed over the dealer whose turn it is.
    pub passes: u16,
    pub dealt: Option<Dealt>,
}
/// An open complaint of the box `(dealer, deal, to)`. The seat `to` made it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Complaint {
    pub dealer: u8,
    pub deal: u32,
    pub to: u8,
    pub passes: u16,
}
impl Complaint {
    fn is(&self, dealer: u8, deal: u32, to: u8) -> bool {
        (self.dealer, self.deal, self.to) == (dealer, deal, to)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ceremony {
    pub epoch: Epoch,
    pub committee: Committee,
    /// The members of each subset, as bits.
    members: Vec<u16>,
    pub slots: Vec<Slot>,
    pub complaints: Vec<Complaint>,
}

const SLOT: usize = 41;
const COMPLAINT: usize = 8;
const NOBODY: u8 = 255;

impl Ceremony {
    pub fn new(epoch: Epoch) -> Self {
        let committee = epoch.committee();
        let members: Vec<u16> = (0..committee.subsets()).map(|r| committee.members(r).into_iter().fold(0, |m, s| m | bit(s))).collect();
        Ceremony { slots: vec![Slot::default(); members.len()], epoch, committee, members, complaints: Vec::new() }
    }
    pub fn read(epoch: Epoch, slots: &[u8], complaints: &[u8]) -> Self {
        let mut all = Ceremony::new(epoch);
        let u16_at = |b: &[u8], i: usize| u16::from_le_bytes([b[i], b[i + 1]]);
        let u32_at = |b: &[u8], i: usize| u32::from_le_bytes([b[i], b[i + 1], b[i + 2], b[i + 3]]);
        for (slot, b) in all.slots.iter_mut().zip(slots.chunks_exact(SLOT)) {
            let dealt = (b[4] != NOBODY).then(|| Dealt { dealer: b[4], deal: u32_at(b, 5), commit: b[9..].try_into().expect("32 bytes") });
            *slot = Slot { spent: u16_at(b, 0), passes: u16_at(b, 2), dealt };
        }
        all.complaints = complaints.chunks_exact(COMPLAINT).map(|b| Complaint { dealer: b[0], deal: u32_at(b, 1), to: b[5], passes: u16_at(b, 6) }).collect();
        all
    }
    pub fn write_slots(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(SLOT * self.slots.len());
        for s in &self.slots {
            out.extend(s.spent.to_le_bytes());
            out.extend(s.passes.to_le_bytes());
            let (dealer, deal, commit) = s.dealt.as_ref().map_or((NOBODY, 0, [0; 32]), |d| (d.dealer, d.deal, d.commit));
            out.push(dealer);
            out.extend(deal.to_le_bytes());
            out.extend(commit);
        }
        out
    }
    pub fn write_complaints(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for c in &self.complaints {
            out.push(c.dealer);
            out.extend(c.deal.to_le_bytes());
            out.push(c.to);
            out.extend(c.passes.to_le_bytes());
        }
        out
    }

    fn dealing(&self) -> Result<(), No> {
        if self.epoch.phase == Phase::Dealing { Ok(()) } else { Err(EPOCH) }
    }
    fn enough(&self, passes: u16) -> bool {
        passes.count_ones() as usize >= self.committee.quorum()
    }
    pub fn is_member(&self, rank: u32, seat: u8) -> bool {
        self.members.get(rank as usize).is_some_and(|m| m & bit(seat) != 0)
    }
    /// Who may deal the subset now. None if it is dealt, or nobody is left. A convicted dealer is passed over without anybody saying so.
    pub fn turn(&self, rank: u32) -> Option<u8> {
        let slot = &self.slots[rank as usize];
        if slot.dealt.is_some() { None } else { self.committee.dealer(rank, &seats(slot.spent | self.epoch.convicted)) }
    }

    /// 1. Deal. It counts whole or not at all.
    pub fn deal(&mut self, m: &HeDeal) -> Result<(), No> {
        self.dealing()?;
        if m.deal != self.epoch.next[m.seat as usize] {
            return Err(TURN);
        }
        if !m.commits.iter().all(|(r, _)| (*r as usize) < self.slots.len() && self.turn(*r) == Some(m.seat)) {
            return Err(TURN);
        }
        // One box for each other seat that is in one of them, with the seeds of those that it is in, and no other box
        let owed = (0..self.epoch.n()).filter(|to| *to != m.seat).filter_map(|to| {
            let count = m.commits.iter().filter(|(r, _)| self.is_member(*r, to)).count();
            (count > 0).then_some((to, Some(count)))
        });
        if !owed.eq(m.boxes.iter().map(|(to, b)| (*to, box_count(b.len())))) {
            return Err(BOX);
        }
        for (rank, commit) in &m.commits {
            let slot = &mut self.slots[*rank as usize];
            slot.spent |= bit(m.seat);
            slot.passes = 0;
            slot.dealt = Some(Dealt { dealer: m.seat, deal: m.deal, commit: *commit });
        }
        self.epoch.next[m.seat as usize] += 1;
        Ok(())
    }

    /// 2. Check. It vouches for the commitments as they stand now.
    pub fn check(&mut self, seat: u8, said: &[u8; 32]) -> Result<(), No> {
        if self.epoch.phase == Phase::Failed {
            return Err(EPOCH);
        }
        let mine = self.slots.iter().zip(&self.members).filter(|(_, m)| **m & bit(seat) != 0);
        let commits = mine.map(|(s, _)| s.dealt.as_ref().map(|d| d.commit)).collect::<Option<Vec<_>>>().ok_or(EARLY)?;
        if seen(&self.epoch.eid, &commits) != *said {
            return Err(DIFFERS);
        }
        self.epoch.checked |= bit(seat);
        Ok(())
    }

    /// Whether the subset still stands as it was dealt with that box, and the box has its seed. The dealer makes none for itself.
    fn stands(&self, rank: usize, of: &Complaint) -> bool {
        of.to != of.dealer && self.members[rank] & bit(of.to) != 0 && self.slots[rank].dealt.as_ref().is_some_and(|d| (d.dealer, d.deal) == (of.dealer, of.deal))
    }
    fn any_stands(&self, of: &Complaint) -> bool {
        (0..self.slots.len()).any(|r| self.stands(r, of))
    }

    /// 3. Complain: only before ready, and only of a box that was addressed to who complains, as long as one of its subsets stands.
    pub fn complain(&mut self, seat: u8, dealer: u8, deal: u32) -> Result<(), No> {
        self.dealing()?;
        let of = Complaint { dealer, deal, to: seat, passes: 0 };
        if self.complaints.iter().any(|c| c.is(dealer, deal, seat)) {
            return Err(AGAIN);
        }
        if !self.any_stands(&of) {
            return Err(BOX);
        }
        if self.epoch.convicted & bit(dealer) != 0 {
            // Nobody waits for it. What stands of its box goes
            self.decide(&of, None);
        } else {
            self.complaints.push(of);
        }
        Ok(())
    }
    pub fn complaint(&self, dealer: u8, deal: u32, to: u8) -> Option<&Complaint> {
        self.complaints.iter().find(|c| c.is(dealer, deal, to))
    }

    /// 4. What follows once a complaint is decided. Its box is public, or may never reach who needs it, so all that stands of it is dealt again. Of a seat that is found guilty
    ///    so does all that somebody complained of already.
    pub fn decide(&mut self, of: &Complaint, guilty: Option<u8>) {
        if let Some(guilty) = guilty {
            // Whoever comes next begins with no passes
            for rank in 0..self.slots.len() {
                if self.slots[rank].passes != 0 && self.turn(rank as u32) == Some(guilty) {
                    self.slots[rank].passes = 0;
                }
            }
            self.epoch.convicted |= bit(guilty);
            self.epoch.checked &= !bit(guilty);
        }
        let void: Vec<&Complaint> = self.complaints.iter().filter(|c| Some(c.dealer) == guilty).chain([of]).collect();
        let gone: Vec<usize> = (0..self.slots.len()).filter(|r| void.iter().any(|c| self.stands(*r, c))).collect();
        for rank in gone {
            self.slots[rank].dealt = None;
            self.slots[rank].passes = 0;
            // A check vouches for commitments, and this one is replaced
            self.epoch.checked &= !self.members[rank];
        }
        let left = self.complaints.iter().filter(|c| !c.is(of.dealer, of.deal, of.to) && self.any_stands(c)).cloned().collect();
        self.complaints = left;
    }

    /// That a seat waited in vain for a dealer. `f + 1` end the wait, and nobody is convicted: silence is no guilt.
    pub fn pass(&mut self, seat: u8, dealer: u8, on: &PassOn) -> Result<(), No> {
        self.dealing()?;
        let mut counts = false;
        match on {
            PassOn::Ranks(ranks) => {
                if ranks.iter().any(|r| *r as usize >= self.slots.len()) {
                    return Err(RANK);
                }
                for rank in ranks {
                    // Dealt, or not this dealer's turn: it is passed over
                    if self.turn(*rank) != Some(dealer) || self.slots[*rank as usize].passes & bit(seat) != 0 {
                        continue;
                    }
                    counts = true;
                    let passes = self.slots[*rank as usize].passes | bit(seat);
                    let over = self.enough(passes);
                    let slot = &mut self.slots[*rank as usize];
                    slot.passes = if over { 0 } else { passes };
                    if over {
                        slot.spent |= bit(dealer);
                    }
                }
            }
            PassOn::Box { deal, to } => {
                let i = self.complaints.iter().position(|c| c.is(dealer, *deal, *to)).ok_or(BOX)?;
                if self.complaints[i].passes & bit(seat) == 0 {
                    counts = true;
                    self.complaints[i].passes |= bit(seat);
                    if self.enough(self.complaints[i].passes) {
                        let of = self.complaints[i].clone();
                        self.decide(&of, None);
                    }
                }
            }
        }
        if counts { Ok(()) } else { Err(AGAIN) }
    }

    /// 5. Every subset dealt, no complaint open, and `n − f` checks that stand.
    pub fn complete(&self) -> bool {
        let needed = (self.epoch.n() - self.epoch.f) as u32;
        self.complaints.is_empty() && self.slots.iter().all(|s| s.dealt.is_some()) && self.epoch.checked.count_ones() >= needed
    }
    /// Why it can never be.
    pub fn failure(&self) -> Option<&'static str> {
        if self.epoch.convicted.count_ones() > self.epoch.f as u32 {
            return Some("convicted");
        }
        let nobody = (0..self.slots.len() as u32).any(|r| self.slots[r as usize].dealt.is_none() && self.turn(r).is_none());
        nobody.then_some("dealers")
    }
}
