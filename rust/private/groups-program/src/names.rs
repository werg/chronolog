//! Somebody of the log who doesn't say who (§5.7). In a domain with `hidden` a person stands, and asks, with a key that nobody has seen before, and shows a proof that whoever has it is one of the log's people.
//!
//! **Nothing in a proof tells two people apart.** All that it says beside its mark and its purpose is worked out here from the day alone, and a proof that says more or less is refused, also if it says more than it has to. The mark
//! is made from a secret that stays with the person and from what it is for: one for standing in this domain, and eight for asking on each day, of which nobody can tell that they belong together.
//!
//! What a proof can't hide stands in the table of docs/PRIVATE_COMPUTE_PHASE2-4.md §5.7: when it came, over whose connection, and among how many people.
use crate::cbor::Val;
use crate::fold::{content_hash, Ctx, Fold};
use crate::rules::{member_by, DAY};
use crate::shown::Unnamed;
use crate::state::Step;
use crate::{Id, No, AGAIN, PERSON};
use sha2::{Digest, Sha256};

/// Requests of one person on one day.
pub const PASSES: u8 = 8;
/// In the log's own numbers (`JOINED_COHORT` and `AGENT_COHORT` of packages/authority/src/seats.ts): whoever was let in at `/`, and agents. One person may have many of those.
const JOINED: u64 = 1 << 3;
const AGENTS: u64 = 1 << 1;
/// A proof says so where nobody asked since when the secret is there. Else whoever changed theirs lately would be told apart.
const NOT_ASKED: u64 = 0xffff_ffff;
const MINUTE: u64 = 60_000;

/// What a mark is made for. The domain comes last, since it has any length.
fn scope(ctx: &Ctx, what: &[u8], which: &[u8]) -> Id {
    Sha256::new().chain_update(what).chain_update(ctx.log).chain_update(which).chain_update(&ctx.domain).finalize().into()
}
/// One for each person and for good, so that each stands once and whoever is barred stays barred, whatever name they take.
pub(crate) fn person_scope(ctx: &Ctx) -> Id {
    scope(ctx, b"chronolog/groups/person\0", &[])
}
fn pass_scope(ctx: &Ctx, day: u64, which: u8) -> Id {
    scope(ctx, b"chronolog/groups/pass\0", &[&day.to_be_bytes()[..], &[which]].concat())
}

impl Fold<'_> {
    /// The mark of whoever shows that they are in the log by the rules of today, for this entry and nobody else's.
    pub(crate) fn mark(&self, scope: Id, until: u64) -> Option<Id> {
        // So nobody can take the proof out of somebody's entry and stand with it, or say something else by it
        let purpose: Id = Sha256::new().chain_update(b"chronolog/groups/purpose\0").chain_update(self.who).chain_update(content_hash(self.payload)).finalize().into();
        let asked = |mark: Id| Unnamed { scope, cohorts: JOINED, forbidden: AGENTS, valid_at: until / MINUTE, secret_before: NOT_ASKED, member_by: member_by(self.now) / MINUTE, purpose, mark };
        self.shown.iter().filter(|shown| shown.at + DAY >= self.now).filter_map(|shown| shown.unnamed()).find(|one| **one == asked(one.mark)).map(|one| one.mark)
    }
    /// One of the eight that somebody has for today. Each serves once.
    pub(crate) fn take_pass(&mut self) -> Result<(), No> {
        let day = self.now / DAY;
        let mark = (0..PASSES).find_map(|which| self.mark(pass_scope(self.ctx, day, which), (day + 1) * DAY)).ok_or(PERSON)?;
        let of_day = |day: u64| vec![Step::Text("pass"), Step::Bytes(day.to_be_bytes().into())];
        let row = [of_day(day), vec![Step::Bytes(mark.into())]].concat();
        if self.rows.has(&row) {
            return Err(AGAIN);
        }
        self.rows.set(row, Val::Bool(true));
        // Those of yesterday stay, in case an entry from just before midnight comes after one from after it
        for old in self.hours("pass").into_iter().filter(|old| old + 1 < day) {
            self.rows.cut(of_day(old));
        }
        Ok(())
    }
}
