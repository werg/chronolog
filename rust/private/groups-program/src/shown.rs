//! Rows of the log's own authority that an entry shows (docs/SHOWN.md, `of: ['self', 'authority']`). The log has checked them before the program runs: that enough of its signers signed that state, and that the rows stand in it.
use crate::cbor::{decode, encode, items, Parts, Val};
use crate::Id;

/// One signed state of the authority.
pub struct Shown<'a> {
    /// Up to when it has everything.
    pub at: u64,
    rows: Vec<&'a [u8]>,
    unnamed: Option<Unnamed>,
}
/// What the log checked of somebody who has a seat in that state and doesn't say which (`lasting` in rust/zk-seat). Times are in minutes.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unnamed {
    pub scope: Id,
    /// They are in all of these cohorts, and in none of those.
    pub cohorts: u64,
    pub forbidden: u64,
    /// That holds until then at least.
    pub valid_at: u64,
    pub secret_before: u64,
    /// They were in the log by then.
    pub member_by: u64,
    /// What the proof is for. It is part of it.
    pub purpose: Id,
    /// The same whenever this person proves something in this scope, and nothing to anybody in another.
    pub mark: Id,
}
impl Shown<'_> {
    pub fn unnamed(&self) -> Option<&Unnamed> {
        self.unnamed.as_ref()
    }
    /// What stands at a path of texts. None: that row isn't shown. `Val::Null`: nothing stands there.
    pub fn value(&self, path: &[&str]) -> Option<Val> {
        let path = encode(&Val::Array(path.iter().map(|step| Val::from(*step)).collect()));
        self.rows.iter().find_map(|raw| {
            let row = Parts::of(raw)?;
            // In the messages a path is written as it is here
            if row.raw("path")? != path {
                return None;
            }
            match row.value("found")? {
                Val::Bool(false) => Some(Val::Null),
                _ => row.value("value"),
            }
        })
    }
}

pub fn authority(raw: &[u8]) -> Vec<Shown<'_>> {
    items(raw).unwrap_or_default().into_iter().filter_map(one).collect()
}
fn one(raw: &[u8]) -> Option<Shown<'_>> {
    let part = Parts::of(raw)?;
    let [log, domain] = decode(part.raw("of")?)?.of()?;
    if log.text()? != "self" || domain.text()? != "authority" {
        return None;
    }
    let at = Parts::of(part.raw("by")?)?.value("throughMs")?.uint()?;
    Some(Shown { at, rows: items(part.raw("rows")?)?, unnamed: part.raw("zk").and_then(unnamed) })
}
/// Any other kind of proof, of another list or by another circuit says nothing here.
fn unnamed(raw: &[u8]) -> Option<Unnamed> {
    let zk = Parts::of(raw)?;
    let [list] = zk.value("anchorPath")?.of()?;
    if zk.value("verifier")?.text()? != "zk-shown" || zk.value("shape")?.text()? != "lasting" || list.text()? != "seats" {
        return None;
    }
    let (id, number) = (|name| zk.value(name).and_then(Val::id), |name| zk.value(name).and_then(Val::uint));
    Some(Unnamed {
        scope: id("scope")?,
        cohorts: number("cohortsMask")?,
        forbidden: number("forbiddenCohortsMask")?,
        valid_at: number("validAtMinute")?,
        secret_before: number("secretBeforeMinute")?,
        member_by: number("memberSinceMaxMinute")?,
        purpose: id("purpose")?,
        mark: id("mark")?,
    })
}
