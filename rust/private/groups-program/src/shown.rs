//! Rows of the log's own authority that an entry shows (docs/SHOWN.md, `of: ['self', 'authority']`). The log has checked them before the program runs: that enough of its signers signed that state, and that the rows stand in it.
use crate::cbor::{decode, encode, items, Parts, Val};

/// One signed state of the authority.
pub struct Shown<'a> {
    /// Up to when it has everything.
    pub at: u64,
    rows: Vec<&'a [u8]>,
}
impl Shown<'_> {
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
    Some(Shown { at, rows: items(part.raw("rows")?)? })
}
