//! Rows of other domains that an entry shows (docs/SHOWN.md). The log has checked them before the program runs: who signed them, and that they stand in that state.
use crate::cbor::{decode, items, Parts, Val};
use crate::Id;
use sha2::{Digest, Sha256};

/// One signed state of another domain.
pub struct Shown<'a> {
    /// None: another domain of this log.
    pub log: Option<Id>,
    /// Without the `/` before it.
    pub domain: String,
    /// Up to when that state has everything.
    pub at: u64,
    rows: Vec<&'a [u8]>,
}
impl Shown<'_> {
    /// The hash of what stands at `path`, which is in canonical CBOR, or of its absence. None: this row isn't shown.
    pub fn value(&self, path: &[u8]) -> Option<Id> {
        self.rows.iter().find_map(|raw| {
            let row = Parts::of(raw)?;
            // In the messages a path is written as it is here
            if row.raw("path")? != path {
                return None;
            }
            Some(Sha256::new().chain_update(row.raw("found")?).chain_update(row.raw("value")?).finalize().into())
        })
    }
}

/// Those that say of which domain they are and when. What goes by a name that this log gave, or is nobody's word, is left out, since a task names a log by its id.
pub fn read(raw: &[u8]) -> Vec<Shown<'_>> {
    items(raw).unwrap_or_default().into_iter().filter_map(one).collect()
}
fn one(raw: &[u8]) -> Option<Shown<'_>> {
    let part = Parts::of(raw)?;
    let [log, domain] = decode(part.raw("of")?)?.of()?;
    let log = if log == Val::Text("self".into()) { None } else { Some(log.id()?) };
    let domain = domain.text()?;
    let at = Parts::of(part.raw("by")?)?.value("throughMs")?.uint()?;
    Some(Shown { log, domain: domain.strip_prefix('/').unwrap_or(&domain).into(), at, rows: items(part.raw("rows")?)? })
}
