//! How much fuel an entry may take (docs/BATCH_PROGRAMS.md, "What work costs"), from its bytes and the config alone. More than that stops it, so this is rather too much.
//! What it did take is counted by the runner.
use crate::entry::Entry;
use crate::fold::{swept, Ctx, KEPT, VALUES};
use crate::tally::TOGETHER;
use chronolog_he::committee::{Committee, MAX_SEATS};

/// A row read and written again, with the evidence of up to four steps.
const ROW: u64 = 300;
/// A row for others: itself, and where it stands for the sweep.
const PUBLIC: u64 = 2 * ROW;
/// A key of a seat made, sealed to and compared.
const BOX: u64 = 2_000;

fn pieces(bytes: u64) -> u64 {
    (bytes + 4).div_ceil(crate::state::PIECE as u64)
}
/// The message alone: an entry that is none is refused with it.
pub fn reading(config: usize, payload: usize) -> u64 {
    500 + (config / 40 + payload / 25) as u64
}

pub fn most(ctx: &Ctx, config: usize, payload: usize, entry: &Entry) -> u64 {
    // A ready epoch stays in the config until a day after its tail (§5.1), so its committee is one of these. What others bring comes to nothing anyway
    let n = ctx.config.epochs.iter().map(|e| e.seats.len() as u8).max().unwrap_or(MAX_SEATS);
    let c = Committee::new(n, (n - 1) / 3).expect("the config was checked");
    let (n, subsets) = (u64::from(n), u64::from(c.subsets()));
    let all_parts = subsets.div_ceil(u64::from(TOGETHER));
    let parts = |items: &[(u32, [u8; 32])]| items.chunk_by(|a, b| a.0 / TOGETHER == b.0 / TOGETHER).count() as u64;
    // The epochs that there are, and what one that is over leaves behind
    let common = u64::from(KEPT) * ROW + u64::from(swept(entry)) * PUBLIC + 20 * ROW;
    // Everybody who contradicted what now settles
    let dissents = n * ROW;
    let ceremony = pieces(41 * subsets) * ROW + 4 * ROW + PUBLIC + 20 * subsets;
    let begins = n * ROW + PUBLIC;
    let dealt = |commits: u64| pieces(2 + 34 * commits + 33 * n) * ROW;
    let own = match entry {
        Entry::HeDeal(m) => ceremony + begins + dealt(m.commits.len() as u64),
        Entry::HePass(_) => ceremony + begins,
        Entry::HeCheck(_) | Entry::HeComplain(_) => ceremony,
        Entry::HeOpen(_) => ceremony + dealt(subsets) + BOX,
        Entry::HeLack(_) | Entry::HeHand(_) | Entry::HeDayRoot(_) => 4 * PUBLIC,
        // With the roots of all seats
        Entry::HeWant(_) => 4 * PUBLIC + n * ROW,
        Entry::HeSeen(_) | Entry::HeConfirm(_) | Entry::HeHeader(_) | Entry::HeRefuse(_) => dissents + 6 * PUBLIC,
        Entry::HeSubsetMsg(m) => dissents + parts(&m.items) * ROW + 2 * PUBLIC,
        Entry::HeShare(m) => dissents + parts(&m.items) * ROW + 2 * PUBLIC,
        Entry::HeResult(m) => dissents + (4 + m.values.iter().map(Vec::len).sum::<usize>().div_ceil(VALUES) as u64) * PUBLIC,
        // Each may be the last that its label needs, and then all its seeds are read
        Entry::HeReveal(m) => m.labels.len() as u64 * (all_parts * ROW + dissents + 3 * PUBLIC),
        Entry::HeUnseal(m) => {
            let mut labels: Vec<&[u8; 32]> = m.kems.iter().map(|k| &k.lid).collect();
            labels.sort_unstable();
            labels.dedup();
            labels.len() as u64 * (all_parts * ROW + 60 * subsets + 1_000) + m.kems.len() as u64 * (3 * PUBLIC + 400)
        }
    };
    reading(config, payload) + common + own
}
