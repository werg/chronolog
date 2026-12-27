//! How many rows the tables of a proof have.
//!
//! Tables just large enough would tell roughly how often each kind of instruction ran. So all tables of a proof with a secret grow together, by one list for all programs, and only its class shows: how
//! many words are committed to for each shard, as a power of two. Beside it shows how many shards there are, in four steps for each power of two.
//!
//! The lists are fitted to measured runs of the shared cases (`proofs/system/cases.json`), from programs that filter text, spend private notes and work on a drive to loops that do one thing only:
//! for known programs to 94, for hidden ones to the 40 that such a program can run. A hidden program hashes its own lines, two rows of BLAKE3 for three of them, and nothing else has such rows. Whatever does much more of one thing
//! than these pays with a larger class or more shards.

use crate::{
    Error,
    machine::{BLIND, HIDDEN, LEAST},
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Sizes {
    Class(usize),
    /// How many rows each chip has in every shard, as a power of two, and by their place the chips that have a second, smaller table, with its rows. For what anybody could run again.
    Each(Vec<Option<usize>>, Vec<(usize, usize)>),
}

/// What a proof is about, as far as everybody knows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Known,
    Hidden,
    Translation,
}

/// The largest is as large as a code can be (`system::Soundness`).
pub const CLASSES: std::ops::RangeInclusive<usize> = 20..=29;
/// The class that the lists are for. Each table has twice the rows in the next one.
const LISTED: usize = 24;
<<<<<<< ours
/// Rows as a power of two, in a run and in a translation. Of what happens once there are always the fewest.
const ROWS: [(&str, usize, usize); 49] = [
    ("alu imm", 16, 17),
    ("alu", 16, 16),
    ("branch imm", 16, 16),
    ("branch", 13, 14),
    ("compare imm", 12, 14),
    ("compare", 11, 13),
    ("shift imm", 15, 15),
    ("shift", 10, 11),
    ("mul", 15, 13),
    ("div", 14, 9),
    ("mov", 15, 14),
    ("const", 15, 16),
    ("select", 12, 13),
    ("load", 15, 17),
    ("store", 15, 16),
    ("put", 14, 14),
    ("get", 12, 12),
    ("call", 14, 12),
    ("call indirect", 13, 3),
    ("return", 12, 12),
    ("show", 13, 3),
    ("grow", 8, 3),
    ("sha256", 9, 5),
    ("blake3", 13, 7),
    ("look", 11, 3),
    ("pay", 8, 3),
    ("due", 11, 3),
    ("go", 11, 3),
    ("bear", 6, 3),
    ("claim", 3, 3),
    ("settle", 10, 3),
    ("halt", ONCE, ONCE),
    ("float sum", 10, 3),
    ("float product", 9, 3),
    ("inherited", 11, 3),
    ("hidden lines", 14, 0),
    ("hidden cells", 13, 0),
    ("hidden ends", ONCE, 0),
    ("blind", ONCE, ONCE),
    ("grown cells", 13, 3),
    ("pages", 8, 3),
    ("cells", 16, 13),
    ("lines", 16, 14),
    ("input", 15, 6),
    ("load over", 11, 11),
    ("store over", 11, 11),
    ("fault", ONCE, ONCE),
    ("too deep", ONCE, ONCE),
    ("stopped", ONCE, ONCE),
=======
/// Rows as a power of two: in a run of a program that is known, of a hidden one, and in a translation. Of what happens once there are always the fewest.
const ROWS: [(&str, usize, usize, usize); 47] = [
    ("alu imm", 17, 17, 17),
    ("alu", 16, 16, 16),
    ("branch imm", 16, 15, 16),
    ("branch", 14, 12, 14),
    ("compare imm", 13, 11, 14),
    ("compare", 13, 11, 13),
    ("shift imm", 15, 16, 15),
    ("shift", 11, 11, 11),
    ("mul", 12, 13, 13),
    ("div", 11, 10, 9),
    ("mov", 14, 14, 14),
    ("const", 16, 15, 16),
    ("select", 13, 11, 13),
    ("load", 16, 15, 17),
    ("store", 16, 16, 16),
    ("put", 15, 15, 14),
    ("get", 13, 13, 12),
    ("call", 13, 15, 12),
    ("call indirect", 12, 13, 3),
    ("return", 13, 13, 12),
    ("show", 10, 11, 3),
    ("grow", 10, 10, 3),
    ("sha256", 9, 10, 5),
    ("blake3", 4, 12, 7),
    ("look", 13, 13, 3),
    ("pay", 10, 10, 3),
    ("go", 10, 12, 3),
    ("bear", 6, 6, 3),
    ("settle", 10, 11, 3),
    ("halt", ONCE, ONCE, ONCE),
    ("float sum", 10, 11, 3),
    ("float product", 9, 9, 3),
    ("inherited", 11, 11, 3),
    ("hidden lines", 0, 13, 0),
    ("hidden cells", 0, 12, 0),
    ("hidden ends", 0, ONCE, 0),
    ("blind", ONCE, ONCE, ONCE),
    ("grown cells", 11, 11, 3),
    ("pages", 12, 12, 3),
    ("cells", 16, 16, 13),
    ("lines", 17, 16, 14),
    ("input", 13, 13, 6),
    ("load over", 12, 10, 11),
    ("store over", 12, 10, 11),
    ("fault", ONCE, ONCE, ONCE),
    ("too deep", ONCE, ONCE, ONCE),
    ("stopped", ONCE, ONCE, ONCE),
>>>>>>> theirs
];
const ONCE: usize = usize::MAX;

/// The tables of a class, chip by chip.
pub fn of_class(kind: Kind, class: usize, shards: usize) -> Vec<Option<usize>> {
    let rows = ROWS.iter().enumerate();
    rows.map(|(k, (_, known, hidden, translation))| {
        let there = match k {
            BLIND => shards > 1,
            k if HIDDEN.contains(&k) => kind == Kind::Hidden,
            _ => true,
        };
        let listed = match kind {
            Kind::Known => *known,
            Kind::Hidden => *hidden,
            Kind::Translation => *translation,
        };
        there.then(|| match listed {
            ONCE => LEAST,
            _ => (listed + class).saturating_sub(LISTED).max(LEAST),
        })
    })
    .collect()
}

/// The smallest class that has room for these rows, or the largest that commits to at most so many words, in as many shards as it takes. `least`: the smallest class that there can be.
pub fn class_for(kind: Kind, rows: &[usize], least: usize, most_words: usize) -> Result<(usize, usize), Error> {
    let largest = most_words.checked_ilog2().unwrap_or(0) as usize;
    let largest = largest.min(*CLASSES.end());
    let least = least.max(*CLASSES.start());
    if largest < least {
        return Err("less room than the smallest proof takes".into());
    }
    let shards = |class| {
        let each = rows.iter().zip(of_class(kind, class, 1));
        each.filter_map(|(rows, log)| Some(rows.div_ceil(1 << log?)))
            .max()
            .map_or(1, |n| rounded(n.max(1)))
    };
    let one = (least..=largest).find(|class| shards(*class) == 1);
    Ok(one.map_or_else(|| (largest, shards(largest)), |class| (class, 1)))
}

/// Up to the next number with only its three highest bits.
fn rounded(n: usize) -> usize {
    let low = n.ilog2().saturating_sub(2);
    n.div_ceil(1 << low) << low
}

#[cfg(test)]
mod tests {
    use binius_m4_verifier::BatchCommitLayout;

    use super::*;
    use crate::{machine::chips, wide::Shape};

    #[test]
    fn every_class_commits_to_what_it_says() {
        assert_eq!(crate::drawn::n_queries(1), 241);
        let all: Vec<_> = chips()
            .iter()
            .map(|c| (c.name, c.constraint_system()))
            .collect();
        assert!(
            all.iter()
                .map(|(name, _)| *name)
                .eq(ROWS.map(|(name, ..)| name))
        );
        for kind in [Kind::Known, Kind::Hidden, Kind::Translation] {
            for class in CLASSES {
                for shards in [1, 2] {
                    let tables = all.iter().zip(of_class(kind, class, shards));
                    let lens = tables.filter_map(|((_, cs), log)| {
                        Some(BatchCommitLayout::for_constraint_system(cs, log?).n_witness_elems)
                    });
                    let lens: Vec<usize> = lens.collect();
                    let none = vec![(0, 0); lens.len()];
                    let words = 2usize << Shape::new(lens, none, 1).log_len();
                    assert_eq!(words, 1 << class, "{kind:?} {class} {shards}");
                }
            }
        }
    }

    #[test]
    fn a_class_has_room_for_the_rows() {
        let rows = |n: usize| -> Vec<usize> {
            let each = ROWS.iter().enumerate();
            each.map(|(k, (_, _, listed, _))| match k {
                BLIND => 0,
                _ if *listed == ONCE => n.min(1),
                _ => n,
            })
            .collect()
        };
        for n in [0, 1, 9, 100, 5000] {
            let rows = rows(n);
            for most in [20, 23, 27] {
                let (class, shards) = class_for(Kind::Hidden, &rows, 0, 1 << most).unwrap();
                assert!(class <= most);
                for (rows, log) in rows.iter().zip(of_class(Kind::Hidden, class, shards)) {
                    assert!(*rows <= log.map_or(0, |log| shards << log));
                }
            }
        }
        assert!(class_for(Kind::Known, &rows(1), 0, (1 << 20) - 1).is_err());
        let to = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 21, 33, 100].map(rounded);
        assert_eq!(
            to,
            [1, 2, 3, 4, 5, 6, 7, 8, 10, 10, 12, 14, 16, 20, 24, 40, 112]
        );
    }
}
