//! How many rows the tables of a proof have.
//!
//! Tables just large enough would tell roughly how often each kind of instruction ran. So all tables of a proof with a secret grow together, by one list for all programs, and only its class shows: how
//! many words are committed to for each shard, as a power of two. Beside it shows how many shards there are, in four steps for each power of two.
//!
//! The lists are fitted to measured runs of the shared cases (`proofs/system/cases.json`), from programs that filter text, spend private notes and work on a drive to loops that do one thing only:
//! for known programs to 94, for hidden ones to the 40 that such a program can run. A hidden program hashes its own lines, two rows of BLAKE3 for three of them, and nothing else has such rows. Whatever does much more of one thing
//! than these pays with a larger class or more shards.
//!
//! What runs beside the system is another kind of program, so it has a list of its own: fitted to 132 commands as people give them in the sandbox (files, git, archives, node, shell scripts), and to the shared cases with half the
//! weight. `examples/cases.rs` with ROWS says how many rows each takes. Five of six of these commands take 4 or 8 shards of 2^24 words by it, and few more than 32. It leaves room for the tables of a module (`folded::TABLES`):
//! each table lies at a place of its own size, so what fits by the sum of its words may take twice the room.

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
    /// A run of a program that is known, alone.
    Known,
    /// The same beside the system.
    Beside,
    Hidden,
    Translation,
}

impl Kind {
    /// Whether everybody knows the program, and could run it again.
    pub fn is_known(self) -> bool {
        matches!(self, Self::Known | Self::Beside)
    }
}

/// The largest is as large as a code can be (`system::Soundness`).
pub const CLASSES: std::ops::RangeInclusive<usize> = 20..=29;
/// The class that the lists are for. Each table has twice the rows in the next one.
const LISTED: usize = 24;
/// Rows as a power of two: in a run of a program that is known, of one beside the system, of a hidden one, and in a translation. Of what happens once there are always the fewest.
const ROWS: [(&str, usize, usize, usize, usize); 50] = [
    ("alu imm", 17, 17, 17, 17),
    ("alu", 16, 16, 16, 16),
    ("branch imm", 16, 16, 15, 16),
    ("branch", 14, 15, 12, 14),
    ("compare imm", 13, 14, 11, 14),
    ("compare", 13, 13, 11, 13),
    ("shift imm", 15, 15, 16, 15),
    ("shift", 11, 12, 11, 11),
    ("mul", 12, 12, 13, 13),
    ("div", 11, 11, 10, 9),
    ("mov", 14, 15, 14, 14),
    ("const", 16, 15, 15, 16),
    ("select", 13, 13, 11, 13),
    ("load", 16, 16, 15, 17),
    ("store", 16, 15, 16, 16),
    ("put", 15, 15, 15, 14),
    ("get", 13, 14, 13, 12),
    ("call", 13, 13, 15, 12),
    ("call indirect", 12, 12, 13, 8),
    ("return", 13, 13, 13, 12),
    ("show", 10, 11, 11, 3),
    ("grow", 10, 12, 10, 3),
    ("sha256", 9, 9, 10, 5),
    ("blake3", 4, 3, 12, 7),
    ("look", 13, 13, 13, 3),
    ("pay", 10, 10, 10, 3),
    ("due", 11, 15, 11, 3),
    ("go", 10, 10, 12, 3),
    ("bear", 6, 9, 6, 3),
    ("rest", 3, 8, 3, 3),
    ("claim", 3, 6, 3, 3),
    ("settle", 10, 9, 11, 3),
    ("halt", ONCE, ONCE, ONCE, ONCE),
    ("float sum", 10, 11, 11, 3),
    ("float product", 9, 11, 9, 3),
    ("inherited", 11, 13, 11, 3),
    ("hidden lines", 0, 0, 13, 0),
    ("hidden cells", 0, 0, 12, 0),
    ("hidden ends", 0, 0, ONCE, 0),
    ("blind", ONCE, ONCE, ONCE, ONCE),
    ("grown cells", 11, 13, 11, 3),
    ("pages", 12, 12, 12, 3),
    ("cells", 16, 15, 16, 13),
    ("lines", 17, 16, 16, 14),
    ("input", 13, 13, 13, 6),
    ("load over", 12, 13, 10, 11),
    ("store over", 12, 11, 10, 11),
    ("fault", ONCE, ONCE, ONCE, ONCE),
    ("too deep", ONCE, ONCE, ONCE, ONCE),
    ("stopped", ONCE, ONCE, ONCE, ONCE),
];
const ONCE: usize = usize::MAX;

/// The tables of a class, chip by chip.
pub fn of_class(kind: Kind, class: usize, shards: usize) -> Vec<Option<usize>> {
    let rows = ROWS.iter().enumerate();
    rows.map(|(k, (_, known, beside, hidden, translation))| {
        let there = match k {
            BLIND => shards > 1,
            k if HIDDEN.contains(&k) => kind == Kind::Hidden,
            _ => true,
        };
        let listed = match kind {
            Kind::Known => *known,
            Kind::Beside => *beside,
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
        for kind in [Kind::Known, Kind::Beside, Kind::Hidden, Kind::Translation] {
            for class in CLASSES {
                for shards in [1, 2] {
                    let tables = all.iter().zip(of_class(kind, class, shards));
                    let lens = tables.filter_map(|((_, cs), log)| {
                        Some(BatchCommitLayout::for_constraint_system(cs, log?).n_witness_elems)
                    });
                    let lens: Vec<usize> = lens.collect();
                    let words = 2usize << Shape::new(lens, vec![], 1).log_len();
                    assert_eq!(words, 1 << class, "{kind:?} {class} {shards}");
                }
            }
        }
    }

    #[test]
    fn a_class_has_room_for_the_rows() {
        let rows = |n: usize| -> Vec<usize> {
            let each = ROWS.iter().enumerate();
            each.map(|(k, (_, _, _, listed, _))| match k {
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
