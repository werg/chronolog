//! Who said what on one subject (docs/HOMOMORPHIC.md §5.5): `f + 1` seats that say the same settle it, and a seat's first post is its only one.

pub type Digest = [u8; 32];

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Tally {
    settled: bool,
    /// What was said, and by which seats, a bit for each. Once it is settled that is the only one left, with the bits of all who said anything.
    sides: Vec<(Digest, u16)>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Vote {
    /// The seat had said something on this already. This changes nothing.
    Again,
    Counted,
    /// This one made them enough. `against`: who had said something else, and what.
    Settles { against: Vec<(u8, Digest)> },
    /// It was settled before.
    Late { same: bool },
}

pub fn bit(seat: u8) -> u16 {
    1 << seat
}
/// The seats of a mask, ascending.
pub fn seats(mask: u16) -> Vec<u8> {
    (0..16).filter(|s| mask >> s & 1 == 1).collect()
}

impl Tally {
    pub fn settled(&self) -> Option<&Digest> {
        self.sides.first().filter(|_| self.settled).map(|(d, _)| d)
    }
    pub fn vote(&mut self, seat: u8, digest: Digest, quorum: usize) -> Vote {
        if self.sides.iter().any(|(_, by)| by & bit(seat) != 0) {
            return Vote::Again;
        }
        if self.settled {
            self.sides[0].1 |= bit(seat);
            return Vote::Late { same: self.sides[0].0 == digest };
        }
        let side = self.sides.iter().position(|(d, _)| *d == digest).unwrap_or_else(|| {
            self.sides.push((digest, 0));
            self.sides.len() - 1
        });
        self.sides[side].1 |= bit(seat);
        if (self.sides[side].1.count_ones() as usize) < quorum {
            return Vote::Counted;
        }
        let others = self.sides.iter().filter(|(d, _)| *d != digest);
        let against = others.flat_map(|(d, by)| seats(*by).into_iter().map(move |s| (s, *d))).collect();
        let all = self.sides.iter().fold(0, |all, (_, by)| all | by);
        (self.settled, self.sides) = (true, vec![(digest, all)]);
        Vote::Settles { against }
    }
}

/// How many tallies lie in one row. With 13 seats a subset has 9 members, so a row has at most 8·(1 + 9·34) bytes.
pub const TOGETHER: u32 = 8;

/// A byte for how many sides, its highest bit for settled, and each side with its seats.
pub fn write(all: &[Tally]) -> Vec<u8> {
    let mut out = Vec::new();
    for t in all {
        out.push(t.sides.len() as u8 | (t.settled as u8) << 7);
        for (digest, by) in &t.sides {
            out.extend(digest);
            out.extend(by.to_le_bytes());
        }
    }
    out
}
/// Nothing is `TOGETHER` tallies in which nobody said anything.
pub fn read(row: Option<Vec<u8>>) -> Vec<Tally> {
    let Some(row) = row else { return vec![Tally::default(); TOGETHER as usize] };
    let mut rest = &row[..];
    let all = (0..TOGETHER).map(|_| {
        let head = rest[0];
        rest = &rest[1..];
        let sides = (0..head & 127).map(|_| {
            let (side, more) = rest.split_at(34);
            rest = more;
            (side[..32].try_into().expect("32 bytes"), u16::from_le_bytes([side[32], side[33]]))
        });
        let sides = sides.collect();
        Tally { settled: head >> 7 == 1, sides }
    });
    all.collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    const A: Digest = [1; 32];
    const B: Digest = [2; 32];

    #[test]
    fn f_plus_one_settle_and_f_never_do() {
        let mut t = Tally::default();
        assert_eq!(t.vote(0, B, 2), Vote::Counted);
        // However often it says so, and whatever else it says then
        assert_eq!((t.vote(0, B, 2), t.vote(0, A, 2)), (Vote::Again, Vote::Again));
        assert_eq!((t.vote(1, A, 2), t.settled()), (Vote::Counted, None));
        assert_eq!(t.vote(2, A, 2), Vote::Settles { against: vec![(0, B)] });
        assert_eq!(t.settled(), Some(&A));
        assert_eq!((t.vote(3, B, 2), t.vote(4, A, 2), t.vote(0, A, 2)), (Vote::Late { same: false }, Vote::Late { same: true }, Vote::Again));
        assert_eq!(t.settled(), Some(&A));
    }
    #[test]
    fn tallies_come_back_as_they_were_written() {
        let mut all = read(None);
        for seat in 0..3 {
            all[2].vote(seat, A, 2);
            all[7].vote(seat, [seat; 32], 5);
        }
        assert_eq!(read(Some(write(&all))), all);
    }
}
