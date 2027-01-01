//! A round from contributions to numbers (docs/HOMOMORPHIC.md §8, §9).
#![cfg(feature = "rounds")]

use chronolog_he::ceremony::{check_key, coin, intake_key};
use chronolog_he::codec::{encode, Record, Scope, Val};
use chronolog_he::committee::Committee;
use chronolog_he::kind::Kind;
use chronolog_he::round::{add_shares, counted, give, give_keys, numbers, open_share, verify, Input, Value};
use chronolog_he::round_records::{Contribution, HeHeader, Opening, Round};
use chronolog_he::HeError;

fn round(kind: Kind) -> Round {
    let scope = Scope { domain: [2; 32], topic: "t".into(), program: [4; 32] };
    Round { eid: [1; 32], scope, nonce: [3; 32], kind, each: true, numbers: 100, life: 86_400_000, min_contributions: 1 }
}
struct Given {
    path: Vec<u8>,
    row: Vec<u8>,
    keys: Vec<u8>,
    share: Vec<u8>,
}
impl Given {
    fn input(&self) -> Input<'_> {
        Input { path: &self.path, row: Some(&self.row), keys: &self.keys, share: &self.share }
    }
}
fn seeds(c: &Committee) -> Vec<[u8; 32]> {
    (0..c.subsets()).map(|r| [r as u8 + 10; 32]).collect()
}
fn contribute(c: &Committee, round: &Round, i: u8, weight: u32, value: &Value) -> Given {
    let intake: Vec<_> = seeds(c).iter().map(intake_key).collect();
    let coins: Vec<_> = (0..c.subsets()).map(|r| [r as u8 ^ (i + 1); 32]).collect();
    let (keys, secrets) = give_keys(&intake, &coins).unwrap();
    let (path, nonce) = (encode(&Val::Array(vec![i.into()])), [i; 16]);
    let share = give(round, &path, value, &secrets, &nonce, &[i; 64]).unwrap();
    let budget = if let Value::Order { budget, .. } = value { Some(*budget) } else { None };
    let name = chronolog_he::content::content_name;
    let row = Contribution { round: round.rid(), nonce, weight, budget, keys: name(&keys), share: name(&share) }.encode();
    Given { path, row, keys, share }
}
fn run(c: &Committee, round: &Round, given: &[Given], ranges: &[(u32, u32)]) -> (Vec<bool>, Vec<u64>, Vec<u64>) {
    let (seeds, rid) = (seeds(c), round.rid());
    let inputs: Vec<Input> = given.iter().map(Given::input).collect();
    let check = check_key(&seeds.iter().map(|s| coin(s, &rid)).collect::<Vec<_>>());
    let said: Vec<Vec<u8>> = (0..).zip(&seeds).map(|(r, s)| verify(round, c, r, s, &check, &inputs).unwrap()).collect();
    let good = counted(round, c, &check, &inputs, &said.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap();
    let rows: Vec<Option<&[u8]>> = inputs.iter().map(|i| i.row).collect();
    let header = HeHeader::of(rid, 0, &rows, &good).unwrap();
    assert_eq!(HeHeader::decode(&header.encode()).unwrap(), header);
    let open = |each: bool| {
        let inputs_at = chronolog_he::circuit::Inputs::List(given.iter().map(|g| g.path.clone()).collect());
        let opening = Opening { round: rid, inputs: inputs_at, each, ranges: ranges.to_vec() };
        assert_eq!(opening.judge(round, &header, 100), Ok((ranges.len() * if each { given.len() } else { 1 }) as u32));
        let of = std::iter::once(None).chain((0..).zip(&seeds).map(Some));
        let shares: Vec<Vec<u8>> = of
            .map(|of| {
                // In two pieces, as a seat does it
                let (a, b) = inputs.split_at(1);
                let (x, y) = (open_share(round, c, of, &opening, a, &good[..1]).unwrap(), open_share(round, c, of, &opening, b, &good[1..]).unwrap());
                if each { [x, y].concat() } else { add_shares(&x, &y).unwrap() }
            })
            .collect();
        numbers(&shares.iter().map(Vec::as_slice).collect::<Vec<_>>()).unwrap()
    };
    (good.clone(), open(false), open(true))
}

#[test]
fn every_kind_adds_up() {
    let order = Kind::Order { levels: 16, first: 5, step: 3, scale: 2, most: 100 };
    let cases = [
        (Kind::Choose { k: 8, most: 2 }, Value::Choose(vec![1, 7]), Value::Choose(vec![1]), vec![(1, 1), (0, 7)], [4, 7, 1, 2]),
        (Kind::Numbers { len: 3, most: 1000 }, Value::Numbers(vec![1, 1000, 3]), Value::Numbers(vec![0, 5, 9]), vec![(0, 2), (1, 1)], [3026, 3005, 1004, 1000]),
        (Kind::Spread { bits: 16 }, Value::Spread(65535), Value::Spread(2), vec![(0, 0), (1, 1)], [196607, 3 * 65535 * 65535 + 4, 65535, 65535 * 65535]),
        // 100 units at 5 + 15·3 = 50 cost 5,000, which is what the budget covers
        (order, Value::Order { level: 15, amount: 100, budget: 2500 }, Value::Order { level: 0, amount: 7, budget: 9000 }, vec![(0, 15), (15, 15)], [307, 300, 100, 100]),
    ];
    for c in [Committee::new(4, 1).unwrap(), Committee::new(7, 2).unwrap()] {
        for (kind, a, b, ranges, want) in &cases {
            let round = round(*kind);
            assert_eq!(Round::decode(&round.encode()).unwrap(), round);
            let given = [contribute(&c, &round, 0, 3, a), contribute(&c, &round, 1, 1, b)];
            assert!(given.iter().all(|g| g.share.len() == kind.share_len(&c)));
            let (good, sums, each) = run(&c, &round, &given, ranges);
            assert_eq!((good, &sums[..], &each[..2]), (vec![true; 2], &want[..2], &want[2..]), "{kind:?}");
        }
    }
}

#[test]
fn what_was_changed_or_copied_does_not_count() {
    let (c, round) = (Committee::new(4, 1).unwrap(), round(Kind::Choose { k: 8, most: 1 }));
    let fresh = |i| contribute(&c, &round, i, 1, &Value::Choose(vec![3]));
    let len = fresh(0).share.len();
    // A joint randomness part, the contribution, its proof and the blind
    for at in [0, 32 * 5, len - 48, len - 1] {
        let mut bad = fresh(1);
        bad.share[at] ^= 1;
        assert_eq!(run(&c, &round, &[fresh(0), bad], &[(3, 3)]).1, [1], "byte {at}");
    }
    let mut bad = fresh(1);
    bad.keys[1088 * 2] ^= 1;
    let copied = Given { path: fresh(2).path, ..fresh(0) };
    let mut short = fresh(3);
    short.share.pop();
    let (good, sums, each) = run(&c, &round, &[fresh(0), bad, copied, short], &[(3, 3)]);
    assert_eq!((good, sums, each), (vec![true, false, false, false], vec![1], vec![1, 0, 0, 0]));
}

#[test]
fn nobody_makes_what_the_kind_does_not_take() {
    let order = Kind::Order { levels: 4, first: 5, step: 1, scale: 1, most: 10 };
    let refused = [
        (Kind::Choose { k: 4, most: 1 }, Value::Choose(vec![0, 1]), HeError::Value),
        (Kind::Choose { k: 4, most: 2 }, Value::Choose(vec![1, 1]), HeError::Value),
        (Kind::Numbers { len: 1, most: 9 }, Value::Numbers(vec![10]), HeError::Value),
        (Kind::Spread { bits: 4 }, Value::Spread(16), HeError::Value),
        (order, Value::Order { level: 0, amount: 11, budget: 999 }, HeError::Value),
        (order, Value::Order { level: 1, amount: 2, budget: 11 }, HeError::Value),
        (order, Value::Spread(1), HeError::Kind),
    ];
    for (kind, value, why) in refused {
        let path = encode(&Val::Array(vec![]));
        assert_eq!(give(&round(kind), &path, &value, &[[0; 32]; 4], &[0; 16], &[0; 64]), Err(why), "{value:?}");
    }
}
