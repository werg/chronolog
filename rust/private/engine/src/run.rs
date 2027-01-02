//! A run: level by level, with a check at the end of each segment and before anything leaves the group.
use crate::check::{check, Claims};
use crate::line::{Kind, Stop};
use crate::plan::{Local, Plan, Wire};
use crate::scheme::{Round, Scheme};
use crate::seat::Shares;
use crate::word::Bits;
use alloc::vec::Vec;

pub(crate) async fn run<S: Scheme>(mut s: S, plan: &Plan, inputs: Shares<S::Share<u64>>) -> Result<Shares<S::Share<u64>>, Stop> {
    let entered = s.enter(inputs, &plan.input_words).await?;
    let (mut words, mut bits) = (entered.inputs.words, entered.inputs.bits);
    words.resize(plan.words, S::none::<u64>());
    bits.resize(plan.bits, 0);
    let (mut claims, mut lane_claims) = (Claims::<S, u64>::new(), Claims::<S, Bits>::new());
    (claims.zeros, lane_claims.zeros) = (entered.zero_words, entered.zero_lanes);
    for level in &plan.levels {
        for step in &level.local {
            match step {
                Local::LinWord { to, add, of } => {
                    words[*to as usize] = of.iter().fold(s.known(*add), |sum, (c, w)| S::plus::<u64>(&sum, &S::by::<u64>(&words[*w as usize], c)))
                }
                Local::LinBit { to, flip, of } => bits[*to as usize] = of.iter().fold(if *flip { s.one_bit() } else { 0 }, |sum, w| sum ^ bits[*w as usize]),
                Local::PartBit { to, of, part, place } => bits[*to as usize] = s.part_bit(&words[*of as usize], *part, *place),
                Local::PartWord { to, of, part } => words[*to as usize] = s.part_word(bits[*of as usize], *part),
            }
        }
        if level.sends() {
            let pairs: Vec<Vec<(S::Share<Bits>, S::Share<Bits>)>> = level.lanes.iter().map(|lanes| gathered::<S>(lanes, &bits)).collect();
            let sum = |of: &[(u32, u32)]| of.iter().fold(S::no_term::<u64>(), |sum, (a, b)| S::term::<u64>(&sum, &words[*a as usize], &words[*b as usize]));
            let round = Round {
                words: level.dots.iter().map(|(_, width, of)| (sum(of), *width)).collect(),
                lanes: pairs
                    .iter()
                    .zip(&level.lanes)
                    .map(|(p, lanes)| (p.iter().fold(S::no_term::<Bits>(), |sum, (x, y)| S::term::<Bits>(&sum, x, y)), lanes.len() as u8))
                    .collect(),
                opens: level.opens.iter().map(|(_, h, of)| (words[*of as usize], *h)).collect(),
                blends: level.blends.iter().map(|(_, width, of)| (bits[*of as usize], *width)).collect(),
                covers: [false; 2],
            };
            let got = s.round(round).await?;
            for ((_, width, of), z) in level.dots.iter().zip(&got.claims) {
                claims.push(of.iter().map(|(a, b)| (words[*a as usize], words[*b as usize])), *z, *width);
            }
            for ((to, _, _), z) in level.dots.iter().zip(&got.words) {
                words[*to as usize] = *z;
            }
            for (((lanes, pairs), z), claim) in level.lanes.iter().zip(pairs).zip(&got.lanes).zip(&got.lane_claims) {
                lanes.iter().enumerate().for_each(|(i, (to, _))| bits[*to as usize] = S::scatter(z, i));
                // The lanes that nothing uses have 0
                lane_claims.push(pairs.into_iter(), S::by::<Bits>(claim, &Bits::shade(lanes.len() as u8)), 64);
            }
            for ((to, _, _), opened) in level.opens.iter().zip(&got.opens) {
                bits[*to as usize..*to as usize + opened.len()].copy_from_slice(opened);
            }
            for ((to, _, _), word) in level.blends.iter().zip(&got.blends) {
                words[*to as usize] = *word;
            }
            claims.zeros.extend(got.zero_words);
            lane_claims.zeros.extend(got.zero_lanes);
        }
        if level.check {
            check(&mut s, core::mem::replace(&mut claims, Claims::new()), core::mem::replace(&mut lane_claims, Claims::new())).await?;
        }
    }
    let mut out = Shares { words: Vec::new(), bits: Vec::new() };
    for (k, wire) in &plan.outputs {
        match wire {
            // What lies above the word's bits is no part of the output
            Wire::Word(i) => out.words.push(S::cut(&words[*i as usize], *k)),
            Wire::Bit(i) => out.bits.push(bits[*i as usize]),
        }
    }
    Ok(out)
}

/// Product `j` of each of up to 64 sums side by side. Shorter ones are filled up with 0.
fn gathered<S: Scheme>(lanes: &[(u32, Vec<(u32, u32)>)], bits: &[u8]) -> Vec<(S::Share<Bits>, S::Share<Bits>)> {
    let mut out = Vec::new();
    for j in 0..lanes[0].1.len() {
        let (mut x, mut y) = (S::none::<Bits>(), S::none::<Bits>());
        for (lane, (_, of)) in lanes.iter().enumerate() {
            if let Some((a, b)) = of.get(j) {
                S::gather(&mut x, bits[*a as usize], lane);
                S::gather(&mut y, bits[*b as usize], lane);
            }
        }
        out.push((x, y));
    }
    out
}
