//! What stands around a run of drawn seats: an owner's dealing before it, and after it the masked outputs that all of them open.
mod common;
use chronolog_engine::dealt::{dealt, held};
use chronolog_engine::seat::Run;
use chronolog_engine::{masked, misfits, open_drawn, Circuit, Gate, Group, Seat, Shares};
use chronolog_shares::ring::Elem;
use common::*;

/// Of five seats any three can read. Two more stand by.
const T: u8 = 2;
const N: u8 = 7;

/// The sealed texts of all seats in their order: keys for the first `T`, and shares for the others.
fn texts(words: &[u64], bits: &[u8], m: &mut Made) -> Vec<Vec<u8>> {
    let keys: Vec<[u8; 32]> = (0..T).map(|_| m.key()).collect();
    let above = dealt(T, N, words, bits, &keys).unwrap();
    assert_eq!(above.len(), usize::from(N - T));
    keys.iter().map(|k| k.to_vec()).chain(above).collect()
}
/// The first so many words and bits of a seat's shares, and the rest.
fn split(mut all: Shares<Elem<u64>>, words: usize, bits: usize) -> [Shares<Elem<u64>>; 2] {
    let rest = Shares { words: all.words.split_off(words), bits: all.bits.split_off(bits) };
    [all, rest]
}

struct Played {
    circuit: Circuit,
    group: Group,
    /// What each seat that computed shows the others.
    shown: Vec<Shares<Elem<u64>>>,
    /// The pads of the outputs, as numbers.
    pads: Vec<u64>,
}
/// `small()` among five of the seven.
fn played(places: &[u8], m: &mut Made) -> Played {
    let circuit = small();
    let (mut words, mut bits) = apart(&circuit, &SMALL);
    let (w, b) = (words.len(), bits.len());
    let pad = [m.next(), m.next()];
    let pad_bits = [1u8, 0, 1];
    words.extend(pad);
    bits.extend(pad_bits);
    let texts = texts(&words, &bits, m);
    let group = Group::drawn(places, T).unwrap();
    let parts: Vec<_> = places.iter().map(|seat| split(held(&texts[usize::from(*seat) - 1], words.len(), bits.len()).unwrap(), w, b)).collect();
    let context = m.key();
    let mut seats: Vec<_> = parts.iter().enumerate().map(|(place, [inputs, _])| Seat::drawn(&Run { circuit: &circuit, place, context, seed: m.key() }, &group, inputs.clone()).unwrap()).collect();
    let outputs = play(&mut seats, |_, _, _, _| {}).outputs().expect("a seat stopped");
    let shown = outputs.iter().zip(&parts).map(|(outputs, [_, pads])| masked(&circuit, outputs, pads).unwrap()).collect();
    Played { circuit, group, shown, pads: vec![pad[0], pad[1] & 0xffff_ffff, 1, 0b10] }
}

#[test]
fn a_dealing_computes_and_opens_to_outputs_under_their_pads() {
    for places in [[1, 2, 3, 4, 5], [2, 3, 5, 6, 7]] {
        let p = played(&places, &mut Made(11));
        let right = p.circuit.eval(&SMALL).unwrap();
        let opened = open_drawn(&p.circuit, &p.group, &p.shown).unwrap();
        // 64 and 32 bits are added to, and bits turned
        assert_eq!(opened, [right[0].wrapping_add(p.pads[0]), (right[1] + p.pads[1]) & 0xffff_ffff, right[2] ^ p.pads[2], right[3] ^ p.pads[3]]);
        assert!(opened[..2] != right[..2]);
    }
}

/// So nobody who shows something wrong brings an honest seat to another output.
#[test]
fn shares_open_only_if_all_of_them_fit() {
    for liar in 0..5 {
        let change: [fn(&mut Shares<Elem<u64>>); 4] = [|s| s.words[0].c0 ^= 1, |s| s.words[1].c4 ^= 1 << 31, |s| s.bits[0] ^= 1, |s| s.bits[2] ^= 16];
        for change in change {
            let mut p = played(&[1, 2, 3, 4, 5], &mut Made(12));
            change(&mut p.shown[liar]);
            assert!(open_drawn(&p.circuit, &p.group, &p.shown).is_none());
        }
    }
}

/// Two of five are already as many as could have a polynomial of their own.
#[test]
fn who_is_off_is_found_up_to_half_of_t() {
    let change: [fn(&mut Shares<Elem<u64>>); 4] = [|s| s.words[0].c0 ^= 1, |s| s.words[1].c4 ^= 1 << 31, |s| s.bits[0] ^= 1, |s| s.bits[2] ^= 16];
    for places in [[1, 2, 3, 4, 5], [2, 3, 5, 6, 7]] {
        for change in change {
            for liar in 0..5 {
                let mut p = played(&places, &mut Made(15));
                assert_eq!(misfits(&p.circuit, &p.group, &p.shown), Some(vec![]));
                change(&mut p.shown[liar]);
                assert_eq!(misfits(&p.circuit, &p.group, &p.shown), Some(vec![liar]));
                change(&mut p.shown[(liar + 1) % 5]);
                // The same change to both can leave another polynomial, so this one is changed in another place too
                p.shown[(liar + 1) % 5].words[0].c3 ^= 4;
                assert_eq!(misfits(&p.circuit, &p.group, &p.shown), None);
            }
        }
    }
}

#[test]
fn what_drawn_seats_show_is_cut() {
    for s in played(&[1, 2, 3, 4, 5], &mut Made(13)).shown {
        let e = s.words[1];
        assert!([e.c0, e.c1, e.c2, e.c3, e.c4].iter().all(|c| c >> 32 == 0), "the second output has 32 bits");
        assert!(s.bits.iter().all(|b| *b < 32));
    }
}

/// With one seed for both, a word's share would say the bits'.
#[test]
fn words_and_bits_have_seeds_of_their_own() {
    let s = held(&[7; 32], 1, 64).unwrap();
    assert!((0..64).any(|i| u64::from(s.bits[i] & 1) != s.words[0].c0 >> i & 1));
}

#[test]
fn what_is_no_dealing_is_refused() {
    let mut m = Made(14);
    let keys = [m.key(), m.key()];
    assert!(dealt(T, N, &[1], &[1], &keys).is_some());
    assert!(dealt(T, N, &[1], &[2], &keys).is_none() && dealt(T, N, &[1], &[1], &keys[..1]).is_none() && dealt(T, 2, &[1], &[1], &keys).is_none() && dealt(0, N, &[1], &[1], &[]).is_none() && dealt(T, 32, &[1], &[1], &keys).is_none());
    let text = &dealt(T, N, &[1], &[1; 65], &keys).unwrap()[0];
    assert_eq!(text.len(), 3 * 40);
    assert!(held(text, 1, 65).is_some());
    assert!(held(text, 1, 64).is_none() && held(text, 2, 65).is_none() && held(&text[1..], 1, 65).is_none() && held(&[], 1, 0).is_none());
    let empty = Circuit { inputs: vec![64], gates: vec![Gate::Lin { k: 64, add: 0, of: vec![(1, 0)] }], outputs: vec![(64, vec![1])] };
    let one = held(&[7; 32], 1, 0).unwrap();
    assert!(masked(&empty, &one, &one).is_some() && masked(&empty, &one, &held(&[7; 32], 2, 0).unwrap()).is_none());
}
