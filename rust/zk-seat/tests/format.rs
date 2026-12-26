//! The prototype's lists are Chronolog's state tree, bit for bit, and its table gives the same digests.
use chronolog_tree::{Edit, Key, Keys, StateKeys, Store, What, hash, keys, layout};
use chronolog_zk_seat::list::*;
use chronolog_zk_seat::sample::{noise, sample, NOW};
use chronolog_zk_seat::{Val, trace};

fn in_the_tree(records: &[[u8; 64]], state_key: Option<&[u8; 32]>) -> [u8; 32] {
    let key = state_key.map(Key::root);
    let mut store = Store::new();
    // { "seats": [] }, then the records one after another
    let mut tree = store.build(&[0xa1, 0x65, b's', b'e', b'a', b't', b's', 0x80], key.as_ref()).unwrap();
    let paths: Vec<Vec<Vec<u8>>> = (0..records.len()).map(|i| vec![layout::text("seats"), layout::number(i as i64)]).collect();
    let edits: Vec<Edit> = paths.iter().zip(records).map(|(path, r)| Edit { path, what: What::Record(r) }).collect();
    let opens = key.map(|k| StateKeys::new(&[k]).unwrap());
    tree = store.edit(tree, &edits, opens.as_ref().map(Keys::State)).unwrap();
    store.digest(tree)
}

#[test]
fn a_list_of_seats_has_the_root_that_the_tree_gives_it() {
    for count in [1usize, 2, 3, 5, 8, 100] {
        let records: Vec<_> = (0..count as u64).map(|i| seat(&noise(i), &noise(i + 1000), i, 0, 0, NOW, NOW)).collect();
        let place = layout::place(&layout::text("seats"));
        let map = |under: [u8; 32]| layout::top(&hash::pair(&keys::MAP_LEAF, &place, &under), layout::Kind::Map, 1);
        assert_eq!(map(List::new(records.clone(), None).digest()), in_the_tree(&records, None), "public, {count}");

        let state_key = noise(77);
        let root = Key::root(&state_key);
        let inside = layout::inside(&root.inside, &layout::At::Member(place));
        let list = List::new(records.clone(), Some(&inside)).digest();
        let blinded = |secret: &[u8; 32], d: [u8; 32]| layout::blind(&layout::salt(secret, &d), &d);
        let top = map(blinded(&layout::secret(&root.inside, &layout::At::Member(place)), list));
        assert_eq!(blinded(&root.secret, top), in_the_tree(&records, Some(&state_key)), "private, {count}");
    }
}

#[test]
fn the_table_comes_to_the_same_root_and_mark() {
    for kind in ["seat", "message", "total", "lasting", "map_message", "balance"] {
        for private in [true, false] {
            if !private && matches!(kind, "message" | "map_message" | "balance") { continue }
            for depth in [6, 10, 17] {
                let (shape, public, secret) = sample(kind, depth, private);
                let (_, root, mark) = trace::<Val>(shape, &public, &secret);
                assert_eq!((root, mark), (public.root, public.mark), "{shape:?}");
            }
        }
    }
}

/// The bytes that JavaScript hands over say the same as the Rust values.
#[test]
#[cfg(not(debug_assertions))]
fn bytes_in_proof_out() {
    use chronolog_zk_seat::ffi::*;
    for (kind, private) in [(0, 0), (1, 1), (2, 0), (2, 1), (3, 0), (4, 1), (5, 1)] {
        let size = shown_sample(kind, 6, private);
        let input = unsafe { std::slice::from_raw_parts(shown_at(), size) }.to_vec();
        let proof = prove(&input).expect("a proof");
        let statement = &input[..STATEMENT];
        assert!(check(&[statement, &proof].concat()), "{kind} {private}");
        for at in 0..STATEMENT {
            let mut other = statement.to_vec();
            other[at] ^= 1;
            assert!(!check(&[&other[..], &proof].concat()), "{kind} {private}: byte {at} of the statement is not bound");
        }
    }
}

/// Vectors from `packages/state-tree/vectors/seats-v1.json` (chronolog 0.5.0 normative format).
#[test]
fn seats_match_chronolog_state_tree_vectors() {
    fn from_hex(h: &str) -> [u8; 32] {
        let mut out = [0u8; 32];
        for i in 0..32 { out[i] = u8::from_str_radix(&h[2 * i..2 * i + 2], 16).unwrap(); }
        out
    }
    // From packages/state-tree/vectors/seats-v1.json: secrets[0]
    let secret = from_hex("b6dbe4ea39d513d6d32bcf0181543ba995bb288cf9b747f29590a7314f60a88b");
    let stays = from_hex("1b185b2c779a01dd37e6cf7fc31354ed61829fed6f88e4f81a5f5a16760e1f0b");
    assert_eq!(changing(&secret), from_hex("31aa1d0ac2a17c0a5f165f0c224e324b6874f89202cc971897eeb537c70b0018"));
    assert_eq!(lasting(&stays), from_hex("8229503117a97c27bd67524f9ecef6af058a13d469579123523552fc405e3013"));
    assert_eq!(commitment(&secret, &stays), from_hex("8b5c18cb5d1f4fa40612963951effb6f7e234dd6e663958303500007d91a2a38"));
    // From packages/state-tree/vectors/seats-v1.json: marks[0..3]
    let purpose0 = from_hex("409e62fe447aad288869b9a21c2f5f76e35248e2142251fc3996dec8d4acdede");
    assert_eq!(seat_mark(&secret, &purpose0, 0), from_hex("fa5c25248a87612c2dcfc23d89c28843a6c1b28f0c9d511f80870415c41d9e33"));
    assert_eq!(seat_mark(&secret, &purpose0, 7), from_hex("64467bc3c978389040c686232c7c023c8dbbd04280ce028caeaf278562dae1b8"));
    let purpose2 = from_hex("a2fa55a799fc99cef0df801cb60aa82e2f03e8fb73ba52bfcb6f9d543673266a");
    assert_eq!(seat_mark(&stays, &purpose2, u32::MAX), from_hex("8cf23b0014a0ea4752fa0f1061b74613862fcaec88cb7a328f4152f295e29b99"));
}

#[test]
fn outbox_row_head_fits_row_map_depth_for_six_fields() {
    use chronolog_zk_seat::plan::ROW_MAP_DEPTH;
    let hp = layout::place(&layout::text("head"));
    let others = ["author", "ends", "entry", "payload", "source"];
    let mut max_common = 0usize;
    for name in others {
        let p = layout::place(&layout::text(name));
        let mut d = 0usize;
        while d < 256 && layout::turn(&hp, d) == layout::turn(&p, d) { d += 1; }
        if d + 1 > max_common { max_common = d + 1; }
    }
    assert!(max_common <= ROW_MAP_DEPTH, "head depth {max_common} exceeds ROW_MAP_DEPTH={ROW_MAP_DEPTH}");
}
