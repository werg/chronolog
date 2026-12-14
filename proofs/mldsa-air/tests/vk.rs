//! The pinned verifying keys match freshly derived setups (a sample: every accepted parameter
//! set at batch sizes 1 and 2 under distinct keys, 2 and 3 under one key) and cover every size up
//! to MAX_N for both shape kinds.
use chronolog_mldsa_air::layout::Shape;
use chronolog_mldsa_air::prover::{Params, Setup};
use chronolog_mldsa_air::vk::{commitment, MAX_N};

#[test]
fn pinned_keys_match_fresh_setups() {
    for p in Params::ALL {
        for n in 1..=MAX_N {
            for shape in [Shape::distinct(n), Shape::single_key(n)] {
                assert!(commitment(p.id, shape).is_some(), "{} {shape:?} not pinned", p.name);
            }
        }
        // One key at n = 1 is the distinct layout.
        assert_eq!(commitment(p.id, Shape::single_key(1)), commitment(p.id, Shape::distinct(1)));
        for shape in [Shape::distinct(1), Shape::distinct(2), Shape::single_key(2), Shape::single_key(3)] {
            assert_eq!(commitment(p.id, shape).unwrap(), Setup::verifier(shape, *p).commitment_bytes(), "{} {shape:?}", p.name);
        }
        assert_ne!(commitment(p.id, Shape::single_key(2)), commitment(p.id, Shape::distinct(2)));
    }
}
