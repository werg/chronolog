//! Which places stand above which, by the cases that packages/authority/src/place.test.ts runs too.
use chronolog_places::{above, depth, of_name, way};
use serde_json::Value;

fn cases(name: &str) -> Vec<Vec<Vec<u8>>> {
    let file: Value = serde_json::from_str(include_str!("places.json")).unwrap();
    let texts = |list: &Value| list.as_array().unwrap().iter().map(|t| t.as_str().unwrap().as_bytes().to_vec()).collect();
    file[name].as_array().unwrap().iter().map(texts).collect()
}

#[test]
fn all_above_a_place_stand_on_one_line() {
    for line in cases("ways") {
        let at = line.last().unwrap();
        assert_eq!(&way(at), &line);
        for (i, place) in line.iter().enumerate() {
            assert_eq!(depth(place) as usize, i, "{}", String::from_utf8_lossy(place));
            assert!(above(place, at) && (place == at || !above(at, place)), "{}", String::from_utf8_lossy(at));
        }
    }
}

#[test]
fn what_lies_beside_a_place_is_not_above_it() {
    for pair in cases("apart") {
        assert!(!above(&pair[0], &pair[1]) && !above(&pair[1], &pair[0]), "{}", String::from_utf8_lossy(&pair.join(&b'|')));
    }
}

#[test]
fn a_name_is_judged_at_its_first_star() {
    for pair in cases("names") {
        assert_eq!(of_name(&pair[0]), &pair[1][..]);
    }
}
