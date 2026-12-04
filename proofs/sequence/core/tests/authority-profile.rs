use chronolog_sequence_core::{projection,Witness};
#[test]
fn native_authority_matches_source_kernel_across_quorums_rotations_revocations_and_conflicts(){
    let cases:serde_json::Value=serde_json::from_slice(include_bytes!("../../fixtures/authority-differential.json")).unwrap();
    for case in cases.as_array().unwrap(){
        let w:Witness=serde_json::from_value(case["witness"].clone()).unwrap();
        let bytes=projection(&w).unwrap_or_else(|e|panic!("{}: {}",case["name"],e));
        let result:serde_json::Value=serde_json::from_slice(&bytes).unwrap();
        assert_eq!(result["output"],case["value"],"{}",case["name"]);
    }
}
