#[test]
fn fake_receipts_cannot_satisfy_either_recognized_sequence_image() {
    for (image, journal) in [
        (chronolog_sequence_verifier::AUTH_IMAGE_ID,
            include_bytes!("../../fixtures/authenticate.journal").as_slice()),
        (chronolog_sequence_verifier::IMAGE_ID,
            include_bytes!("../../fixtures/attribute.journal").as_slice()),
    ] {
        let claim = risc0_zkvm::ReceiptClaim::ok(image, journal.to_vec());
        let fake = risc0_zkvm::Receipt::new(
            risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(claim)),
            journal.to_vec(),
        );
        assert!(!chronolog_sequence_verifier::verify(&bincode::serialize(&fake).unwrap(), journal));
    }
}
