#[test]
fn fake_receipts_cannot_satisfy_either_page_image() {
    for (image, journal) in [
        (chronolog_sequence_verifier::PAGE_AUTH_IMAGE_ID,
            include_bytes!("../../page/fixtures/page-authenticate.journal").as_slice()),
        (chronolog_sequence_verifier::PAGE_IMAGE_ID,
            include_bytes!("../../page/fixtures/page-tally.journal").as_slice()),
    ] {
        let claim = risc0_zkvm::ReceiptClaim::ok(image, journal.to_vec());
        let fake = risc0_zkvm::Receipt::new(
            risc0_zkvm::InnerReceipt::Fake(risc0_zkvm::FakeReceipt::new(claim)),
            journal.to_vec(),
        );
        assert!(!chronolog_sequence_verifier::verify(&bincode::serialize(&fake).unwrap(), journal));
    }
}
