include!("image-id.rs");
#[path = "../../../common/verifier.rs"] mod implementation;
pub use implementation::*;
fn expected_image(journal: &[u8]) -> Option<[u32;8]> {
    if journal.starts_with(b"{\"format\":\"chronolog-sequence-auth/v1\",") { Some(AUTH_IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-sequence-projection/v1\",") { Some(IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-sequence-external-auth/v1\",") { Some(EXTERNAL_AUTH_IMAGE_ID) }
    // Page-fact guests (proofs/sequence/page): v3 `SignedFact`s in authored order
    else if journal.starts_with(b"{\"format\":\"chronolog-page-auth/v1\",") { Some(PAGE_AUTH_IMAGE_ID) }
    else if journal.starts_with(b"{\"format\":\"chronolog-page-projection/v1\",") { Some(PAGE_IMAGE_ID) }
    else { None }
}
