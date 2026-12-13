include!(concat!(env!("OUT_DIR"), "/methods.rs"));
#[cfg(not(feature = "project"))]
pub use AUTHENTICATE_ELF as GUEST_ELF;
#[cfg(not(feature = "project"))]
pub use AUTHENTICATE_ID as GUEST_ID;
#[cfg(feature = "project")]
pub use PROJECT_ELF as GUEST_ELF;
#[cfg(feature = "project")]
pub use PROJECT_ID as GUEST_ID;
