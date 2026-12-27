//! Says of a hidden program that a law's checker passed it, a law that everybody sees (docs/HIDDEN_CODE.md): `kept-code <law>`.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
chronolog_sealed_guest::start!(chronolog_kept_code::kept_code);
