//! Standard input has the `SealInput`, standard output gets the statement, and the exit code is 0, or 1 with no output.
#![cfg_attr(target_arch = "wasm32", no_std)]
#![cfg_attr(target_arch = "wasm32", no_main)]
chronolog_sealed_guest::start!(chronolog_he_seal::answer);
