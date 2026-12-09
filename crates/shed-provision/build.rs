//! Sets `contract_v3` when `tests/provision-contract/v3/` is in the tree, so
//! the contract reader's v3 tests run then and are reported ignored, naming
//! why, when it is not (`src/contract_tests.rs`). Nothing else is built
//! differently.

use std::path::Path;

fn main() {
    println!("cargo::rustc-check-cfg=cfg(contract_v3)");
    let contract = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../tests/provision-contract");
    if contract.is_dir() {
        // A directory is scanned whole: a v3/ added later runs this again.
        println!("cargo::rerun-if-changed={}", contract.display());
    } else {
        // Built without the repo's tests (a copy of crates/ alone): a missing path
        // would run this, and rebuild the crate, on every build.
        println!("cargo::rerun-if-changed=build.rs");
    }
    if contract.join("v3").is_dir() {
        println!("cargo::rustc-cfg=contract_v3");
    }
}
