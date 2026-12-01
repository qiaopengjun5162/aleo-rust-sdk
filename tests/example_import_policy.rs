//! Guards the import rule the README states: snarkVM types enter through
//! `aleo_rust_sdk::snarkvm`, never through a second `snarkvm` dependency.
//!
//! This has to be a file scan rather than a compile test. An example that says
//! `use snarkvm::…` compiles *in this repository* — snarkvm is a direct
//! dependency here — so `cargo clippy --all-targets` is perfectly happy while
//! the example teaches the wrong thing. A user who copies it gets
//! "unresolved import `snarkvm`", adds the dependency, and ends up with two
//! copies of snarkVM in one build whose types do not unify. Four examples had
//! drifted this way before this test existed.
//!
//! Only `examples/` is scanned. The crate's own `tests/` are not user-facing
//! and reach for snarkvm directly on purpose.

use std::fs;
use std::path::Path;

/// Lines in an example that reach snarkVM without the re-export.
///
/// A `use snarkvm::…` line is the obvious form, but not the only one:
/// `ProgramID::<snarkvm::prelude::TestnetV0>` names the crate inline and fails
/// for a reader exactly the same way, with the same remedy (add a second
/// `snarkvm` dependency, get two incompatible copies). Only scanning for a
/// leading `use` missed that.
///
/// Pure comment lines are skipped: an example may legitimately *discuss* the
/// form it is warning against, and `///` text is not something a reader copies
/// into `main.rs`. A trailing `//` on a line of code is not skipped — that
/// starts to be a judgement call, and flagging it errs toward showing the
/// re-export.
fn bare_snarkvm_paths(text: &str) -> Vec<String> {
    const REEXPORT: &str = "aleo_rust_sdk::";
    const CRATE: &str = "snarkvm::";

    let mut hits = Vec::new();
    for (index, line) in text.lines().enumerate() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("//") {
            continue;
        }
        if trimmed.starts_with("extern crate snarkvm") {
            hits.push(format!("line {}: {}", index + 1, line.trim()));
            continue;
        }
        let mut from = 0;
        while let Some(offset) = line[from..].find(CRATE) {
            let start = from + offset;
            if !line[..start].ends_with(REEXPORT) {
                hits.push(format!("line {}: {}", index + 1, line.trim()));
                break;
            }
            from = start + CRATE.len();
        }
    }
    hits
}

#[test]
fn examples_import_snarkvm_through_the_reexport() {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
    let mut offenders = Vec::new();

    for entry in fs::read_dir(&dir).expect("examples/ should exist") {
        let path = entry.expect("examples/ should be readable").path();
        if path.extension().and_then(|ext| ext.to_str()) != Some("rs") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("an example should be readable UTF-8");
        let hits = bare_snarkvm_paths(&text);
        if !hits.is_empty() {
            offenders.push(format!("{path:?}:\n  {}", hits.join("\n  ")));
        }
    }

    assert!(
        offenders.is_empty(),
        "examples must import snarkVM through `aleo_rust_sdk::snarkvm`, \
         because a reader cannot add a second `snarkvm` dependency without \
         getting two incompatible copies:\n{}",
        offenders.join("\n")
    );
}

#[test]
fn the_scan_actually_recognises_the_bad_forms() {
    // Without this, a typo in the pattern above would make the first test pass
    // for the wrong reason — it would find nothing because it looks for nothing.

    // The obvious form.
    let bad_use = "use aleo_rust_sdk::AleoAccount;\nuse snarkvm::prelude::TestRng;\n";
    assert_eq!(bare_snarkvm_paths(bad_use).len(), 1);

    // The form that slipped past the first version of this scan: the crate named
    // inline, mid-line, in a turbofish.
    let bad_inline = concat!(
        "use aleo_rust_sdk::snarkvm::console::program::ProgramID;\n",
        "let id = ProgramID::<snarkvm::prelude::TestnetV0>::from_str(\"credits.aleo\")?;\n",
    );
    assert_eq!(bare_snarkvm_paths(bad_inline).len(), 1);

    // Same crate, reached through the re-export, on a line that also contains
    // the word `snarkvm`: must not be a hit, or every correct example fails.
    let good = "use aleo_rust_sdk::snarkvm::prelude::TestRng;\n";
    assert!(bare_snarkvm_paths(good).is_empty());
    let good_inline = "let id = ProgramID::<aleo_rust_sdk::snarkvm::prelude::TestnetV0>::new();\n";
    assert!(bare_snarkvm_paths(good_inline).is_empty());

    // A doc comment may discuss the wrong form without being one.
    let discussed = "/// Write `aleo_rust_sdk::snarkvm`, not `snarkvm::prelude`.\n";
    assert!(bare_snarkvm_paths(discussed).is_empty());

    // `extern crate` is the other way to name it.
    assert_eq!(bare_snarkvm_paths("extern crate snarkvm;\n").len(), 1);
}
