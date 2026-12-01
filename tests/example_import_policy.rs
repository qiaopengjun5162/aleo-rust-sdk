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
//! Three sources are scanned: `examples/` and the code blocks of the three
//! compiled Markdown pages. The latter matter most — a snippet in a README is
//! what a reader actually copies, and it compiles inside this repository
//! (snarkvm is a direct dependency) while failing in theirs. The crate's own
//! `tests/` are not user-facing and reach for snarkvm directly on purpose.

mod common;

use common::rust_code_lines;
use std::fs;
use std::path::Path;

/// The pages whose Rust snippets are compiled as doctests; kept in step with
/// `tests/doc_code_policy.rs`, which is where the wiring is guarded.
const DOC_PAGES: [&str; 3] = ["README.md", "README.zh-CN.md", "docs/js-rust-guide.md"];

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

    // `use snarkvm as sv;` names the crate without ever writing `snarkvm::`, so
    // the substring scan below alone would miss it. Collect the aliases first.
    let aliases: Vec<&str> = text
        .lines()
        .map(str::trim_start)
        .filter(|line| !line.starts_with("//"))
        .filter_map(|line| {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["use", "snarkvm", "as", alias] => Some(alias.trim_end_matches(';')),
                ["extern", "crate", "snarkvm", "as", alias] => Some(alias.trim_end_matches(';')),
                _ => None,
            }
        })
        .collect();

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
        // An alias of the bare crate reached through `sv::…` is the same
        // mistake in a different spelling. Match it as a whole identifier
        // token, so a short alias like `s` cannot flag an unrelated `bits::`.
        let alias_used = aliases.iter().any(|alias| {
            let token = format!("{alias}::");
            line.match_indices(&token).any(|(start, _)| {
                let prev = line[..start].chars().next_back();
                prev.is_none_or(|c| !c.is_alphanumeric() && c != '_')
            })
        });
        if trimmed.starts_with("use snarkvm as ") || alias_used {
            hits.push(format!("line {}: {}", index + 1, line.trim()));
        }
    }
    // A line can be flagged both for its alias declaration and for a later
    // use on the same line; keep one report per line.
    hits.dedup();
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

/// The README and guide snippets are compiled *in this repository*, where
/// snarkvm is a direct dependency. A bare `use snarkvm::…` therefore passes
/// every compile test here and fails only for the reader who copies it — the
/// exact failure this guard exists to prevent. Only code blocks are scanned:
/// a table cell may discuss the wrong form without using it.
#[test]
fn documented_snippets_import_snarkvm_through_the_reexport() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut offenders = Vec::new();

    for page in DOC_PAGES {
        let text = fs::read_to_string(root.join(page))
            .unwrap_or_else(|e| panic!("cannot read {page}: {e}"));
        let code: String = rust_code_lines(&text)
            .into_iter()
            .map(|(_, line)| line)
            .collect::<Vec<_>>()
            .join("\n");
        let hits = bare_snarkvm_paths(&code);
        if !hits.is_empty() {
            offenders.push(format!("{page}:\n  {}", hits.join("\n  ")));
        }
    }

    assert!(
        offenders.is_empty(),
        "documented Rust snippets must import snarkVM through \
         `aleo_rust_sdk::snarkvm`; a reader who copies a bare `snarkvm::` \
         snippet ends up with two incompatible copies:\n{}",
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

    // An alias never writes `snarkvm::`, so the substring scan alone misses it.
    let aliased = "use snarkvm as sv;\nlet id = sv::prelude::TestnetV0;\n";
    assert_eq!(bare_snarkvm_paths(aliased).len(), 2);

    // A short alias must not flag an unrelated identifier that merely ends in
    // the same letter (`bits::` must not match alias `s`).
    assert_eq!(
        bare_snarkvm_paths("use snarkvm as s;\nlet x = bits::value;\n").len(),
        1
    );
}
