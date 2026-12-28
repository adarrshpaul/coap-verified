//! The documents name tests and settings. Each of them must exist.

use std::fs;

const DOCS: [&str; 5] = [
    include_str!("../docs/EVIDENCE.md"),
    include_str!("../docs/SECURITY.md"),
    include_str!("../docs/KNOWN-FAULTS.md"),
    include_str!("../docs/RFC7252-RULES.md"),
    include_str!("../docs/CHECKLIST.md"),
];

#[test]
fn numbers_in_the_documents_are_correct() {
    let read = |path: &str| fs::read_to_string(path).unwrap();
    let count = |path: &str, text: &str| read(path).matches(text).count();
    let targets = fs::read_dir("fuzz/fuzz_targets").unwrap().count();
    let attacks = count("tests/attacks.rs", "#[test]");
    let proofs = count("src/proofs.rs", "#[kani::proof]");
    let open = ["", "one", "two", "three", "four", "five", "six"]
        [count("docs/RFC7252-RULES.md", "**Open**") - 1];
    for (path, text) in [
        ("docs/TESTS.md", format!("| {attacks} attacks with")),
        ("docs/TESTS.md", format!("{targets} fuzz targets for")),
        ("docs/TESTS.md", format!("{targets} fuzz targets, each")),
        ("docs/TESTS.md", format!("Kani checks {proofs} properties")),
        ("docs/EVIDENCE.md", format!("{proofs} proofs hold")),
        ("README.md", format!("proves {proofs} properties")),
        ("docs/CHECKLIST.md", format!("{open} open rules")),
    ] {
        assert!(read(path).contains(&text), "{path} must say: {text}");
    }
}

/// Both rules come from failures of CI: a test that is hundreds of times too slow in the emulator, and
/// a merge before all jobs had ended.
#[test]
fn ci_stays_fast_and_has_one_result() {
    for file in fs::read_dir("src").unwrap() {
        let path = file.unwrap().path();
        if path.to_str().unwrap().ends_with("_audit.rs") {
            let text = fs::read_to_string(&path).unwrap();
            let random = text.contains("for seed in");
            assert!(
                !random || text.contains("cfg!(miri)"),
                "{path:?} needs fewer runs in the emulator: cfg!(miri)"
            );
        }
    }
    let ci = fs::read_to_string(".github/workflows/ci.yml").unwrap();
    let (jobs, all) = ci
        .split_once("\njobs:\n")
        .unwrap()
        .1
        .split_once("\n  all:\n")
        .unwrap();
    let needs = all.split_once("needs: [").unwrap().1;
    let needs: Vec<_> = needs.split_once(']').unwrap().0.split(", ").collect();
    let jobs: Vec<_> = jobs
        .lines()
        .filter(|l| l.starts_with("  ") && !l.starts_with("   ") && l.ends_with(':'))
        .map(|l| l.trim().trim_end_matches(':'))
        .collect();
    assert_eq!(jobs, needs, "the job `all` must wait for each other job");
}

#[test]
fn each_test_that_the_documents_name_exists() {
    let mut code = String::new();
    for folder in [
        "tests",
        "src",
        "gateway/src",
        "tests/common",
        "tests/cve_class_regressions",
        "bindings/shared/tests",
        "dtls/tests",
    ] {
        for file in fs::read_dir(folder).unwrap() {
            let path = file.unwrap().path();
            if path.extension().is_some_and(|e| e == "rs") {
                code += &fs::read_to_string(path).unwrap();
            }
        }
    }
    let mut count = 0;
    for doc in DOCS {
        for name in doc.split('`').skip(1).step_by(2) {
            let like_a_test = name.contains('_')
                && name
                    .bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_');
            let other = ["serve_udp", "serve_dtls", "memory_limits", "no_std"].contains(&name);
            if like_a_test && !other {
                let found = code.contains(&format!("fn {name}("))
                    || code.contains(&format!("pub {name}: "));
                assert!(found, "{name} is not in the code");
                count += 1;
            }
        }
    }
    assert!(count > 60, "only {count} names found");
}
