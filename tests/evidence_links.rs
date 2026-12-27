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

#[test]
fn each_test_that_the_documents_name_exists() {
    let mut code = String::new();
    for folder in [
        "tests",
        "src",
        "gateway/src",
        "tests/common",
        "tests/cve_class_regressions",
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
            let other = ["serve_udp", "memory_limits", "no_std"].contains(&name);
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
