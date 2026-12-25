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
