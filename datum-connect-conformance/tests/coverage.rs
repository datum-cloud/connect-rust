// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The coverage gate: every contract scenario in `scenarios.txt` has a test
//! that runs, named after its ID, and no test names an ID the contract
//! doesn't have. A scenario whose test is ignored counts as covered only if
//! it is listed in [`BLOCKED`], and is then reported as blocked, never as
//! passed.

#![allow(clippy::unwrap_used)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

/// Scenarios that can't run against any provider yet. Each has an ignored
/// test whose reason says what it waits for.
///
/// CORE-12: the contract doesn't define how a provider signals a replaced
/// session (contract open question 1).
const BLOCKED: &[&str] = &["CORE-12"];

/// How many of a scenario's tests run, and how many are ignored.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Tests {
    run: usize,
    ignored: usize,
}

/// The scenario ID a function name starts with, such as `CORE-07` for
/// `core_07_refused_credential`.
fn scenario_id(name: &str) -> Option<String> {
    let mut parts = name.splitn(3, '_');
    let (area, num) = (parts.next()?, parts.next()?);
    (["core", "cred", "masque", "dev"].contains(&area)
        && num.len() == 2
        && num.chars().all(|c| c.is_ascii_digit()))
    .then(|| format!("{}-{num}", area.to_uppercase()))
}

/// Finds the functions in `text` named after a scenario, and whether each
/// is a test and ignored. The attributes directly above a function decide:
/// a function without `#[test]` or `#[tokio::test]` is not a test, however
/// it is named.
fn scan(text: &str, found: &mut BTreeMap<String, Tests>, not_tests: &mut Vec<String>) {
    let (mut is_test, mut ignored) = (false, false);
    for line in text.lines() {
        let line = line.trim();
        if let Some(attr) = line.strip_prefix("#[") {
            let name: String = attr
                .chars()
                .take_while(|c| c.is_alphanumeric() || *c == '_' || *c == ':')
                .collect();
            match name.as_str() {
                "test" | "tokio::test" => is_test = true,
                "ignore" => ignored = true,
                _ => {}
            }
            continue;
        }
        if line.is_empty() || line.starts_with("//") {
            continue;
        }
        let name = ["pub async fn ", "pub fn ", "async fn ", "fn "]
            .iter()
            .find_map(|p| line.strip_prefix(p))
            .map(|rest| {
                rest.chars()
                    .take_while(|c| c.is_alphanumeric() || *c == '_')
                    .collect::<String>()
            });
        if let Some(id) = name.as_deref().and_then(scenario_id) {
            if !is_test {
                not_tests.push(name.unwrap_or_default());
            } else if ignored {
                found.entry(id).or_default().ignored += 1;
            } else {
                found.entry(id).or_default().run += 1;
            }
        }
        (is_test, ignored) = (false, false);
    }
}

fn scenario_tests() -> (BTreeMap<String, Tests>, Vec<String>) {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let (mut found, mut not_tests) = (BTreeMap::new(), Vec::new());
    for entry in std::fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_none_or(|e| e != "rs") {
            continue;
        }
        // This file's own tests feed `scan` sample text, not scenarios.
        if path.file_name().is_some_and(|n| n == "coverage.rs") {
            continue;
        }
        scan(
            &std::fs::read_to_string(&path).unwrap(),
            &mut found,
            &mut not_tests,
        );
    }
    (found, not_tests)
}

fn scenarios() -> BTreeSet<String> {
    include_str!("../scenarios.txt")
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .map(str::to_owned)
        .collect()
}

#[test]
fn every_scenario_has_a_test_that_runs() {
    let wanted = scenarios();
    assert_eq!(wanted.len(), 60, "the v0.1 contract has 60 scenarios");
    let (found, not_tests) = scenario_tests();
    assert!(
        not_tests.is_empty(),
        "named after a scenario but not a test: {not_tests:?}"
    );
    let blocked: BTreeSet<String> = BLOCKED.iter().map(|s| (*s).to_owned()).collect();
    let stray: Vec<_> = blocked.difference(&wanted).collect();
    assert!(stray.is_empty(), "BLOCKED lists unknown IDs: {stray:?}");

    let unknown: Vec<_> = found.keys().filter(|id| !wanted.contains(*id)).collect();
    assert!(
        unknown.is_empty(),
        "tests for IDs the contract lacks: {unknown:?}"
    );

    let (mut missing, mut ignored, mut unblocked) = (Vec::new(), Vec::new(), Vec::new());
    for id in &wanted {
        let t = found.get(id).copied().unwrap_or_default();
        if blocked.contains(id) {
            // A blocked scenario has its ignored placeholder and nothing
            // that runs; once a test runs, it leaves the list.
            if t.run > 0 || t.ignored == 0 {
                unblocked.push(id);
            }
        } else if t.ignored > 0 {
            ignored.push(id);
        } else if t.run == 0 {
            missing.push(id);
        }
    }
    assert!(missing.is_empty(), "scenarios without a test: {missing:?}");
    assert!(
        ignored.is_empty(),
        "scenarios with an ignored test that BLOCKED doesn't list: {ignored:?}"
    );
    assert!(
        unblocked.is_empty(),
        "BLOCKED scenarios that have a running test, or no ignored one: {unblocked:?}"
    );
    println!(
        "scenarios: {} covered by tests that run, {} blocked and not run: {BLOCKED:?}",
        wanted.len() - blocked.len(),
        blocked.len()
    );
}

#[test]
fn gate_tells_tests_from_other_functions() {
    let text = r#"
#[tokio::test]
async fn core_01_runs() {}

#[test]
#[ignore = "blocked"]
fn core_02_is_ignored() {}

#[tokio::test(flavor = "multi_thread")]
// A comment between the attribute and the function.
async fn core_03_runs_too() {}

fn core_04_is_a_helper() {}

#[allow(dead_code)]
async fn core_05_is_a_helper_too() {}

#[test]
fn unrelated() {}

    #[test]
    fn masque_19_first() {}
    #[test]
    fn masque_19_second() {}
"#;
    let (mut found, mut not_tests) = (BTreeMap::new(), Vec::new());
    scan(text, &mut found, &mut not_tests);
    let t = |run, ignored| Tests { run, ignored };
    let want: BTreeMap<String, Tests> = [
        ("CORE-01", t(1, 0)),
        ("CORE-02", t(0, 1)),
        ("CORE-03", t(1, 0)),
        ("MASQUE-19", t(2, 0)),
    ]
    .into_iter()
    .map(|(id, t)| (id.to_owned(), t))
    .collect();
    assert_eq!(found, want);
    assert_eq!(
        not_tests,
        vec!["core_04_is_a_helper", "core_05_is_a_helper_too"]
    );
}
