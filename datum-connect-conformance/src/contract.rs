// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The SDK contract this suite checks, at a pinned revision, and the rules
//! that tie its conformance scenarios to the tests that prove them.
//!
//! `contract.md` and `transports/masque.md` at the crate root are copies of
//! the contract and its MASQUE transport document at [`REVISION`]; the
//! contract's scenarios are in both. `task conformance:contract` checks
//! that the copies match the upstream documents, and `tests/coverage.rs`
//! checks the tests against the copies. Moving the pin means replacing the copy, updating
//! [`REVISION`], and adding or renaming the tests of the scenarios that
//! changed.
//!
//! Every scenario has at least one test named after its ID, in lower case
//! with an underscore: `core_07_...` proves CORE-07. A scenario that can't
//! run yet is listed in [`BLOCKED`] and has an ignored test that says why.

/// The literal behind [`REVISION`], so the URLs can be built with `concat!`.
macro_rules! revision {
    () => {
        "7d0fadfd64383b2358d0bd5ea03da0ae73d1c473"
    };
}

/// The commit of the enhancements repository that holds the contract this
/// suite checks.
pub const REVISION: &str = revision!();

/// The contract at [`REVISION`], as a page on GitHub.
pub const URL: &str = concat!(
    "https://github.com/datum-cloud/enhancements/blob/",
    revision!(),
    "/enhancements/networking/connectors/sdks/contract.md"
);

/// The contract at [`REVISION`], as plain text.
pub const RAW_URL: &str = concat!(
    "https://raw.githubusercontent.com/datum-cloud/enhancements/",
    revision!(),
    "/enhancements/networking/connectors/sdks/contract.md"
);

/// The MASQUE transport document at [`REVISION`], as a page on GitHub.
pub const MASQUE_URL: &str = concat!(
    "https://github.com/datum-cloud/enhancements/blob/",
    revision!(),
    "/enhancements/networking/connectors/sdks/transports/masque.md"
);

/// The MASQUE transport document at [`REVISION`], as plain text.
pub const MASQUE_RAW_URL: &str = concat!(
    "https://raw.githubusercontent.com/datum-cloud/enhancements/",
    revision!(),
    "/enhancements/networking/connectors/sdks/transports/masque.md"
);

/// The vendored copy of the contract at [`REVISION`].
pub const TEXT: &str = include_str!("../contract.md");

/// The vendored copy of the MASQUE transport document at [`REVISION`].
pub const MASQUE_TEXT: &str = include_str!("../transports/masque.md");

/// Scenarios that can't run against any provider yet, each with the reason.
/// Each has an ignored test, and the coverage gate and the report count it
/// as blocked, never as passed. Version 0.2 blocks none.
pub const BLOCKED: &[(&str, &str)] = &[];

/// The reason a scenario is blocked, if [`BLOCKED`] lists it.
pub fn blocked(id: &str) -> Option<&'static str> {
    BLOCKED.iter().find(|(b, _)| *b == id).map(|(_, why)| *why)
}

/// One row of the contract's conformance tables.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scenario {
    /// The scenario's ID, such as `CORE-07`.
    pub id: String,
    /// What the scenario checks, as the contract words it.
    pub text: String,
}

/// The scenarios of the vendored contract and its MASQUE transport
/// document, in that order and in document order.
pub fn scenarios() -> Vec<Scenario> {
    let mut all = parse_scenarios(TEXT);
    all.extend(parse_scenarios(MASQUE_TEXT));
    all
}

/// The scenarios in the `## Conformance` section of a contract document, in
/// document order: the rows of its tables that start with an ID such as
/// `| CORE-07 | ... |`.
pub fn parse_scenarios(text: &str) -> Vec<Scenario> {
    let mut out = Vec::new();
    let mut inside = false;
    for line in text.lines() {
        if line.starts_with("## ") {
            inside = line.trim_end() == "## Conformance";
            continue;
        }
        if !inside {
            continue;
        }
        let cells: Vec<&str> = line.trim().split('|').map(str::trim).collect();
        // "| ID | text |" splits into ["", ID, text, ""].
        if let ["", id, text, ""] = cells.as_slice()
            && is_id(id)
        {
            out.push(Scenario {
                id: (*id).to_owned(),
                text: (*text).to_owned(),
            });
        }
    }
    out
}

/// Whether `s` is a scenario ID: upper-case letters, a dash, two digits.
fn is_id(s: &str) -> bool {
    let Some((area, num)) = s.split_once('-') else {
        return false;
    };
    !area.is_empty()
        && area.chars().all(|c| c.is_ascii_uppercase())
        && num.len() == 2
        && num.chars().all(|c| c.is_ascii_digit())
}

/// The scenario ID a test name starts with, such as `CORE-07` for
/// `core_07_refused_credential`. A path such as `tests::core_07_x` is read
/// by its last segment.
pub fn scenario_id(test_name: &str) -> Option<String> {
    let name = test_name.rsplit("::").next().unwrap_or(test_name);
    let mut parts = name.splitn(3, '_');
    let (area, num) = (parts.next()?, parts.next()?);
    (["core", "cred", "session", "masque", "dev"].contains(&area)
        && num.len() == 2
        && num.chars().all(|c| c.is_ascii_digit()))
    .then(|| format!("{}-{num}", area.to_uppercase()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_only_the_conformance_section() {
        let text = "\
## Errors

| CORE-99 | Not a scenario: outside the section |

## Conformance

### Core

| ID | Scenario |
|----|----------|
| CORE-01 | First, with `code` |
| CORE-02 | Second |

### Devices

| DEV-01 | Third |
| not-an-id | skipped |

## Open questions

| CORE-98 | Outside again |
";
        let got: Vec<_> = parse_scenarios(text)
            .into_iter()
            .map(|s| (s.id, s.text))
            .collect();
        let want = [
            ("CORE-01", "First, with `code`"),
            ("CORE-02", "Second"),
            ("DEV-01", "Third"),
        ]
        .map(|(a, b)| (a.to_owned(), b.to_owned()));
        assert_eq!(got, want);
    }

    #[test]
    fn maps_test_names_to_ids() {
        assert_eq!(scenario_id("core_07_refused").as_deref(), Some("CORE-07"));
        assert_eq!(scenario_id("masque_19").as_deref(), Some("MASQUE-19"));
        assert_eq!(scenario_id("session_04_x").as_deref(), Some("SESSION-04"));
        assert_eq!(scenario_id("mod::dev_01_x").as_deref(), Some("DEV-01"));
        assert_eq!(scenario_id("core_7_x"), None);
        assert_eq!(scenario_id("smoke_01_x"), None);
        assert_eq!(scenario_id("up_over_h3_and_h2"), None);
    }

    #[test]
    fn urls_name_the_pinned_revision() {
        assert_eq!(REVISION.len(), 40);
        assert!(URL.contains(REVISION) && RAW_URL.contains(REVISION));
        assert!(MASQUE_URL.contains(REVISION) && MASQUE_RAW_URL.contains(REVISION));
    }
}
