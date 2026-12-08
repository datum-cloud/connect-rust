// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Reads the output of `cargo test` (standard output and standard error
//! together) on standard input, and reports each scenario of the pinned SDK
//! contract with the results of the tests named after it. Exits 1 when any
//! test or test binary failed, `--cargo-status` isn't 0, or a scenario that
//! isn't blocked has no test that ran and passed, and 2 when it can't produce
//! a report.
//!
//! ```text
//! cargo test -p datum-connect-conformance --no-fail-fast 2>&1 \
//!   | conformance-report [--revision REV] [--cargo-status N] [--summary FILE]
//! conformance-report --contract-url
//! conformance-report --masque-url
//! ```
//!
//! `--cargo-status` is the exit status of that `cargo test`, so a run that
//! stopped early fails even when every test it reported passed.
//!
//! `--summary` defaults to `$GITHUB_STEP_SUMMARY`, so in GitHub Actions the
//! report also lands in the run's summary.

use std::collections::BTreeMap;
use std::io::{self, Read, Write};
use std::process::ExitCode;

use datum_connect_conformance::contract::{self, Scenario};

/// At most this many lines of failed tests' output go in the report.
const MAX_FAILURE_LINES: usize = 200;

/// The outcome of one test, as libtest prints it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Outcome {
    Pass,
    Fail,
    Ignored,
}

/// What the report reads from `cargo test` output.
#[derive(Debug, Default)]
struct Results {
    /// Each test's outcome, by test binary and test name.
    tests: BTreeMap<(String, String), Outcome>,
    /// The output libtest printed for each failed test, by test name.
    failure_output: Vec<(String, Vec<String>)>,
    /// Lines in which cargo reported an error, such as a build failure or a
    /// test binary that failed.
    errors: Vec<String>,
    /// How many `test result:` lines there were: one per test binary run.
    binaries: usize,
}

impl Results {
    fn failures(&self) -> usize {
        self.tests.values().filter(|o| **o == Outcome::Fail).count()
    }
}

fn read(input: &str) -> Results {
    let mut res = Results::default();
    let mut binary = String::new();
    // The failed test whose captured output is being read, if any.
    let mut capturing: Option<(String, Vec<String>)> = None;
    for line in input.lines() {
        // "---- core_01_x stdout ----" starts a failed test's output.
        if let Some(name) = line
            .strip_prefix("---- ")
            .and_then(|r| r.strip_suffix(" ----"))
        {
            finish(&mut res, capturing.take());
            let name = name.rsplit_once(' ').map_or(name, |(n, _)| n);
            capturing = Some((name.to_owned(), Vec::new()));
            continue;
        }
        // Inside it, every line is the test's own, until libtest's list of
        // failed names.
        if let Some((_, out)) = capturing.as_mut() {
            if line == "failures:" || line.starts_with("test result:") {
                finish(&mut res, capturing.take());
            } else {
                out.push(line.to_owned());
                continue;
            }
        }
        let trimmed = line.trim();
        if let Some(rest) = trimmed.strip_prefix("Running ") {
            // "Running tests/core.rs (target/...)" or
            // "Running unittests src/lib.rs (target/...)".
            binary = rest.split(" (").next().unwrap_or(rest).to_owned();
            continue;
        }
        if let Some(rest) = trimmed.strip_prefix("Doc-tests ") {
            binary = format!("doctests {rest}");
            continue;
        }
        if line.starts_with("test result:") {
            res.binaries += 1;
            continue;
        }
        if line.starts_with("error") {
            res.errors.push(line.to_owned());
            continue;
        }
        if let Some((name, outcome)) = line
            .strip_prefix("test ")
            .and_then(|r| r.split_once(" ... "))
        {
            let outcome = match outcome {
                "ok" => Outcome::Pass,
                "FAILED" => Outcome::Fail,
                o if o.starts_with("ignored") => Outcome::Ignored,
                // "test x has been running for over 60 seconds" and the
                // like.
                _ => continue,
            };
            res.tests.insert((binary.clone(), name.to_owned()), outcome);
        }
    }
    finish(&mut res, capturing);
    res
}

/// Keeps a failed test's output, without the blank lines libtest ends it
/// with.
fn finish(res: &mut Results, captured: Option<(String, Vec<String>)>) {
    if let Some((name, mut out)) = captured {
        while out.last().is_some_and(|l| l.trim().is_empty()) {
            out.pop();
        }
        res.failure_output.push((name, out));
    }
}

/// A scenario's place in the report.
#[derive(Debug, PartialEq, Eq)]
enum Verdict {
    Pass,
    Blocked,
    Fail,
}

struct Row<'a> {
    scenario: &'a Scenario,
    blocked: Option<&'static str>,
    tests: Vec<(&'a str, Outcome)>,
    verdict: Verdict,
}

/// Scenarios that can't run yet, each with the reason.
type BlockedList = &'static [(&'static str, &'static str)];

fn rows<'a>(
    scenarios: &'a [Scenario],
    res: &'a Results,
    blocked_list: BlockedList,
) -> Vec<Row<'a>> {
    scenarios
        .iter()
        .map(|scenario| {
            let tests: Vec<(&str, Outcome)> = res
                .tests
                .iter()
                .filter(|((_, name), _)| {
                    contract::scenario_id(name).as_deref() == Some(scenario.id.as_str())
                })
                .map(|((_, name), o)| (name.as_str(), *o))
                .collect();
            let blocked = blocked_list
                .iter()
                .find(|(id, _)| *id == scenario.id)
                .map(|(_, why)| *why);
            let failed = tests.iter().any(|(_, o)| *o == Outcome::Fail);
            let passed = tests.iter().any(|(_, o)| *o == Outcome::Pass);
            let ignored = tests.iter().any(|(_, o)| *o == Outcome::Ignored);
            let verdict = match blocked {
                _ if failed => Verdict::Fail,
                // A blocked scenario has only its ignored placeholder; the
                // coverage gate fails once one of its tests runs.
                Some(_) if !passed => Verdict::Blocked,
                Some(_) => Verdict::Fail,
                None if passed && !ignored => Verdict::Pass,
                None => Verdict::Fail,
            };
            Row {
                scenario,
                blocked,
                tests,
                verdict,
            }
        })
        .collect()
}

fn report(
    scenarios: &[Scenario],
    res: &Results,
    revision: &str,
    cargo_status: i32,
    blocked_list: BlockedList,
) -> (String, bool) {
    let rows = rows(scenarios, res, blocked_list);
    let count = |v: Verdict| rows.iter().filter(|r| r.verdict == v).count();
    let (passing, blocked, failing) = (
        count(Verdict::Pass),
        count(Verdict::Blocked),
        count(Verdict::Fail),
    );
    let failures = res.failures();
    let ok = failing == 0
        && failures == 0
        && res.errors.is_empty()
        && res.binaries > 0
        && cargo_status == 0;

    let mut b = String::from("## Datum Connect SDK conformance\n\n");
    b += &format!(
        "Contract: [{}]({}), version {}",
        &contract::REVISION[..12],
        contract::URL,
        datum_connect::CONTRACT_VERSION
    );
    if !revision.is_empty() {
        b += &format!(". connect-rust: `{revision}`");
    }
    b += ".\n\n";
    b += &format!(
        "connect-rust {}: {passing} of {} scenarios passing, {blocked} blocked, {failing} failing.\n\n",
        if ok {
            "conforms to every scenario that can run"
        } else {
            "**does not pass**"
        },
        rows.len(),
    );
    if res.binaries == 0 {
        b += "No test binary ran: the tests didn't build, or the input isn't `cargo test` output.\n\n";
    }
    if cargo_status != 0 {
        b += &format!(
            "`cargo test` exited with status {cargo_status}: the run failed or stopped early, so these results may be incomplete.\n\n"
        );
    }
    if failures > 0 {
        b += &format!("{failures} tests failed in all, named after a scenario or not.\n\n");
    }

    b += "| ID | Scenario | Result | Tests |\n|----|----------|--------|-------|\n";
    for r in &rows {
        let result = match (&r.verdict, r.blocked) {
            (Verdict::Pass, _) => "pass".to_owned(),
            (Verdict::Blocked, Some(why)) => format!("blocked: {why}"),
            _ => "**FAIL**".to_owned(),
        };
        let tests = if r.tests.is_empty() {
            "**none ran**".to_owned()
        } else {
            r.tests
                .iter()
                .map(|(name, o)| match o {
                    Outcome::Pass => format!("`{name}`"),
                    Outcome::Fail => format!("`{name}` (**failed**)"),
                    Outcome::Ignored => format!("`{name}` (ignored)"),
                })
                .collect::<Vec<_>>()
                .join(", ")
        };
        b += &format!(
            "| {} | {} | {result} | {tests} |\n",
            r.scenario.id,
            r.scenario.text.replace('|', "\\|")
        );
    }

    if !res.errors.is_empty() {
        b += "\n### Errors cargo reported\n\n```\n";
        for e in &res.errors {
            b += e;
            b += "\n";
        }
        b += "```\n";
    }
    if !res.failure_output.is_empty() {
        b += "\n### Output of failed tests\n\n```\n";
        let mut lines = 0;
        'out: for (name, out) in &res.failure_output {
            for l in std::iter::once(&format!("---- {name} ----")).chain(out) {
                if lines == MAX_FAILURE_LINES {
                    b += "... (truncated)\n";
                    break 'out;
                }
                b += l;
                b += "\n";
                lines += 1;
            }
        }
        b += "```\n";
    }
    (b, ok)
}

struct Args {
    contract_url: bool,
    masque_url: bool,
    revision: String,
    cargo_status: i32,
    summary: Option<String>,
}

fn args() -> Result<Args, String> {
    let mut a = Args {
        contract_url: false,
        masque_url: false,
        revision: String::new(),
        cargo_status: 0,
        summary: std::env::var("GITHUB_STEP_SUMMARY")
            .ok()
            .filter(|s| !s.is_empty()),
    };
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        match arg.as_str() {
            "--contract-url" => a.contract_url = true,
            "--masque-url" => a.masque_url = true,
            "--revision" => a.revision = it.next().ok_or("--revision needs a value")?,
            "--cargo-status" => {
                let v = it.next().ok_or("--cargo-status needs a value")?;
                a.cargo_status = v
                    .parse()
                    .map_err(|_| format!("--cargo-status: {v:?} isn't an exit status"))?;
            }
            "--summary" => a.summary = Some(it.next().ok_or("--summary needs a value")?),
            other => return Err(format!("unknown argument {other:?}")),
        }
    }
    Ok(a)
}

fn run() -> Result<bool, String> {
    let args = args()?;
    if args.contract_url {
        println!("{}", contract::RAW_URL);
        return Ok(true);
    }
    if args.masque_url {
        println!("{}", contract::MASQUE_RAW_URL);
        return Ok(true);
    }
    let mut input = String::new();
    io::stdin()
        .read_to_string(&mut input)
        .map_err(|e| format!("reading standard input: {e}"))?;
    let (text, ok) = report(
        &contract::scenarios(),
        &read(&input),
        &args.revision,
        args.cargo_status,
        contract::BLOCKED,
    );
    io::stdout()
        .write_all(text.as_bytes())
        .map_err(|e| e.to_string())?;
    if let Some(path) = args.summary {
        std::fs::OpenOptions::new()
            .append(true)
            .create(true)
            .open(&path)
            .and_then(|mut f| f.write_all(text.as_bytes()))
            .map_err(|e| format!("writing {path}: {e}"))?;
    }
    Ok(ok)
}

fn main() -> ExitCode {
    match run() {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(e) => {
            eprintln!("conformance-report: {e}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scenarios() -> Vec<Scenario> {
        [
            ("CORE-01", "First"),
            ("CORE-12", "Blocked one"),
            ("DEV-01", "Third"),
        ]
        .map(|(id, text)| Scenario {
            id: id.to_owned(),
            text: text.to_owned(),
        })
        .to_vec()
    }

    /// What the report's own tests treat as blocked.
    const TEST_BLOCKED: BlockedList = &[("CORE-12", "no signal")];

    const PASSING: &str = "\
   Compiling datum-connect-conformance v0.1.0
     Running tests/core.rs (target/debug/deps/core-0123)

running 2 tests
test core_12_replaced_session_ends_run ... ignored, blocked: no signal
test core_01_missing_config_fails ... ok

test result: ok. 1 passed; 0 failed; 1 ignored; 0 measured; 0 filtered out; finished in 0.01s

     Running tests/devices.rs (target/debug/deps/devices-4567)

running 2 tests
test dev_01_packets_reach_next_tunnel ... ok
test packets_queued_while_down ... ok

test result: ok. 2 passed; 0 failed; 0 ignored; 0 measured; 0 filtered out; finished in 0.01s
";

    #[test]
    fn reads_outcomes_by_binary() {
        let res = read(PASSING);
        assert_eq!(res.binaries, 2);
        assert_eq!(res.tests.len(), 4);
        assert_eq!(
            res.tests[&(
                "tests/core.rs".to_owned(),
                "core_12_replaced_session_ends_run".to_owned()
            )],
            Outcome::Ignored
        );
        assert!(res.errors.is_empty());
    }

    #[test]
    fn passing_run_conforms_with_blocked_scenario() {
        let (text, ok) = report(&scenarios(), &read(PASSING), "abc123", 0, TEST_BLOCKED);
        assert!(ok, "{text}");
        assert!(text.contains("2 of 3 scenarios passing, 1 blocked, 0 failing"));
        assert!(text.contains("| CORE-12 | Blocked one | blocked: "));
        assert!(text.contains("connect-rust: `abc123`"));
    }

    #[test]
    fn failed_test_fails_its_scenario_and_keeps_its_output() {
        let input = "\
     Running tests/core.rs (target/debug/deps/core-0123)

running 2 tests
test core_12_replaced_session_ends_run ... ignored
test core_01_missing_config_fails ... FAILED

failures:

---- core_01_missing_config_fails stdout ----
thread 'core_01_missing_config_fails' panicked at tests/core.rs:10:5:
assertion failed

failures:
    core_01_missing_config_fails

test result: FAILED. 0 passed; 1 failed; 1 ignored; 0 measured; 0 filtered out
error: test failed, to rerun pass `--test core`
";
        let res = read(input);
        assert_eq!(res.failure_output.len(), 1);
        assert_eq!(res.failure_output[0].0, "core_01_missing_config_fails");
        assert_eq!(res.failure_output[0].1.len(), 2);
        let (text, ok) = report(&scenarios(), &res, "", 101, TEST_BLOCKED);
        assert!(!ok);
        assert!(text.contains(
            "| CORE-01 | First | **FAIL** | `core_01_missing_config_fails` (**failed**) |"
        ));
        // DEV-01's binary never ran.
        assert!(text.contains("| DEV-01 | Third | **FAIL** | **none ran** |"));
        assert!(text.contains("error: test failed"));
        assert!(text.contains("assertion failed"));
    }

    #[test]
    fn passing_output_with_failed_cargo_fails() {
        // Every test cargo printed passed, but cargo itself exited nonzero,
        // as when it's interrupted before the suite finishes.
        let (text, ok) = report(&scenarios(), &read(PASSING), "", 130, TEST_BLOCKED);
        assert!(!ok, "{text}");
        assert!(text.contains("**does not pass**"));
        assert!(text.contains("`cargo test` exited with status 130"));
        assert!(text.contains("| CORE-01 | First | pass |"));
    }

    #[test]
    fn ignored_test_of_unblocked_scenario_fails() {
        let input = PASSING.replace(
            "test dev_01_packets_reach_next_tunnel ... ok",
            "test dev_01_packets_reach_next_tunnel ... ignored",
        );
        let (text, ok) = report(&scenarios(), &read(&input), "", 0, TEST_BLOCKED);
        assert!(!ok);
        assert!(text.contains("| DEV-01 | Third | **FAIL** |"));
    }

    #[test]
    fn build_failure_or_empty_input_fails() {
        let input =
            "error[E0425]: cannot find value `x`\nerror: could not compile `datum-connect`\n";
        let (text, ok) = report(&scenarios(), &read(input), "", 101, TEST_BLOCKED);
        assert!(!ok);
        assert!(text.contains("No test binary ran"));
        assert!(text.contains("could not compile"));
        assert!(!report(&scenarios(), &read(""), "", 0, TEST_BLOCKED).1);
    }

    #[test]
    fn escapes_pipes_in_scenario_text() {
        let mut s = scenarios();
        s[0].text = "a | b".to_owned();
        let (text, _) = report(&s, &read(PASSING), "", 0, TEST_BLOCKED);
        assert!(text.contains("| CORE-01 | a \\| b | pass |"));
    }
}
