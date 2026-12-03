// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Contract scenarios CRED-01 to CRED-06: credential sources and grants,
//! through the public API.

#![allow(clippy::unwrap_used)]

use datum_connect::credential::{
    BearerToken, Callback, CredentialSource, Env, File, GrantSource, Static, read_grant,
};
use datum_connect::{Error, ErrorKind};

/// Set in the child process that [`with_env`] starts.
const CHILD: &str = "DATUM_CONNECT_CONFORMANCE_CHILD";
const EMPTY_VAR: &str = "DATUM_CONNECT_CONFORMANCE_EMPTY";
const TOKEN_VAR: &str = "DATUM_CONNECT_CONFORMANCE_TOKEN";
const UNSET_VAR: &str = "DATUM_CONNECT_CONFORMANCE_UNSET";

/// Whether this process is the child [`with_env`] started, with the
/// variables it asked for.
fn in_child() -> bool {
    std::env::var_os(CHILD).is_some()
}

/// Runs the test `name` of this binary again, alone, in a child process
/// with `vars` in its environment. Changing this process's environment
/// instead would race every other test thread that reads it, which is why
/// `std::env::set_var` is unsafe.
fn with_env(name: &str, vars: &[(&str, &str)]) {
    let out = std::process::Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--test-threads=1"])
        .env(CHILD, "1")
        .env_remove(UNSET_VAR)
        .envs(vars.iter().copied())
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "{name} with {vars:?} failed in a child process:\n{stdout}\n{stderr}"
    );
}

#[test]
fn cred_01_equal_only_when_tokens_match() {
    let a = BearerToken::new("abc").unwrap();
    assert_eq!(a, BearerToken::new("abc").unwrap());
    assert_eq!(a, BearerToken::new("  abc\n").unwrap());
    assert_ne!(a, BearerToken::new("abd").unwrap());
    assert_ne!(a, BearerToken::new("abcd").unwrap());
    assert!(!format!("{a:?} {a}").contains("abc"));
}

#[tokio::test]
async fn cred_02_file_source_picks_up_rotation() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, "first\n").unwrap();
    let src = File::new(&path);
    assert_eq!(
        src.credential().await.unwrap(),
        BearerToken::new("first").unwrap()
    );
    std::fs::write(&path, "second").unwrap();
    assert_eq!(
        src.credential().await.unwrap(),
        BearerToken::new("second").unwrap()
    );
}

#[tokio::test]
async fn cred_03_empty_credential_is_error_from_any_source() {
    assert!(BearerToken::new("").is_err());
    assert!(Static::new(" \n").is_err());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("token");
    std::fs::write(&path, "\n").unwrap();
    assert!(File::new(&path).credential().await.is_err());
    if in_child() {
        assert_eq!(std::env::var(EMPTY_VAR).as_deref(), Ok(""));
        assert!(Env::new(EMPTY_VAR).credential().await.is_err());
    } else {
        with_env(
            "cred_03_empty_credential_is_error_from_any_source",
            &[(EMPTY_VAR, "")],
        );
    }
    let cb = Callback::new(|| async { BearerToken::new("") });
    assert!(cb.credential().await.is_err());
}

#[tokio::test]
async fn cred_04_environment_and_callback_sources() {
    if in_child() {
        let env = Env::new(TOKEN_VAR);
        assert_eq!(
            env.credential().await.unwrap(),
            BearerToken::new("from-env").unwrap()
        );
        assert!(Env::new(UNSET_VAR).credential().await.is_err());
    } else {
        with_env(
            "cred_04_environment_and_callback_sources",
            &[(TOKEN_VAR, "from-env")],
        );
    }
    let cb = Callback::new(|| async { BearerToken::new("from-callback") });
    assert_eq!(
        cb.credential().await.unwrap(),
        BearerToken::new("from-callback").unwrap()
    );
    let failing = Callback::new(|| async {
        Err::<BearerToken, _>(Error::new(ErrorKind::Transient, "locked"))
    });
    assert!(failing.credential().await.is_err());
}

#[tokio::test]
async fn cred_05_grant_and_bare_credential_both_read() {
    let g = read_grant(r#"{"credential":"tok","vpc":"ns/vpc"}"#).unwrap();
    assert_eq!(g.credential, BearerToken::new("tok").unwrap());
    let g = read_grant("bare-token\n").unwrap();
    assert_eq!(g.credential, BearerToken::new("bare-token").unwrap());
    assert!(g.vpc.is_none());
    let err = read_grant(r#"{"credential":"secret-value""#).unwrap_err();
    assert!(!err.to_string().contains("secret-value"));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grant.json");
    std::fs::write(&path, r#"{"credential":"from-file"}"#).unwrap();
    let src = GrantSource::file(&path);
    assert_eq!(
        src.credential().await.unwrap(),
        BearerToken::new("from-file").unwrap()
    );
}

#[tokio::test]
async fn cred_06_grant_vpc_available_to_application() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("grant.json");
    let secret = "grant-credential-7f3a9c";
    let text = format!(r#"{{"credential":"{secret}","vpc":"team-a/prod"}}"#);
    std::fs::write(&path, text).unwrap();
    let src = GrantSource::file(&path);
    let g = src.grant().await.unwrap();
    assert_eq!(g.vpc.as_deref(), Some("team-a/prod"));
    assert_eq!(g.credential, BearerToken::new(secret).unwrap());
    // Nothing a grant or its source prints carries the credential.
    let printed = format!("{g:?} {src:?} {:?} {}", g.credential, g.credential);
    assert!(!printed.contains(secret), "{printed}");
    assert!(!printed.contains("7f3a9c"), "{printed}");
    assert!(printed.contains("team-a/prod"), "{printed}");
}
