// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Connector-key tokens, checked as Galactic's MASQUE authority checks them:
//! `dck1.<P>.<S>`, where `P` is unpadded base64url of a JSON object with
//! exactly the members `key`, `vpc`, `aud`, `iat`, `exp` and `nonce`, and
//! `S` is unpadded base64url of the Ed25519 signature over `dck1.<P>`.

use std::time::{SystemTime, UNIX_EPOCH};

use ring::signature::{ED25519, UnparsedPublicKey};
use serde_json::{Map, Value};

/// The tag that starts every key token.
pub const PREFIX: &str = "dck1.";

/// How far the authority lets a token's times be off, in seconds.
const SKEW: i64 = 60;

/// The longest lifetime the authority accepts, in seconds.
const MAX_LIFETIME: i64 = 300;

/// A key the provider accepts tokens of.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AuthorizedKey {
    /// The lowercase hex of the Ed25519 public key.
    pub public_key: String,
    /// The VPC it is authorized for.
    pub vpc: String,
}

/// The claims of a token the provider checked and accepted, or refused
/// only for its key's VPC or because the key was not known yet.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyClaims {
    /// `key`: the lowercase hex public key.
    pub key: String,
    /// `vpc`.
    pub vpc: String,
    /// `aud`: the host the client meant the token for.
    pub aud: String,
    /// `iat`, Unix seconds.
    pub iat: i64,
    /// `exp`, Unix seconds.
    pub exp: i64,
    /// `nonce`, as sent.
    pub nonce: String,
}

/// Why a token was refused, with the status the authority answers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Refused {
    /// 401: malformed, unknown, badly signed, expired or misaddressed.
    Unauthenticated(&'static str),
    /// 403: the key is authorized for another VPC. The token's claims
    /// are good.
    OtherVpc(Box<KeyClaims>),
}

/// Checks `token`, without its `dck1.` prefix, for a request for `vpc` sent
/// to `host`, against the authorized key.
pub(crate) fn check(
    token: &str,
    key: Option<&AuthorizedKey>,
    vpc: &str,
    host: &str,
) -> Result<KeyClaims, Refused> {
    let fail = Refused::Unauthenticated;
    let (payload, signature) = token.split_once('.').ok_or_else(|| fail("not P.S"))?;
    let raw = decode(payload).ok_or_else(|| fail("payload is not base64url"))?;
    let signature = decode(signature).ok_or_else(|| fail("signature is not base64url"))?;
    let claims = claims(&raw).ok_or_else(|| fail("payload is not the six claims"))?;

    let nonce = decode(&claims.nonce).ok_or_else(|| fail("nonce is not base64url"))?;
    if !(16..=64).contains(&nonce.len()) {
        return Err(fail("nonce is not 16 to 64 bytes"));
    }
    let lifetime = claims.exp - claims.iat;
    if lifetime <= 0 || lifetime > MAX_LIFETIME {
        return Err(fail("lifetime out of range"));
    }
    if claims.aud != claims.aud.to_lowercase() || claims.aud.contains([':', '/', '[', ']']) {
        return Err(fail("aud is not a lowercase host"));
    }
    let Some(key) = key.filter(|k| k.public_key == claims.key) else {
        return Err(fail("unknown key"));
    };
    let public = hex(&key.public_key).ok_or_else(|| fail("authorized key is not hex"))?;
    let signed = format!("{PREFIX}{payload}");
    UnparsedPublicKey::new(&ED25519, public)
        .verify(signed.as_bytes(), &signature)
        .map_err(|_| fail("signature does not verify"))?;
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    if claims.iat > now + SKEW {
        return Err(fail("not yet valid"));
    }
    if now >= claims.exp + SKEW {
        return Err(fail("expired"));
    }
    if claims.vpc != vpc {
        return Err(fail("token is for another VPC"));
    }
    if claims.aud != host {
        return Err(fail("token is for another host"));
    }
    if key.vpc != vpc {
        return Err(Refused::OtherVpc(Box::new(claims)));
    }
    Ok(claims)
}

/// Decodes a payload that holds every claim exactly once and nothing else.
fn claims(raw: &[u8]) -> Option<KeyClaims> {
    let object: Map<String, Value> = serde_json::from_slice(raw).ok()?;
    if object.len() != 6 {
        return None;
    }
    let text = |name: &str| {
        object
            .get(name)?
            .as_str()
            .filter(|s| !s.is_empty())
            .map(str::to_owned)
    };
    let time = |name: &str| object.get(name)?.as_i64().filter(|t| *t > 0);
    let key = text("key")?;
    if key.len() != 64 || key != key.to_lowercase() || hex(&key).is_none() {
        return None;
    }
    Some(KeyClaims {
        key,
        vpc: text("vpc")?,
        aud: text("aud")?,
        iat: time("iat")?,
        exp: time("exp")?,
        nonce: text("nonce")?,
    })
}

/// Decodes unpadded base64url, refusing padding and stray characters.
pub fn decode(s: &str) -> Option<Vec<u8>> {
    if s.len() % 4 == 1 {
        return None;
    }
    let value = |c: u8| match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    };
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.as_bytes().chunks(4) {
        let mut n = 0u32;
        for (i, c) in chunk.iter().enumerate() {
            n |= u32::from(value(*c)?) << (18 - 6 * i);
        }
        for i in 0..chunk.len() - 1 {
            out.push((n >> (16 - 8 * i)) as u8);
        }
    }
    Some(out)
}

fn hex(s: &str) -> Option<Vec<u8>> {
    if !s.len().is_multiple_of(2) {
        return None;
    }
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(s.get(i..i + 2)?, 16).ok())
        .collect()
}
