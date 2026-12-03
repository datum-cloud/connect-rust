// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! The test provider as a process, for testing the SDK from other
//! languages.
//!
//! It starts on a free localhost port and prints one JSON line:
//!
//! ```json
//! {"port":40123,"authority":"localhost:40123","vpc":"ns/vpc","token":"...","ca_pem":"..."}
//! ```
//!
//! It then reads JSON commands from stdin, one per line, and answers each
//! with one JSON line, `{"ok":true,...}` or `{"ok":false,"error":"..."}`:
//!
//! | Command | Effect |
//! |---------|--------|
//! | `{"cmd":"end_session"}` | Ends the open session |
//! | `{"cmd":"rotate_token","token":"t"}` | Accepts only `t` from now on |
//! | `{"cmd":"h3","mode":"normal"\|"unanswered"\|503}` | Changes how HTTP/3 is answered |
//! | `{"cmd":"refuse","status":500}` / `{"cmd":"refuse"}` | Refuses every request, or stops |
//! | `{"cmd":"advertise","routes":["2001:db8:40::/48"]}` | Advertises new routes |
//! | `{"cmd":"assign","prefix":"2001:db8:2::/96"}` | Assigns a new prefix |
//! | `{"cmd":"admitted"}` | Answers `{"ok":true,"admitted":["h2","h3"]}` |
//! | `{"cmd":"received"}` | Answers the number of packets received |
//!
//! It echoes every packet a client sends, and exits when stdin closes.

use std::io::Write;

use datum_connect_conformance::{H3Mode, ProviderOptions, TestProvider};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};

#[tokio::main]
async fn main() -> std::io::Result<()> {
    let p = TestProvider::start(ProviderOptions::default()).await?;
    let hello = json!({
        "port": p.port(),
        "authority": p.authority(),
        "vpc": p.vpc(),
        "token": p.token(),
        "ca_pem": p.root_ca_pem(),
    });
    println!("{hello}");
    std::io::stdout().flush()?;

    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    while let Some(line) = lines.next_line().await? {
        if line.trim().is_empty() {
            continue;
        }
        let reply = match serde_json::from_str::<Value>(&line) {
            Ok(cmd) => command(&p, &cmd).unwrap_or_else(|e| json!({"ok": false, "error": e})),
            Err(e) => json!({"ok": false, "error": format!("bad JSON: {e}")}),
        };
        println!("{reply}");
        std::io::stdout().flush()?;
    }
    Ok(())
}

fn command(p: &TestProvider, cmd: &Value) -> Result<Value, String> {
    let str_field = |name: &str| {
        cmd.get(name)
            .and_then(Value::as_str)
            .ok_or_else(|| format!("missing string field {name:?}"))
    };
    match cmd.get("cmd").and_then(Value::as_str).unwrap_or_default() {
        "end_session" => Ok(json!({"ok": true, "ended": p.end_session()})),
        "rotate_token" => {
            p.rotate_token(str_field("token")?);
            Ok(json!({"ok": true}))
        }
        "h3" => {
            let mode = match cmd.get("mode") {
                Some(Value::String(s)) if s == "normal" => H3Mode::Normal,
                Some(Value::String(s)) if s == "unanswered" => H3Mode::Unanswered,
                Some(Value::Number(n)) => H3Mode::Refuse(
                    n.as_u64()
                        .and_then(|n| u16::try_from(n).ok())
                        .ok_or("bad status")?,
                ),
                _ => return Err("mode is \"normal\", \"unanswered\" or a status".into()),
            };
            p.set_h3(mode);
            Ok(json!({"ok": true}))
        }
        "refuse" => {
            let status = cmd
                .get("status")
                .and_then(Value::as_u64)
                .and_then(|n| u16::try_from(n).ok());
            p.refuse(status.map(|s| (s, Vec::new())));
            Ok(json!({"ok": true}))
        }
        "advertise" => {
            let routes = cmd
                .get("routes")
                .and_then(Value::as_array)
                .ok_or("missing routes")?
                .iter()
                .map(|r| {
                    r.as_str()
                        .and_then(|s| s.parse().ok())
                        .ok_or_else(|| format!("bad route {r}"))
                })
                .collect::<Result<Vec<_>, _>>()?;
            p.advertise(routes);
            Ok(json!({"ok": true}))
        }
        "assign" => {
            let prefix = str_field("prefix")?
                .parse()
                .map_err(|e| format!("bad prefix: {e}"))?;
            p.assign(Some(prefix));
            Ok(json!({"ok": true}))
        }
        "admitted" => {
            let a: Vec<_> = p.admitted().iter().map(|t| t.as_str()).collect();
            Ok(json!({"ok": true, "admitted": a}))
        }
        "received" => Ok(json!({"ok": true, "received": p.received().len()})),
        other => Err(format!("unknown command {other:?}")),
    }
}
