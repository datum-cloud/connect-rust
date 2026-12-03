// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Tunnel is an example of a VPN-style client built on the SDK, the shape
//! datum-connect takes. It joins a Datum gVPC through the MASQUE provider:
//! it creates a TUN interface, keeps a tunnel up with a [`Client`], and
//! applies the assigned address and the VPC's routes to the interface with
//! [`netconfig::apply`], so any process on the host reaches gVPC workloads
//! directly.
//!
//! It shows the pieces an application wires together: [`Client::new`] with
//! the MASQUE configuration, [`Device::tun`] for the device, the events loop
//! that applies each network, and the errors that end [`Client::run`].
//!
//! It needs Linux, root (or `CAP_NET_ADMIN`) and `/dev/net/tun`. With a
//! command after `--`, it waits for the tunnel, runs the command, and exits
//! with the command's status:
//!
//! ```sh
//! cargo build -p datum-connect --example tunnel --features netconfig
//! sudo -E target/debug/examples/tunnel --authority 192.0.2.10 -- curl -sS http://[2001:db8:ff::1]/
//! ```

mod common;

use std::process::{ExitCode, ExitStatus};

use clap::Parser;
use datum_connect::{Client, Config, Device, ErrorKind, INNER_MTU, State, netconfig};
use tokio::process::Command;
use tokio::sync::oneshot;
use tracing::{error, info};

// Exit codes besides 0 and the command's own status.
const EXIT_SETUP: u8 = 1; // the TUN or network setup failed
const EXIT_CONFIG: u8 = 2; // bad flags or configuration
const EXIT_REVOKED: u8 = 3; // the credential stays refused
const EXIT_REPLACED: u8 = 4; // another session took over the connector
const EXIT_INCOMPATIBLE: u8 = 5; // the provider refused the contract version

/// Join a gVPC through a TUN interface, optionally running one command
/// once the tunnel is up.
#[derive(Debug, Parser)]
#[command(name = "tunnel")]
struct Cli {
    #[command(flatten)]
    flags: common::Flags,
    /// TUN interface name
    #[arg(long, env = "MASQUE_TUN", default_value = "masque0")]
    tun: String,
    /// Command to run once the tunnel is up
    #[arg(last = true)]
    command: Vec<String>,
}

#[tokio::main]
async fn main() -> ExitCode {
    ExitCode::from(run().await)
}

async fn run() -> u8 {
    let cli = Cli::parse();
    cli.flags.init_logging();
    let s = match cli.flags.settings().await {
        Ok(s) => s,
        Err(e) => {
            eprintln!("tunnel: {e}");
            return EXIT_CONFIG;
        }
    };
    let client = match Client::new(Config::new(s.masque, s.credential)) {
        Ok(c) => c,
        Err(e) => {
            eprintln!("tunnel: {e}");
            return EXIT_CONFIG;
        }
    };

    let (device, name) = match Device::tun(Some(&cli.tun), INNER_MTU) {
        Ok(d) => d,
        Err(e) => {
            error!(error = %e, "create TUN; a container needs --cap-add NET_ADMIN and --device /dev/net/tun");
            return EXIT_SETUP;
        }
    };

    // Subscribe before running, so no event is missed.
    let mut events = client.events();
    // The run counts from this call, so a stop can't come too early.
    let mut run = tokio::spawn(client.run(device));

    // A signal stops the client; the loop below then sees the run end.
    tokio::spawn({
        let client = client.clone();
        async move {
            shutdown_signal().await;
            client.stop();
        }
    });

    let mut exit_code = 0;
    let mut command: Option<oneshot::Receiver<u8>> = None;
    let mut command_started = false;
    loop {
        tokio::select! {
            res = &mut run => {
                let err = match res {
                    Ok(Ok(())) => None,
                    Ok(Err(e)) => Some(e),
                    Err(e) => {
                        error!(error = %e, "client task failed");
                        return EXIT_SETUP;
                    }
                };
                if let Some(e) = err {
                    let code = match e.kind() {
                        ErrorKind::Revoked => EXIT_REVOKED,
                        ErrorKind::Replaced => EXIT_REPLACED,
                        ErrorKind::IncompatibleContract { .. } => EXIT_INCOMPATIBLE,
                        _ => EXIT_SETUP,
                    };
                    error!(error = %e, "stopped");
                    return code;
                }
                return exit_code;
            }
            Some(code) = async {
                match command.as_mut() {
                    Some(rx) => Some(rx.await),
                    None => std::future::pending().await,
                }
            } => {
                command = None;
                exit_code = code.unwrap_or(EXIT_SETUP);
                client.stop();
            }
            Some(ev) = events.recv() => match ev.state {
                State::Up | State::Fallback => {
                    let Some(network) = ev.network else { continue };
                    if let Err(e) = netconfig::apply(&name, &network).await {
                        error!(error = %e, "apply network");
                        exit_code = EXIT_SETUP;
                        client.stop();
                        continue;
                    }
                    info!(
                        interface = %name,
                        state = %ev.state,
                        transport = ev.path.map_or("?", |p| p.transport.as_str()),
                        address = %network.address,
                        routes = ?network.routes,
                        "network applied",
                    );
                    if !cli.command.is_empty() && !command_started {
                        command_started = true;
                        let (tx, rx) = oneshot::channel();
                        command = Some(rx);
                        let argv = cli.command.clone();
                        tokio::spawn(async move {
                            let _ = tx.send(run_command(&argv).await);
                        });
                    }
                }
                // The client logs Down with its error, and reconnects.
                _ => {}
            },
        }
    }
}

/// Runs `argv` with the example's stdio and returns its exit status, 128
/// plus the signal when a signal ended it, or 127 when it could not start.
async fn run_command(argv: &[String]) -> u8 {
    let status = Command::new(&argv[0])
        .args(&argv[1..])
        .kill_on_drop(true)
        .status()
        .await;
    match status {
        Ok(s) => exit_status(s),
        Err(e) => {
            eprintln!("tunnel: {}: {e}", argv[0]);
            127
        }
    }
}

#[cfg(unix)]
fn exit_status(s: ExitStatus) -> u8 {
    use std::os::unix::process::ExitStatusExt;
    match (s.code(), s.signal()) {
        (Some(code), _) => code as u8,
        (None, Some(sig)) => 128u8.wrapping_add(sig as u8),
        (None, None) => EXIT_SETUP,
    }
}

#[cfg(not(unix))]
fn exit_status(s: ExitStatus) -> u8 {
    s.code().map_or(EXIT_SETUP, |code| code as u8)
}

/// Waits for Ctrl-C, or SIGTERM on Unix.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        if let Ok(mut term) = signal(SignalKind::terminate()) {
            tokio::select! {
                _ = tokio::signal::ctrl_c() => {}
                _ = term.recv() => {}
            }
            return;
        }
    }
    let _ = tokio::signal::ctrl_c().await;
}
