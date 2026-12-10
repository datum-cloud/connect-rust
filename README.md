# connect-rust

[![CI](https://github.com/datum-cloud/connect-rust/actions/workflows/ci.yaml/badge.svg)](https://github.com/datum-cloud/connect-rust/actions/workflows/ci.yaml)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust&logoColor=white)](Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-pre--release-orange)

A Rust implementation of the [Datum Connect SDK contract](https://github.com/datum-cloud/enhancements/blob/main/enhancements/networking/connectors/sdks/contract.md), version 0.3, and a C library built from it that other languages can load.

The SDK connects an application or a device outside Datum's platform to a Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel (RFC 9484), over HTTP/3 with fallback to HTTP/2. It keeps the tunnel up, reports its state, and hands the caller the network to apply.

> [!WARNING]
> Pre-release. It passes the contract's conformance suite against a test provider, and has run only against a staging provider, not production.

## Crates

| Crate                                                    | What it is                                                                                                  |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------- |
| [`datum-connect`](datum-connect)                         | The SDK: client, credentials, devices, MASQUE over HTTP/3 and HTTP/2, and optional Linux `netconfig`        |
| [`datum-connect-ffi`](datum-connect-ffi)                 | The C library, `libdatum_connect`, declared in [`datum_connect.h`](datum-connect-ffi/include/datum_connect.h) |
| [`datum-connect-conformance`](datum-connect-conformance) | A test provider (library and `testprovider` binary) and one test per contract scenario                      |

[`docs/architecture.md`](docs/architecture.md) is the design.

## Using it from Rust

The crates are not on crates.io. Rust applications build the SDK from source, as a Git dependency pinned to a commit, with Rust 1.88 or later:

```toml
[dependencies]
datum-connect = { git = "https://github.com/datum-cloud/connect-rust", rev = "a862a52e8f4c0100cc6a2650748f55eab0aed1c3" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Cargo fetches the patched HTTP/3 crates in [`third_party/hyperium-h3`](third_party/hyperium-h3) from the same commit. No release is tagged yet; once the first one is published, pin to it with `tag` instead of `rev`. The archives attached to a release hold only the C library and are not used from Rust.

Inside a Tokio async function returning `Result<(), datum_connect::Error>`:

```rust
use std::sync::Arc;

use datum_connect::credential::GrantSource;
use datum_connect::{Client, Config, Device, State, masque};

let client = Client::new(Config::new(
    masque::Config::new("masque.example.net", "tenant-ns/vpc"),
    Arc::new(GrantSource::file("/etc/datum/grant.json")),
))?;

let mut events = client.events();
tokio::spawn(async move {
    while let Some(e) = events.recv().await {
        if matches!(e.state, State::Up | State::Fallback) {
            println!("{}: {}", e.state, e.network.unwrap());
        }
    }
});

let (device, _name) = Device::tun(None, datum_connect::INNER_MTU)?;
// Ends on client.stop(), or with the terminal error.
client.run(device).await
```

[`datum-connect/examples`](datum-connect/examples) has two runnable programs: `tunnel`, a VPN-style client on a TUN interface, and `probe`, which pings a gVPC address without privileges. Run `cargo doc --open -p datum-connect` for the API reference.

## Using it from C, Python or Node.js

Each release attaches prebuilt shared and static libraries for Linux, macOS and Windows, so using the C library needs no Rust toolchain. For Debian, Ubuntu and Fedora on x86_64 and arm64, it also attaches `.deb` and `.rpm` packages: a runtime package (`libdatum-connect2` or `libdatum_connect2`) and a development package with the header, the static library and a pkg-config file (`libdatum-connect-dev` or `libdatum_connect-devel`). They need glibc 2.35 or later and are tested on Debian 12, Ubuntu 22.04 and the current Fedora. [`datum-connect-ffi`](datum-connect-ffi) has a C example, the supported platforms, the packages' contents and how to verify an archive or a package. [`datum-connect-ffi/tests`](datum-connect-ffi/tests) shows the library driven from C, Python (`ctypes`) and Node.js (`koffi`).

## Development

Install [rustup](https://rustup.rs) and [Task](https://taskfile.dev), then run `task tools` once.

| Task                   | Does                                                          |
| ---------------------- | ------------------------------------------------------------- |
| `task ci`              | Everything CI runs: format, lint, tests, smoke tests, audits  |
| `task test`            | Unit and conformance tests, and the SDK's doctests            |
| `task lint`            | Clippy, with every feature and with none                      |
| `task conformance`     | Reports each contract scenario in `conformance-report.md`     |
| `task test:smoke`      | The C library from C, Python and Node.js                      |
| `task test:privileged` | TUN and `netconfig` against real interfaces (Linux)           |

`task --list` shows every task. [CONTRIBUTING.md](CONTRIBUTING.md) covers prerequisites, fuzzing and releases.

## License

Apache-2.0. See [LICENSE](LICENSE). [NOTICE](NOTICE) lists the third-party crates the C library includes.
