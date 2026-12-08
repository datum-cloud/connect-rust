# connect-rust

[![CI](https://github.com/datum-cloud/connect-rust/actions/workflows/ci.yaml/badge.svg)](https://github.com/datum-cloud/connect-rust/actions/workflows/ci.yaml)
[![Rust](https://img.shields.io/badge/rust-1.88%2B-orange?logo=rust&logoColor=white)](Cargo.toml)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
![Status](https://img.shields.io/badge/status-pre--release-orange)

A Rust implementation of the [Datum Connect SDK contract](https://github.com/datum-cloud/enhancements/blob/main/enhancements/networking/connectors/sdks/contract.md), version 0.2, and a C library built from it that other languages can load.

The SDK connects an application or a device outside Datum's platform to a Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel (RFC 9484), over HTTP/3 with fallback to HTTP/2. It keeps the tunnel up, reports its state, and hands the caller the network to apply.

> [!WARNING]
> Pre-release. It passes the contract's conformance suite against an in-process test provider, which is not proof of a real provider's behavior. Beyond it, the SDK has run only against a staging provider, through the [examples](datum-connect/examples), not against production.

## Crates

| Crate                                                    | What it is                                                                                                                                            |
| -------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------- |
| [`datum-connect`](datum-connect)                         | The SDK: client, credentials, devices, MASQUE over HTTP/3 and HTTP/2, and optional Linux `netconfig`                                                  |
| [`datum-connect-ffi`](datum-connect-ffi)                 | The C library, `libdatum_connect` (`.so`, `.dylib`, `.dll`, `.a`), declared in [`include/datum_connect.h`](datum-connect-ffi/include/datum_connect.h) |
| [`datum-connect-conformance`](datum-connect-conformance) | A test provider (library and `testprovider` binary) and one test per contract scenario                                                                |

[`docs/architecture.md`](docs/architecture.md) is the design.

## Using it from Rust

During pre-release, use Rust 1.88 or later (the `rust-version` in [`Cargo.toml`](Cargo.toml)) and add the SDK from a local checkout. For an application next to the `connect-rust` directory, add this to its `Cargo.toml`:

```toml
[dependencies]
datum-connect = { path = "../connect-rust/datum-connect" }
tokio = { version = "1", features = ["macros", "rt-multi-thread"] }
```

Run the following inside a Tokio async function returning `Result<(), datum_connect::Error>`. The default `tun` feature enables the interface used here.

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

[`datum-connect/examples`](datum-connect/examples) has two runnable programs built this way: `tunnel`, a VPN-style client on a TUN interface, and `probe`, which pings a gVPC address over a packet I/O device without privileges.

`Config::new` and `masque::Config::new` take the required parts, and `with_` methods set the rest: `with_endpoint`, `with_server_name`, `with_root_cas_pem`, `with_http`, `with_h3_retry` and `with_dial_timeout` on the MASQUE configuration, `with_backoff` on the client's. `Client::new` checks the configuration and fails with `ErrorKind::InvalidConfig`: the authority and the endpoint are `host` or `host:port`, where the host is an IP address or a DNS name (an IPv6 address in brackets), the VPC is `namespace/name` in visible ASCII, and the root CAs are PEM that holds at least one usable certificate.

A run starts when `client.run(device)` is called, not when its future is first polled, so `client.stop()` ends a run that was spawned and has not started yet. The future forwards the packets itself: once it completes or is dropped, the client touches the device no more.

The SDK's public enums and structs are `#[non_exhaustive]`, so a release can add a state, an error kind or a field without breaking callers. A `match` on `State`, `ErrorKind`, `Transport`, `masque::HttpMode` or `device::TrySendError` needs a wildcard arm. The structs can't be written as literals: `Config`, `Backoff`, `masque::Config`, `Network` and `Path` have `new`, and the SDK makes `Event`, `Stats` and `credential::Grant`. Their fields stay public to read and set.

Devices are a TUN interface the SDK creates (`Device::tun`), a TUN file descriptor an OS VPN framework hands over (`Device::from_fd`), or packet I/O where the application passes packets in and out (`Device::packets`). The client never changes the host: with the `netconfig` feature on Linux, `netconfig::apply` sets the interface's MTU, address and routes.

Features: `tun` (default) for TUN and file descriptor devices, `netconfig` for `netconfig::apply`. `test-hooks` and `fuzzing` exist for this repository's tests only.

## Using it from C, Python or Node.js

The C library follows one set of conventions: opaque handles, a `datum_connect_status` from every call with the message from `datum_connect_last_error_message`, UTF-8 strings in with explicit lengths, results copied into caller buffers, and no panic crossing the boundary. Every name starts with `datum_connect_` or `DATUM_CONNECT_`. The two structs the caller fills, `datum_connect_stats` and `datum_connect_init_options`, start with a `size` field the caller sets to `sizeof` the struct. The header documents each function.

Each release attaches an archive of the shared and static libraries for Linux (x86_64, arm64; glibc and musl), macOS (arm64, x86_64) and Windows (x86_64, arm64), with the header, LICENSE and NOTICE, so using the library needs no Rust toolchain. The glibc archives (`*-linux-gnu`) are built on Ubuntu 22.04 and need glibc 2.35 or later. The musl archives (`*-linux-musl`), for Alpine and other musl systems, are built on Alpine 3.23 and need musl 1.2.5 or later (Alpine 3.22 or later) and `libgcc_s.so.1`, which Alpine's `libgcc` package provides. The Linux archives hold the shared library under its SONAME, `lib/libdatum_connect.so.1`, with `lib/libdatum_connect.so` as a link to it. A release also carries the archives' checksums, `libdatum_connect-<tag>-SHA256SUMS`, and a build provenance attestation for each archive:

```sh
gh attestation verify <archive> --repo datum-cloud/connect-rust
```

```c
#include "datum_connect.h"
#include <stdio.h>
#include <stdlib.h>

static void check(datum_connect_status status) {
    if (status != DATUM_CONNECT_OK) {
        char message[512] = {0};
        datum_connect_last_error_message(message, sizeof message, NULL);
        fprintf(stderr, "%s: %s\n", datum_connect_status_name(status), message);
        exit(EXIT_FAILURE);
    }
}

int main(void) {
    datum_connect_config *cfg;
    check(datum_connect_config_new(&cfg));
    check(datum_connect_config_set_authority(cfg, "masque.example.net", sizeof("masque.example.net") - 1));
    check(datum_connect_config_set_vpc(cfg, "tenant-ns/vpc", sizeof("tenant-ns/vpc") - 1));

    datum_connect_credential_source *cred;
    check(datum_connect_credential_grant_file("/etc/datum/grant.json", sizeof("/etc/datum/grant.json") - 1, &cred));
    datum_connect_client *client;
    check(datum_connect_client_new(cfg, cred, &client));
    datum_connect_config_free(cfg);
    datum_connect_credential_source_free(cred);

    datum_connect_device *dev;
    check(datum_connect_device_tun_create("", 0, 1280, &dev));
    check(datum_connect_client_start(client, dev));

    /* The first event. DATUM_CONNECT_ERR_STOPPED would mean the run has ended. */
    datum_connect_event *ev;
    datum_connect_status status;
    do {
        status = datum_connect_client_next_event(client, 1000, &ev);
    } while (status == DATUM_CONNECT_ERR_TIMEOUT);
    check(status);
    printf("state: %s\n", datum_connect_event_state_name(ev));
    datum_connect_event_free(ev);

    datum_connect_stats stats = {.size = sizeof stats};
    check(datum_connect_client_stats(client, &stats));
    printf("packets out: %llu\n", (unsigned long long)stats.packets_out);

    check(datum_connect_client_stop(client));
    datum_connect_status result;
    check(datum_connect_client_wait(client, -1, &result));
    check(result);
    check(datum_connect_client_free(client));
    datum_connect_device_free(dev);
    return EXIT_SUCCESS;
}
```

`datum_connect_client_next_event` returns `DATUM_CONNECT_ERR_TIMEOUT` when no event came in time, and `DATUM_CONNECT_ERR_STOPPED` when the queue is empty and no run is in progress, which is how a reader loop ends. The calls that wait (`datum_connect_client_wait` and `datum_connect_client_next_event` with a timeout other than 0, `datum_connect_client_free`, `datum_connect_network_apply`, `datum_connect_grant_file_vpc`) return `DATUM_CONNECT_ERR_IN_CALLBACK` when made from a library callback.

[`datum-connect-ffi/tests`](datum-connect-ffi/tests) shows the library driven from C, from Python with `ctypes` (`smoke.py`, including a credential callback answered from another thread), and from Node.js with `koffi` (`smoke.mjs`, which polls with zero timeouts on the main thread and makes the calls that wait asynchronously). These are smoke tests, not published bindings.

On Linux the C library can also apply a network: `datum_connect_network_apply(ifname, len, network)` sets the interface's MTU, address and routes from a `datum_connect_network`, so a binding doesn't have to configure the interface itself. It is the C form of `netconfig::apply`, and like it, the client never calls it.

## Platform notes

- **Trust store.** Without `root_cas_pem`, the SDK verifies the provider with the platform's verifier (`rustls-platform-verifier`). On Android that verifier must be initialized from the app's JVM before first use; see its documentation. The C library doesn't expose that initialization yet, so on Android set `datum_connect_config_set_root_ca_pem`.
- **TUN.** Creating an interface needs privileges (`CAP_NET_ADMIN` on Linux, root on macOS); without them `Device::tun` fails with a device error. `Device::from_fd` duplicates the descriptor, and sets it non-blocking, which affects the caller's copy too.
- **Applying the network.** `netconfig::apply` and the C library's `datum_connect_network_apply` work on Linux and need `CAP_NET_ADMIN`; without it they fail with a device error. On other platforms they report unsupported and change nothing. They add each route beside any route another interface has to the same destination, never in its place. So when the network routes `::/0` and the host has its own default route with the same metric, both stay, and the kernel may not prefer the tunnel's. Recreate a persistent TUN interface on upgrade or clean up its legacy SDK addresses and routes explicitly, since reconciliation preserves untagged entries.
- **Forking.** The C library runs on its own threads, started on first use. A process that forks must create clients only in the child.
- **TLS** uses `aws-lc-rs` and offers the post-quantum `X25519MLKEM768` key exchange first, with `X25519` alongside for providers without it. Building the libraries needs a C compiler for the target, not CMake. `cargo deny` rejects OpenSSL.

## Development

Run `task` from the repository root. `task --list` shows every task.

| Task                   | Does                                                                                                                                                                                             |
| ---------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| `task tools`           | Installs the cargo tools the tasks call, at the versions `Taskfile.yaml` pins. `task tools:list` prints them                                                                                     |
| `task ci`              | rustfmt, clippy, header and NOTICE drift checks, unit and conformance tests, the C, Python and Node.js smoke tests, the fuzz targets' build, `cargo deny`, `cargo audit`                         |
| `task fmt`             | Formats the code. `task fmt:check` only checks                                                                                                                                                   |
| `task lint`            | Clippy, with every feature and with none                                                                                                                                                         |
| `task build`           | Builds the workspace                                                                                                                                                                             |
| `task test`            | Unit and conformance tests, and the SDK's doctests                                                                                                                                               |
| `task conformance`     | Runs the conformance suite and reports each contract scenario in `conformance-report.md`. `task conformance:contract` checks the vendored contract against the pinned revision                   |
| `task test:smoke`      | The C library from C (dynamic and static), Python and Node.js                                                                                                                                    |
| `task test:privileged` | TUN and `netconfig`, from Rust and from the C library, against real interfaces, in `unshare -rn` (Linux)                                                                                         |
| `task header`          | Regenerates `datum_connect.h` with cbindgen. `task header:check` fails when it is stale                                                                                                          |
| `task notice`          | Regenerates `NOTICE` with `cargo-about`. `task notice:check` fails when it is stale                                                                                                              |
| `task deny`            | `cargo deny`: licenses, advisories, bans and sources. `task audit` runs `cargo audit`                                                                                                            |
| `task msrv`            | Checks the workspace with the minimum Rust version, the `rust-version` in `Cargo.toml`                                                                                                           |
| `task build:cross`     | Checks that the SDK and the C library compile for `x86_64-unknown-linux-musl` (or `CROSS_TARGETS`)                                                                                               |
| `task build:ios`       | Builds the C library for iOS 13 or later, device and simulator (macOS); set `IPHONEOS_DEPLOYMENT_TARGET` to raise the floor                                                                      |
| `task build:android`   | Builds the C library for Android with `cargo-ndk`; needs `ANDROID_NDK_HOME`                                                                                                                      |
| `task fuzz`            | Runs each fuzz target for 60 seconds on the pinned nightly, or one with `FUZZ_TARGET` and for `FUZZ_SECONDS`. `task fuzz:list` names the targets, and `task fuzz:check` checks that they compile |
| `task example:probe`   | Runs the probe example against the provider configured in `.env` (see [`.env.example`](.env.example))                                                                                            |
| `task example:tunnel`  | Runs the tunnel example against that provider, with `sudo` (Linux)                                                                                                                               |
| `task clean`           | Removes build output: both Cargo target directories, the smoke tests' `node_modules` and Task's cache. Keeps the fuzz corpus and artifacts                                                       |

The fuzzer starts from the committed seeds in `fuzz/seeds/<target>/` and keeps what it finds in `fuzz/corpus/<target>/`, which is local. The tasks write Cargo's output to `target/`, or to `CARGO_TARGET_DIR` when it is set.

Tools: [rustup](https://rustup.rs), which installs the toolchain [`rust-toolchain.toml`](rust-toolchain.toml) pins, [Task](https://taskfile.dev), a C compiler (`CC`, default `gcc`), Python 3 and Node.js 22. `task tools` installs the rest: `cbindgen`, `cargo-deny`, `cargo-audit`, `cargo-about`, `cargo-fuzz` and `cargo-ndk`. The pinned toolchain is the one the repository builds and lints with; an application that uses the SDK needs only Rust 1.88 or later. CMake is needed only for the release workflow's test of the archives, in [`datum-connect-ffi/tests/archive`](datum-connect-ffi/tests/archive).

Create a tag matching the crate version, such as `v0.1.0`, on a commit from `main`. Create a draft release for that tag and run the Release workflow at the tag (for example, `gh workflow run release.yaml --ref v0.1.0 -f tag=v0.1.0`). Publish the draft after the archives, checksums and attestations are ready.

## License

Apache-2.0. See [LICENSE](LICENSE). [NOTICE](NOTICE) lists the third-party crates the C library includes and their licenses; regenerate it with `task notice` before a release.
