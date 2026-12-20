# connect-rust architecture

`connect-rust` is the Rust implementation of the Datum Connect SDK. It lets an application or a device outside Datum's platform join a Galactic VPC (gVPC) through a MASQUE CONNECT-IP tunnel. It ships in two forms:

- a Rust library, `datum-connect`, for Rust applications;
- a C library, `libdatum_connect` with the header `datum_connect.h`, built from the same code, for every other language. Node.js, Python, Swift, Kotlin and Go load it through their foreign function interfaces.

Its behavior is defined by the [SDK contract](https://github.com/datum-cloud/enhancements/blob/main/enhancements/networking/connectors/sdks/contract.md), version 0.3, and the [Datum Connect SDK enhancement](https://github.com/datum-cloud/enhancements/blob/main/enhancements/networking/connectors/sdks/README.md). The contract is normative: where this document and the contract disagree, the contract wins and this document changes. This document covers how the SDK meets the contract, not what the contract requires. It repeats contract text only where a design choice depends on it.

## Contents

- [Scope](#scope)
- [Repository layout](#repository-layout)
- [The Rust API](#the-rust-api)
- [Concurrency model](#concurrency-model)
- [MASQUE](#masque)
- [Devices](#devices)
- [Applying the network](#applying-the-network)
- [Logging](#logging)
- [The C library](#the-c-library)
- [Conformance and testing](#conformance-and-testing)
- [Build, platforms and CI](#build-platforms-and-ci)
- [Dependencies](#dependencies)
- [Security](#security)
- [Alternatives considered](#alternatives-considered)
- [Open questions](#open-questions)

## Scope

In scope, all from contract version 0.3:

| Contract part                                                                                                                              | Where it lives                                                     |
| ------------------------------------------------------------------------------------------------------------------------------------------ | ------------------------------------------------------------------ |
| Object model, errors, states, events, snapshots                                                                                            | `datum-connect`: `client`, `error`, `network` modules              |
| Client lifecycle, backoff, network changes                                                                                                 | `datum-connect`: `client`                                          |
| Credentials, sources, grants                                                                                                               | `datum-connect`: `credential`                                      |
| Session: request, contract version, client ID, refusals, `SESSION_END`, assigned network, network updates, moves, packet rules. MASQUE: configuration, paths, fallback and moving back to HTTP/3 | `datum-connect`: `masque`                                          |
| Devices: TUN, file descriptor, packet I/O                                                                                                  | `datum-connect`: `device`                                          |
| Applying the network (optional)                                                                                                            | `datum-connect`: `netconfig`, Linux only                           |
| Logging                                                                                                                                    | `datum-connect` through `tracing`; a log callback in the C library |
| Conformance: test provider and all 83 scenarios                                                                                            | `datum-connect-conformance`                                        |
| A C ABI usable from other languages                                                                                                        | `datum-connect-ffi`                                                |

Out of scope, as in the contract: tunnel protocols other than MASQUE, IPv4 inside the tunnel, DNS servers assigned by the provider, and a connection profile fetched from Datum's API. Also out of scope: the userspace device mode, until the contract defines it (see [Open questions](#open-questions)), and published language packages (an npm or PyPI package). The C library is the deliverable. The repository proves that Python and Node.js can use it with smoke tests, not with maintained bindings.

## Repository layout

A Cargo workspace with three crates, and the fuzz targets as a workspace of their own:

```
connect-rust/
├── Cargo.toml                    workspace, shared lints and profiles, the minimum Rust version
├── rust-toolchain.toml           the toolchain the repository builds, lints and tests with
├── Taskfile.yaml                 task ci, task test, task lint, task build; pins the cargo tools and the nightly
├── deny.toml                     cargo deny policy: licenses, bans, sources
├── docs/architecture.md          this document
├── datum-connect/                the SDK (rlib)
│   ├── src/
│   │   ├── lib.rs                public re-exports, CONTRACT_VERSION
│   │   ├── client/               mod.rs: Client, states, events, run loop, backoff; tests.rs: its tests
│   │   ├── error.rs              Error and ErrorKind
│   │   ├── network.rs            Network, Path, Stats
│   │   ├── credential/           BearerToken, sources, grants
│   │   ├── masque/               config, h3, h2, capsule codec, assigned network, packets, transport selection
│   │   ├── device/               Device, TUN, file descriptor, packet I/O
│   │   ├── netconfig.rs          optional, Linux netlink
│   │   └── fuzzing.rs            entry points for the fuzz targets, and the seeds' source (feature fuzzing)
│   ├── examples/                 tunnel and probe, two runnable clients
│   └── tests/privileged.rs       TUN and netconfig against real interfaces
├── datum-connect-ffi/            the C library (cdylib + staticlib)
│   ├── build.rs                  the shared library's SONAME (Linux) and install name (macOS)
│   ├── src/                      extern "C" functions, handles, error mapping
│   ├── cbindgen.toml
│   ├── include/datum_connect.h   generated, checked in, diffed in CI
│   └── tests/                    C, Python (ctypes) and Node.js (koffi) smoke tests; archive/, a CMake consumer of a release archive or the installed packages
├── datum-connect-conformance/    test provider (library and binary) and the contract's scenarios
│   ├── contract.md               the SDK contract at the pinned revision
│   ├── src/contract.rs           the pin, the scenarios and the blocked list
│   ├── src/provider/             CONNECT-IP over HTTP/3 and HTTP/2, controllable between steps
│   ├── src/bin/testprovider.rs   the provider as a process, for the FFI smoke tests
│   ├── src/bin/conformance-report.rs  the per-scenario report from cargo test output
│   └── tests/                    one test per scenario ID, plus the coverage check
├── packaging/                    nFPM configs and scripts that build and test the .deb and .rpm packages
└── fuzz/                         cargo-fuzz targets, outside the workspace
    ├── fuzz_targets/             capsules, network, packet_filter, refusal, grant
    └── seeds/<target>/           committed seed inputs
```

The SDK is one crate rather than one per Go package. The parts are not useful alone, and Cargo features gate the parts that pull in platform code:

| Feature      | Default | Adds                                                                                                                                       |
| ------------ | ------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `tun`        | on      | `Device::tun` and `Device::from_fd`, through `tun-rs`                                                                                      |
| `netconfig`  | off     | `netconfig::apply` on Linux                                                                                                                |
| `test-hooks` | off     | Hidden setters for the stable window and the internal waits, and one that omits the SDK version header, used only by the conformance suite |
| `fuzzing`    | off     | Hidden entry points for the fuzz targets in `fuzz/`                                                                                        |

The C library, `datum-connect-ffi`, has its own `tun` and `netconfig` features, which turn on the SDK's, and enables both by default.

## The Rust API

The names follow the contract's object model in Rust spelling. The signatures below are the public API as built, with doc comments shortened; rustdoc has the full text.

### Client

```rust
pub const CONTRACT_VERSION: &str = "0.3";
pub const SDK_VERSION: &str = env!("CARGO_PKG_VERSION");

#[non_exhaustive]
pub struct Config {
    pub masque: masque::Config,
    pub credential: Arc<dyn CredentialSource>,
    pub backoff: Backoff,            // default: 1 s doubling to 30 s
}

impl Config {
    pub fn new(masque: masque::Config, credential: Arc<dyn CredentialSource>) -> Config;
    pub fn with_backoff(self, backoff: Backoff) -> Config;
}

#[non_exhaustive]
pub struct Backoff { pub initial: Duration, pub max: Duration }

impl Backoff {                       // also Default
    pub fn new(initial: Duration, max: Duration) -> Backoff;
    pub fn with_initial(self, initial: Duration) -> Backoff;
    pub fn with_max(self, max: Duration) -> Backoff;
}

pub struct Client { /* Arc<Inner> */ }

impl Client {
    /// Fails with ErrorKind::InvalidConfig when a required part is missing or malformed.
    pub fn new(config: Config) -> Result<Client, Error>;

    /// Keeps the tunnel up until stop(), or an error that ends the run.
    /// Ok(()) when stopped; Err with Revoked, Replaced, IncompatibleContract
    /// or InvalidConfig otherwise.
    pub fn run(&self, device: Device) -> impl Future<Output = Result<(), Error>> + Send;

    /// Ends a run. Safe from any thread; does nothing when not running.
    pub fn stop(&self);

    /// Never blocks; merges with a pending change; no effect when not running.
    pub fn network_changed(&self);

    pub fn events(&self) -> Events;             // a new subscriber
    pub fn state(&self) -> State;
    pub fn network(&self) -> Option<Network>;   // Some only in Up or Fallback
    pub fn stats(&self) -> Stats;
}
```

- `Client` is `Clone + Send + Sync`. Clones share one client.
- One run per client and per device. A conflicting run returns `ErrorKind::AlreadyRunning`. `try_run` returns the admission error synchronously.
- A run starts when `run` is called, not when its future is first polled. The call claims the client and installs the stop token, so `tokio::spawn(client.run(device))` followed at once by `stop()` ends that run. The future borrows nothing from the client.
- Dropping the `run` future, polled or not, stops the client the same way `stop` does. A drop guard records `down` (unless the state is terminal), so the snapshot is right however the run ends.
- A client may run again after a run ends, including after a terminal state. The terminal state stays until then (CORE-13).
- `Error::is_terminal` is true for `Revoked`, `Replaced` and `IncompatibleContract`, the three kinds with a terminal state. `InvalidConfig` from a dial also ends a run, since retrying can't fix a configuration: the client reports `down` with the error and `run` returns it. `Client::new` builds everything a dial takes from the configuration, so this is a safeguard, not an expected path.

### States, events and errors

```rust
#[non_exhaustive]
pub enum State { Connecting, Up, Fallback, Down, Revoked, Replaced, Incompatible }

#[non_exhaustive]
pub struct Event {
    pub state: State,
    pub network: Option<Network>,   // Up, Fallback
    pub path: Option<Path>,         // Up, Fallback
    pub error: Option<Error>,       // Down, Revoked, Replaced, Incompatible
}

impl Events {
    pub async fn recv(&mut self) -> Option<Event>;   // cancel-safe
    pub fn try_recv(&mut self) -> Option<Event>;
    pub fn missed(&self) -> u64;
}

#[non_exhaustive]
pub enum ErrorKind {
    CredentialRefused, Revoked, Replaced,
    IncompatibleContract { supported: Vec<String> },
    NetworkChanged, NoAssignment,
    ProviderStatus { status: u16 },
    InvalidConfig,
    AlreadyRunning,                 // SDK-specific: a second concurrent run
    Device,                         // the device failed or lacks privileges
    Unsupported,                    // SDK-specific: not available on this platform
    Transient,                      // every other failure
}
```

`Error` holds an `ErrorKind`, a message and an optional source error. `Error::kind()` is how callers tell the contract's kinds apart. `State` implements `Display` with the contract's exact names (`"up"`, `"fallback"` and so on), and the C library returns those strings.

`Events::recv` returns `None` only once every handle to the client is dropped. It returns for an event and nothing else: `stop` and the end of a run wake it only when they change the state. It is cancel-safe, so a caller that must also wake for something else races it against that.

`Network`, `Path` and `Stats` have the contract's fields. Addresses use `std::net::Ipv6Addr`, and prefixes use `ipnet::Ipv6Net`. `Network::new(prefix, address, routes)` and `Path::new(transport, fallback)` make them by hand, for `netconfig::apply` or a test. `Stats::dropped` counts both directions: packets from the device the client did not send, and packets from the provider it did not deliver.

### Adding to the API

The public enums and structs that can grow are `#[non_exhaustive]`: `State`, `ErrorKind`, `Transport`, `masque::HttpMode`, `device::TrySendError`, `Config`, `Backoff`, `masque::Config`, `Event`, `Network`, `Path`, `Stats` and `credential::Grant`. Adding a variant or a field is then not a breaking change. For a caller it means two things:

- A `match` on one of the enums needs a wildcard arm.
- The structs can't be written as literals outside the crate. `Config`, `Backoff`, `masque::Config`, `Network` and `Path` have `new` and, where they have optional parts, `with_` methods. The SDK makes `Event`, `Stats` and `Grant`. Fields stay public to read and to set.

The C library is such a caller, and its wildcard arms decide what a C program sees if the SDK grows a variant before the C API does: a new `State` reads as `DATUM_CONNECT_STATE_DOWN` (and `"down"`), a new `Transport` as `DATUM_CONNECT_TRANSPORT_H2`, a new `ErrorKind` as `DATUM_CONNECT_ERR_TRANSIENT`, and a new `TrySendError` as `DATUM_CONNECT_ERR_DEVICE`.

### Credentials

```rust
pub struct BearerToken(/* Zeroizing<String> */);   // Debug and Display print "[redacted]"

pub trait CredentialSource: Send + Sync {
    fn credential(&self) -> BoxFuture<'_, Result<BearerToken, Error>>;
    // Defaults: credential(), and None.
    fn credential_for<'a>(&'a self, target: &'a Target) -> BoxFuture<'a, Result<BearerToken, Error>>;
    fn connector_key(&self) -> Option<&ConnectorKey>;
}
```

The client asks for every credential through `credential_for`, with a `Target` holding the authority's host (lowercase, without a port) and the VPC from its configuration. Every source but the Connector key ignores it.

The sources the contract requires:

| Source      | Constructor                                                        |
| ----------- | ------------------------------------------------------------------ |
| Static      | `credential::Static::new(token)`                                   |
| File        | `credential::File::new(path)`, read on every attempt               |
| Environment | `credential::Env::new(name)`, read on every attempt                |
| Callback    | `credential::Callback::new(\|\| async { ... })`                    |
| Grant       | `credential::GrantSource::file(path)` and `GrantSource::env(name)` |

The SDK also has a Connector-key source, `credential::ConnectorKey::new(seed, key_id, vpc)`, which contract version 0.3 adds (see [Connector keys](#connector-keys)).

- `credential::read_grant(text) -> Result<Grant, Error>` parses a grant into `Grant { credential, vpc: Option<String> }`, and `GrantSource::grant()` reads and parses its file or variable, which exposes the grant's VPC to the application (CRED-06). Text that doesn't start with `{` is a bare credential.
- An empty token is an error from every source (CRED-03). `BearerToken::new` rejects it, and a token with control characters, so no source can return one.
- A source that fails is a transient failure, whatever error kind it returns: the client reports `down` and retries with backoff.
- Tokens compare by value in constant time (CRED-01). The client compares the refetched token with the refused one to choose between "try at once" and "revoked".

### Connector keys

A Connector key is an Ed25519 key pair that the platform authorizes for one VPC. Instead of fetching a token someone else issued, the client signs a short-lived token with the private key for every attempt, in the `dck1` format of Galactic's MASQUE authority ([Authorized keys](https://github.com/datum-cloud/galactic/blob/809909c3e84e7486467d13b90c5f3ad22061aad2/docs/edge/masque-authority.md#authorized-keys)).

```rust
pub const DEFAULT_PROPAGATION: Duration = Duration::from_secs(30);

impl ConnectorKey {
    pub fn new(seed: &[u8], key_id: &str, vpc: impl Into<String>) -> Result<ConnectorKey, Error>;
    pub fn with_propagation(self, propagation: Duration) -> ConnectorKey;
}
```

- **Inputs.** `seed` is the key's 32-byte Ed25519 seed (RFC 8032), `key_id` the lowercase hex of its public key, and `vpc` the VPC the key is authorized for. `new` fails with `InvalidConfig` for a seed that is not 32 bytes or a key ID that is not the seed's public key. `Client::new` fails with `InvalidConfig` when the source's VPC is not the configured one, when the authority's host is an IP address, or when the propagation deadline is zero.
- **Tokens.** Each attempt signs a new token: `key` is the key ID, `vpc` the source's VPC, `aud` the host of the configured authority (never the endpoint or the server name), `iat` the current time, `exp` 300 seconds later, and `nonce` 16 bytes from the OS's random generator, in unpadded base64url. The payload's members are written in the order `key`, `vpc`, `aud`, `iat`, `exp`, `nonce`, with no whitespace, so a token signed with Galactic's test-vector inputs matches its test vector byte for byte; a unit test and a conformance test check this. Signing uses `ring`.
- **Secrets.** The seed is held in a `Zeroizing` buffer and wiped when the source is dropped. `Debug` prints the key ID and the VPC only. A token is a `BearerToken`, so it is redacted like any other, and the redaction test runs a Connector key too.
- **Propagation.** `with_propagation` sets how long a 401 is retried before the key counts as revoked, 30 seconds by default.

#### Refusals of a Connector key

The refetch-once rule (CORE-07 to CORE-11) doesn't fit a key: every token is new, so CORE-09 never fires, and Galactic's authority answers 401 for a key it hasn't synced yet. It syncs authorized keys every 2 seconds (`authorizedKeyInterval` in its `cmd/masque-authority/main.go`), and the default deadline of 30 seconds is 15 times that. The refusal carries its HTTP status (`Error::http_status`), so the run loop tells the two apart:

| Refusal                                    | Client                                                                                     |
| ------------------------------------------ | ------------------------------------------------------------------------------------------ |
| 401 before the tunnel came up, before the deadline | `down` with `CredentialRefused`, wait, try again with a new token                  |
| 401 before the tunnel came up, at or after the deadline | `revoked`, and the run ends with `Revoked`                                    |
| 403, on the attempt's session or a move's new session | `revoked` at once                                                               |
| 401 after the tunnel came up, on a move's new session | `down` and the backoff, as for every source                                     |

The deadline opens at the first 401 since the run started or a tunnel last came up, `propagation` later, and a tunnel coming up closes it. The waits are 1, 2, 4 and 8 seconds, then 8, each cut so it never ends after the deadline, so the last try is at the deadline: with the default, about 1, 3, 7, 15, 23 and 30 seconds after the first 401. Other failures and network changes don't move the deadline. A network change during a wait reconnects at once, as during any backoff wait. Every other source keeps the refetch-once rule.

### Devices

```rust
#[derive(Clone)]
pub struct Device { /* Arc<dyn DeviceIo> */ }

impl Device {
    /// The interface name comes back with the device.
    #[cfg(feature = "tun")] pub fn tun(name: Option<&str>, mtu: u16) -> Result<(Device, String), Error>;
    #[cfg(all(feature = "tun", unix))] pub fn from_fd(fd: BorrowedFd<'_>) -> Result<Device, Error>;
    pub fn packets(capacity: usize) -> (Device, PacketSender, PacketReceiver);
    pub fn packets_with_callback(capacity: usize, outbound: impl Fn(&[u8]) + Send + Sync + 'static)
        -> (Device, PacketSender);
}

impl PacketSender {
    pub async fn send(&self, packet: impl Into<Bytes>) -> Result<(), Error>;  // application → tunnel
    pub fn try_send(&self, packet: impl Into<Bytes>) -> Result<(), TrySendError>; // Full or Closed, never blocks
}
impl PacketReceiver {
    pub async fn recv(&mut self) -> Option<Bytes>;                            // tunnel → application
    pub fn try_recv(&mut self) -> Option<Bytes>;
}
```

`TrySendError` is `Full` or `Closed`, and `#[non_exhaustive]`. `from_fd` duplicates the descriptor, so the caller keeps and closes its own copy; `tun-rs` handles the 4-byte header Apple's utun descriptors carry, so no framing option is needed. `packets_with_callback` is what the C library uses: the tunnel's packets go to a function instead of a queue.

## Concurrency model

The SDK is async on Tokio. The Rust API leaves the runtime to the application. The C library owns one (see [The C library](#the-c-library)).

During a run:

```
run(device)                          claims the client: running flag, stop token, drop guard
 └── the returned future
       ├── DeviceLink (lives for the whole run)
       │     the tunnel reads the device through it; holds back a packet the
       │     tunnel read but failed to send, for the next tunnel (DEV-01)
       └── select!: stop token, or the attempt loop
             connecting → credential → tunnel attempt → tunnel ends → decide → backoff
             the attempt is raced against a network change
             └── tunnel attempt (one future, no task touches the device)
                   dial → up / fallback → forward loop, a select! on:
                   device read, the send or device write in flight, the receive side,
                   network updates, the move-back timer and dial, the handoff grace
```

- **One future does the forwarding.** Both directions run inside the future `run` returns: the forward loop reads the device and sends, and polls a receive future that writes the provider's packets to the device. No spawned task touches the device. A session's background tasks (the HTTP connection driver, the capsule reader, the HTTP/2 keepalive) only feed channels, and are aborted when the session is dropped. So when the `run` future completes or is dropped, all device I/O has ended: the client reads nothing more from the device, writes nothing more to it, and calls a `packets_with_callback` function no more.
- **Stop.** A `CancellationToken` per run, installed when `run` is called. The run's future is a `select!` of the token against the attempt loop, so stopping during any wait (credential fetch, dial, backoff, forwarding) drops that wait and returns `Ok(())` promptly (CORE-16 to CORE-18). The device stays open (DEV-03).
- **Network changes.** A flag and a `tokio::sync::Notify`. `network_changed` does nothing unless a run is in progress; otherwise it sets the flag and wakes the loop. Repeated calls before the loop acts set the same flag, so they count as one (CORE-22). The flag is cleared when a run is claimed and when the run ends, so a change reported while idle has no effect (CORE-21). The loop also takes the flag before each attempt: a change reported between attempts, such as during a credential fetch, does not end the attempt that follows, but the loop resets the backoff and tells the tunnel, which ends the HTTP/3 skip and starts the move-back wait over.
- **Events.** A `tokio::sync::broadcast` channel of capacity 16. A lagging receiver loses the oldest events and keeps the newest, which is the contract's rule (CORE-23, CORE-24). `Events` hides the `Lagged` error from readers: `Events::recv` skips it, and `Events::missed()` reports the count for diagnostics.
- **Snapshots.** One `Mutex<Snapshot>` holds the state, network and path. Each event is sent while that lock is held, so the snapshot always equals the most recent event and events are never sent out of order. The lock is never held across an `.await`.
- **Counters.** `AtomicU64`s, updated by the forward loop through the attempt's reporter, never reset (CORE-25). `Stats::path` sits behind the snapshot lock.
- **Backoff.** It runs in the attempt loop: start at `initial`, double up to `max`. It resets after a tunnel that stayed up past the stable window, one minute counted from the first `up` of the attempt (CORE-05, CORE-06). A network change ends any wait and resets it, and so does one reported during a credential fetch. Jitter is not in the contract and is not added: the contract's growth bound is what CORE-03 and CORE-04 check. See [Open questions](#open-questions).

Inside the run loop the tunnel is an internal trait, `Tunnel`, with a MASQUE implementation and a scripted fake used by unit tests. The trait is not public: the contract defines one protocol, and a public driver interface would be API without a caller.

## MASQUE

### Transports

|                       | HTTP/3                                                                                                              | HTTP/2                                                                                                                              |
| --------------------- | ------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------- |
| Stack                 | `quinn` + `h3` + `h3-quinn`; HTTP Datagrams go through quinn directly, with QUIC's initial MTU at 1350              | `tokio` TCP + `tokio-rustls` + `h2`                                                                                                 |
| ALPN                  | `h3`                                                                                                                | `h2`                                                                                                                                |
| Extended CONNECT      | client `enable_extended_connect(true)`; the attempt fails unless the provider's SETTINGS enable it and H3 datagrams | `SendRequest::is_extended_connect_protocol_enabled()` after the SETTINGS exchange; `h2::ext::Protocol("connect-ip")` on the request |
| Packets               | HTTP Datagrams, context ID 0, on the request stream                                                                 | DATAGRAM capsules on the request stream                                                                                             |
| Keepalive and silence | QUIC keep-alive after 10 s without hearing from the provider, down after 30 s                                       | HTTP/2 PING after 10 s without hearing from the provider, down after 30 s; write timeout 30 s                                       |

Both timers count from the last thing received from the provider, so traffic from the provider holds off the keep-alive, and any packet or frame, a PING answer included, restarts the silence clock. A silent provider is down 30 s after it was last heard from. Over HTTP/3, quinn does this itself. Over HTTP/2, `masque/h2.rs` records the time of every read from the TLS connection that returns bytes, and its keepalive task sends a PING or ends the session from that time.

The timer values are ones validated against the provider. TLS is rustls with TLS 1.3 only. Certificates are verified against the system's roots through `rustls-platform-verifier`, which uses the OS verifier on macOS, iOS, Android and Windows, or against `root_cas_pem` when it is set. There is no option to skip verification. A platform verifier that can't be made, such as on a Unix system whose trust store is not readable yet, is a transient failure and is retried, not a configuration error.

Both transports try every address the endpoint resolves to, in order, within the dial timeout. A QUIC handshake with an address that never answers only ends by timing out, so over HTTP/3 each try gets an equal share of the time that is left, and one dead address can't use up the dial.

### Configuration

`masque::Config` has the contract's fields: `authority` and `vpc` (required), `endpoint`, `server_name`, `root_cas_pem`, `http` (a `HttpMode`: `Auto`, `H3`, `H2`; the contract called it `transport` before 0.2), and `h3_retry` (`Some(duration)`, 30 s by default; `None`, or a zero duration, never moves back). It adds `dial_timeout` (15 s), which bounds the connection and the request. `Config::new(authority, vpc)` takes the required fields, and `with_endpoint`, `with_server_name`, `with_root_cas_pem`, `with_http`, `with_h3_retry` and `with_dial_timeout` set the rest.

`Client::new` validates the configuration and builds from it everything a dial needs (the request URI, the VPC header value, the TLS server name, the root store), so a configuration that passes can't fail a dial by itself. Any failure is `InvalidConfig` (CORE-01, MASQUE-01):

- The authority and the endpoint are `host[:port]`, with the port defaulting to 443 and an IPv6 address in brackets. The host is an IP address or a DNS name.
- The VPC is `namespace/name`, both parts non-empty, in visible ASCII: no whitespace and no control characters.
- The server name, when set, is an IP address or a DNS name.
- The root CAs are PEM that parses, holds at least one certificate, and whose certificates are usable as trust anchors.
- The dial timeout is more than zero. (An `h3_retry` of zero is not an error: it turns the move back off.) The backoff's `initial` is more than zero and its `max` at least `initial`.

### The request

One function builds the request for both transports, so the header set can't drift between them. It sets `:method CONNECT`, `:protocol connect-ip`, `:scheme https`, `:authority`, `:path /.well-known/masque/ip/*/*/`, `capsule-protocol: ?1`, `authorization: Bearer …`, `galactic-vpc`, `galactic-contract-version: 0.3`, `galactic-client-id` and `galactic-sdk-version`. The client ID is 16 random bytes in unpadded base64url, made once when the client is created (`Config::resolve`, which `Client::new` calls once) and sent on every session, so the provider can tell this client's new session from another client's. The `authorization` value is a `HeaderValue` marked sensitive, so `http` and `h2` leave it out of their `Debug` output and HPACK never indexes it.

### Refusals

The response status maps to the contract's errors in one function, `refusal(status, headers, transport) -> Refusal { error, try_other_transport }`, tested table-first (MASQUE-04, MASQUE-25):

| Response                              | Error                                | Other transport |
| ------------------------------------- | ------------------------------------ | --------------- |
| 401, 403                              | `CredentialRefused`, with the status | no              |
| 400 with `galactic-contract-versions` | `IncompatibleContract { supported }` | no              |
| 400 without it, 404, 421              | `ProviderStatus { status }`          | no              |
| 503 over HTTP/3                       | `ProviderStatus { 503 }`             | yes             |
| other status, or connection failure   | `ProviderStatus` or `Transient`      | yes, in `Auto`  |

### Capsules and the assigned network

The capsule codec is written in this crate, not taken from a dependency. It is a little over 200 lines (`masque/capsule.rs`): QUIC varints, and the `DATAGRAM` (0x00), `ADDRESS_ASSIGN` (0x01) and `ROUTE_ADVERTISEMENT` (0x03) capsules. It is the code that parses untrusted provider data, so it is kept small, has no `unsafe`, and is fuzzed (see [Security](#security)).

- Capsule length is capped at 64 KiB. A longer one is malformed, and a malformed capsule ends the session (MASQUE-18). Other types, `ADDRESS_REQUEST` (0x02) among them, are skipped.
- A `ROUTE_ADVERTISEMENT` must follow RFC 9484, section 4.7.3: each range starts at or before its end, and the ranges are ordered by IP version, then by IP protocol, then by address, with each ending strictly before the next starts. Ranges that are reversed, out of order or overlapping make the capsule malformed, which ends the session. So does an advertisement whose IPv6 ranges split into more than 4096 prefixes (`MAX_ROUTES`). The client sets no limit on the number of ranges: the 64 KiB capsule limit holds at most 1927 IPv6 ranges or 6553 IPv4 ones. `MAX_ROUTES` is above 1927, so every advertisement that fits in a capsule and whose IPv6 ranges are each one prefix is accepted. Only unaligned ranges, each of which can split into up to 254 prefixes, can reach it. The contract sets no limit on the prefixes, so a provider must keep its advertisements under this one.
- `masque::assign::build(prefix, ranges)` is a pure function. The prefix is the first IPv6 one in the assignment; IPv4 ones are ignored. The address is the prefix's first address plus one (the prefix's own address for a /128), and the MTU is 1280. Each IPv6 range is split into the smallest exact covering set of prefixes, the IP protocol is dropped, and a prefix inside another is merged into it (MASQUE-19). The unit tests include the contract's worked example.
- The session waits up to 10 s for an IPv6 assignment and 2 s for routes. A network without routes is valid. An admitted session with no IPv6 prefix by the deadline ends the attempt with `NoAssignment`, which the client retries with backoff. It never falls back to HTTP/2, since HTTP/3 itself worked (MASQUE-27). A session that ends during either wait never comes up: the dial fails with the session's own end reason, so a reason 1 or 2 has its usual effect, during a move as well.
- After `up`, the capsule reader keeps running. A new assignment or route advertisement goes through `assign::build` again. If the result differs, the session publishes it through a `watch` channel: the client re-emits its current state with the new network, and the packet filter switches to it at once (MASQUE-20, MASQUE-21). An update with no IPv6 prefix ends the session with `NoAssignment`, and the client reconnects after the backoff.

### Packets

The send path applies the contract's rules in order, each as a pure function on the packet bytes, tested alone and through both transports:

1. Not IPv6, or the source is outside the prefix → `dropped` (MASQUE-17).
2. The destination is outside every route → `dropped` (MASQUE-22). Routes are a `Vec<Ipv6Net>`, sorted by address with no overlaps, so a binary search finds the one route that can hold the destination: about 12 steps at the `MAX_ROUTES` limit of 4096. The first drop toward a destination logs one info line naming it; later drops toward it log at debug, at most one line every 10 s across all destinations, with the count of drops left unlogged. The forward loop remembers the last 256 destinations it logged, so a flood of distinct destinations can't grow memory, and a forgotten one logs at info again.
3. Hop limit ≤ 1 → dropped. Otherwise it is decremented in the outgoing copy (MASQUE-15).
4. Too big for the path → an ICMPv6 Packet Too Big reporting MTU 1280, quoting as much of the packet as fits, with a correct checksum, written back to the device (MASQUE-16). Over HTTP/3, "too big" means larger than `quinn::Connection::max_datagram_size()` minus the quarter stream ID and context ID. Over HTTP/2 it means larger than 1500 bytes, the provider's limit.

A send, and a Packet Too Big on its way to the device, are futures the forward loop polls along with everything else, so a slow provider or device never keeps the loop from seeing the session end, a network update or the move back to HTTP/3. A Packet Too Big the device doesn't take within 1 s is dropped. A packet whose send did not finish is held for the next session.

On receive, datagrams of another stream or with a context ID other than 0 are skipped. A context 0 packet goes to the device if it is IPv6 and its destination is inside the assigned prefix. Otherwise it is dropped, and so is a packet the device refuses. These drops, like the send path's, are counted in `Stats::dropped` and never end the session. Only a device that is gone (a write that fails with `BrokenPipe`, as when every `PacketReceiver` is dropped) ends the tunnel, as a `Device` error.

A device write can wait, for example while the application's queue is full. The receive side watches the session's end during that wait: an end stops it at once and drops the packet, so `replaced` and every other end are reported while the queue is still full. Each time the write is polled, the assignment is checked first: if it changed since the packet was checked, the write is dropped and the packet is checked again against the new prefix. The check and the write's poll run under the assignment's read lock, so a packet checked against an old prefix is never written once a new one is assigned, even when the queue drains at that moment. That lock is held while a `packets_with_callback` function runs, which is one more reason the function must return quickly.

### Fallback and moving back to HTTP/3

A `Selector` (in `masque/tunnel.rs`) belongs to the MASQUE tunnel and lives as long as the client, because skipping HTTP/3 lasts across reconnects (MASQUE-06). It holds `skip_until` and the current move-back wait.

```
attempt (Auto):
  h3 skipped? ── no ──► dial h3 ── ok ──► up (h3)
       │                  │
       yes               fails, may fall back ──► mark h3 skipped; dial h2 ──► fallback (h2)
       │                                                                       │
       └──────────────────────────────► dial h2 ──► fallback (h2) ◄───────────┘
                                                        │ every h3_retry (30 s → doubling → 15 min)
                                                        ▼
                                              dial h3 alongside the h2 session
                                   ok ─► move packets to h3, close h2, report up (h3), same address
                         credential refused ─► end the tunnel; reconnect with a fresh credential
                               other failure ─► stay on h2, double the wait
```

The move swaps the session the tunnel's forwarding loop sends through. One loop reads the device for both sessions, so no packet is read twice or lost on the client side. A packet still waiting on the HTTP/2 session goes over the new one instead. The provider ends the HTTP/2 session once it admits HTTP/3. The provider ends the HTTP/2 session with a `SESSION_END` of reason 3 as it admits the new one. However the old session ends during a move (reason 3, reason 0, an unknown reason, no `SESSION_END`, or a reset), the move goes on, except with reason 1, which ends the run with `Replaced`, or reason 2, which abandons the move and is handled as reason 2 is anywhere (SESSION-01, SESSION-10, SESSION-11). If the old session has ended and the HTTP/3 session doesn't follow within a 5 s handoff grace, or the move fails, the tunnel ends and the client reconnects with backoff (SESSION-05, MASQUE-11, MASQUE-12). A move's new session that is refused, assigns no prefix or ends otherwise only fails the move and keeps the old session if it is still up (SESSION-12, MASQUE-27). Three things end the tunnel instead: the new session refused with 401 or 403, the new session ending with reason 2 (SESSION-13), and the new session ending with reason 1.

### Ending a session

`read_capsules` reads the provider's `SESSION_END` capsule (type `0x67616c02`, sent as an 8-byte varint) and, when the stream then closes cleanly, ends the session with `Error::session_ended(reason)`. A reset stream loses the capsule, as the contract says. The reason selects the error: 1 is `Replaced` (terminal), 2 is `CredentialRefused`, and 0, 3 and any other reason, or none, are transient. The client treats reason 2 as the contract says (SESSION-02): it reports `down`, takes the credential again, and reconnects at once only when the session had reached `up` and the credential differs; otherwise it waits out the backoff. A session ended with an error the provider decided, such as a reason 1 or 2, does not fall back to the other HTTP version.

## Devices

Each mode implements an internal `DeviceIo` trait (async `read` and `write` of whole IPv6 packets):

| Mode            | Implementation                                              | Notes                                                                                                                                                                                                                                                      |
| --------------- | ----------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| TUN             | `tun-rs`, async                                             | Linux, macOS (utun), Windows (wintun). Creating one without privileges returns `ErrorKind::Device` with the OS error                                                                                                                                       |
| File descriptor | `tun-rs` from a duplicate of the caller's fd                | Android `VpnService` and Apple `NEPacketTunnelProvider`. `tun-rs` handles the 4-byte header Apple's utun descriptors carry. The duplicate is set non-blocking, which affects the caller's copy too, since both share one open file description             |
| Packet I/O      | a bounded `tokio::mpsc` queue in, a queue or a callback out | the application calls `PacketSender::send` and reads `PacketReceiver`, or gets a callback (`packets_with_callback`, used by the C library). A full inbound queue blocks `send` or fails `try_send` with `TrySendError::Full` rather than dropping silently |

Nothing reads the device while no tunnel is up, so packets wait in the kernel's or the application's queue, and memory stays bounded however long the tunnel is down. A packet a tunnel read but couldn't send is held by the `DeviceLink` and goes into the next tunnel (DEV-01). A read error from the device, or a write that shows the device is gone, ends the attempt as a `Device` error, which the client retries with backoff (DEV-02). A write the device refuses for one packet only drops that packet. The client never closes a device: `Device` is reference-counted, and the descriptor closes only when the application drops its last handle (DEV-03).

## Applying the network

`netconfig::apply(interface, &Network)` (feature `netconfig`) uses rtnetlink on Linux. It enables IPv6 on the interface, sets the MTU, assigns the /128 address (no duplicate address detection), brings the link up and adds a link-scope route per network route with the address as source. On other platforms it returns `ErrorKind::Unsupported` before it changes anything, as the contract requires. The client never calls it.

Netlink protocol 242 marks the addresses and routes the SDK manages, so a call can reconcile its configuration after a restart. Reserve that protocol for Datum Connect on interfaces the SDK configures. Keep other network managers from concurrently replacing the SDK's exact /128 address because Linux does not match the address protocol during deletion. Each call reads the interface and reconciles it:

- **Before any write**, it rejects a name that can't be an interface's with `InvalidConfig`: an empty one, one longer than 15 bytes, `.`, `..`, `all`, `default`, or one holding `/`, `:`, whitespace or a control character. `all` and `default` are the kernel's switches for every interface under `/proc/sys/net/ipv6/conf`, so they must never reach the IPv6 switch. An interface that doesn't exist fails at the lookup, also before any write.
- **Removed**: stale marked IPv6 /128 addresses and marked unicast IPv6 routes in the main table on the selected interface, including a withdrawn default route. Untagged configuration, including entries from older SDK builds, is preserved, so on upgrade recreate a persistent TUN interface or remove its old addresses and routes explicitly. Address cleanup requires kernel support for the address protocol attribute.
- **Added**: each wanted route that isn't there, or that is there with another source address (that one is removed first). A route is added beside any existing route to the same destination, never with `NLM_F_REPLACE`, because for IPv6 the kernel would then replace the first route with that destination and metric, whatever interface it is through. A route through another interface is never touched.
- **Unchanged**: applying the same network again adds and removes no route.

One consequence: when the network routes `::/0` and the host has its own default route with the same metric, the two coexist, and the kernel may not prefer the tunnel's. An application that wants the tunnel to carry all traffic has to arrange that itself.

The C library exposes it as `datum_connect_network_apply(ifname, len, network)`, which applies a `datum_connect_network` from an event and waits for the result. A bad interface name gives `DATUM_CONNECT_ERR_INVALID_ARGUMENT`; an unknown interface, a missing `CAP_NET_ADMIN` or a change the system refuses gives `DATUM_CONNECT_ERR_DEVICE`; other platforms, and builds without the `netconfig` feature, give `DATUM_CONNECT_ERR_UNSUPPORTED`. Like the other functions that wait, it must not be called from a library callback.

## Logging

The Rust library logs through `tracing`, so the application's subscriber decides where logs go. That is how a Rust caller supplies a logger. The C library installs a subscriber that forwards records to a callback (see below).

The SDK never logs a credential, a grant or an authorization header, by construction, not by convention:

- `BearerToken` prints `[redacted]` in `Debug` and `Display`, and so does the credential in a `Grant`'s `Debug`. The token is reachable only through a crate-private accessor that the request builder uses.
- The `authorization` header value is marked sensitive.
- Error messages never quote a credential: a grant that isn't valid JSON is reported by line and column, without the parser's excerpt of the input.
- A conformance test (`tests/redaction.rs`) runs sessions over both transports, refusals and a move back with a `TRACE`-level capturing subscriber, and fails if the output contains a test token.

## The C library

`datum-connect-ffi` builds the shared library as a `cdylib` (`libdatum_connect.so`, `libdatum_connect.dylib`, `datum_connect.dll`) and `libdatum_connect.a` as a `staticlib` for iOS and static linking. It exposes `datum_connect.h`. The header is generated by `cbindgen`, checked in, and compared in CI, so a change to the ABI shows in review. Every name in it starts with `datum_connect_` or `DATUM_CONNECT_`.

`build.rs` names the shared library for the platform's loader. On Linux the SONAME is `libdatum_connect.so.1`, where 1 is `DATUM_CONNECT_ABI_VERSION`, so a program linked against one ABI version never loads another. A release archive holds the library under that name, with `libdatum_connect.so` as the link a linker uses. On macOS the install name is `@rpath/libdatum_connect.dylib`. Android keeps the plain name, because its linker loads libraries by file name.

### Principles

- **Opaque handles, no shared structs with owned pointers.** Every object is an opaque pointer created and freed by the library: `datum_connect_config`, `datum_connect_credential_source`, `datum_connect_credential_request`, `datum_connect_device`, `datum_connect_client`, `datum_connect_event`, `datum_connect_network`. No language has to mirror Rust's struct layout.
- **Three plain structs, none holding a pointer.** `datum_connect_ip6_prefix { uint8_t addr[16]; uint8_t len; }` is fixed. `datum_connect_stats` and `datum_connect_init_options` start with a `size_t size` that the caller sets to `sizeof` the struct. The library reads or writes only the part both sides know: it fills `datum_connect_stats` up to the smaller of the two sizes and sets `size` to the bytes it wrote, and it leaves an option the caller's struct is too small to hold at its default. Fields can then be added at the end without breaking the ABI. A `size` smaller than the field itself is `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.
- **Every function that can fail returns `datum_connect_status`** (an `int32_t` enum) and writes results through out-parameters. `DATUM_CONNECT_OK` is 0. The SDK's error kinds each have their own code, 1 to 12: `DATUM_CONNECT_ERR_INVALID_CONFIG`, `_CREDENTIAL_REFUSED`, `_REVOKED`, `_REPLACED`, `_INCOMPATIBLE_CONTRACT`, `_NETWORK_CHANGED`, `_NO_ASSIGNMENT`, `_PROVIDER_STATUS`, `_DEVICE`, `_TRANSIENT`, `_UNSUPPORTED` and `_ALREADY_RUNNING`. The codes for the boundary itself start at 100: `DATUM_CONNECT_ERR_NULL`, `_UTF8`, `_BUFFER_TOO_SMALL`, `_TIMEOUT`, `_FULL`, `_INVALID_ARGUMENT`, `_NOT_RUNNING`, `_NOT_FOUND`, `_STOPPED` (108), `_IN_CALLBACK` (109) and `_PANIC` (199). `datum_connect_status_name` gives a code's name. A required out-parameter that is NULL gives `DATUM_CONNECT_ERR_NULL`, and a function that returns a new handle then leaves nothing to free and nothing open. Rust owns the new object until the pointer is written, and the device constructors check `out_device` before they create a TUN interface, duplicate a descriptor, or start a packet queue.
- **Error detail is thread-local.** `datum_connect_last_error_message(char *buf, size_t len, size_t *needed)` copies the calling thread's most recent error message. Python's ctypes and Node's koffi both handle this pattern without callbacks.
- **Strings in are UTF-8 with an explicit length; strings out are copied into caller buffers.** A buffer that is too small gets as much as fits, cut at a character boundary and still NUL-terminated, with `DATUM_CONNECT_ERR_BUFFER_TOO_SMALL` and the needed size, so the caller can retry. A NUL inside the text is written as U+FFFD, so the first NUL in a string out is always its terminator. The library never returns a pointer the caller must free with `free()`, because the caller's allocator may differ.
- **No panic crosses the boundary.** Every `extern "C"` function runs inside `catch_unwind`. A panic becomes `DATUM_CONNECT_ERR_PANIC`, or, in a function that returns no status, its documented fallback: a static string, NULL, or nothing for a `_free`. Release builds keep `panic = "unwind"` for this reason: aborting would kill the host process.
- **Thread-safe handles.** Any function may be called on a handle from any thread at the same time, except its `_free`. No call holds a lock on a handle while it waits, so a thread waiting in one call never blocks another call on the same handle.
- **Calls that wait refuse to run in a callback.** `datum_connect_client_wait` and `datum_connect_client_next_event` with a timeout other than 0, `datum_connect_client_free`, `datum_connect_network_apply` and `datum_connect_grant_file_vpc` wait on the library. Called from a library callback, on a library thread, they return `DATUM_CONNECT_ERR_IN_CALLBACK` without waiting, where they would otherwise stall or deadlock the library.

### Runtime and threads

The library starts one multi-threaded Tokio runtime per process on first use, with two worker threads by default. Clients share it. `datum_connect_init(const datum_connect_init_options *)` sets the thread count before first use: `worker_threads` is 1 to 256, and 0 means the default. A count above 256 is `DATUM_CONNECT_ERR_INVALID_ARGUMENT`, and a call after the library has started is `DATUM_CONNECT_ERR_ALREADY_RUNNING` and changes nothing. A process that forks (Python `multiprocessing` with the `fork` start method) must create clients only in the child. The runtime's threads don't survive `fork`, and the header says so.

### Lifecycle

```c
datum_connect_config *cfg;
datum_connect_config_new(&cfg);
datum_connect_config_set_authority(cfg, "masque.example.net", 18);
datum_connect_config_set_vpc(cfg, "tenant-ns/vpc", 13);
datum_connect_config_set_root_ca_pem(cfg, pem, pem_len);   // optional

datum_connect_credential_source *cred;
datum_connect_credential_grant_file(path, path_len, &cred);  // or _static, _file, _env, _grant_env, _callback, _connector_key

datum_connect_client *client;
datum_connect_client_new(cfg, cred, &client);              // DATUM_CONNECT_ERR_INVALID_CONFIG on bad config
datum_connect_config_free(cfg);                            // the client copied what it needs
datum_connect_credential_source_free(cred);                // the client holds its own reference

datum_connect_device *dev;
datum_connect_device_tun_create("masque0", 7, 1280, &dev); // or datum_connect_device_from_fd, _packets_new

datum_connect_client_start(client, dev);                   // returns at once; the run happens on the runtime
/* ... events, snapshots, datum_connect_client_network_changed(client) ... */
datum_connect_client_stop(client);
datum_connect_status result;
datum_connect_client_wait(client, timeout_ms, &result);    // the run's outcome: DATUM_CONNECT_OK, DATUM_CONNECT_ERR_REVOKED, ...
datum_connect_client_free(client);
datum_connect_device_free(dev);                            // the device stays open until here
```

`datum_connect_client_start` is non-blocking. A blocking `run` would tie up a thread in every host language, and the Node.js main thread can't block. The run's outcome is the terminal event, or `datum_connect_client_wait`.

- `start` claims the client before it returns, as `Client::run` does, so a `datum_connect_client_stop` right after it ends that run.
- A client runs once at a time (`DATUM_CONNECT_ERR_ALREADY_RUNNING`). Once a run has ended, the client can be started again.
- `datum_connect_client_wait` returns `DATUM_CONNECT_ERR_TIMEOUT` while the run goes on and `DATUM_CONNECT_ERR_NOT_RUNNING` if the client never started. Several threads may wait at once.
- `datum_connect_client_free` stops the client, waits for the run to end and for an event callback in progress to return, then frees it. Once it has returned, the event callback and, for that run, the device's packet callback are not called again.

### Events and snapshots

Two ways to receive events, both fed from the same broadcast channel with the same drop-oldest rule:

- **Pull.** `datum_connect_client_next_event(client, timeout_ms, &event)` waits up to the timeout (0: don't wait; negative: forever) and returns `DATUM_CONNECT_OK` with a `datum_connect_event*`, `DATUM_CONNECT_ERR_TIMEOUT` when none came in time, or `DATUM_CONNECT_ERR_STOPPED` when the queue is empty and no run is in progress. The end of a run wakes every waiting reader: each gets the events still queued, then `DATUM_CONNECT_ERR_STOPPED`, which is how a reader thread ends. Each client has one pull subscriber, created when the client is, and `datum_connect_client_events_missed` counts what a slow reader lost. Pull suits a Python thread, a worker thread in Node.js, or a plain C loop.
- **Callback.** `datum_connect_client_set_event_callback(client, cb, user_data)` registers `void cb(void *user_data, const datum_connect_event *event)`. The callback runs on a library thread of its own, one call at a time, so it must return quickly and must not free the client or wait on it. The event is valid only during the call. Replacing or clearing the callback waits for a call in progress to return, after which the old callback is not called again and its `user_data` may be freed. The exception is a call made from inside the callback, which doesn't wait for itself. Python's ctypes takes the GIL for such callbacks. Node's koffi registered callbacks marshal calls from other threads onto the event loop.

`datum_connect_event` accessors: `datum_connect_event_state` (an enum), `datum_connect_event_state_name` (the contract's string), `datum_connect_event_error` (the status and the HTTP status), `datum_connect_event_error_message`, `datum_connect_event_supported_versions`, `datum_connect_event_network` and `datum_connect_event_path`. Snapshots: `datum_connect_client_state`, `datum_connect_client_network(client, &network)` (`DATUM_CONNECT_ERR_NOT_FOUND` when not up), and `datum_connect_client_stats(client, datum_connect_stats *)`, whose `size` the caller sets first. `datum_connect_network` accessors give the prefix, address, MTU, route count and `datum_connect_network_route(n, i, datum_connect_ip6_prefix *)`, and `datum_connect_network_format` a one-line description. `datum_connect_ip6_prefix_format` renders a prefix as text.

### Credential callback

```c
typedef void (*datum_connect_credential_fn)(void *user_data, datum_connect_credential_request *request);
datum_connect_status datum_connect_credential_request_reply(datum_connect_credential_request *request, const char *token, size_t len);
datum_connect_status datum_connect_credential_request_fail(datum_connect_credential_request *request, const char *message, size_t len);
```

The library calls the function when it needs a credential, on a library thread. The application answers exactly once, from any thread, then or later. JavaScript and Python async code can therefore fetch a token without blocking the library. Answering frees the request. A request the client no longer needs (it stopped) can still be answered: the answer is then a no-op that only frees it. An application must answer every request, or it leaks. A reply with an empty or malformed token answers the request with an error and returns `DATUM_CONNECT_ERR_INVALID_ARGUMENT`.

`datum_connect_credential_connector_key(seed, seed_len, key_id, key_id_len, vpc, vpc_len, propagation_ms, &source)` makes a Connector-key source. The library copies the seed. `DATUM_CONNECT_KEY_PROPAGATION_DEFAULT_MS` is the default propagation, 30000. A bad seed or key ID gives `DATUM_CONNECT_ERR_INVALID_CONFIG` at once; a VPC that is not the configuration's, an IP-address authority or a propagation of 0 gives it from `datum_connect_client_new`.

`datum_connect_grant_file_vpc(path, len, buf, buf_len, &needed)` reads the gVPC a grant file names, so an application can configure the client from the grant alone. A grant that names none, as a bare token doesn't, gives `DATUM_CONNECT_ERR_NOT_FOUND`.

### Packet I/O devices

```c
typedef void (*datum_connect_packet_fn)(void *user_data, const uint8_t *packet, size_t len);
datum_connect_status datum_connect_device_packets_new(datum_connect_packet_fn outbound, void *user_data, size_t queue, datum_connect_device **out_device);
datum_connect_status datum_connect_device_packets_send(const datum_connect_device *device, const uint8_t *packet, size_t len);  // DATUM_CONNECT_ERR_FULL when the queue is full
```

`outbound` receives each packet from the tunnel, on a library thread, and must copy what it keeps. It is called only while a client runs on the device: once `datum_connect_client_wait` has reported the end of the run, or `datum_connect_client_free` has returned, it is not called again. `datum_connect_device_packets_send` copies the packet and never blocks.

### Logging and versions

`datum_connect_set_log_callback(level, cb, user_data)` forwards log records at or above `level`. It is process-wide, because `tracing`'s subscriber is, and returns `DATUM_CONNECT_ERR_UNSUPPORTED` if another subscriber is already installed. The callback gets the level, the target and the message:

```c
typedef void (*datum_connect_log_fn)(void *user_data, uint32_t level,
                                     const char *target, size_t target_len,
                                     const char *message, size_t message_len);
```

`target` and `message` are not NUL-terminated, so a binding must take them as a pointer and a length: in ctypes, `POINTER(c_char)` and never `c_char_p`. The callback runs on whichever thread logged the record, a library thread or the application's own inside a library call, and may run on several at once. Replacing or clearing it waits for the calls in progress on other threads to return, except when the call comes from inside a log callback.

`datum_connect_contract_version()` returns `"0.3"` and `datum_connect_sdk_version()` returns the crate version, both as static strings. `datum_connect_abi_version()` returns the ABI number the library was built with, which the header has as `DATUM_CONNECT_ABI_VERSION`. Adding functions keeps it; changing or removing one increments it, and with it the number in the Linux SONAME.

### Using it from Python and Node.js

The repository doesn't publish bindings. It proves the ABI works from both languages with smoke tests in `datum-connect-ffi/tests/`:

- `smoke.c`: compiled against the header, linked against the static and the dynamic library. It first checks the contracts that need no provider: arguments, buffers, statuses, and a stop and a free right after a start. It connects with a credential callback and with a grant file, and reports a network change;
- `smoke.py`: loads the library with `ctypes`. Its credential callback answers later, from another thread, and it checks that the end of a run wakes a reader waiting forever;
- `smoke.mjs`: loads it with `koffi`, and connects with a grant file.

Each test starts the `testprovider` binary, waits for `up`, sends a packet through a packet I/O device and receives the echo. It then rotates the token, checks the refetch, revokes it, and checks `revoked` and `DATUM_CONNECT_ERR_REVOKED`. A watchdog ends a test whose call hangs.

Two rules follow from how a runtime delivers callbacks, and the Node.js test shows both. koffi runs a callback from a library thread on the main thread, so the main thread must never wait in the library while a callback may be pending:

- It polls with zero timeouts (`datum_connect_client_next_event` and `datum_connect_client_wait` with a timeout of 0 never wait).
- It makes the calls that wait for a callback in progress to return (`datum_connect_client_free`, `datum_connect_client_set_event_callback`, `datum_connect_set_log_callback`) asynchronously, on a koffi worker thread. A synchronous `datum_connect_client_free` on the main thread would deadlock with a library thread that is delivering a log record or a packet.

Language packages (`pyo3`/`maturin`, `napi-rs`) are a separate decision. They would wrap this same ABI or the Rust crate, and nothing here prevents either.

## Conformance and testing

### The test provider

`datum-connect-conformance` provides `TestProvider`. It serves CONNECT-IP over HTTP/3 (quinn and h3 servers with extended CONNECT and datagrams) and HTTP/2 (`h2` server with `enable_connect_protocol`) on the same localhost port, with a generated self-signed certificate. To find a port free for both UDP and TCP, it lets one protocol pick a port and binds the other to it, taking turns at which protocol picks and holding each refused port until it finds a pair, since Windows refuses ports in its reserved ranges. A handle controls it between steps, covering every ability the contract's Conformance section lists:

| Ability                                                       | Handle method                                                                                              |
| ------------------------------------------------------------- | ---------------------------------------------------------------------------------------------------------- |
| Accept a token and VPC, refuse others                         | `ProviderOptions { token, vpc }`; 401 without a token, 403 for a wrong token or VPC                        |
| Accept Connector-key tokens as Galactic's authority checks them | `authorize_key(Some(AuthorizedKey { public_key, vpc }))`; 401 for a malformed, unknown, badly signed, expired or misaddressed token, 403 for a key authorized for another VPC. `RequestRecord::key_claims` has each checked token's claims |
| Refuse a known key with 401 until a time, as for a key not synced yet | `key_unknown_until(Some(instant))`                                                                          |
| Assign a prefix and advertise routes; change them mid-session | `ProviderOptions { prefix, routes }`, `assign(prefix)`, `advertise(routes)`                                |
| Answer packets                                                | `set_handler(handler)`, an echo by default; `inject(packet)` sends one unasked                             |
| Leave HTTP/3 unanswered or refuse it                          | `set_h3(H3Mode::Unanswered \| Refuse(status) \| Normal)`                                                   |
| Rotate the token                                              | `rotate_token(new)`; open sessions stay                                                                    |
| End the open session                                          | `end_session()`                                                                                            |
| One session per connector                                     | admitting a new one ends the old one                                                                       |
| End the open session, with or without a `SESSION_END` reason, with a clean close or a reset | `end_session()`, `end_session_with(reason)`, `end_session_raw(value, reset)`                              |
| End the old session when a new one for the connector is admitted: reason 3 for the same `galactic-client-id`, else reason 1 | automatic, on admission                                                                                     |
| Assign a different prefix to later sessions only              | `assign_later(prefix)`                                                                                     |
| Report admitted transports in order                           | `admitted() -> Vec<Transport>`                                                                             |
| Supported contract versions; report version headers           | `ProviderOptions { contract_versions }`, `requests() -> Vec<RequestRecord>`, `request_log() -> RequestLog` |

It also misbehaves on request, for the scenarios and tests that need a faulty provider:

| Fault                                                       | Handle method                                                                                      |
| ----------------------------------------------------------- | -------------------------------------------------------------------------------------------------- |
| SETTINGS without Extended CONNECT, or without H3 datagrams  | `ProviderOptions { extended_connect, h3_datagrams }`                                               |
| Admit without an assignment or without routes               | `ProviderOptions { assign, advertise }`, `set_opening(assign, advertise)`                          |
| Refuse every request with a status and headers              | `refuse(Some((status, headers)))`                                                                  |
| A malformed capsule                                         | `send_raw_capsule(bytes)`                                                                          |
| A datagram of another stream or context, or a malformed one | `inject_h3_datagram(build)`, which builds a raw QUIC datagram from the session's quarter stream ID |
| HTTP/2 flow control that never opens                        | `set_stall_h2_reads(true)`: later HTTP/2 sessions leave the client's data unread                   |
| Silence on both transports                                  | `set_silent(true)`                                                                                 |

`request_log()` is a handle on the request log that another task can hold, such as a credential source that acts on what the provider answered. Unless a test sets them, the provider assigns `2001:db8:1::/96` and advertises `2001:db8:ff::/48`, both from the IPv6 documentation range.

The `testprovider` binary wraps it with a small control protocol over stdin (one JSON command per line), so the FFI smoke tests can drive it from C, Python and Node.js.

### Scenarios

Every contract scenario has a Rust test named after its ID (`core_07_refused_credential_refetched_once_and_tried_at_once`). Scenarios run against the test provider, with time-dependent values shortened through the `test-hooks` feature (stable window, assignment wait, handoff grace) or through public config (`Backoff`, `h3_retry`). Tests never sleep to wait for a state. They wait on events with a deadline.

`contract.md` and `transports/masque.md` are copies of the contract and its MASQUE transport document at the enhancements commit that `src/contract.rs` pins (`REVISION`), and their Conformance sections are where the 83 scenario IDs of contract version 0.3 come from: CORE, CRED, SESSION and DEV in the contract, MASQUE in the transport document. `tests/coverage.rs` is the gate. It fails if an ID has no test that runs, if a function named after an ID is not a real test (it has no `#[test]` or `#[tokio::test]`), if a test names an ID that the contract doesn't have, or if the copy's contract version isn't `CONTRACT_VERSION`. An ignored test counts only for an ID listed in `contract::BLOCKED`, and such a scenario is reported as blocked, never as passed. To move to a new contract revision, replace the copy, update `REVISION` (and `CONTRACT_VERSION` when the version changes), and add or rename the tests of the scenarios that changed. The suite is what lets a release claim a contract version.

No scenario is blocked: since version 0.2 the contract defines the `SESSION_END` capsule, so CORE-12 (`Replaced`) runs end to end, against a provider that ends the session with reason 1 and against a second client that takes over the connector. `contract::BLOCKED` is empty, and stays as the place to list a scenario that can't run yet.

`task conformance` runs the suite and writes each scenario's result, with the tests behind it, to `conformance-report.md`. It fails when any test fails or a scenario that isn't blocked has no test that ran and passed. `task conformance:contract` checks that `contract.md` is the upstream document at `REVISION`. The Conformance workflow (`.github/workflows/conformance.yaml`) runs both on every pull request and push to `main`, puts the report in the run's summary, and uploads it with the raw `cargo test` output.

### Other tests

- Unit tests per module: the refusal table, the capsule codec, network building, the packet rules, the backoff arithmetic, and a lifecycle state machine driven by the scripted fake tunnel under `tokio::time::pause` for the timing edges.
- Fuzz targets (`cargo-fuzz`, in `fuzz/fuzz_targets/`): `capsules` (the capsule reader with `ADDRESS_ASSIGN` and `ROUTE_ADVERTISEMENT` parsing), `network` (network building), `packet_filter`, `refusal` (the response mapping) and `grant` (grant parsing). Each entry point, in `datum-connect/src/fuzzing.rs`, asserts what must hold for every input, so the fuzzer finds wrong answers as well as panics. Each target runs for a short time in CI, and longer on a schedule.
- Seed corpora in `fuzz/seeds/<target>/` are committed. They are generated from `fuzzing.rs`, and its `seed_corpora_are_current` test fails when they differ from what it builds. To write them again: `DATUM_CONNECT_WRITE_FUZZ_SEEDS=1 cargo test -p datum-connect --features fuzzing seed_corpora`. The corpus the fuzzer grows from them, `fuzz/corpus/`, is local.
- Privileged tests (TUN creation and reads, `netconfig::apply` from Rust and from the C library) are ignored by default and run under `task test:privileged`, in a user and network namespace.
- The test provider is not proof of real-provider behavior. Beyond the suite, the SDK has run against a staging provider, through the examples in `datum-connect/examples`, and not against production.

## Build, platforms and CI

| Target                            | CI validation                                           | Release archive                          |
| --------------------------------- | ------------------------------------------------------- | ---------------------------------------- |
| Linux x86_64 GNU                  | Native tests, FFI smoke tests, privileged network tests | Shared and static; built on Ubuntu 22.04 |
| Linux aarch64 GNU                 | Native tests and FFI smoke tests                        | Shared and static; built on Ubuntu 22.04 |
| Linux x86_64 musl                 | Cross-target Cargo check                                | Shared and static; built on Alpine 3.23  |
| Linux aarch64 musl                | —                                                       | Shared and static; built on Alpine 3.23  |
| macOS aarch64                     | Native tests and FFI smoke tests                        | Shared and static                        |
| macOS x86_64                      | —                                                       | Shared and static                        |
| Windows x86_64 MSVC               | Native Rust tests                                       | DLL, import library and static library   |
| Windows aarch64 MSVC              | —                                                       | DLL, import library and static library   |
| iOS aarch64 device and simulator  | Static library build                                    | —                                        |
| Android aarch64, armv7 and x86_64 | NDK shared library build                                | —                                        |

`task ci` runs formatting, Clippy, header and NOTICE drift checks, unit and conformance tests, SDK doctests with and without default features, FFI smoke tests, the fuzz target build, dependency policy checks and the advisory audit. Hosted CI runs it in its main job, and separately checks musl, the minimum Rust version, privileged network operations and the other platforms above.

Fuzzing runs as one CI job per target, so each target gets its whole time budget. The job list comes from `task fuzz:list`, so a new file in `fuzz/fuzz_targets/` gets a job without a workflow change. A target runs for 30 seconds on a pull request or a push and for 10 minutes on the weekly schedule, which runs the fuzz jobs and nothing else. A job that fails uploads the inputs that failed as an artifact.

Every version is written down once: the toolchain the repository builds with in `rust-toolchain.toml`, the minimum Rust version as `rust-version` in `Cargo.toml` (`task msrv` and CI read it from there), and the nightly toolchain and the cargo tools in `Taskfile.yaml` (`task tools` installs them locally, and CI installs the same ones from `task tools:list`). Cargo's build, check, test and Clippy commands run with `--locked` in the tasks and the workflows, and the workflows pin each action to a commit. `cargo fuzz run` has no `--locked`, so `task fuzz` first runs `cargo check --locked` on the fuzz crate, which fails when `fuzz/Cargo.lock` is stale.

The release workflow runs by hand for an existing tag and draft release. The tag must name the workflow commit and be reachable from `main`. Every target builds the commit verified by the first job. It:

- refuses a tag that is not `v` and the crate version, and checks that `NOTICE` is current;
- builds the glibc Linux archives on Ubuntu 22.04, the oldest hosted runner, and fails if the shared library needs a glibc newer than 2.35, the floor `datum-connect-ffi/README.md` states;
- builds the musl Linux archives in an Alpine 3.23 chroot (`jirutka/setup-alpine`) on a runner of the same architecture, so the shared library links against musl and Alpine's `libgcc_s` rather than the runner's glibc. Rust's musl targets link the C runtime statically by default, which rules out a shared library, so these builds set `-C target-feature=-crt-static`. The chroot runs steps with BusyBox sh, so the build job's scripts keep to POSIX sh;
- packs the shared and static libraries, the header, `LICENSE` and `NOTICE` per target, with the Linux shared library under its SONAME and `libdatum_connect.so` as a link to it. It adds `lib/datum_connect-static-libs.txt`, the system libraries the static library needs as rustc reports them (`--print native-static-libs`) for that target, on one line of linker arguments in the form of a pkg-config `Libs.private` field;
- unpacks each archive and builds a C program against it with CMake (`datum-connect-ffi/tests/archive`), once with the shared library and once with the static one. The program takes every SDK input from the unpacked archive, including the system libraries in `lib/datum_connect-static-libs.txt`, and fails if that file is missing or empty;
- packages the two glibc Linux archives, without building the library again, as `.deb` and `.rpm` packages with [nFPM](https://nfpm.goreleaser.com/) (`packaging/build.sh`). The workflow pins nFPM by version only and checks the download against the release's `checksums.txt`, whose Sigstore signature must come from nFPM's release workflow at that version's tag, so a Renovate update of the version needs no other change. Each architecture gets a runtime package, which installs only `libdatum_connect.so.<ABI version>` and carries the ABI version in its name (`libdatum-connect1`, `libdatum_connect1`), and a development package (`libdatum-connect-dev`, `libdatum_connect-devel`), which installs the `libdatum_connect.so` link, the static library, the header and `datum_connect.pc`, and depends on the runtime package of exactly its version. The runtime `.deb` carries a `shlibs` control file, `libdatum_connect <ABI version> libdatum-connect<ABI version> (>= <version>)`, so `dpkg-shlibdeps` gives a Debian package that links the library its dependency. nFPM writes no `shlibs` file and takes no other control files, so `packaging/build.sh` adds it to the control archive after nFPM builds the package and leaves the data archive as it is. The `.pc` file's `Libs.private` is the archive's `lib/datum_connect-static-libs.txt`. Both packages carry `LICENSE` and `NOTICE` under `/usr/share/doc/<package>`. The package version is the crate version, with a pre-release such as `0.2.0-rc.1` written `0.2.0~rc.1` and a pull request's build written `0.1.0~preview`, so both sort below the release. The packages are not signed, so a later job can sign them and publish apt and dnf repositories without changing how they are built;
- installs the packages in `debian:12`, `ubuntu:22.04` and `fedora:latest` containers on x86_64 and arm64 runners (`packaging/test.sh`). It checks each package's file list, that the development package refuses to install without the runtime package, the Debian runtime package's `shlibs` file, builds `datum-connect-ffi/tests/archive` through pkg-config and runs it, checks on Debian and Ubuntu that `dpkg-shlibdeps` makes the shared-library build depend on the runtime package, then removes the packages and checks they leave no file behind;
- checks that the tag still points to the build commit, attests the archives and packages and attaches them and their SHA-256 checksums (`libdatum_connect-<tag>-SHA256SUMS`) to the draft. The maintainer publishes the draft once the assets are ready.

On a pull request that touches the library, the packaging or the workflow, it builds and tests the archives and packages and publishes nothing.

The crypto provider is `aws-lc-rs`, not `ring`, because `ring` has no ML-KEM and rustls deprecates its `ring` provider for that reason. With `aws-lc-rs` the client offers `X25519MLKEM768` first and sends an `X25519` share in the same ClientHello, so a provider without ML-KEM completes the handshake without a retry. `aws-lc-sys` builds with `cc`, not CMake, and needs a C compiler for the target, as `ring` did: Xcode for iOS, the NDK for Android.

## Dependencies

| Crate                                                              | Why                                          | Notes                                                                                                                                  |
| ------------------------------------------------------------------ | -------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------- |
| `tokio`                                                            | async runtime, timers, channels              |                                                                                                                                        |
| `quinn` 0.11                                                       | QUIC                                         | pure Rust, rustls                                                                                                                      |
| `h3`, `h3-quinn`                                                   | HTTP/3 Extended CONNECT                      | vendored from a pinned revision with local protocol fixes; the SDK integration is in `masque/h3.rs`. Datagrams go through quinn directly |
| `h2` 0.4                                                           | HTTP/2 Extended CONNECT                      | the client checks the provider's `SETTINGS_ENABLE_CONNECT_PROTOCOL`                                                                    |
| `rustls` 0.23 (`aws-lc-rs`), `tokio-rustls`, `rustls-platform-verifier` | TLS 1.3, platform trust                 | post-quantum key exchange                                                                                                              |
| `http`, `bytes`                                                    | request types, buffers                       |                                                                                                                                        |
| `ipnet`                                                            | IPv6 prefixes                                |                                                                                                                                        |
| `tun-rs`                                                           | TUN and descriptor devices                   | feature `tun`                                                                                                                          |
| `rtnetlink`, `futures-util`                                        | Linux network configuration                  | feature `netconfig`                                                                                                                    |
| `serde`, `serde_json`                                              | grant parsing, Connector-key payloads        |                                                                                                                                        |
| `ring`                                                             | Ed25519 for Connector-key tokens             | widely used; separate from the TLS provider                                                                                            |
| `zeroize`, `subtle`                                                | wiping credentials, constant-time comparison |                                                                                                                                        |
| `tracing`                                                          | logging                                      |                                                                                                                                        |
| `tokio-util`                                                       | `CancellationToken`                          |                                                                                                                                        |
| `cbindgen` (build tool)                                            | the C header                                 | run by `task`, not a build script, so consumers don't need it                                                                          |

Each dependency is checked for maintenance and license when it is added, and pinned in `Cargo.lock`, which is committed. `cargo deny` enforces the policy in `deny.toml`:

- Licenses: Apache-2.0, Apache-2.0 WITH LLVM-exception, BSD-2-Clause, BSD-3-Clause, CDLA-Permissive-2.0, ISC, MIT, Unicode-3.0 and Zlib. Anything else fails the check.
- Bans: `openssl-sys`, because the TLS provider is `aws-lc-rs`; and wildcard version requirements.
- Sources: crates.io only. A crate from any other registry or from a Git repository fails the check. `h3` and `h3-quinn` are path dependencies on the patched copies in `third_party/hyperium-h3/`.
- Advisories: a crate with a RustSec advisory fails the check, and so does a yanked crate.

`NOTICE` lists the third-party crates the C library includes, with their licenses. `cargo-about` generates it, and CI fails when it is stale.

## Security

- **Untrusted input.** Everything from the provider (capsules, datagrams, headers) is parsed by small, `unsafe`-free code with explicit bounds, and fuzzed. A capsule is at most 64 KiB, which bounds the ranges in a route advertisement, and the routes those ranges split into are at most 4096, which bounds the work of building them and the routes an application installs. The per-packet route check is a binary search over them. A malformed capsule ends the session. It never panics and never allocates beyond the caps.
- **`unsafe`.** `datum-connect` denies unsafe code by default. Narrow exceptions cover descriptor handling in `device/tun.rs` and environment mutation in credential tests. In `datum-connect-ffi`, every function that dereferences a caller pointer checks it for null, and has its safety contract documented in the header.
- **Credentials.** Compared in constant time, redacted in every formatter, sent only in a sensitive header, never logged (tested). The SDK's own copies are wiped: a `BearerToken` is a `Zeroizing` buffer, and so are the file or variable text it is read from and the `Bearer …` bytes the header is built from. The wiping stops at the HTTP stack: the `HeaderValue` holds its own copy of the token, and `http`, `h2` and `h3` don't wipe theirs. The C library copies a token out of the caller's buffer and never keeps the caller's pointer.
- **TLS.** TLS 1.3 only. The provider's certificate is always verified; there is no option to skip it.
- **Privileges.** The SDK never asks for privileges and never changes the host unless the caller applies a network.
- The enhancement requires a security review before the beta release. This document is its input.

## Alternatives considered

- **A public driver trait for tunnel protocols.** It would expose a plug-in API the contract doesn't define, and every future protocol would have to fit it. The internal `Tunnel` trait keeps the seam for tests without committing to an API.
- **`tokio-quiche` (Cloudflare quiche) for HTTP/3.** It is mature and used for MASQUE in production. But it builds BoringSSL from C, which makes iOS, Android and Windows cross-builds harder, and it doesn't cover HTTP/2, so the SDK would carry two TLS stacks. quinn and h3 are pure Rust and share rustls with the HTTP/2 path. The risk is that `h3` is still 0.0.x. Mitigation: it is isolated in one module and pinned, and the conformance suite catches regressions on upgrade.
- **A third-party MASQUE crate for the capsule codec.** The codec is small, and the contract's rules about it (first IPv6 prefix, exact range cover, dropping the protocol, the length cap) are specific. Owning it keeps the untrusted-input surface in code this repository tests and fuzzes.
- **Native bindings (`pyo3`, `napi-rs`) instead of a C ABI.** Each would serve one language well and none of the others. The C ABI serves all of them, including Swift and Kotlin on mobile. Native packages can be built on top of it later.
- **A blocking `datum_connect_client_run` in the C ABI.** Simple in C, but it ties up a thread in every host language and can't be used on Node's main thread. `start`, `wait` and events cover the same need.
- **A struct-based C configuration.** Fewer calls, but its strings would be pointers the two sides share, and every new field would lean on the `size` convention. Setters on an opaque `datum_connect_config` add a field by adding a function.
- **A task per direction for packets.** A spawned task can outlive the `run` future that started it, so the device could be written to, and a packet callback called, after the run had ended. Forwarding inside the one future makes "the run has ended" and "device I/O has ended" the same moment, which the C library's rules for freeing `user_data` depend on.

## Open questions

These come from the contract, wait on something outside this repository, or are not built yet:

1. **Userspace mode** (contract open question 1). Not implemented. The likely design is a `smoltcp` stack behind a `Device`, with `connect`/`listen` APIs. It waits for its part of the contract.
3. **Backoff jitter.** The contract defines exponential growth without jitter. Without it, clients cut off together reconnect in step after a provider outage. Adding jitter is a contract change, proposed separately, and not done here unilaterally.
4. **HTTP/2 packet limit.** The 1500-byte limit is not in the contract yet. It should be confirmed against the provider and written into the contract's Packets section.
5. **Android trust store.** `rustls-platform-verifier` must be initialized from the app's JVM on Android, and the C library doesn't expose that initialization. Until it does, an Android caller sets `datum_connect_config_set_root_ca_pem`.
6. **Publishing the crates.** The workspace takes `h3` and `h3-quinn` as path dependencies on the copies checked in under `third_party/hyperium-h3/`: hyperium/h3 at a pinned revision, with local patches (see `UPSTREAM.md` there). The copies keep the version numbers of the crates.io releases, so a published `datum-connect` would build against the unpatched upstream crates. Until the patches are upstream and released, every crate is `publish = false`. Rust applications use a Git dependency on a commit or release tag, which also fetches the checked-in copies, and the release archives carry only the C library.
