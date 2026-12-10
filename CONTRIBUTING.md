# Contributing

## Prerequisites

- [rustup](https://rustup.rs), which installs the toolchain [`rust-toolchain.toml`](rust-toolchain.toml) pins. The repository builds and lints with that toolchain; an application that uses the SDK needs only Rust 1.88 or later.
- [Task](https://taskfile.dev).
- A C compiler (`CC`, default `gcc`), Python 3 and Node.js 22, for the smoke tests.
- CMake, only for the release workflow's test of the archives in [`datum-connect-ffi/tests/archive`](datum-connect-ffi/tests/archive).

`task tools` installs the cargo tools the tasks call, at the versions `Taskfile.yaml` pins: `cbindgen`, `cargo-deny`, `cargo-audit`, `cargo-about`, `cargo-fuzz` and `cargo-ndk`. `task tools:list` prints them.

## Tasks

Run `task` from the repository root. `task --list` describes every task. Before opening a pull request, run `task ci`. When a change touches the C ABI or the dependencies, regenerate what CI compares:

- `task header` regenerates `datum_connect.h` with cbindgen.
- `task notice` regenerates `NOTICE` with `cargo-about`.

The tasks write Cargo's output to `target/`, or to `CARGO_TARGET_DIR` when it is set. `task clean` removes it.

## Fuzzing

`task fuzz` runs each fuzz target for 60 seconds on the pinned nightly, or one target with `FUZZ_TARGET` and for `FUZZ_SECONDS`. `task fuzz:list` names the targets. The fuzzer starts from the committed seeds in `fuzz/seeds/<target>/` and keeps what it finds in `fuzz/corpus/<target>/`, which is local.

## Running the examples

`task example:probe` and `task example:tunnel` (Linux, with `sudo`) run the examples against the provider configured in `.env`. See [`.env.example`](.env.example).

## Releasing

1. Run `task notice` and commit any change.
2. Create a tag matching the crate version, such as `v0.1.0`, on a commit from `main`.
3. Create a draft release for that tag.
4. Run the Release workflow at the tag: `gh workflow run release.yaml --ref v0.1.0 -f tag=v0.1.0`.
5. Publish the draft once the archives, the `.deb` and `.rpm` packages, the checksums and the attestations are attached.
