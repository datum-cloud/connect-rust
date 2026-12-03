// Copyright 2026 Datum Cloud, Inc.
//
// SPDX-License-Identifier: Apache-2.0

//! Names the shared library for the platform's dynamic linker.
//!
//! - Linux: the SONAME is `libdatum_connect.so.<DATUM_CONNECT_ABI_VERSION>`,
//!   so a program linked against one ABI version never loads another. Cargo
//!   still writes the file as `libdatum_connect.so`; a package installs it
//!   under the SONAME, with `libdatum_connect.so` as the development link.
//! - macOS: the install name is `@rpath/libdatum_connect.dylib`, so the
//!   library is found through the program's rpath wherever it is installed.
//! - Android keeps the plain name: its linker loads libraries by file name.

use std::path::Path;
use std::{env, fs};

fn main() {
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=src/base.rs");

    let os = env::var("CARGO_CFG_TARGET_OS").unwrap_or_default();
    match os.as_str() {
        "linux" => {
            let soname = format!("libdatum_connect.so.{}", abi_version());
            println!("cargo:rustc-cdylib-link-arg=-Wl,-soname,{soname}");
            link_soname(&soname);
        }
        "macos" | "ios" => {
            println!("cargo:rustc-cdylib-link-arg=-Wl,-install_name,@rpath/libdatum_connect.dylib");
        }
        _ => {}
    }
}

/// `DATUM_CONNECT_ABI_VERSION`, read from the source so it is written down
/// once.
fn abi_version() -> u32 {
    let src = fs::read_to_string("src/base.rs").expect("read src/base.rs");
    src.lines()
        .find_map(|l| {
            l.trim()
                .strip_prefix("pub const DATUM_CONNECT_ABI_VERSION: u32 = ")
        })
        .and_then(|v| v.trim_end_matches(';').trim().parse().ok())
        .expect("src/base.rs declares `pub const DATUM_CONNECT_ABI_VERSION: u32 = <n>;`")
}

/// Links the SONAME to `libdatum_connect.so` next to where Cargo writes
/// it, so a program linked against the build output runs from it, as the
/// smoke tests do. Best effort: Cargo doesn't name that directory for build
/// scripts, so it is found from `OUT_DIR`, which is inside
/// `<profile dir>/build/`, and a failure only means the link has to be made
/// by hand.
fn link_soname(soname: &str) {
    let Some(out_dir) = env::var_os("OUT_DIR") else {
        return;
    };
    // The directory that holds Cargo's `build` directory.
    let Some(profile_dir) = Path::new(&out_dir)
        .ancestors()
        .find(|d| d.file_name().is_some_and(|n| n == "build"))
        .and_then(Path::parent)
    else {
        return;
    };
    #[cfg(unix)]
    {
        let link = profile_dir.join(soname);
        if fs::read_link(&link).is_ok_and(|t| t == Path::new("libdatum_connect.so")) {
            return;
        }
        let _ = fs::remove_file(&link);
        let _ = std::os::unix::fs::symlink("libdatum_connect.so", &link);
    }
    #[cfg(not(unix))]
    let _ = (profile_dir, soname);
}
