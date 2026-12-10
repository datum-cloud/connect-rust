# datum-connect-ffi

`libdatum_connect`, the C library built from the [`datum-connect`](../datum-connect) SDK, for languages that load a shared or static library. [`include/datum_connect.h`](include/datum_connect.h) declares and documents every function. [`docs/architecture.md`](../docs/architecture.md#the-c-library) describes its conventions: opaque handles, a `datum_connect_status` from every call, UTF-8 strings in with explicit lengths, results copied into caller buffers, and no panic crossing the boundary.

## Release archives

Each release attaches an archive per platform with the shared and static libraries, the system libraries the static library needs, the header, LICENSE and NOTICE:

| Archive         | Platforms                     | Needs                                                                                          |
| --------------- | ----------------------------- | ---------------------------------------------------------------------------------------------- |
| `*-linux-gnu`   | x86_64, arm64                 | glibc 2.35 or later (built on Ubuntu 22.04)                                                    |
| `*-linux-musl`  | x86_64, arm64                 | musl 1.2.5 or later (Alpine 3.22 or later) and `libgcc_s.so.1`, from Alpine's `libgcc` package |
| macOS           | arm64, x86_64                 |                                                                                                |
| Windows         | x86_64, arm64                 |                                                                                                |

The Linux archives hold the shared library under its SONAME, `lib/libdatum_connect.so.2`, with `lib/libdatum_connect.so` as a link to it.

To link the static library (`lib/libdatum_connect.a`, or `lib/datum_connect.lib` on Windows), also link the system libraries in `lib/datum_connect-static-libs.txt`. The file holds one line of linker arguments for the archive's target, as rustc reports them: `-lgcc_s -lutil -lrt -lpthread -lm -ldl -lc` for x86_64 glibc Linux, for example, and `.lib` names and linker options such as `/defaultlib:msvcrt` on Windows. It is the string a pkg-config `Libs.private` field would carry. On Linux and macOS:

```sh
cc app.c -Iinclude lib/libdatum_connect.a $(cat lib/datum_connect-static-libs.txt)
```

On Windows, pass the file's arguments to the MSVC linker (`link.exe`) after `datum_connect.lib`.

[`tests/archive`](tests/archive) builds a C program this way with CMake.

## Debian, Ubuntu and Fedora packages

Each release also attaches `.deb` and `.rpm` packages of the glibc Linux library, for x86_64 and arm64. They need glibc 2.35 or later, and are tested on Debian 12, Ubuntu 22.04 and the current Fedora.

| Package     | Debian and Ubuntu      | Fedora                   | Installs                                                                                                     |
| ----------- | ---------------------- | ------------------------ | ------------------------------------------------------------------------------------------------------------ |
| Runtime     | `libdatum-connect2`    | `libdatum_connect2`      | `libdatum_connect.so.2` only                                                                                 |
| Development | `libdatum-connect-dev` | `libdatum_connect-devel` | The `libdatum_connect.so` link, `libdatum_connect.a`, `datum_connect.h` and the `datum_connect.pc` pkg-config file |

The runtime package's name carries the ABI version, so a later ABI can be installed next to this one. The development package depends on the runtime package of the same version. The library goes in `/usr/lib/<multiarch triplet>` on Debian and Ubuntu and in `/usr/lib64` on Fedora, with `LICENSE` and `NOTICE` under `/usr/share/doc/<package>`.

```sh
sudo apt install ./libdatum-connect2_<version>-1_amd64.deb ./libdatum-connect-dev_<version>-1_amd64.deb
sudo dnf install ./libdatum_connect2-<version>-1.x86_64.rpm ./libdatum_connect-devel-<version>-1.x86_64.rpm

cc app.c $(pkg-config --cflags --libs datum_connect)
```

To link the static library instead, link `libdatum_connect.a` from the directory `pkg-config --variable=libdir datum_connect` prints, followed by the system libraries in the `.pc` file's `Libs.private`. [`tests/archive`](tests/archive) does both through CMake when `SDK_ROOT` is not set.

The Debian runtime package has a `shlibs` file (`libdatum_connect 2 libdatum-connect2 (>= <version>)`), so when you build a Debian package of a program linked against the shared library, `dpkg-shlibdeps` (`${shlibs:Depends}`) adds the dependency on `libdatum-connect2` for you. It has no `symbols` file.

The packages are not signed; check them against the checksums and attestations below.

## Checksums and attestations

A release also carries `libdatum_connect-<tag>-SHA256SUMS`, covering the archives and packages, and a build provenance attestation for each:

```sh
gh attestation verify <archive or package> --repo datum-cloud/connect-rust
```

## Example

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

[`tests`](tests) shows the library driven from C, from Python with `ctypes` (`smoke.py`, including a credential callback answered from another thread), and from Node.js with `koffi` (`smoke.mjs`, which polls with zero timeouts on the main thread and makes the calls that wait asynchronously). These are smoke tests, not published bindings.

## Platform notes

- **iOS.** `task build:ios` builds for iOS 13 or later. Set `IPHONEOS_DEPLOYMENT_TARGET` to raise that floor.
- **Android.** The C library doesn't yet expose the platform verifier's initialization, so set `datum_connect_config_set_root_ca_pem`.
- **Forking.** The library runs on its own threads, started on first use. A process that forks must create clients only in the child.
- **Applying the network.** `datum_connect_network_apply` works on Linux only and needs `CAP_NET_ADMIN`. The client never calls it.
