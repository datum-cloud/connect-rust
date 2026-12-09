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

A release also carries `libdatum_connect-<tag>-SHA256SUMS` and a build provenance attestation for each archive:

```sh
gh attestation verify <archive> --repo datum-cloud/connect-rust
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
