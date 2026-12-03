// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: Apache-2.0

// A C program that uses a release archive's header and library. It checks
// that the two agree and that the library links, loads and answers calls:
// versions, status names and a configuration's lifetime. It opens no
// connection.

#include <stdio.h>
#include <string.h>

#include "datum_connect.h"

#define CHECK(cond)                                                   \
    do {                                                              \
        if (!(cond)) {                                                \
            fprintf(stderr, "%s:%d: failed: %s\n", __FILE__, __LINE__, #cond); \
            return 1;                                                 \
        }                                                             \
    } while (0)

int main(void) {
    // The header and the library are from the same build.
    CHECK(datum_connect_abi_version() == DATUM_CONNECT_ABI_VERSION);

    const char *sdk = datum_connect_sdk_version();
    CHECK(sdk != NULL && sdk[0] != '\0');
#ifdef EXPECTED_SDK_VERSION
    if (strcmp(sdk, EXPECTED_SDK_VERSION) != 0) {
        fprintf(stderr, "library reports version %s, expected %s\n", sdk, EXPECTED_SDK_VERSION);
        return 1;
    }
#endif
    const char *contract = datum_connect_contract_version();
    CHECK(contract != NULL && contract[0] != '\0');

    CHECK(strcmp(datum_connect_status_name(DATUM_CONNECT_OK), "DATUM_CONNECT_OK") == 0);
    CHECK(strcmp(datum_connect_status_name(DATUM_CONNECT_ERR_NULL), "DATUM_CONNECT_ERR_NULL") == 0);

    // A handle's whole lifetime, then a call that must fail.
    datum_connect_config *config = NULL;
    CHECK(datum_connect_config_new(&config) == DATUM_CONNECT_OK);
    CHECK(config != NULL);
    const char authority[] = "provider.example:443";
    CHECK(datum_connect_config_set_authority(config, authority, strlen(authority)) == DATUM_CONNECT_OK);
    datum_connect_config_free(config);
    datum_connect_config_free(NULL);

    CHECK(datum_connect_config_new(NULL) == DATUM_CONNECT_ERR_NULL);

    printf("libdatum_connect %s, contract %s, ABI %u\n", sdk, contract, (unsigned)datum_connect_abi_version());
    return 0;
}
