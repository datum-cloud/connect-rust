/*
 * Copyright 2026 Datum Cloud, Inc.
 * SPDX-License-Identifier: Apache-2.0
 *
 * Smoke test of the C library from C. Checks the contracts that need no
 * provider (arguments, buffers, statuses, stop and free right after start),
 * then starts the test provider, connects with a credential callback and
 * with a grant file, sends a packet and receives the echo, rotates the
 * token, reports a network change, then revokes the token.
 *
 * A call that hangs fails the test: an alarm ends the process.
 *
 * Usage: smoke <path to testprovider>
 */

#define _POSIX_C_SOURCE 200809L

#include <stdarg.h>
#include <stdatomic.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#include "datum_connect.h"

static void fail(const char *fmt, ...) {
  va_list ap;
  va_start(ap, fmt);
  fprintf(stderr, "smoke.c: FAIL: ");
  vfprintf(stderr, fmt, ap);
  fprintf(stderr, "\n");
  va_end(ap);
  exit(1);
}

static void check(datum_connect_status s, const char *what) {
  if (s == DATUM_CONNECT_OK) return;
  char msg[512] = "";
  datum_connect_last_error_message(msg, sizeof msg, NULL);
  fail("%s: %s: %s", what, datum_connect_status_name(s), msg);
}

/* Fails unless `s` is `want`. */
static void expect(datum_connect_status s, datum_connect_status want, const char *what) {
  if (s == want) return;
  char msg[512] = "";
  datum_connect_last_error_message(msg, sizeof msg, NULL);
  fail("%s: got %s, want %s: %s", what, datum_connect_status_name(s), datum_connect_status_name(want), msg);
}

/* Ends the process if the test doesn't get to the next watchdog call in
 * time, so a call that hangs is a failure. */
static void watchdog(unsigned seconds) { alarm(seconds); }

/* ---- the test provider process ---- */

static FILE *prov_in, *prov_out;
static pid_t prov_pid;

static void provider_start(const char *path) {
  int in[2], out[2];
  if (pipe(in) || pipe(out)) fail("pipe");
  prov_pid = fork();
  if (prov_pid < 0) fail("fork");
  if (prov_pid == 0) {
    dup2(in[0], 0);
    dup2(out[1], 1);
    close(in[1]);
    close(out[0]);
    execl(path, path, (char *)NULL);
    _exit(127);
  }
  close(in[0]);
  close(out[1]);
  prov_in = fdopen(in[1], "w");
  prov_out = fdopen(out[0], "r");
}

static char *provider_line(void) {
  static char *line;
  static size_t cap;
  if (getline(&line, &cap, prov_out) < 0) fail("the provider exited");
  return line;
}

static char *provider_cmd(const char *cmd) {
  fprintf(prov_in, "%s\n", cmd);
  fflush(prov_in);
  char *reply = provider_line();
  if (!strstr(reply, "\"ok\":true")) fail("provider: %s -> %s", cmd, reply);
  return reply;
}

/* Extracts a JSON string field, undoing \n and \" escapes. Enough for the
 * provider's hello line. */
static char *json_str(const char *json, const char *key) {
  char pat[64];
  snprintf(pat, sizeof pat, "\"%s\":\"", key);
  const char *p = strstr(json, pat);
  if (!p) fail("no %s in %s", key, json);
  p += strlen(pat);
  char *out = malloc(strlen(p) + 1), *o = out;
  for (; *p && *p != '"'; p++) {
    if (*p == '\\' && p[1]) {
      p++;
      *o++ = *p == 'n' ? '\n' : *p;
    } else {
      *o++ = *p;
    }
  }
  *o = 0;
  return out;
}

static long json_num(const char *json, const char *key) {
  char pat[64];
  snprintf(pat, sizeof pat, "\"%s\":", key);
  const char *p = strstr(json, pat);
  if (!p) fail("no %s in %s", key, json);
  return strtol(p + strlen(pat), NULL, 10);
}

/* ---- callbacks ---- */

static atomic_int echoes;
static atomic_int leaked;
static atomic_int logs;
static const char *secrets[3];

static void on_packet(void *ud, const uint8_t *packet, size_t len) {
  (void)ud;
  if (len >= 40 && packet[0] >> 4 == 6) atomic_fetch_add(&echoes, 1);
}

static void on_log(void *ud, uint32_t level, const char *target, size_t tlen, const char *msg,
                   size_t mlen) {
  (void)ud;
  (void)level;
  (void)target;
  (void)tlen;
  atomic_fetch_add(&logs, 1);
  for (int i = 0; i < 3; i++) {
    size_t n = secrets[i] ? strlen(secrets[i]) : 0;
    for (size_t j = 0; n && j + n <= mlen; j++)
      if (memcmp(msg + j, secrets[i], n) == 0) atomic_fetch_add(&leaked, 1);
  }
}

static void write_grant(const char *path, const char *token, const char *vpc) {
  FILE *f = fopen(path, "w");
  if (!f) fail("write %s", path);
  fprintf(f, "{\"credential\":\"%s\",\"vpc\":\"%s\"}\n", token, vpc);
  fclose(f);
}

/* Waits for an event in state `want` and returns it. */
static datum_connect_event *wait_event(datum_connect_client *c, datum_connect_state want) {
  for (int i = 0; i < 200; i++) {
    datum_connect_event *ev;
    datum_connect_status s = datum_connect_client_next_event(c, 100, &ev);
    if (s == DATUM_CONNECT_ERR_TIMEOUT) continue;
    check(s, "next_event");
    datum_connect_state st;
    check(datum_connect_event_state(ev, &st), "event_state");
    if (st == want) return ev;
    datum_connect_event_free(ev);
  }
  fail("no state %u within 20s", (unsigned)want);
  return NULL;
}

static void wait_state(datum_connect_client *c, datum_connect_state want) { datum_connect_event_free(wait_event(c, want)); }

/* Stops the client and checks that the run ends with DATUM_CONNECT_OK, and that a
 * reader waiting forever then gets what is queued and DATUM_CONNECT_ERR_STOPPED. */
static void stop_and_wait(datum_connect_client *c) {
  check(datum_connect_client_stop(c), "stop");
  datum_connect_status result = DATUM_CONNECT_ERR_PANIC;
  check(datum_connect_client_wait(c, 10000, &result), "wait after stop");
  expect(result, DATUM_CONNECT_OK, "the outcome of a stopped run");
  for (;;) {
    datum_connect_event *ev = NULL;
    datum_connect_status s = datum_connect_client_next_event(c, -1, &ev);
    if (s == DATUM_CONNECT_ERR_STOPPED) break;
    check(s, "next_event after stop");
    datum_connect_event_free(ev);
  }
}

static void sleep_ms(long ms) {
  struct timespec t = {ms / 1000, (ms % 1000) * 1000 * 1000};
  nanosleep(&t, NULL);
}

/* ---- event callbacks ---- */

static atomic_int events_a, events_b;

static void on_event_a(void *ud, const datum_connect_event *ev) {
  datum_connect_state st;
  if (ud != &events_a || datum_connect_event_state(ev, &st) != DATUM_CONNECT_OK) fail("event callback a");
  atomic_fetch_add(&events_a, 1);
}

static void on_event_b(void *ud, const datum_connect_event *ev) {
  if (ud != &events_b || !datum_connect_event_state_name(ev)) fail("event callback b");
  atomic_fetch_add(&events_b, 1);
}

/* ---- credential callback ---- */

static atomic_int cred_fail;
static atomic_int cred_calls;
static const char *cred_token;

static void on_credential(void *ud, datum_connect_credential_request *req) {
  (void)ud;
  atomic_fetch_add(&cred_calls, 1);
  if (atomic_load(&cred_fail)) {
    static const char why[] = "the keychain is locked";
    if (datum_connect_credential_request_fail(req, why, strlen(why)) != DATUM_CONNECT_OK) fail("request_fail");
  } else if (datum_connect_credential_request_reply(req, cred_token, strlen(cred_token)) != DATUM_CONNECT_OK) {
    fail("request_reply");
  }
}

/* ---- contracts that need no provider ---- */

static void test_init(void) {
  datum_connect_init_options opts = {.size = sizeof opts, .worker_threads = 300};
  expect(datum_connect_init(&opts), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "init with 300 threads");
  opts.size = 0;
  opts.worker_threads = 3;
  expect(datum_connect_init(&opts), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "init without a size");
  expect(datum_connect_init(NULL), DATUM_CONNECT_ERR_NULL, "init(NULL)");
  opts.size = sizeof opts;
  check(datum_connect_init(&opts), "init");
}

static void test_arguments(void) {
  if (strcmp(datum_connect_status_name(DATUM_CONNECT_ERR_STOPPED), "DATUM_CONNECT_ERR_STOPPED") != 0 ||
      strcmp(datum_connect_status_name(DATUM_CONNECT_OK), "DATUM_CONNECT_OK") != 0 ||
      strcmp(datum_connect_status_name(12345), "DATUM_CONNECT_ERR_UNKNOWN") != 0)
    fail("status names");
  if (!*datum_connect_sdk_version()) fail("sdk version");

  /* NULL where a pointer is required. */
  datum_connect_config *cfg;
  expect(datum_connect_config_new(NULL), DATUM_CONNECT_ERR_NULL, "config_new(NULL)");
  check(datum_connect_config_new(&cfg), "config_new");
  expect(datum_connect_config_set_vpc(NULL, "a/b", 3), DATUM_CONNECT_ERR_NULL, "set_vpc(NULL config)");
  expect(datum_connect_config_set_vpc(cfg, NULL, 3), DATUM_CONNECT_ERR_NULL, "set_vpc(NULL string)");
  check(datum_connect_config_set_endpoint(cfg, NULL, 0), "an empty string needs no pointer");
  expect(datum_connect_client_stop(NULL), DATUM_CONNECT_ERR_NULL, "stop(NULL)");
  check(datum_connect_client_free(NULL), "free(NULL)");
  datum_connect_config_free(NULL);
  datum_connect_event_free(NULL);
  datum_connect_network_free(NULL);
  datum_connect_device_free(NULL);
  datum_connect_credential_source_free(NULL);

  /* The error message: complete, then truncated but terminated. */
  expect(datum_connect_config_set_vpc(cfg, NULL, 3), DATUM_CONNECT_ERR_NULL, "set_vpc(NULL string)");
  char msg[64] = "";
  size_t needed = 0;
  check(datum_connect_last_error_message(msg, sizeof msg, &needed), "last_error_message");
  if (strcmp(msg, "vpc is NULL") != 0 || needed != strlen(msg) + 1) fail("message '%s'", msg);
  char small[4] = {'x', 'x', 'x', 'x'};
  size_t needed2 = 0;
  expect(datum_connect_last_error_message(small, sizeof small, &needed2), DATUM_CONNECT_ERR_BUFFER_TOO_SMALL,
         "a small message buffer");
  if (strcmp(small, "vpc") != 0 || needed2 != needed) fail("truncated '%.4s'", small);
  expect(datum_connect_last_error_message(NULL, 0, &needed2), DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, "no message buffer");
  if (needed2 != needed) fail("needed without a buffer");

  /* Strings in must be UTF-8. */
  static const char bad[] = {(char)0xff, (char)0xfe};
  expect(datum_connect_config_set_authority(cfg, bad, sizeof bad), DATUM_CONNECT_ERR_UTF8, "a non-UTF-8 authority");
  datum_connect_credential_source *cred = NULL;
  expect(datum_connect_credential_file(bad, sizeof bad, &cred), DATUM_CONNECT_ERR_UTF8, "a non-UTF-8 path");
  expect(datum_connect_credential_static("", 0, &cred), DATUM_CONNECT_ERR_INVALID_CONFIG, "an empty token");
  expect(datum_connect_credential_callback(NULL, NULL, &cred), DATUM_CONNECT_ERR_NULL, "a NULL credential callback");
  expect(datum_connect_config_set_transport(cfg, 9), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "transport mode 9");
  check(datum_connect_config_set_transport(cfg, DATUM_CONNECT_MODE_AUTO), "transport mode");
  datum_connect_config_free(cfg);

  /* A prefix's text, and its length checked. */
  datum_connect_ip6_prefix prefix = {.addr = {0x20, 0x01, 0x0d, 0xb8, 0, 1}, .len = 96};
  char text[64] = "";
  check(datum_connect_ip6_prefix_format(&prefix, text, sizeof text, &needed), "prefix_format");
  if (strcmp(text, "2001:db8:1::/96") != 0 || needed != 16) fail("prefix %s", text);
  expect(datum_connect_ip6_prefix_format(&prefix, text, 5, &needed), DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, "a small buffer");
  if (strcmp(text, "2001") != 0 || needed != 16) fail("truncated prefix %s", text);
  prefix.len = 129;
  expect(datum_connect_ip6_prefix_format(&prefix, text, sizeof text, NULL), DATUM_CONNECT_ERR_INVALID_ARGUMENT,
         "prefix length 129");

  /* A packet queue with nobody reading fills up. */
  datum_connect_device *dev = NULL;
  expect(datum_connect_device_packets_new(NULL, NULL, 4, &dev), DATUM_CONNECT_ERR_NULL, "a NULL packet callback");
  expect(datum_connect_device_packets_new(on_packet, NULL, 0, &dev), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "a queue of 0");
  check(datum_connect_device_packets_new(on_packet, NULL, 1, &dev), "packets_new");
  uint8_t pkt[40] = {0x60};
  check(datum_connect_device_packets_send(dev, pkt, sizeof pkt), "packets_send");
  expect(datum_connect_device_packets_send(dev, pkt, sizeof pkt), DATUM_CONNECT_ERR_FULL, "a full queue");
  expect(datum_connect_device_name(dev, text, sizeof text, NULL), DATUM_CONNECT_ERR_NOT_FOUND, "a packet device's name");
  datum_connect_device_free(dev);
}

/* A stop or a free right after start must end the run: once, the stop was
 * lost when it came before the run's task first ran. */
static void test_stop_right_after_start(void) {
  datum_connect_config *cfg;
  datum_connect_credential_source *cred;
  datum_connect_device *dev;
  check(datum_connect_config_new(&cfg), "config_new");
  check(datum_connect_config_set_authority(cfg, "x.invalid", 9), "authority");
  check(datum_connect_config_set_vpc(cfg, "ns/vpc", 6), "vpc");
  check(datum_connect_config_set_endpoint(cfg, "127.0.0.1:9", 11), "endpoint");
  check(datum_connect_credential_static("tok", 3, &cred), "static");
  check(datum_connect_device_packets_new(on_packet, NULL, 4, &dev), "packets_new");

  datum_connect_client *c;
  check(datum_connect_client_new(cfg, cred, &c), "client_new");
  datum_connect_status result = DATUM_CONNECT_OK;
  expect(datum_connect_client_wait(c, 0, &result), DATUM_CONNECT_ERR_NOT_RUNNING, "wait before start");
  datum_connect_event *ev = NULL;
  expect(datum_connect_client_next_event(c, -1, &ev), DATUM_CONNECT_ERR_STOPPED, "next_event before start");
  datum_connect_network *net = NULL;
  expect(datum_connect_client_network(c, &net), DATUM_CONNECT_ERR_NOT_FOUND, "network while down");
  check(datum_connect_client_network_changed(c), "network_changed while idle");
  datum_connect_stats st = {.size = 0};
  expect(datum_connect_client_stats(c, &st), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "stats without a size");
  check(datum_connect_client_free(c), "free an idle client");

  watchdog(60);
  for (int i = 0; i < 100; i++) {
    check(datum_connect_client_new(cfg, cred, &c), "client_new");
    check(datum_connect_client_start(c, dev), "start");
    check(datum_connect_client_stop(c), "stop");
    result = DATUM_CONNECT_ERR_PANIC;
    check(datum_connect_client_wait(c, 10000, &result), "wait: a stop right after start was lost");
    expect(result, DATUM_CONNECT_OK, "the outcome of a stopped run");
    check(datum_connect_client_free(c), "free");
  }
  for (int i = 0; i < 100; i++) {
    check(datum_connect_client_new(cfg, cred, &c), "client_new");
    check(datum_connect_client_start(c, dev), "start");
    check(datum_connect_client_free(c), "free right after start");
  }
  watchdog(120);
  datum_connect_config_free(cfg);
  datum_connect_credential_source_free(cred);
  datum_connect_device_free(dev);
}

int main(int argc, char **argv) {
  if (argc != 2) fail("usage: smoke <testprovider>");
  watchdog(120);
  /* Before anything starts the library. */
  test_init();
  if (strcmp(datum_connect_contract_version(), "0.1") != 0) fail("contract version %s", datum_connect_contract_version());
  if (datum_connect_abi_version() != DATUM_CONNECT_ABI_VERSION) fail("ABI version");
  test_arguments();
  test_stop_right_after_start();
  datum_connect_init_options late = {.size = sizeof late, .worker_threads = 1};
  expect(datum_connect_init(&late), DATUM_CONNECT_ERR_ALREADY_RUNNING, "init after the library started");

  provider_start(argv[1]);
  char *hello = strdup(provider_line());
  char *authority = json_str(hello, "authority");
  char *vpc = json_str(hello, "vpc");
  char *token = json_str(hello, "token");
  char *ca = json_str(hello, "ca_pem");
  long port = json_num(hello, "port");
  secrets[0] = token;
  secrets[1] = "rotated-token-c";
  secrets[2] = "Bearer ";

  check(datum_connect_set_log_callback(DATUM_CONNECT_LOG_TRACE, on_log, NULL), "set_log_callback");

  char grant[] = "/tmp/dc-smoke-grant-XXXXXX";
  int fd = mkstemp(grant);
  if (fd < 0) fail("mkstemp");
  close(fd);
  write_grant(grant, token, vpc);

  char got_vpc[128] = "";
  size_t needed = 0;
  check(datum_connect_grant_file_vpc(grant, strlen(grant), got_vpc, sizeof got_vpc, &needed), "grant_file_vpc");
  if (strcmp(got_vpc, vpc) != 0 || needed != strlen(vpc) + 1) fail("grant vpc %s", got_vpc);
  char tiny[2] = {'x', 'x'};
  expect(datum_connect_grant_file_vpc(grant, strlen(grant), tiny, sizeof tiny, &needed), DATUM_CONNECT_ERR_BUFFER_TOO_SMALL,
         "a small VPC buffer");
  if (tiny[0] != vpc[0] || tiny[1] != 0 || needed != strlen(vpc) + 1) fail("truncated vpc");

  datum_connect_config *cfg;
  check(datum_connect_config_new(&cfg), "config_new");
  check(datum_connect_config_set_authority(cfg, authority, strlen(authority)), "authority");
  check(datum_connect_config_set_vpc(cfg, vpc, strlen(vpc)), "vpc");
  char endpoint[64];
  snprintf(endpoint, sizeof endpoint, "127.0.0.1:%ld", port);
  check(datum_connect_config_set_endpoint(cfg, endpoint, strlen(endpoint)), "endpoint");
  check(datum_connect_config_set_root_ca_pem(cfg, (const uint8_t *)ca, strlen(ca)), "root_ca");
  check(datum_connect_config_set_backoff_ms(cfg, 50, 400), "backoff");

  /* A missing field is an invalid configuration. */
  datum_connect_config *bad;
  datum_connect_credential_source *cred;
  datum_connect_client *client;
  check(datum_connect_config_new(&bad), "config_new");
  check(datum_connect_credential_grant_file(grant, strlen(grant), &cred), "grant_file");
  expect(datum_connect_client_new(bad, cred, &client), DATUM_CONNECT_ERR_INVALID_CONFIG, "an empty configuration");
  datum_connect_config_free(bad);

  datum_connect_device *dev;
  check(datum_connect_device_packets_new(on_packet, NULL, 64, &dev), "packets_new");

  /* A credential callback that fails: the client goes down with the
   * reason, and stops when asked. Started again with a callback that
   * answers, the same client comes up. */
  datum_connect_credential_source *cb_cred;
  datum_connect_client *cb_client;
  cred_token = token;
  atomic_store(&cred_fail, 1);
  check(datum_connect_credential_callback(on_credential, NULL, &cb_cred), "credential_callback");
  check(datum_connect_client_new(cfg, cb_cred, &cb_client), "client_new");
  datum_connect_credential_source_free(cb_cred);
  check(datum_connect_client_start(cb_client, dev), "start");
  datum_connect_event *ev = wait_event(cb_client, DATUM_CONNECT_STATE_DOWN);
  if (strcmp(datum_connect_event_state_name(ev), "down") != 0) fail("state name %s", datum_connect_event_state_name(ev));
  datum_connect_status why = DATUM_CONNECT_OK;
  uint16_t http = 1;
  check(datum_connect_event_error(ev, &why, &http), "event_error");
  if (why == DATUM_CONNECT_OK || http != 0) fail("event error %s http %u", datum_connect_status_name(why), http);
  char reason[256] = "";
  check(datum_connect_event_error_message(ev, reason, sizeof reason, &needed), "event_error_message");
  if (strcmp(reason, "credential source failed") != 0 || needed != strlen(reason) + 1)
    fail("event error message '%s'", reason);
  expect(datum_connect_event_error_message(ev, reason, 4, &needed), DATUM_CONNECT_ERR_BUFFER_TOO_SMALL,
         "a small reason buffer");
  if (strlen(reason) != 3) fail("truncated reason '%s'", reason);
  datum_connect_network *none = NULL;
  expect(datum_connect_event_network(ev, &none), DATUM_CONNECT_ERR_NOT_FOUND, "a down event's network");
  expect(datum_connect_event_path(ev, NULL, NULL), DATUM_CONNECT_ERR_NOT_FOUND, "a down event's path");
  expect(datum_connect_event_supported_versions(ev, reason, sizeof reason, NULL), DATUM_CONNECT_ERR_NOT_FOUND,
         "a down event's versions");
  datum_connect_event_free(ev);
  stop_and_wait(cb_client);

  atomic_store(&cred_fail, 0);
  check(datum_connect_client_start(cb_client, dev), "start again after a stop");
  ev = wait_event(cb_client, DATUM_CONNECT_STATE_UP);
  expect(datum_connect_event_error(ev, NULL, NULL), DATUM_CONNECT_ERR_NOT_FOUND, "an up event's error");
  datum_connect_transport transport = DATUM_CONNECT_TRANSPORT_NONE;
  bool fallback = true;
  check(datum_connect_event_path(ev, &transport, &fallback), "event_path");
  if (transport != DATUM_CONNECT_TRANSPORT_H3 || fallback) fail("path %u %d", (unsigned)transport, fallback);
  datum_connect_network *ev_net;
  check(datum_connect_event_network(ev, &ev_net), "event_network");
  uint16_t mtu = 0;
  check(datum_connect_network_mtu(ev_net, &mtu), "mtu");
  if (mtu != 1280) fail("mtu %u", mtu);
  datum_connect_ip6_prefix assigned;
  check(datum_connect_network_prefix(ev_net, &assigned), "prefix");
  if (assigned.len == 0 || assigned.len > 128) fail("prefix length %u", assigned.len);
  char desc[256] = "";
  check(datum_connect_network_format(ev_net, desc, sizeof desc, NULL), "network_format");
  if (!*desc) fail("empty network description");
  datum_connect_network_free(ev_net);
  datum_connect_event_free(ev);
  stop_and_wait(cb_client);
  check(datum_connect_client_free(cb_client), "client_free");
  if (atomic_load(&cred_calls) < 2) fail("credential callback calls %d", atomic_load(&cred_calls));

  /* The main client, with a grant file and an event callback. */
  check(datum_connect_client_new(cfg, cred, &client), "client_new");
  datum_connect_config_free(cfg);
  datum_connect_credential_source_free(cred);

  check(datum_connect_client_set_event_callback(client, on_event_a, &events_a), "set_event_callback");
  check(datum_connect_client_start(client, dev), "start");
  expect(datum_connect_client_start(client, dev), DATUM_CONNECT_ERR_ALREADY_RUNNING, "a second start");
  wait_state(client, DATUM_CONNECT_STATE_UP);
  for (int i = 0; i < 500 && atomic_load(&events_a) < 2; i++) sleep_ms(10);
  if (atomic_load(&events_a) < 2) fail("event callback a saw %d events", atomic_load(&events_a));
  /* Replaced: when the call returns, the old callback is done for good. */
  check(datum_connect_client_set_event_callback(client, on_event_b, &events_b), "replace the event callback");
  int a_seen = atomic_load(&events_a);

  /* The network, and a packet round trip. */
  datum_connect_network *net;
  check(datum_connect_client_network(client, &net), "network");
  uint8_t addr[16];
  check(datum_connect_network_address(net, addr), "address");
  size_t routes;
  check(datum_connect_network_route_count(net, &routes), "route_count");
  if (routes != 1) fail("routes %zu", routes);
  datum_connect_ip6_prefix route;
  check(datum_connect_network_route(net, 0, &route), "route");
  expect(datum_connect_network_route(net, 1, &route), DATUM_CONNECT_ERR_INVALID_ARGUMENT, "a route past the end");
  char text[64];
  check(datum_connect_ip6_prefix_format(&route, text, sizeof text, NULL), "format");
  if (strcmp(text, "2001:db8:ff::/48") != 0) fail("route %s", text);
  datum_connect_network_free(net);

  int echoes_before = atomic_load(&echoes);
  uint8_t pkt[100] = {0x60};
  pkt[5] = 60;  /* payload length */
  pkt[6] = 17;  /* UDP */
  pkt[7] = 64;  /* hop limit */
  memcpy(pkt + 8, addr, 16);
  memcpy(pkt + 24, route.addr, 16);
  pkt[39] = 9;
  check(datum_connect_device_packets_send(dev, pkt, sizeof pkt), "packets_send");
  for (int i = 0; i < 200 && atomic_load(&echoes) == echoes_before; i++) sleep_ms(20);
  if (atomic_load(&echoes) != echoes_before + 1) fail("no echo");
  datum_connect_stats st = {.size = sizeof st};
  check(datum_connect_client_stats(client, &st), "stats");
  if (st.size != sizeof st || st.packets_out != 1 || st.packets_in != 1 ||
      st.transport != DATUM_CONNECT_TRANSPORT_H3 || st.fallback)
    fail("stats out=%llu in=%llu", (unsigned long long)st.packets_out,
         (unsigned long long)st.packets_in);
  uint64_t missed = 99;
  check(datum_connect_client_events_missed(client, &missed), "events_missed");
  if (missed != 0) fail("missed %llu events", (unsigned long long)missed);

  /* Rotation: the provider takes a new token and ends the session; the
   * client refetches the grant file and comes back up. */
  provider_cmd("{\"cmd\":\"rotate_token\",\"token\":\"rotated-token-c\"}");
  write_grant(grant, "rotated-token-c", vpc);
  provider_cmd("{\"cmd\":\"end_session\"}");
  wait_state(client, DATUM_CONNECT_STATE_UP);
  char *admitted = provider_cmd("{\"cmd\":\"admitted\"}");
  if (!strstr(admitted, "[\"h3\",\"h3\",\"h3\"]")) fail("admitted %s", admitted);

  /* A network change ends the tunnel, and the client reconnects at once. */
  check(datum_connect_client_network_changed(client), "network_changed");
  ev = wait_event(client, DATUM_CONNECT_STATE_DOWN);
  check(datum_connect_event_error(ev, &why, NULL), "event_error");
  expect(why, DATUM_CONNECT_ERR_NETWORK_CHANGED, "the reason for going down");
  datum_connect_event_free(ev);
  wait_state(client, DATUM_CONNECT_STATE_UP);

  /* The second callback saw those; cleared, it sees nothing more. */
  for (int i = 0; i < 500 && atomic_load(&events_b) < 2; i++) sleep_ms(10);
  if (atomic_load(&events_b) < 2) fail("event callback b saw %d events", atomic_load(&events_b));
  check(datum_connect_client_set_event_callback(client, NULL, NULL), "clear the event callback");
  int b_seen = atomic_load(&events_b);

  /* Revocation: a token the file doesn't have. */
  provider_cmd("{\"cmd\":\"rotate_token\",\"token\":\"someone-else\"}");
  provider_cmd("{\"cmd\":\"end_session\"}");
  wait_state(client, DATUM_CONNECT_STATE_REVOKED);
  datum_connect_status result;
  check(datum_connect_client_wait(client, 5000, &result), "wait");
  if (result != DATUM_CONNECT_ERR_REVOKED) fail("result %s", datum_connect_status_name(result));
  char revoked[256] = "";
  check(datum_connect_last_error_message(revoked, sizeof revoked, NULL), "last_error_message");
  if (!*revoked) fail("no message for the terminal error");
  datum_connect_state state;
  check(datum_connect_client_state(client, &state), "state");
  if (state != DATUM_CONNECT_STATE_REVOKED) fail("state %u", (unsigned)state);
  /* The run is over: a reader is told so instead of waiting forever. */
  for (;;) {
    datum_connect_status s = datum_connect_client_next_event(client, -1, &ev);
    if (s == DATUM_CONNECT_ERR_STOPPED) break;
    check(s, "next_event after the end");
    datum_connect_event_free(ev);
  }
  if (atomic_load(&events_a) != a_seen) fail("the replaced event callback was called again");
  if (atomic_load(&events_b) != b_seen) fail("the cleared event callback was called again");

  check(datum_connect_client_free(client), "client_free");
  datum_connect_device_free(dev);
  /* Cleared: when the call returns, the log callback is done for good. */
  check(datum_connect_set_log_callback(DATUM_CONNECT_LOG_OFF, NULL, NULL), "clear the log callback");
  int logs_seen = atomic_load(&logs);
  datum_connect_config *quiet;
  expect(datum_connect_config_new(NULL), DATUM_CONNECT_ERR_NULL, "config_new(NULL)");
  check(datum_connect_config_new(&quiet), "config_new");
  datum_connect_config_free(quiet);
  if (logs_seen < 10) fail("only %d log records", logs_seen);
  if (atomic_load(&logs) != logs_seen) fail("the cleared log callback was called again");
  if (atomic_load(&leaked) != 0) fail("a credential reached the logs");

  fclose(prov_in);
  waitpid(prov_pid, NULL, 0);
  unlink(grant);
  printf("smoke.c: ok\n");
  return 0;
}
