// Copyright 2026 Datum Cloud, Inc.
// SPDX-License-Identifier: Apache-2.0
//
// Smoke test of the C library from Node.js, through koffi. Checks that a
// stop or a free right after start ends the run, then starts the test
// provider, connects with a grant file, sends a packet and receives the
// echo, rotates the token, then revokes it.
//
// koffi runs callbacks from library threads on the main thread, so the main
// thread never waits in the library: it polls with zero timeouts, and makes
// the calls that wait (datum_connect_client_free, datum_connect_set_log_callback) asynchronously,
// on a koffi worker thread. A synchronous datum_connect_client_free would deadlock
// with a library thread that is delivering a log record or a packet.
//
// A call that hangs fails the test: a watchdog timer ends the process.
//
// Usage: node smoke.mjs <libdatum_connect.so> <testprovider>

import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import koffi from 'koffi';

const DATUM_CONNECT_OK = 0, DATUM_CONNECT_ERR_REVOKED = 3, DATUM_CONNECT_ERR_TIMEOUT = 103, DATUM_CONNECT_ERR_NOT_RUNNING = 106, DATUM_CONNECT_ERR_STOPPED = 108;
const DATUM_CONNECT_TRANSPORT_H3 = 1;
const DATUM_CONNECT_STATE_UP = 2, DATUM_CONNECT_STATE_REVOKED = 4;

const lib = koffi.load(process.argv[2]);
for (const t of ['datum_connect_config', 'datum_connect_credential_source', 'datum_connect_device', 'datum_connect_client', 'datum_connect_event', 'datum_connect_network']) {
  koffi.opaque(t);
}
const PacketFn = koffi.proto('void datum_connect_packet_fn(void *ud, const void *packet, size_t len)');
const LogFn = koffi.proto(
  'void datum_connect_log_fn(void *ud, uint32_t level, const void *target, size_t tlen, const void *msg, size_t mlen)');

// datum_connect_stats. The caller sets `size` before datum_connect_client_stats.
const Stats = koffi.struct('datum_connect_stats', {
  size: 'size_t',
  packets_out: 'uint64_t',
  bytes_out: 'uint64_t',
  packets_in: 'uint64_t',
  bytes_in: 'uint64_t',
  reconnects: 'uint64_t',
  dropped: 'uint64_t',
  transport: 'uint32_t',
  fallback: 'bool',
});

const fns = {};
for (const sig of [
  'int32_t datum_connect_last_error_message(uint8_t *buf, size_t len, size_t *needed)',
  'const char *datum_connect_contract_version()',
  'const char *datum_connect_status_name(int32_t status)',
  'int32_t datum_connect_set_log_callback(uint32_t level, datum_connect_log_fn *cb, void *ud)',
  'int32_t datum_connect_config_new(_Out_ datum_connect_config **out)',
  'int32_t datum_connect_config_set_authority(datum_connect_config *c, const char *s, size_t len)',
  'int32_t datum_connect_config_set_vpc(datum_connect_config *c, const char *s, size_t len)',
  'int32_t datum_connect_config_set_endpoint(datum_connect_config *c, const char *s, size_t len)',
  'int32_t datum_connect_config_set_root_ca_pem(datum_connect_config *c, const char *s, size_t len)',
  'int32_t datum_connect_config_set_backoff_ms(datum_connect_config *c, uint64_t initial, uint64_t max)',
  'void datum_connect_config_free(datum_connect_config *c)',
  'int32_t datum_connect_credential_grant_file(const char *path, size_t len, _Out_ datum_connect_credential_source **out)',
  'void datum_connect_credential_source_free(datum_connect_credential_source *s)',
  'int32_t datum_connect_client_new(datum_connect_config *c, datum_connect_credential_source *s, _Out_ datum_connect_client **out)',
  'int32_t datum_connect_device_packets_new(datum_connect_packet_fn *cb, void *ud, size_t queue, _Out_ datum_connect_device **out)',
  'int32_t datum_connect_device_packets_send(datum_connect_device *d, const uint8_t *packet, size_t len)',
  'void datum_connect_device_free(datum_connect_device *d)',
  'int32_t datum_connect_client_start(datum_connect_client *c, datum_connect_device *d)',
  'int32_t datum_connect_client_stop(datum_connect_client *c)',
  'int32_t datum_connect_client_stats(datum_connect_client *c, _Inout_ datum_connect_stats *stats)',
  'int32_t datum_connect_credential_static(const char *token, size_t len, _Out_ datum_connect_credential_source **out)',
  'int32_t datum_connect_client_next_event(datum_connect_client *c, int64_t timeout, _Out_ datum_connect_event **out)',
  'int32_t datum_connect_event_state(datum_connect_event *e, _Out_ uint32_t *state)',
  'void datum_connect_event_free(datum_connect_event *e)',
  'int32_t datum_connect_client_network(datum_connect_client *c, _Out_ datum_connect_network **out)',
  'int32_t datum_connect_network_address(datum_connect_network *n, uint8_t *out)',
  'int32_t datum_connect_network_route(datum_connect_network *n, size_t i, uint8_t *out)',
  'void datum_connect_network_free(datum_connect_network *n)',
  'int32_t datum_connect_client_wait(datum_connect_client *c, int64_t timeout, _Out_ int32_t *result)',
  'int32_t datum_connect_client_free(datum_connect_client *c)',
]) {
  const f = lib.func(sig);
  fns[sig.match(/(datum_connect_\w+)\(/)[1]] = f;
}
const dc = fns;

function fail(msg) {
  console.error(`smoke.mjs: FAIL: ${msg}`);
  process.exit(1);
}

function check(status, what) {
  if (status === DATUM_CONNECT_OK) return;
  const buf = Buffer.alloc(512);
  dc.datum_connect_last_error_message(buf, buf.length, null);
  fail(`${what}: ${dc.datum_connect_status_name(status)}: ${buf.toString('utf8', 0, buf.indexOf(0))}`);
}

function handle(f, ...args) {
  const out = [null];
  check(f(...args, out), f.name);
  return out[0];
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

// Calls `f` on a koffi worker thread, so the main thread stays free to run
// the callbacks the call may be waiting for.
const offMain = (f, ...args) => new Promise((resolve, reject) => {
  f.async(...args, (err, res) => (err ? reject(err) : resolve(res)));
});

const watchdog = setTimeout(() => fail('timed out: a call into the library hangs'), 180000);

// The test provider.
const provider = spawn(process.argv[3], [], { stdio: ['pipe', 'pipe', 'inherit'] });
const lines = createInterface({ input: provider.stdout })[Symbol.asyncIterator]();
const readLine = async () => JSON.parse((await lines.next()).value);
async function cmd(c) {
  provider.stdin.write(JSON.stringify(c) + '\n');
  const reply = await readLine();
  if (!reply.ok) fail(`provider: ${JSON.stringify(reply)}`);
  return reply;
}
const hello = await readLine();

if (dc.datum_connect_contract_version() !== '0.3') fail('contract version');

// Logs: count them, and look for credentials.
const secrets = [hello.token, 'rotated-token-node', 'Bearer '];
let logCount = 0, leaked = 0;
const onLog = koffi.register((_ud, _level, _target, _tlen, msg, mlen) => {
  const text = Buffer.from(koffi.decode(msg, koffi.array('uint8_t', Number(mlen)))).toString();
  logCount++;
  if (secrets.some((s) => text.includes(s))) leaked++;
}, koffi.pointer(LogFn));
check(dc.datum_connect_set_log_callback(4, onLog, null), 'set_log_callback');

const echoes = [];
const onPacket = koffi.register((_ud, packet, len) => {
  echoes.push(Buffer.from(koffi.decode(packet, koffi.array('uint8_t', Number(len)))));
}, koffi.pointer(PacketFn));

function newConfig(authority, vpc, endpoint, caPem) {
  const cfg = handle(dc.datum_connect_config_new);
  for (const [setter, value] of [
    [dc.datum_connect_config_set_authority, authority],
    [dc.datum_connect_config_set_vpc, vpc],
    [dc.datum_connect_config_set_endpoint, endpoint],
    [dc.datum_connect_config_set_root_ca_pem, caPem],
  ]) {
    if (value !== undefined) check(setter(cfg, value, Buffer.byteLength(value)), setter.name);
  }
  check(dc.datum_connect_config_set_backoff_ms(cfg, 50, 400), 'backoff');
  return cfg;
}

// Polls for the end of the run and returns its outcome.
async function waitEnd(client) {
  const result = [-1];
  for (let i = 0; i < 500; i++) {
    const s = dc.datum_connect_client_wait(client, 0, result);
    if (s !== DATUM_CONNECT_ERR_TIMEOUT) {
      check(s, 'wait');
      return result[0];
    }
    await sleep(20);
  }
  fail('the run did not end within 10s');
}

// Stop and free right after start, against an endpoint nobody answers. A
// stop right after start was once lost: the run went on.
{
  const cfg = newConfig('x.invalid', 'ns/vpc', '127.0.0.1:9');
  const cred = handle(dc.datum_connect_credential_static, 'tok', 3);
  const dev = handle(dc.datum_connect_device_packets_new, onPacket, null, 4);
  let c = handle(dc.datum_connect_client_new, cfg, cred);
  if (dc.datum_connect_client_wait(c, 0, [0]) !== DATUM_CONNECT_ERR_NOT_RUNNING) fail('wait before start');
  if (dc.datum_connect_client_next_event(c, 0, [null]) !== DATUM_CONNECT_ERR_STOPPED) fail('next_event before start');
  check(await offMain(dc.datum_connect_client_free, c), 'free an idle client');
  for (let i = 0; i < 20; i++) {
    c = handle(dc.datum_connect_client_new, cfg, cred);
    check(dc.datum_connect_client_start(c, dev), 'start');
    check(dc.datum_connect_client_stop(c), 'stop');
    const outcome = await waitEnd(c);
    if (outcome !== DATUM_CONNECT_OK) fail(`a stopped run ended with ${dc.datum_connect_status_name(outcome)}`);
    // The same client runs again, and a free right after start returns.
    check(dc.datum_connect_client_start(c, dev), 'start again');
    check(await offMain(dc.datum_connect_client_free, c), 'free right after start');
  }
  dc.datum_connect_config_free(cfg);
  dc.datum_connect_credential_source_free(cred);
  dc.datum_connect_device_free(dev);
}

const dir = mkdtempSync(join(tmpdir(), 'dc-smoke-'));
const grant = join(dir, 'grant.json');
const writeGrant = (token) => writeFileSync(grant, JSON.stringify({ credential: token, vpc: hello.vpc }));
writeGrant(hello.token);

const cfg = newConfig(hello.authority, hello.vpc, `127.0.0.1:${hello.port}`, hello.ca_pem);
const cred = handle(dc.datum_connect_credential_grant_file, grant, Buffer.byteLength(grant));
const client = handle(dc.datum_connect_client_new, cfg, cred);
dc.datum_connect_config_free(cfg);
dc.datum_connect_credential_source_free(cred);

const dev = handle(dc.datum_connect_device_packets_new, onPacket, null, 64);
check(dc.datum_connect_client_start(client, dev), 'start');

async function waitState(want) {
  const deadline = Date.now() + 20000;
  while (Date.now() < deadline) {
    const out = [null];
    const s = dc.datum_connect_client_next_event(client, 0, out);
    if (s === DATUM_CONNECT_ERR_TIMEOUT) {
      await sleep(20);
      continue;
    }
    check(s, 'next_event');
    const st = [0];
    check(dc.datum_connect_event_state(out[0], st), 'event_state');
    dc.datum_connect_event_free(out[0]);
    if (st[0] === want) return;
  }
  fail(`no state ${want} within 20s`);
}

await waitState(DATUM_CONNECT_STATE_UP);

const net = handle(dc.datum_connect_client_network, client);
const addr = Buffer.alloc(16);
check(dc.datum_connect_network_address(net, addr), 'address');
const route = Buffer.alloc(17);
check(dc.datum_connect_network_route(net, 0, route), 'route');
dc.datum_connect_network_free(net);

const pkt = Buffer.alloc(100);
pkt[0] = 0x60; pkt[5] = 60; pkt[6] = 17; pkt[7] = 64;
addr.copy(pkt, 8);
route.copy(pkt, 24, 0, 16);
pkt[39] = 9;
check(dc.datum_connect_device_packets_send(dev, pkt, pkt.length), 'packets_send');
for (let i = 0; i < 500 && echoes.length === 0; i++) await sleep(20);
if (echoes.length !== 1 || !echoes[0].subarray(8, 24).equals(pkt.subarray(24, 40))) fail('no echo');
const stats = { size: koffi.sizeof(Stats) };
check(dc.datum_connect_client_stats(client, stats), 'stats');
if (Number(stats.packets_out) !== 1 || Number(stats.packets_in) !== 1 ||
    stats.transport !== DATUM_CONNECT_TRANSPORT_H3 || stats.fallback) {
  fail(`stats ${JSON.stringify(stats, (_k, v) => (typeof v === 'bigint' ? Number(v) : v))}`);
}

// Rotation: the file changes, the provider ends the session, the client
// refetches and comes back up.
await cmd({ cmd: 'rotate_token', token: 'rotated-token-node' });
writeGrant('rotated-token-node');
await cmd({ cmd: 'end_session' });
await waitState(DATUM_CONNECT_STATE_UP);
const admitted = (await cmd({ cmd: 'admitted' })).admitted;
if (JSON.stringify(admitted) !== '["h3","h3"]') fail(`admitted ${admitted}`);

// Revocation.
await cmd({ cmd: 'rotate_token', token: 'someone-else' });
await cmd({ cmd: 'end_session' });
await waitState(DATUM_CONNECT_STATE_REVOKED);
const result = await waitEnd(client);
if (result !== DATUM_CONNECT_ERR_REVOKED) fail(`result ${dc.datum_connect_status_name(result)}`);

// Both calls wait for callbacks in progress, which need this thread: they
// run on a worker thread. Once the first returns, the log callback is not
// called again.
check(await offMain(dc.datum_connect_set_log_callback, 0, null, null), 'log off');
const logsSeen = logCount;
check(await offMain(dc.datum_connect_client_free, client), 'client_free');
dc.datum_connect_device_free(dev);
if (logCount < 10) fail(`only ${logCount} log records`);
if (logCount !== logsSeen) fail('the cleared log callback was called again');
if (leaked !== 0) fail('a credential reached the logs');

clearTimeout(watchdog);
provider.stdin.end();
rmSync(dir, { recursive: true });
console.log('smoke.mjs: ok');
process.exit(0);
