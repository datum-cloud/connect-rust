# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
"""Smoke test of the C library from Python, through ctypes.

Checks that a stop or a free right after start ends the run and that the
end of a run wakes a reader waiting forever. Then starts the test provider,
connects with a credential callback that answers later from another thread,
sends a packet and receives the echo, rotates the token, then revokes it.

A call that hangs fails the test: a watchdog ends the process.

Usage: python3 smoke.py <libdatum_connect.so> <testprovider>
"""

import ctypes as C
import faulthandler
import json
import subprocess
import sys
import threading
import time

# A call into the library that never returns must fail the test.
faulthandler.dump_traceback_later(180, exit=True)

lib = C.CDLL(sys.argv[1])
provider = subprocess.Popen(
    [sys.argv[2]], stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True
)
hello = json.loads(provider.stdout.readline())

DATUM_CONNECT_OK, DATUM_CONNECT_ERR_REVOKED, DATUM_CONNECT_ERR_BUFFER_TOO_SMALL, DATUM_CONNECT_ERR_TIMEOUT = 0, 3, 102, 103
DATUM_CONNECT_ERR_NOT_RUNNING, DATUM_CONNECT_ERR_STOPPED = 106, 108
DATUM_CONNECT_TRANSPORT_H3 = 1
DATUM_CONNECT_STATE_UP, DATUM_CONNECT_STATE_REVOKED = 2, 4

status = C.c_int32
p = C.c_void_p
CRED_FN = C.CFUNCTYPE(None, p, p)
PACKET_FN = C.CFUNCTYPE(None, p, C.POINTER(C.c_uint8), C.c_size_t)
EVENT_FN = C.CFUNCTYPE(None, p, p)
# The strings are not NUL-terminated: pointers with lengths, never c_char_p.
LOG_FN = C.CFUNCTYPE(
    None, p, C.c_uint32, C.POINTER(C.c_char), C.c_size_t, C.POINTER(C.c_char), C.c_size_t
)


class Stats(C.Structure):
    """datum_connect_stats. The caller sets `size` before datum_connect_client_stats."""

    _fields_ = [
        ("size", C.c_size_t),
        ("packets_out", C.c_uint64),
        ("bytes_out", C.c_uint64),
        ("packets_in", C.c_uint64),
        ("bytes_in", C.c_uint64),
        ("reconnects", C.c_uint64),
        ("dropped", C.c_uint64),
        ("transport", C.c_uint32),
        ("fallback", C.c_bool),
    ]


for name, args in {
    "datum_connect_last_error_message": [C.c_char_p, C.c_size_t, C.POINTER(C.c_size_t)],
    "datum_connect_config_new": [C.POINTER(p)],
    "datum_connect_config_set_authority": [p, C.c_char_p, C.c_size_t],
    "datum_connect_config_set_vpc": [p, C.c_char_p, C.c_size_t],
    "datum_connect_config_set_endpoint": [p, C.c_char_p, C.c_size_t],
    "datum_connect_config_set_root_ca_pem": [p, C.c_char_p, C.c_size_t],
    "datum_connect_config_set_backoff_ms": [p, C.c_uint64, C.c_uint64],
    "datum_connect_credential_callback": [CRED_FN, p, C.POINTER(p)],
    "datum_connect_credential_request_reply": [p, C.c_char_p, C.c_size_t],
    "datum_connect_client_new": [p, p, C.POINTER(p)],
    "datum_connect_device_packets_new": [PACKET_FN, p, C.c_size_t, C.POINTER(p)],
    "datum_connect_device_packets_send": [p, C.c_char_p, C.c_size_t],
    "datum_connect_client_start": [p, p],
    "datum_connect_client_stop": [p],
    "datum_connect_client_next_event": [p, C.c_int64, C.POINTER(p)],
    "datum_connect_client_stats": [p, C.POINTER(Stats)],
    "datum_connect_credential_static": [C.c_char_p, C.c_size_t, C.POINTER(p)],
    "datum_connect_client_set_event_callback": [p, EVENT_FN, p],
    "datum_connect_event_state": [p, C.POINTER(C.c_uint32)],
    "datum_connect_client_network": [p, C.POINTER(p)],
    "datum_connect_network_address": [p, C.POINTER(C.c_uint8 * 16)],
    "datum_connect_network_route": [p, C.c_size_t, C.c_void_p],
    "datum_connect_client_wait": [p, C.c_int64, C.POINTER(status)],
    "datum_connect_client_free": [p],
    "datum_connect_set_log_callback": [C.c_uint32, LOG_FN, p],
}.items():
    f = getattr(lib, name)
    f.argtypes = args
    f.restype = status
for name in [
    "datum_connect_config_free",
    "datum_connect_credential_source_free",
    "datum_connect_device_free",
    "datum_connect_network_free",
    "datum_connect_event_free",
]:
    getattr(lib, name).argtypes = [p]
    getattr(lib, name).restype = None
lib.datum_connect_contract_version.restype = C.c_char_p
lib.datum_connect_event_state_name.argtypes = [p]
lib.datum_connect_event_state_name.restype = C.c_char_p


def check(s, what):
    if s != DATUM_CONNECT_OK:
        buf = C.create_string_buffer(512)
        lib.datum_connect_last_error_message(buf, 512, None)
        sys.exit(f"smoke.py: FAIL: {what}: status {s}: {buf.value.decode()}")


def cmd(c):
    provider.stdin.write(json.dumps(c) + "\n")
    provider.stdin.flush()
    reply = json.loads(provider.stdout.readline())
    assert reply["ok"], reply
    return reply


assert lib.datum_connect_contract_version() == b"0.1"

# Logs: count them, and look for credentials.
secrets = [hello["token"], "rotated-token-py", "Bearer "]
log_state = {"n": 0, "leaked": 0}


@LOG_FN
def on_log(_ud, _level, target, tlen, msg, mlen):
    text = C.string_at(msg, mlen).decode(errors="replace")
    assert C.string_at(target, tlen).decode().isprintable()
    log_state["n"] += 1
    if any(s in text for s in secrets):
        log_state["leaked"] += 1


check(lib.datum_connect_set_log_callback(5, on_log, None), "set_log_callback")

# The credential callback answers from another thread, a little later.
current_token = {"t": hello["token"]}
fetches = []


@CRED_FN
def on_credential(_ud, request):
    fetches.append(time.monotonic())
    token = current_token["t"].encode()

    def answer():
        time.sleep(0.05)
        lib.datum_connect_credential_request_reply(request, token, len(token))

    threading.Thread(target=answer).start()


echoes = []


@PACKET_FN
def on_packet(_ud, packet, n):
    echoes.append(bytes(packet[:n]))


states = []
cond = threading.Condition()


@EVENT_FN
def on_event(_ud, event):
    st = C.c_uint32()
    lib.datum_connect_event_state(event, C.byref(st))
    with cond:
        states.append(st.value)
        cond.notify_all()


def wait_state(want, seen=0):
    with cond:
        ok = cond.wait_for(lambda: want in states[seen:], timeout=20)
    assert ok, f"no state {want}, saw {states}"
    return len(states)



def new_config(authority, vpc, endpoint, ca_pem=None):
    cfg = p()
    check(lib.datum_connect_config_new(C.byref(cfg)), "config_new")
    for setter, value in [
        (lib.datum_connect_config_set_authority, authority),
        (lib.datum_connect_config_set_vpc, vpc),
        (lib.datum_connect_config_set_endpoint, endpoint),
        (lib.datum_connect_config_set_root_ca_pem, ca_pem),
    ]:
        if value is not None:
            b = value.encode()
            check(setter(cfg, b, len(b)), setter.__name__)
    check(lib.datum_connect_config_set_backoff_ms(cfg, 50, 400), "backoff")
    return cfg


def lifecycle():
    """Stop and free right after start, against an endpoint nobody answers."""
    cfg = new_config("x.invalid", "ns/vpc", "127.0.0.1:9")
    cred = p()
    check(lib.datum_connect_credential_static(b"tok", 3, C.byref(cred)), "static")
    dev = p()
    check(lib.datum_connect_device_packets_new(on_packet, None, 4, C.byref(dev)), "packets_new")
    result = status(-1)

    def new_client():
        c = p()
        check(lib.datum_connect_client_new(cfg, cred, C.byref(c)), "client_new")
        return c

    c = new_client()
    assert lib.datum_connect_client_wait(c, 0, C.byref(result)) == DATUM_CONNECT_ERR_NOT_RUNNING
    ev = p()
    assert lib.datum_connect_client_next_event(c, -1, C.byref(ev)) == DATUM_CONNECT_ERR_STOPPED
    # A message that doesn't fit is cut short, terminated, and sized.
    small = C.create_string_buffer(b"xxxx", 4)
    needed = C.c_size_t()
    s = lib.datum_connect_last_error_message(small, 4, C.byref(needed))
    assert s == DATUM_CONNECT_ERR_BUFFER_TOO_SMALL and len(small.value) == 3 and needed.value > 4
    check(lib.datum_connect_client_free(c), "free an idle client")

    # A stop right after start was once lost: the run went on.
    for _ in range(100):
        c = new_client()
        check(lib.datum_connect_client_start(c, dev), "start")
        check(lib.datum_connect_client_stop(c), "stop")
        check(lib.datum_connect_client_wait(c, 10000, C.byref(result)), "wait: the stop was lost")
        assert result.value == DATUM_CONNECT_OK, result.value
        check(lib.datum_connect_client_free(c), "free")
    for _ in range(100):
        c = new_client()
        check(lib.datum_connect_client_start(c, dev), "start")
        check(lib.datum_connect_client_free(c), "free right after start")

    # A reader waiting forever is woken by the end of the run, and the
    # client's other functions don't wait for it meanwhile.
    c = new_client()
    got = []

    def read():
        while True:
            ev = p()
            s = lib.datum_connect_client_next_event(c, -1, C.byref(ev))
            if s != DATUM_CONNECT_OK:
                got.append(s)
                return
            lib.datum_connect_event_free(ev)

    check(lib.datum_connect_client_start(c, dev), "start")
    reader = threading.Thread(target=read)
    reader.start()
    time.sleep(0.2)
    began = time.monotonic()
    assert lib.datum_connect_client_next_event(c, 0, C.byref(ev)) == DATUM_CONNECT_ERR_TIMEOUT
    assert lib.datum_connect_client_wait(c, 0, C.byref(result)) == DATUM_CONNECT_ERR_TIMEOUT
    assert time.monotonic() - began < 5
    check(lib.datum_connect_client_stop(c), "stop")
    reader.join(timeout=20)
    assert not reader.is_alive(), "the reader was not woken"
    assert got == [DATUM_CONNECT_ERR_STOPPED], got
    check(lib.datum_connect_client_wait(c, 10000, C.byref(result)), "wait")
    assert result.value == DATUM_CONNECT_OK
    # The same client runs again.
    check(lib.datum_connect_client_start(c, dev), "start again")
    check(lib.datum_connect_client_free(c), "free")

    lib.datum_connect_config_free(cfg)
    lib.datum_connect_credential_source_free(cred)
    lib.datum_connect_device_free(dev)


lifecycle()

cfg = new_config(
    hello["authority"], hello["vpc"], f"127.0.0.1:{hello['port']}", hello["ca_pem"]
)

cred = p()
check(lib.datum_connect_credential_callback(on_credential, None, C.byref(cred)), "credential_callback")
client = p()
check(lib.datum_connect_client_new(cfg, cred, C.byref(client)), "client_new")
lib.datum_connect_config_free(cfg)
lib.datum_connect_credential_source_free(cred)

dev = p()
check(lib.datum_connect_device_packets_new(on_packet, None, 64, C.byref(dev)), "packets_new")
check(lib.datum_connect_client_set_event_callback(client, on_event, None), "event_callback")
check(lib.datum_connect_client_start(client, dev), "start")
seen = wait_state(DATUM_CONNECT_STATE_UP)

net = p()
check(lib.datum_connect_client_network(client, C.byref(net)), "network")
addr = (C.c_uint8 * 16)()
check(lib.datum_connect_network_address(net, C.byref(addr)), "address")
route = (C.c_uint8 * 17)()
check(lib.datum_connect_network_route(net, 0, C.byref(route)), "route")
lib.datum_connect_network_free(net)

pkt = bytearray(100)
pkt[0], pkt[5], pkt[6], pkt[7] = 0x60, 60, 17, 64
pkt[8:24] = bytes(addr)
pkt[24:40] = bytes(route[:16])
pkt[39] = 9
check(lib.datum_connect_device_packets_send(dev, bytes(pkt), len(pkt)), "packets_send")
deadline = time.monotonic() + 10
while not echoes and time.monotonic() < deadline:
    time.sleep(0.02)
assert echoes and echoes[0][8:24] == bytes(pkt[24:40]), "no echo"
stats = Stats(size=C.sizeof(Stats))
check(lib.datum_connect_client_stats(client, C.byref(stats)), "stats")
assert stats.size == C.sizeof(Stats)
assert (stats.packets_out, stats.packets_in) == (1, 1), (stats.packets_out, stats.packets_in)
assert stats.transport == DATUM_CONNECT_TRANSPORT_H3 and not stats.fallback

# Rotation: the next fetch returns the new token.
cmd({"cmd": "rotate_token", "token": "rotated-token-py"})
current_token["t"] = "rotated-token-py"
before = len(fetches)
cmd({"cmd": "end_session"})
seen = wait_state(DATUM_CONNECT_STATE_UP, seen)
assert len(fetches) > before
assert cmd({"cmd": "admitted"})["admitted"] == ["h3", "h3"]

# Revocation.
cmd({"cmd": "rotate_token", "token": "someone-else"})
cmd({"cmd": "end_session"})
wait_state(DATUM_CONNECT_STATE_REVOKED, seen)
result = status()
check(lib.datum_connect_client_wait(client, 5000, C.byref(result)), "wait")
assert result.value == DATUM_CONNECT_ERR_REVOKED, result.value

# Cleared: once the call returns, the callback is not called again.
check(lib.datum_connect_client_set_event_callback(client, EVENT_FN(), None), "clear the event callback")
events_seen = len(states)
check(lib.datum_connect_client_free(client), "client_free")
lib.datum_connect_device_free(dev)
check(lib.datum_connect_set_log_callback(0, LOG_FN(), None), "clear the log callback")
logs_seen = log_state["n"]
lib.datum_connect_config_free(new_config("x.invalid", "ns/vpc", "127.0.0.1:9"))
assert log_state["n"] == logs_seen, "the cleared log callback was called again"
assert len(states) == events_seen, "the cleared event callback was called again"
assert log_state["n"] >= 10, log_state
assert log_state["leaked"] == 0, "a credential reached the logs"
provider.stdin.close()
provider.wait(timeout=10)
faulthandler.cancel_dump_traceback_later()
print("smoke.py: ok")
