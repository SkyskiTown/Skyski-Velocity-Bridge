#!/usr/bin/env python3
"""Headless native 26.4 test client for an isolated, loopback-only offline-mode Velocity.
Uses a random test identity. Verifies LOGIN, CONFIGURATION and actual PLAY JoinGame.
No account credentials, external hosts, mods, or player actions.
"""
import argparse
import hashlib
import socket
import time
import uuid
import zlib
from smoke_local import vi, string, frame, read_exact, read_vi, take_vi, open_login

# Packet IDs verified against PaperMC Velocity v4.4.2 StateRegistry, protocol 778.
MAX_PACKET = 8 * 1024 * 1024

class Wire:
    def __init__(self, sock):
        self.sock = sock
        self.threshold = None
    def read(self):
        n = read_vi(self.sock)
        if not 0 < n <= MAX_PACKET:
            raise ValueError("invalid frame size")
        data = read_exact(self.sock, n)
        if self.threshold is not None:
            size, pos = take_vi(data)
            if size == 0:
                data = data[pos:]
            elif not 0 < size <= MAX_PACKET:
                raise ValueError("invalid compressed size")
            else:
                d = zlib.decompressobj()
                data = d.decompress(data[pos:], size + 1)
                if len(data) != size or not d.eof or d.unused_data or d.unconsumed_tail:
                    raise ValueError("invalid compressed frame")
        ident, pos = take_vi(data)
        return ident, data[pos:]
    def send(self, ident, data=b""):
        packet = vi(ident) + data
        if self.threshold is not None:
            packet = vi(len(packet)) + zlib.compress(packet) if len(packet) >= self.threshold else b"\x00" + packet
        self.sock.sendall(frame(packet))

def offline_uuid(name):
    return uuid.UUID(bytes=hashlib.md5(("OfflinePlayer:" + name).encode()).digest(), version=3)

def test(port, name, seconds):
    expected = offline_uuid(name)
    print(f"Test identity: {name} {expected}", flush=True)
    sock = open_login(port, name, expected, "localhost")
    with sock:
        sock.settimeout(15)
        w = Wire(sock)
        pending = None
        for _ in range(12):
            p, d = w.read()
            if p == 0:
                raise AssertionError("proxy disconnected during LOGIN")
            if p == 3:
                pending, _ = take_vi(d)
            elif p == 6:
                if len(d) != 1 or d[0] & 1:
                    raise AssertionError("encrypted/unexpected login options in offline isolated test")
                w.send(5)
                if d[0] & 2:
                    if pending is None: raise AssertionError("no compression threshold")
                    w.threshold = pending
            elif p == 2:
                if d[:16] != expected.bytes:
                    raise AssertionError("proxy LOGIN UUID mismatch")
                length, pos = take_vi(d, 16)
                if d[pos:pos+length].decode() != name:
                    raise AssertionError("proxy LOGIN name mismatch")
                w.send(3)
                # In 26.4, login success may itself request compression after ACK.
                if d[-1] & 1:
                    raise AssertionError("unexpected encryption option")
                if d[-1] & 2:
                    if pending is None: raise AssertionError("no compression threshold")
                    w.threshold = pending
                print("PASS actual Velocity LOGIN UUID/name", flush=True)
                break
            else:
                raise AssertionError(f"Unexpected LOGIN packet {p}")
        else:
            raise AssertionError("no LOGIN success")

        # ClientInformation (locale, view distance, chat, colors, skin parts,
        # main hand, text filtering, server list, particle option).
        w.send(0, string("en_us") + b"\x04\x00\x01\x7f\x01\x00\x01\x00")
        for _ in range(256):
            p, data = w.read()
            if p == 2:
                raise AssertionError("proxy/backend disconnected during CONFIGURATION")
            if p == 3:
                w.send(3)
                print("PASS CONFIGURATION finished", flush=True)
                break
            if p == 4 or p == 5: w.send(p, data)
            elif p == 15: w.send(7, b"\x00")  # accept no known packs; server supplies registry data
            elif p in (9, 20):
                raise AssertionError("unexpected resource pack or code-of-conduct in disposable backend")
            elif p == 0:
                w.send(1, data + b"\x00")
        else:
            raise AssertionError("no CONFIGURATION completion")

        seen_join = False
        end=time.monotonic()+seconds
        sock.settimeout(3)
        while time.monotonic() < end:
            try:
                p,data = w.read()
            except socket.timeout:
                if seen_join: continue
                raise
            if p == 0x21:
                raise AssertionError("disconnected during PLAY")
            if p == 0x33:
                seen_join = True
                print("PASS actual backend PLAY JoinGame received via Velocity", flush=True)
                # Test is focused on actual login and world entry; no packet gameplay actions.
                break
            if p == 0x2e: w.send(0x1c,data)
        if not seen_join:
            raise AssertionError("no actual backend JoinGame")
    return str(expected)

if __name__ == "__main__":
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--port",type=int,required=True)
    p.add_argument("--name", default="Bridge"+uuid.uuid4().hex[:8])
    p.add_argument("--isolated-test",action="store_true",required=True)
    a=p.parse_args()
    test(a.port,a.name,25)
