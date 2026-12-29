#!/usr/bin/env python3
"""Ask the running Smart DNS of an installed Mac client over UDP and TCP.

Only its own probe name is asked, which it answers by itself, so nothing here
needs the network, a server or a real name.
Usage: test-macos-dns-wire.py PORT
"""
import socket
import struct
import sys

HOST = "127.0.0.1"
PROBE = "bez-smart-dns.invalid"
ANSWER = socket.inet_aton(HOST)
RD, AD, CD, Z = 0x0100, 0x0020, 0x0010, 0x0040
QNAME = b"".join(bytes([len(part)]) + part.encode("ascii") for part in PROBE.split(".")) + b"\0"
QUESTION = QNAME + struct.pack("!HH", 1, 1)


def query(identifier, flags, edns):
    # Empty OPT pseudo-record, not a real upstream or DNSSEC dependency.
    opt = b"\0" + struct.pack("!HHIH", 41, 1232, 0, 0) if edns else b""
    return struct.pack("!6H", identifier, flags, 1, 0, 0, int(edns)) + QUESTION + opt


def skip_name(packet, offset):
    while offset < len(packet):
        size = packet[offset]
        offset += 1
        if size == 0:
            return offset
        if size & 0xC0 == 0xC0:
            if offset >= len(packet):
                raise ValueError("truncated DNS name pointer")
            return offset + 1
        if size > 63 or offset + size > len(packet):
            raise ValueError("invalid DNS label")
        offset += size
    raise ValueError("truncated DNS name")


def verdict(packet, identifier):
    if len(packet) < 12:
        raise ValueError("short DNS reply")
    reply_id, flags, qd, an, _, _ = struct.unpack_from("!6H", packet)
    if reply_id != identifier or not flags & 0x8000:
        raise ValueError("not the response to this synthetic query")
    if flags & Z:
        raise ValueError("response echoed the reserved DNS header bit")
    if flags & 0xF:
        return False
    if qd != 1 or packet[12:12 + len(QUESTION)] != QUESTION:
        raise ValueError("DNS response question changed")
    offset = 12 + len(QUESTION)
    for _ in range(an):
        end = skip_name(packet, offset)
        typ, cls, _, length = struct.unpack_from("!HHIH", packet, end)
        offset = end + 10 + length
        if offset > len(packet):
            raise ValueError("truncated DNS answer")
        if typ == 1 and cls == 1 and length == 4 and packet[end + 10:offset] == ANSWER:
            return True
    raise ValueError("successful response omitted the predefined probe answer")


def read_exact(sock, size):
    result = bytearray()
    while len(result) < size:
        data = sock.recv(size - len(result))
        if not data:
            raise EOFError("DNS TCP closed before complete response")
        result.extend(data)
    return bytes(result)


def exchange(port, protocol, request, timeout):
    if protocol == "udp":
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
            sock.settimeout(timeout)
            sock.connect((HOST, port))
            sock.send(request)
            return sock.recv(65535)
    with socket.create_connection((HOST, port), timeout) as sock:
        sock.settimeout(timeout)
        sock.sendall(struct.pack("!H", len(request)) + request)
        size, = struct.unpack("!H", read_exact(sock, 2))
        return read_exact(sock, size)


def check(port):
    identifier = 10
    for protocol in ("udp", "tcp"):
        for edns in (True, False):
            for flags in (RD, RD | AD, RD | CD, RD | AD | CD):
                identifier += 1
                if not verdict(exchange(port, protocol, query(identifier, flags, edns), 5), identifier):
                    raise AssertionError(f"{protocol} flags={flags:04x} edns={edns}: DNS error")
                print(f"PASS {protocol} flags={flags:04x} edns={edns}", flush=True)
        # The reserved Z flag is neither AD nor CD. Smart DNS may refuse such a
        # question or answer it, but it has to answer the next one.
        identifier += 1
        try:
            verdict(exchange(port, protocol, query(identifier, RD | Z, False), 1), identifier)
        except (OSError, EOFError):
            pass
        identifier += 1
        if not verdict(exchange(port, protocol, query(identifier, RD | AD, False), 5), identifier):
            raise AssertionError(f"{protocol}: no answer after a malformed question")
        print(f"PASS {protocol} answers after a reserved flag", flush=True)


if __name__ == "__main__":
    if len(sys.argv) != 2:
        raise SystemExit("usage: test-macos-dns-wire.py PORT")
    check(int(sys.argv[1]))
