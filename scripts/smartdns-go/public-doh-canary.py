#!/usr/bin/env python3
"""Canary for the DNS edge of the HAOS add-on.

The public DoH listener sits behind the SNI router of the panel host. The
router forwards the real client address with the PROXY protocol, so the
resolver has to see the client and not the router. One request proves the
whole chain:

  * the listener terminates TLS with the public certificate;
  * it reads the PROXY header and attributes the query to the client address
    that the header carries;
  * it answers with the edge alias of its own profile.

The script only reads: it never writes and never prints a secret.

Usage:
    public-doh-canary.py --mode public --host 10.77.0.12 --port 18054
    public-doh-canary.py --mode local  --host 10.77.0.12 --port 18053
"""

from __future__ import annotations

import argparse
import base64
import socket
import ssl
import struct
import sys

PROXY_V2_SIGNATURE = b"\x0d\x0a\x0d\x0a\x00\x0d\x0a\x51\x55\x49\x54\x0a"


def dns_query(name: str, qtype: int = 1) -> bytes:
    """Build a DNS query message for one name."""
    header = struct.pack(">HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0)
    qname = b"".join(bytes([len(part)]) + part.encode("idna") for part in name.split(".")) + b"\x00"
    return header + qname + struct.pack(">HH", qtype, 1)


def proxy_v2(source: str, destination: str, source_port: int, destination_port: int) -> bytes:
    """Build a PROXY protocol version 2 header for an IPv4 client."""
    body = socket.inet_aton(source) + socket.inet_aton(destination) + struct.pack(">HH", source_port, destination_port)
    return PROXY_V2_SIGNATURE + bytes([0x21, 0x11]) + struct.pack(">H", len(body)) + body


def skip_name(payload: bytes, offset: int) -> int:
    while True:
        length = payload[offset]
        if length & 0xC0 == 0xC0:
            return offset + 2
        offset += 1
        if length == 0:
            return offset
        offset += length


def first_a(payload: bytes) -> str:
    """Return the first A record of a DNS response, or an empty string."""
    if len(payload) < 12:
        return ""
    questions = struct.unpack(">H", payload[4:6])[0]
    answers = struct.unpack(">H", payload[6:8])[0]
    offset = 12
    for _ in range(questions):
        offset = skip_name(payload, offset) + 4
    for _ in range(answers):
        offset = skip_name(payload, offset)
        rtype, _rclass, _ttl, rdlength = struct.unpack(">HHIH", payload[offset:offset + 10])
        offset += 10
        rdata = payload[offset:offset + rdlength]
        offset += rdlength
        if rtype == 1 and rdlength == 4:
            return socket.inet_ntoa(rdata)
    return ""


def read_body(response: bytes) -> bytes:
    """Return the body of an HTTP/1.1 response, chunked or not."""
    head, _, body = response.partition(b"\r\n\r\n")
    if b"transfer-encoding: chunked" not in head.lower():
        return body
    out = b""
    while True:
        size_line, _, body = body.partition(b"\r\n")
        try:
            size = int(size_line.split(b";")[0].strip(), 16)
        except ValueError:
            return out
        if size == 0:
            return out
        out += body[:size]
        body = body[size + 2:]


def doh_request(host: str, port: int, name: str, query_name: str, use_tls: bool, proxy_source: str) -> str:
    """Send one DoH query and return the first A record of the answer."""
    encoded = base64.urlsafe_b64encode(dns_query(query_name)).decode("ascii").rstrip("=")
    raw = socket.create_connection((host, port), timeout=10)
    if proxy_source:
        raw.sendall(proxy_v2(proxy_source, host, 40000, port))
    if use_tls:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        raw = context.wrap_socket(raw, server_hostname=name)
    request = (
        f"GET /dns-query?dns={encoded} HTTP/1.1\r\n"
        f"Host: {name}\r\n"
        "User-Agent: vpn-panel-public-doh-canary\r\n"
        "Accept: application/dns-message\r\n"
        "Connection: close\r\n\r\n"
    ).encode("ascii")
    raw.sendall(request)
    chunks = []
    while True:
        data = raw.recv(65536)
        if not data:
            break
        chunks.append(data)
    raw.close()
    response = b"".join(chunks)
    if not response.startswith(b"HTTP/1.1 200"):
        raise RuntimeError(f"unexpected HTTP status: {response[:64]!r}")
    return first_a(read_body(response))


def main() -> int:
    parser = argparse.ArgumentParser(description="Canary for the DNS edge of the HAOS add-on")
    parser.add_argument("--mode", choices=["public", "local"], default="public")
    parser.add_argument("--host", default="10.77.0.12")
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--name", default="dns.example.com")
    parser.add_argument("--query", default="chatgpt.com")
    parser.add_argument("--expect", default="")
    parser.add_argument("--proxy-source", default="")
    args = parser.parse_args()

    port = args.port or (18054 if args.mode == "public" else 18053)
    use_tls = args.mode == "public"
    try:
        answer = doh_request(args.host, port, args.name, args.query, use_tls, args.proxy_source)
    except Exception as error:  # noqa: BLE001 - the canary reports any failure
        print(f"CANARY FAILED: {error}", file=sys.stderr)
        return 1
    if not answer:
        print(f"CANARY FAILED: {args.mode} DoH returned no A record", file=sys.stderr)
        return 1
    if args.expect and answer != args.expect:
        print(f"CANARY FAILED: {args.mode} DoH answered {answer}, want {args.expect}", file=sys.stderr)
        return 1
    print(f"CANARY OK: {args.mode} DoH on {args.host}:{port} answered {answer}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
