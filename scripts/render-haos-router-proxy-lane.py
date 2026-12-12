#!/usr/bin/env python3
"""Add a backward-compatible trusted router PROXY lane to HAOS :8443.

Docker publishes the old raw TCP port only. Inspect the preface and forward
it unchanged to an accept-proxy loopback socket in the same HAProxy frontend.
Raw TLS and every existing SNI selection retain their original code path.
"""
import argparse
import re
from pathlib import Path

BIND = "    bind :8443\n"
INSPECT = "    tcp-request content accept if { req.ssl_hello_type 1 }\n"
DECLARATIONS = """    acl router_proxy_v1 req.payload(0,6) -m bin 50524f585920
    acl router_proxy_v2 req.payload(0,12) -m bin 0d0a0d0a000d0a515549540a
    acl router_proxy_v1_complete req.payload(0,0),hex -m reg -i ^50524f585920([0-9a-f]{2}){0,99}0d0a
    # Standard HAProxy send-proxy-v2 TCP4, TCP6, and LOCAL/UNSPEC checks.
    acl router_proxy_v2_complete req.payload(0,0),hex -m reg -i ^0d0a0d0a000d0a515549540a2111000c[0-9a-f]{24}
    acl router_proxy_v2_complete req.payload(0,0),hex -m reg -i ^0d0a0d0a000d0a515549540a21210024[0-9a-f]{72}
    acl router_proxy_v2_complete req.payload(0,0),hex -m reg -i ^0d0a0d0a000d0a515549540a(2000|2100)0000
    acl router_proxy_peer src 10.77.0.10
    acl router_proxy_decoded fc_rcvd_proxy
    tcp-request content reject if router_proxy_v1 !router_proxy_peer
    tcp-request content reject if router_proxy_v2 !router_proxy_peer
    tcp-request content reject if router_proxy_v1 router_proxy_decoded
    tcp-request content reject if router_proxy_v2 router_proxy_decoded
    tcp-request content accept if router_proxy_v1 router_proxy_peer !router_proxy_decoded router_proxy_v1_complete
    tcp-request content accept if router_proxy_v2 router_proxy_peer !router_proxy_decoded router_proxy_v2_complete
"""
AFTER_INSPECT = """    tcp-request content reject if router_proxy_v1 !router_proxy_v1_complete WAIT_END
    tcp-request content reject if router_proxy_v2 !router_proxy_v2_complete WAIT_END
"""
SELECT = """    use_backend router_proxy_demux if router_proxy_v1 router_proxy_peer !router_proxy_decoded router_proxy_v1_complete
    use_backend router_proxy_demux if router_proxy_v2 router_proxy_peer !router_proxy_decoded router_proxy_v2_complete
"""
BACKEND = """\nbackend router_proxy_demux
    mode tcp
    timeout connect 5s
    timeout server 660s
    # Forward the original preface byte-for-byte; never prepend another header.
    server decode 127.0.0.1:18443
"""
PRIVATE_BIND = "    bind 127.0.0.1:18443 accept-proxy\n"


def require(condition, error):
    if not condition:
        raise ValueError(error)


def render(text):
    require("router_proxy_demux" not in text and "18443" not in text, "lane already present or port occupied")
    matches = list(re.finditer(r"(?m)^frontend recovery_https_tcp\n", text))
    require(len(matches) == 1, "unexpected HAOS TLS frontend")
    begin = matches[0].start()
    next_section = re.search(r"(?m)^(?:frontend|backend|listen|peers|global|defaults)\s+", text[matches[0].end():])
    require(next_section is not None, "missing next HAProxy section")
    end = matches[0].end() + next_section.start()
    block = text[begin:end]
    require(block.count(BIND) == 1 and block.count(INSPECT) == 1, "unexpected raw bind/inspection contract")
    first = re.search(r"(?m)^    (?:use_backend|default_backend)\s+", block)
    require(first is not None and first.start() > block.index(INSPECT), "unexpected SNI routing order")
    require("tcp-request content" not in block.replace(INSPECT, ""), "additional inspection requires review")
    modified = block[:first.start()] + SELECT + block[first.start():]
    modified = modified.replace(BIND, BIND + PRIVATE_BIND).replace(INSPECT, DECLARATIONS + INSPECT + AFTER_INSPECT)
    result = text[:begin] + modified + text[end:] + BACKEND
    require(result.replace(PRIVATE_BIND, "", 1).replace(DECLARATIONS, "", 1)
            .replace(SELECT, "", 1).replace(AFTER_INSPECT, "", 1).removesuffix(BACKEND) == text, "existing config was changed")
    return result


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("input", type=Path)
    p.add_argument("output", type=Path)
    a = p.parse_args()
    result = render(a.input.read_text())
    import os
    fd = os.open(a.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w") as f:
        f.write(result)
