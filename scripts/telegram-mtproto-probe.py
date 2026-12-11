#!/usr/bin/env python3
"""Bounded pre-authentication MTProto health for the existing LAN monitors.

Only req_pq_multi/resPQ is exchanged; no auth key, login or messages are created.
CLI targets are two reviewed literal DC addresses. All socket operations share
one monotonic deadline; response frames are capped before allocation.
"""
import argparse
import concurrent.futures
import datetime
import hmac
import ipaddress
import json
import math
import os
from pathlib import Path
import secrets
import socket
import struct
import tempfile
import time

ALLOWED_TARGETS = ("149.154.167.51", "91.108.56.130")
MAX_FRAME = 4096
MAX_DEADLINE = 10.0
REQ_PQ_MULTI = 0xBE7E8EF1
RES_PQ = 0x05162463
VECTOR = 0x1CB5C415


class InvalidResponse(Exception):
    pass


def remaining(deadline):
    value = deadline - time.monotonic()
    if value <= 0:
        raise TimeoutError("deadline")
    return value


def connect_literal(target, timeout):
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((target, 443))
        return sock
    except BaseException:
        sock.close()
        raise


def read_exact(sock, size, deadline):
    if not 0 <= size <= MAX_FRAME:
        raise InvalidResponse("invalid_frame_length")
    result = bytearray()
    while len(result) < size:
        sock.settimeout(remaining(deadline))
        chunk = sock.recv(size - len(result))
        if not chunk:
            raise EOFError("unexpected_eof")
        result.extend(chunk)
    return bytes(result)


def validate_response(payload, nonce):
    if len(payload) < 20:
        raise InvalidResponse("short_envelope")
    auth_key_id, message_id, size = struct.unpack_from("<QQI", payload)
    if auth_key_id != 0 or message_id % 2 != 1 or size != len(payload) - 20 or size % 4:
        raise InvalidResponse("invalid_envelope")
    body = payload[20:]
    if len(body) < 48 or struct.unpack_from("<I", body)[0] != RES_PQ:
        raise InvalidResponse("unexpected_constructor")
    if not hmac.compare_digest(body[4:20], nonce):
        raise InvalidResponse("nonce_mismatch")
    # Parse the remaining TL fields too: a constructor plus copied nonce is
    # insufficient evidence of a complete resPQ response.
    pq_size = body[36]
    if not 1 <= pq_size <= 8:
        raise InvalidResponse("invalid_pq_length")
    vector_at = 36 + ((1 + pq_size + 3) // 4) * 4
    if vector_at + 8 > len(body):
        raise InvalidResponse("truncated_fingerprints")
    constructor, count = struct.unpack_from("<II", body, vector_at)
    if constructor != VECTOR or not 1 <= count <= 64 or vector_at + 8 + count * 8 != len(body):
        raise InvalidResponse("invalid_fingerprints")


def probe(target, deadline, connector=None):
    started = time.monotonic()
    result = {"target": target, "port": 443, "tcpReachable": False,
              "protocolOk": False, "stage": "connect", "error": None}
    sock = None
    try:
        sock = (connector or connect_literal)(target, min(4.0, remaining(deadline)))
        result["tcpReachable"] = True
        nonce = secrets.token_bytes(16)
        body = struct.pack("<I", REQ_PQ_MULTI) + nonce
        message_id = (time.time_ns() * (1 << 32) // 1_000_000_000) & ~3
        payload = struct.pack("<QQI", 0, message_id, len(body)) + body
        result["stage"] = "send"
        sock.settimeout(remaining(deadline))
        sock.sendall(b"\xef" + bytes([len(payload) // 4]) + payload)
        result["stage"] = "frame"
        first = read_exact(sock, 1, deadline)[0]
        if first == 127:
            words = int.from_bytes(read_exact(sock, 3, deadline), "little")
        elif 0 < first < 127:
            words = first
        else:
            raise InvalidResponse("invalid_frame_prefix")
        size = words * 4
        if not 20 <= size <= MAX_FRAME:
            raise InvalidResponse("invalid_frame_length")
        result["stage"] = "payload"
        response = read_exact(sock, size, deadline)
        result["stage"] = "validate"
        validate_response(response, nonce)
        result.update(protocolOk=True, stage="complete")
    except (TimeoutError, socket.timeout):
        result["error"] = "timeout"
    except EOFError:
        result["error"] = "unexpected_eof"
    except InvalidResponse as exc:
        result["error"] = str(exc)
    except OSError as exc:
        result["error"] = "socket_error"
        result["errno"] = exc.errno
    finally:
        if sock is not None:
            sock.close()
        result["elapsedMs"] = round((time.monotonic() - started) * 1000)
    return result


def run(targets=ALLOWED_TARGETS, deadline_seconds=MAX_DEADLINE):
    targets = tuple(targets)
    if not 1 <= len(targets) <= 2 or len(set(targets)) != len(targets):
        raise ValueError("one_or_two_distinct_targets_required")
    if any(str(ipaddress.IPv4Address(x)) != x or x not in ALLOWED_TARGETS for x in targets):
        raise ValueError("target_not_reviewed_literal_dc")
    if not math.isfinite(deadline_seconds) or not 0 < deadline_seconds <= MAX_DEADLINE:
        raise ValueError("deadline_out_of_range")
    start = time.monotonic()
    deadline = start + deadline_seconds
    with concurrent.futures.ThreadPoolExecutor(max_workers=len(targets)) as executor:
        futures = [executor.submit(probe, target, deadline) for target in targets]
        results = [future.result() for future in futures]
    ok = all(x["protocolOk"] for x in results)
    return {"schemaVersion": 1, "kind": "telegram-mtproto-health",
            "checkedAt": datetime.datetime.now(datetime.timezone.utc).isoformat(),
            "state": "ok" if ok else "protocol-degraded",
            "tcpReachable": all(x["tcpReachable"] for x in results),
            "protocolOk": ok, "deadlineSeconds": deadline_seconds,
            "elapsedMs": round((time.monotonic() - start) * 1000), "results": results}


def write_receipt(path, result):
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary = tempfile.mkstemp(prefix="." + path.name + "-", dir=path.parent)
    try:
        with os.fdopen(fd, "w") as stream:
            json.dump(result, stream, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__, allow_abbrev=False)
    parser.add_argument("--target", action="append", help="reviewed literal DC; at most two")
    parser.add_argument("--deadline", type=float, default=MAX_DEADLINE,
                        help="shared deadline in seconds, at most 10")
    parser.add_argument("--output", type=Path, help="atomically store a private JSON receipt")
    args = parser.parse_args(argv)
    try:
        result = run(args.target or ALLOWED_TARGETS, args.deadline)
    except (ValueError, OSError) as exc:
        result = {"schemaVersion": 1, "kind": "telegram-mtproto-health",
                  "state": "probe-error", "protocolOk": False,
                  "stage": "configuration", "error": str(exc)}
    if args.output:
        try:
            write_receipt(args.output, result)
        except OSError:
            result = {"schemaVersion": 1, "kind": "telegram-mtproto-health",
                      "state": "probe-error", "protocolOk": False,
                      "stage": "receipt", "error": "receipt_write_failed"}
    print(json.dumps(result, separators=(",", ":")))
    return 0 if result["state"] == "ok" else 1 if result["state"] == "protocol-degraded" else 2


if __name__ == "__main__":
    raise SystemExit(main())
